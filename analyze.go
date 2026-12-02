package main

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Thresholds for "slow" samples and "bad" minutes. Deliberately conservative:
// they flag things a person would notice in a browser or a call.
var slowMS = map[string]float64{
	"icmp": 100, "dns": 300, "dns_tcp": 600, "tcp": 1000, "http_total": 3000, "http_ttfb": 1500,
	"http_dns": 300, "http_tcp": 1000, "http_tls": 1000, "heartbeat": 1000,
}

type agg struct {
	kind, target string
	n, fails     int
	slow         int
	vals         []float64
	errs         map[string]int
	p50, p95     float64
	p99, max     float64
	bad          []badProbe // every probe that failed or ran slow
}

// badProbe is one probe that failed or ran slow.
type badProbe struct {
	at     int64   // when it was sent, unix ms
	ms     float64 // how long it took, or how long it waited before giving up
	failed bool
	held   bool // a stall on the link to the home router accounts for it
}

// holdMS is how late a ping to the home router has to be before it counts as
// held on the local link. It is the line the ten-a-second ping draws for a stall.
const holdMS = 50

func pct(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(p*float64(len(sorted)))) - 1
	if i < 0 {
		i = 0
	}
	return sorted[i]
}

func (a *agg) finish() {
	sort.Float64s(a.vals)
	a.p50, a.p95, a.p99 = pct(a.vals, .50), pct(a.vals, .95), pct(a.vals, .99)
	if len(a.vals) > 0 {
		a.max = a.vals[len(a.vals)-1]
	}
}

func (a *agg) topErr() string {
	best, bn := "", 0
	for e, n := range a.errs {
		if n > bn {
			best, bn = e, n
		}
	}
	return best
}

// aggregate reads raw samples in [from,to) and groups them per kind/target.
func (s *Store) aggregate(from, to int64) (map[string]*agg, error) {
	rows, err := s.db.Query("SELECT ts,kind,target,ok,ms,COALESCE(err,'') FROM samples WHERE ts>=? AND ts<?", from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]*agg{}
	for rows.Next() {
		var kind, target, e string
		var ok int
		var ts int64
		var ms float64
		if err := rows.Scan(&ts, &kind, &target, &ok, &ms, &e); err != nil {
			return nil, err
		}
		k := kind + "|" + target
		a := m[k]
		if a == nil {
			a = &agg{kind: kind, target: target, errs: map[string]int{}}
			m[k] = a
		}
		a.n++
		if ok == 1 {
			a.vals = append(a.vals, ms)
			t, has := slowMS[kind]
			if has && ms >= t {
				a.slow++
			}
			if (has && ms >= t) || (kind == "icmp" && target == "gateway" && ms >= holdMS) {
				a.bad = append(a.bad, badProbe{at: ts, ms: ms})
			}
		} else {
			a.fails++
			a.errs[e]++
			a.bad = append(a.bad, badProbe{at: ts, ms: ms, failed: true})
		}
	}
	for _, a := range m {
		a.finish()
	}
	return m, rows.Err()
}

func (s *Store) rollupLoop(ctx context.Context, c *Collector) {
	for {
		s.rollupUpTo(time.Now().Truncate(time.Minute), c)
		next := time.Now().Truncate(time.Minute).Add(time.Minute + 5*time.Second)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
	}
}

func (s *Store) rollupUpTo(end time.Time, c *Collector) {
	var start time.Time
	if v := s.getMeta("rollup_done"); v != "" {
		ms, _ := strconv.ParseInt(v, 10, 64)
		start = time.UnixMilli(ms)
	} else {
		var first sql.NullInt64
		s.db.QueryRow("SELECT min(ts) FROM samples").Scan(&first)
		if !first.Valid {
			return
		}
		start = time.UnixMilli(first.Int64).Truncate(time.Minute)
	}
	if lim := end.Add(-7 * 24 * time.Hour); start.Before(lim) {
		start = lim
	}
	for m := start; m.Before(end); m = m.Add(time.Minute) {
		if err := s.rollupMinute(m, c, end.Sub(m) <= 3*time.Minute); err != nil {
			log.Printf("rollup %s: %v", m.Format(time.TimeOnly), err)
			return
		}
		s.setMeta("rollup_done", strconv.FormatInt(m.Add(time.Minute).UnixMilli(), 10))
	}
}

func (s *Store) rollupMinute(m time.Time, c *Collector, live bool) error {
	from, to := m.UnixMilli(), m.Add(time.Minute).UnixMilli()
	aggs, err := s.aggregate(from, to)
	if err != nil {
		return err
	}
	if len(aggs) == 0 {
		// Nothing measured this minute; drop any stale rollup left by a reindex.
		_, err := s.db.Exec("DELETE FROM rollup_1m WHERE minute=?", from)
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	for _, a := range aggs {
		_, err := tx.Exec(`INSERT OR REPLACE INTO rollup_1m(minute,kind,target,n,fails,slow,p50,p95,p99,max) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			from, a.kind, a.target, a.n, a.fails, a.slow, a.p50, a.p95, a.p99, a.max)
		if err != nil {
			tx.Rollback()
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.evaluate(from, aggs, c, live)
}

// A hold is a moment when the link to the home router was holding or losing
// packets: a stall timed by the ten-a-second ping, or a once-a-second router
// ping that came back late or not at all. The bounds carry a margin either
// side, because a probe's clock and the stall's are read a few tens of
// milliseconds apart.
type hold struct{ from, to int64 } // unix ms

// long says the link was out for about a second or more.
func (h hold) long() bool { return h.to-h.from >= 1400 }

// explains reports whether the hold accounts for a bad probe. What that takes
// depends on how the probe travels.
func (h hold) explains(kind string, p badProbe) bool {
	length := float64(h.to - h.from)
	sentIn := p.at >= h.from && p.at <= h.to
	inFlight := p.at <= h.to && p.at+int64(p.ms) >= h.from
	switch {
	case kind == "heartbeat" && h.long() && p.at > h.to && p.at-h.to <= 30000:
		// A connection that lost a second or more of its packets backs off, and
		// can take half a minute to recover or be replaced. Requests on it wait.
		return true
	case p.failed && (kind == "icmp" || kind == "dns"):
		return sentIn // one datagram, lost in the hold
	case p.failed:
		return sentIn && h.long() // a connection gives up only after retrying for seconds
	case kind == "icmp", kind == "dns":
		return inFlight && p.ms <= length+slowMS[kind] // held, then let go
	case kind == "tcp":
		// The opening packet or its answer was lost in the hold, and the repeat a
		// second later got through.
		return sentIn && p.ms <= length+1100
	}
	// A request on a connection: a packet lost in the hold costs a
	// retransmission timeout on top of the hold itself.
	return inFlight && p.ms <= length+1000+slowMS[kind]
}

// stallHolds lists the stalls the ten-a-second ping timed between from and to.
func (s *Store) stallHolds(from, to int64) []hold {
	var out []hold
	if rows, err := s.db.Query("SELECT ts, ms FROM stalls WHERE ts>=? AND ts<? ORDER BY ts", from, to); err == nil {
		for rows.Next() {
			var ts int64
			var ms float64
			rows.Scan(&ts, &ms)
			out = append(out, hold{ts - 200, ts + int64(ms) + 200})
		}
		rows.Close()
	}
	return out
}

// gatewayHolds turns once-a-second router pings that came back late or not
// at all into holds.
func gatewayHolds(bad []badProbe) []hold {
	var out []hold
	bad = append([]badProbe(nil), bad...)
	sort.Slice(bad, func(i, j int) bool { return bad[i].at < bad[j].at })
	lastLost := int64(-1 << 62)
	for _, b := range bad {
		switch {
		case !b.failed:
			out = append(out, hold{b.at - 300, b.at + int64(b.ms) + 300})
			lastLost = -1 << 62
		case b.at-lastLost <= 2300:
			// A lost ping waits out its second, so the next one leaves two
			// seconds later. Two lost in a row are one outage.
			out[len(out)-1].to = b.at + 300
			lastLost = b.at
		default:
			out = append(out, hold{b.at - 300, b.at + 300})
			lastLost = b.at
		}
	}
	return out
}

// holds lists the moments around a minute when the link to the home router
// held or lost packets.
func (s *Store) holds(minute int64, aggs map[string]*agg) []hold {
	// Far enough back to include a long stall whose wake reaches into this minute.
	out := s.stallHolds(minute-90000, minute+60000)
	if gw := aggs["icmp|gateway"]; gw != nil {
		out = append(out, gatewayHolds(gw.bad)...)
	}
	return out
}

// lostFirst sorts a period's connections that needed their first packet sent
// again by what the link to the home router was doing in that instant.
type lostFirst struct {
	n       int   // connections that took a second or more to open
	atStall int   // sent while the link to the router was stalled
	onBeat  int   // no stall seen, but sent exactly on the beat the stalls keep
	ownLoad int   // sent during one of pingocchio's own load tests
	period  int64 // that beat, in ms
}

// alone is how many had no cause in sight on this side of the router.
func (l *lostFirst) alone() int { return l.n - l.atStall - l.onBeat - l.ownLoad }

// periodHolds lists, in order, every moment of a period when the link to the
// home router held or lost packets. It reads raw samples, so it is nil for
// periods they no longer cover.
func (s *Store) periodHolds(b *Bundle) []hold {
	if b.Approx || b.To-b.From > 7*24*3600_000 {
		return nil
	}
	var gw []badProbe
	rows, err := s.db.Query("SELECT ts, ok, ms FROM samples WHERE ts>=? AND ts<? AND kind='icmp' AND target='gateway' AND (ok=0 OR ms>=?) ORDER BY ts", b.From, b.To, holdMS)
	if err != nil {
		return nil
	}
	for rows.Next() {
		var p badProbe
		var ok int
		rows.Scan(&p.at, &ok, &p.ms)
		p.failed = ok == 0
		gw = append(gw, p)
	}
	rows.Close()
	holds := append(s.stallHolds(b.From-90000, b.To), gatewayHolds(gw)...)
	sort.Slice(holds, func(i, j int) bool { return holds[i].from < holds[j].from })
	if holds == nil {
		holds = []hold{}
	}
	return holds
}

// heldIn reports whether one of the holds, sorted by start, accounts for a probe.
func heldIn(holds []hold, kind string, p badProbe) bool {
	for i := sort.Search(len(holds), func(i int) bool { return holds[i].from > p.at+int64(p.ms) }) - 1; i >= 0 && p.at-holds[i].from < 120000; i-- {
		if holds[i].explains(kind, p) {
			return true
		}
	}
	return false
}

// lostFirstPackets sorts the period's slow connects. Like periodHolds it
// answers only for periods the raw samples still cover.
func (s *Store) lostFirstPackets(b *Bundle) *lostFirst {
	holds := b.holds
	if holds == nil {
		return nil
	}
	var probes []badProbe
	rows, err := s.db.Query("SELECT ts, ms FROM samples WHERE ts>=? AND ts<? AND kind='tcp' AND ok=1 AND ms>=1000 ORDER BY ts", b.From, b.To)
	if err != nil {
		return nil
	}
	for rows.Next() {
		var p badProbe
		rows.Scan(&p.at, &p.ms)
		probes = append(probes, p)
	}
	rows.Close()
	out := &lostFirst{n: len(probes)}
	marks := make([]int64, 0, len(holds)+len(probes)) // every instant with trouble in it
	for _, h := range holds {
		marks = append(marks, h.from+200)
	}
	var loose []int64
	for _, p := range probes {
		marks = append(marks, p.at)
		held := heldIn(holds, "tcp", p)
		own := false
		for _, l := range b.LoadTests {
			own = own || (p.at >= l.Start-2000 && p.at <= l.End+2000)
		}
		switch {
		case own:
			out.ownLoad++
		case held:
			out.atStall++
		default:
			loose = append(loose, p.at)
		}
	}
	// A probe sent on the beat the stalls keep met one too, even where no ping
	// to the router was in flight to show it. A probe lands on the beat by
	// chance about one time in a hundred.
	sort.Slice(marks, func(i, j int) bool { return marks[i] < marks[j] })
	if b.Stalls != nil {
		out.period = b.Stalls.Period
	}
	if out.period == 0 {
		var starts []int64
		for _, bu := range bursts(marks, 500) {
			starts = append(starts, bu[0])
		}
		if p, on := beat(starts, 250); p >= 3000 && on >= 8 && on*2 >= len(starts) {
			out.period = p
		}
	}
	if out.period > 0 {
		has := func(want int64) bool {
			i := sort.Search(len(marks), func(i int) bool { return marks[i] >= want-250 })
			return i < len(marks) && marks[i] <= want+250
		}
		for _, t := range loose {
			for k := int64(1); k <= 3; k++ {
				if has(t+k*out.period) || has(t-k*out.period) {
					out.onBeat++
					break
				}
			}
		}
	}
	return out
}

// rest is the aggregate without the probes a hold on the router link accounts for.
func (a *agg) rest() *agg {
	r := &agg{kind: a.kind, target: a.target, n: a.n, fails: a.fails, slow: a.slow, errs: a.errs}
	drop := map[float64]int{}
	for _, b := range a.bad {
		if !b.held {
			r.bad = append(r.bad, b)
			continue
		}
		r.n--
		if b.failed {
			r.fails--
			continue
		}
		drop[b.ms]++
		if t, has := slowMS[a.kind]; has && b.ms >= t {
			r.slow--
		}
	}
	if len(r.bad) == len(a.bad) {
		return a
	}
	for _, v := range a.vals {
		if drop[v] > 0 {
			drop[v]--
			continue
		}
		r.vals = append(r.vals, v)
	}
	r.finish()
	return r
}

// minuteFlags is what one minute's probes add up to: which layers crossed
// their thresholds, and on how much evidence.
type minuteFlags struct {
	lan     bool
	dnsBad  map[string]bool
	netBad  map[string]bool
	flagged map[string]bool // aggregates over their threshold, by key
	reasons []string
	// events counts the probes that failed or ran slow, per thing probed. A
	// minute resting on a single one is a different matter from a minute
	// where a resolver, a site or the path kept failing.
	events map[string]int
}

// judge checks every aggregate of a minute against its threshold. With rest
// set, the probes a hold on the router link accounts for are left out first.
func judge(aggs map[string]*agg, rest bool) *minuteFlags {
	f := &minuteFlags{dnsBad: map[string]bool{}, netBad: map[string]bool{}, flagged: map[string]bool{}, events: map[string]int{}}
	keys := make([]string, 0, len(aggs))
	for k := range aggs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	// One slow answer does not make a slow minute. At a dozen probes a minute
	// the 95th percentile is simply the slowest of them, so a single late reply
	// would flag a resolver, a page or an open connection. Slowness counts once
	// two probes of the kind ran slow or failed in the minute. A probe that got
	// no answer, and a connection that needed its first packet resent, count
	// on their own.
	view := map[string]*agg{}
	troubled := map[string]int{}
	fetches := map[string]bool{}
	for _, k := range keys {
		a := aggs[k]
		if rest {
			a = a.rest()
		}
		view[k] = a
		switch a.kind {
		case "dns", "heartbeat":
			troubled[a.kind] += len(a.bad)
		case "http_total", "http_ttfb":
			for _, b := range a.bad { // one slow page shows up in both its timings
				if id := fmt.Sprint(a.target, " ", b.at); !fetches[id] {
					fetches[id] = true
					troubled["http"]++
				}
			}
		}
	}
	for _, k := range keys {
		a := view[k]
		if a.n == 0 {
			continue
		}
		fp := float64(a.fails) / float64(a.n)
		why := ""
		switch a.kind {
		case "icmp":
			if a.target == "gateway" {
				if fp >= 0.10 || a.p95 >= 60 {
					f.lan = true
					why = fmt.Sprintf("Ping to home router: %.0f%% loss, p95 %.0f ms (home network or Wi-Fi)", fp*100, a.p95)
				}
			} else if fp >= 0.05 || a.p95 >= 150 {
				f.netBad[a.target] = true
				name := a.target
				if name == "isp-hop" {
					name = "the first ISP router"
				}
				why = fmt.Sprintf("Ping %s: %.0f%% loss, p95 %.0f ms", name, fp*100, a.p95)
			}
		case "dns":
			if a.fails > 0 || (a.p95 >= 300 && troubled["dns"] >= 2) {
				f.dnsBad[a.target] = true
				why = fmt.Sprintf("DNS via %s: %s, p95 %.0f ms", strings.Replace(a.target, "/", " (", 1)+")", failOrSlow(a), a.p95)
			}
		case "tcp":
			if a.fails > 0 || a.p95 >= 1000 || a.slow > 0 {
				f.netBad[a.target] = true
				why = fmt.Sprintf("TCP connect to %s: %s, %d took 1 s or more (lost packet), worst %.0f ms", a.target, failOrSlow(a), a.slow, a.max)
			}
		case "http_total":
			if a.fails > 0 || (a.p95 >= 3000 && troubled["http"] >= 2) {
				e := a.topErr()
				if strings.HasPrefix(e, "dns") {
					f.dnsBad["http:"+a.target] = true
				} else {
					f.netBad[a.target] = true
				}
				why = fmt.Sprintf("Web page %s: %s, p95 %.0f ms", a.target, failOrSlow(a), a.p95)
			}
		case "http_ttfb":
			if a.p95 >= 1500 && troubled["http"] >= 2 {
				f.netBad[a.target] = true
				why = fmt.Sprintf("Web page %s: slow first byte, p95 %.0f ms", a.target, a.p95)
			}
		case "heartbeat":
			if a.fails > 0 || (a.p95 >= 1000 && troubled["heartbeat"] >= 2) {
				f.netBad[a.target] = true
				why = fmt.Sprintf("Open connection to %s: %s, p95 %.0f ms", a.target, failOrSlow(a), a.p95)
			}
		}
		if why != "" {
			f.flagged[k] = true
			f.reasons = append(f.reasons, why)
			key, n := a.kind+" "+a.target, a.fails+a.slow
			switch {
			case a.kind == "icmp":
				n = max(n, 2) // ping only counts once several were lost or late
			case strings.HasPrefix(a.kind, "http_"):
				key = "http " + a.target // one slow page shows up in both its timings
			}
			f.events[key] = max(f.events[key], n)
		}
	}
	return f
}

// class names the layer to blame for what the flags show beyond the router.
func (f *minuteFlags) class(aggs map[string]*agg) string {
	// One lost probe in a minute when everything else came through clean is
	// real, and costs someone a second, but it is one packet. It does not show
	// a resolver or a site misbehaving.
	oneOff := len(f.events) == 1
	for _, n := range f.events {
		oneOff = oneOff && n <= 1
	}
	switch {
	case oneOff:
		return "one-off"
	case len(f.netBad) == 1 && len(f.dnsBad) == 0:
		return "destination"
	case len(f.netBad) > 0 || len(f.dnsBad) == 0:
		return "isp"
	}
	routerOnly := true
	troubled := map[string]bool{}
	for t := range f.dnsBad {
		if !strings.HasPrefix(t, "router/") && !strings.HasPrefix(t, "http:") {
			routerOnly = false
		}
		if !strings.HasPrefix(t, "http:") {
			troubled[strings.SplitN(t, "/", 2)[0]] = true
		}
	}
	probed := map[string]bool{}
	for _, a := range aggs {
		if a.kind == "dns" {
			probed[strings.SplitN(a.target, "/", 2)[0]] = true
		}
	}
	clean := len(probed) - len(troubled)
	switch {
	case routerOnly:
		return "dns-router"
	case clean >= 2 && clean*2 >= len(probed):
		// Some resolvers in trouble while at least as many others, and every
		// network check, came through the same minute clean. A fault on the
		// line would not pick and choose. This is those resolvers' own doing.
		return "resolver"
	}
	return "dns"
}

// freshOnly reports whether the minute's DNS trouble was confined to names the
// resolvers had not been asked before, while the same resolvers answered a
// name they already held without any trouble.
func (f *minuteFlags) freshOnly(aggs map[string]*agg) bool {
	for t := range f.dnsBad {
		srv, isFresh := strings.CutSuffix(t, "/uncached")
		if !isFresh {
			return false
		}
		if c := aggs["dns|"+srv+"/cached"]; c == nil || len(c.rest().bad) > 0 {
			return false
		}
	}
	return len(f.dnsBad) > 0
}

// evaluate decides whether a minute was bad and which layer to blame,
// then opens or extends an incident.
func (s *Store) evaluate(minute int64, aggs map[string]*agg, c *Collector, live bool) error {
	// Ignore minutes right next to a sleep/stall gap: wake-up noise is not ISP evidence.
	var near int
	s.db.QueryRow("SELECT count(*) FROM gaps WHERE end >= ? AND start <= ?", minute-60000, minute+120000).Scan(&near)
	if near > 0 {
		return nil
	}
	// Our own load tests saturate the link on purpose; never blame the ISP for them.
	s.db.QueryRow("SELECT count(*) FROM loadtests WHERE end >= ? AND start <= ?", minute-60000, minute+120000).Scan(&near)
	if near > 0 {
		return nil
	}
	full := judge(aggs, false)
	if len(full.reasons) == 0 {
		return nil
	}
	reasons := full.reasons
	class := "lan"
	if !full.lan {
		// A freeze of the link to the home router hits every probe in flight at
		// once: a lookup, a connect and a ping or two all fail in the same
		// instant, and then everything is fine again. Counted per minute that
		// looks like trouble on several fronts beyond the router. It is not.
		// So each failed or slow probe is checked against the moments the
		// router's own pings were held or lost. Those that fall in one are the
		// home network's doing, and the minute is judged on what is left.
		holds := s.holds(minute, aggs)
		total, explained := 0, 0
		for k, a := range aggs {
			if a.kind == "fast" || (a.kind == "icmp" && a.target == "gateway") {
				continue
			}
			page := aggs["http_total|"+a.target]
			for i := range a.bad {
				b := &a.bad[i]
				for _, h := range holds {
					if h.explains(a.kind, *b) {
						b.held = true
						break
					}
				}
				counted := full.flagged[k]
				if a.kind == "http_ttfb" && page != nil && full.flagged["http_total|"+a.target] {
					for _, p := range page.bad { // the same fetch, already counted under its total
						counted = counted && p.at != b.at
					}
				}
				if counted {
					total++
					explained += b2i(b.held)
				}
			}
		}
		rest := full
		if explained > 0 {
			rest = judge(aggs, true)
		}
		const stalled = "fell in a stall on the link to your own router"
		const home = "the cause is inside the home (Wi-Fi or the router), not the line"
		switch {
		case explained == 0:
			class = full.class(aggs)
		case explained == total && total == 1:
			reasons = append(reasons, "The one probe that failed or ran slow "+stalled+", so "+home)
		case explained == total && total == 2:
			reasons = append(reasons, "Both probes that failed or ran slow "+stalled+", so "+home)
		case explained == total:
			reasons = append(reasons, fmt.Sprintf("All %d probes that failed or ran slow %s, so %s", total, stalled, home))
		case len(rest.reasons) == 0 && explained*2 >= total:
			reasons = append(reasons, fmt.Sprintf("%d of the %d probes that failed or ran slow %s. Without them nothing in this minute crosses a threshold, so %s", explained, total, stalled, home))
		case len(rest.reasons) == 0:
			// The stalls tipped a minute that was mostly something else.
			class = full.class(aggs)
			rest = full
			reasons = append(reasons, fmt.Sprintf("%d of the %d probes that failed or ran slow %s. Those are the home network's doing", explained, total, stalled))
		default:
			// Judged on what the stalls do not explain. One stray probe beside
			// a round of stalled ones adds nothing to them.
			if class = rest.class(aggs); class == "one-off" && len(rest.flagged) < len(full.flagged) {
				class = "lan"
			}
			reasons = append(reasons, fmt.Sprintf("%d of the %d probes that failed or ran slow %s. Those are the home network's doing, and the minute is judged on the rest", explained, total, stalled))
		}
		if (class == "dns" || class == "dns-router" || class == "resolver") && rest.freshOnly(aggs) {
			reasons = append(reasons, "Only lookups of a name not asked before were slow or lost. The same resolvers answered a name they already held on time, so the wait was at the resolver fetching a fresh answer, not on the line")
		}
	}
	stamp := time.UnixMilli(minute).Format("15:04")
	for i := range reasons {
		reasons[i] = stamp + " " + reasons[i]
	}
	// The incident keeps count of its minutes by cause. A minute filed under
	// the home network because stalls caught its probes is counted apart from
	// one in which the router itself was degraded: the first is exact and
	// says nothing about the minutes around it, the second puts them in doubt.
	cause := class
	if class == "lan" && !full.lan {
		cause = "stall"
	}

	var id, end int64
	var oldClass, oldReasons, oldMins string
	err := s.db.QueryRow("SELECT id,end,class,reasons,COALESCE(mins,'') FROM incidents ORDER BY end DESC LIMIT 1").Scan(&id, &end, &oldClass, &oldReasons, &oldMins)
	if err == nil && minute-end <= 3*60000 && minute >= end-60000 {
		merged := mergeClass(oldClass, class)
		lines := strings.Split(oldReasons, "\n")
		lines = append(lines, reasons...)
		if len(lines) > 60 {
			lines = append(lines[:59], "...")
		}
		if oldMins != "" { // an incident opened before the count was kept goes without
			t := parseTally(oldMins)
			t[cause]++
			oldMins = t.String()
		}
		_, err = s.db.Exec("UPDATE incidents SET end=?, class=?, reasons=?, mins=? WHERE id=?", minute+60000, merged, strings.Join(lines, "\n"), oldMins, id)
		return err
	}
	res, err := s.db.Exec("INSERT INTO incidents(start,end,class,reasons,mins) VALUES(?,?,?,?,?)", minute, minute+60000, class, strings.Join(reasons, "\n"), tally{cause: 1}.String())
	if err != nil {
		return err
	}
	newID, _ := res.LastInsertId()
	log.Printf("incident %d opened: %s: %s", newID, class, reasons[0])
	if live && c != nil {
		go c.runTrace("incident", newID)
		if c.capture != nil {
			go c.capture.onIncident(c.ctx, newID)
		}
	}
	return nil
}

// mergeClass joins two causes, each possibly several joined by "+".
func mergeClass(a, b string) string {
	set := map[string]bool{}
	for _, p := range strings.Split(a+"+"+b, "+") {
		if p != "" {
			set[p] = true
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, "+")
}

// tally counts an incident's minutes by cause. It is stored as text,
// "isp:31,stall:2".
type tally map[string]int

func parseTally(s string) tally {
	t := tally{}
	for _, p := range strings.Split(s, ",") {
		if k, v, ok := strings.Cut(p, ":"); ok {
			t[k], _ = strconv.Atoi(v)
		}
	}
	return t
}

func (t tally) String() string {
	parts := make([]string, 0, len(t))
	for k, n := range t {
		parts = append(parts, fmt.Sprintf("%s:%d", k, n))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// failOrSlow describes a bad minute: failures with their error, or "slow".
func failOrSlow(a *agg) string {
	if a.fails == 0 {
		return fmt.Sprintf("slow (%d samples, none failed)", a.n)
	}
	if e := a.topErr(); e != "" {
		return fmt.Sprintf("%d of %d failed (%s)", a.fails, a.n, e)
	}
	return fmt.Sprintf("%d of %d failed", a.fails, a.n)
}
