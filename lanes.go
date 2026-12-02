package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// A Lane is one layer of the connection drawn along the dashboard's time
// axis: its verdict for the period, plus a per-interval trace and status.
type Lane struct {
	Tile
	Floor  float64    `json:"floor"`  // smallest full-scale value for the trace
	Levels []int8     `json:"levels"` // per interval: -1 not monitored, 0 fine, 1 slow, 2 failing
	Vals   []*float64 `json:"vals"`   // per interval: worst 95th-percentile time in ms
	Fails  []int      `json:"fails"`  // per interval: probes that got no answer
	Charts []string   `json:"charts"` // detail charts shown when the lane is opened
	// Home network only, when the ten-a-second ping ran: stalls per interval
	// and the longest of them in ms.
	Stalls  []int     `json:"stalls,omitempty"`
	StallMS []float64 `json:"stall_ms,omitempty"`
}

// laneDefs give each layer's per-minute status rule. "Failing" matches the
// thresholds that open an incident; "slow" is the milder tier below it. One
// lost ping in a minute is ordinary on Wi-Fi and marks nothing. Where one slow
// answer is not enough to open an incident, several counts the probes of the
// layer that ran slow or failed in the minute, and two of them make it failing.
var laneDefs = []struct {
	id, where, level, several, val string
	floor                          float64
	charts                         []string
}{
	{"lan", "kind='icmp' AND target='gateway'",
		"CASE WHEN fails*10>=n OR p95>=60 THEN 2 WHEN fails>=2 OR p95>=40 THEN 1 ELSE 0 END", "0", "p95", 20, []string{"gateway"}},
	{"isp", "kind='icmp' AND target<>'gateway'",
		"CASE WHEN fails*20>=n OR p95>=150 THEN 2 WHEN fails>=2 OR p95>=80 THEN 1 ELSE 0 END", "0", "p95", 60, []string{"icmp"}},
	{"dns", "kind='dns'",
		"CASE WHEN fails>0 THEN 2 WHEN slow>0 THEN 1 ELSE 0 END", "SUM(fails+slow)", "p95", 150, []string{"dns", "dns_tcp"}},
	{"tcp", "kind='tcp'",
		"CASE WHEN fails>0 OR slow>0 OR p95>=1000 THEN 2 WHEN max>=400 THEN 1 ELSE 0 END", "0", "p95", 100, []string{"tcp"}},
	{"web", "kind IN ('http_total','http_ttfb')",
		"CASE WHEN fails>0 THEN 2 WHEN slow>0 OR (kind='http_total' AND max>=2000) THEN 1 ELSE 0 END",
		// One slow page shows up in both its timings, so count each timing apart.
		"MAX(SUM(CASE WHEN kind='http_total' THEN fails+slow ELSE 0 END), SUM(CASE WHEN kind='http_ttfb' THEN slow ELSE 0 END))",
		"CASE WHEN kind='http_total' THEN p95 END", 1000, []string{"phases", "http"}},
	{"open", "kind='heartbeat'",
		"CASE WHEN fails>0 THEN 2 WHEN slow>0 OR max>=500 THEN 1 ELSE 0 END", "SUM(fails+slow)", "p95", 200, []string{"heartbeat"}},
}

// lanes builds the per-interval traces. Minutes inside our own load tests or
// right next to a sleep gap keep their trace but are never marked as trouble,
// the same rule incident detection uses.
func (s *Store) lanes(b *Bundle) error {
	const cols = 180
	bucket := ((b.To-b.From)/cols/60000 + 1) * 60000
	start := b.From / bucket * bucket
	n := int((b.To-start)/bucket) + 1
	b.LaneBucket = bucket
	b.LaneT = make([]int64, n)
	for i := range b.LaneT {
		b.LaneT[i] = start + int64(i)*bucket
	}
	excused := func(minute int64) bool {
		for _, l := range b.LoadTests {
			if l.End >= minute-60000 && l.Start <= minute+120000 {
				return true
			}
		}
		for _, g := range b.Gaps {
			if g.End >= minute-60000 && g.Start <= minute+120000 {
				return true
			}
		}
		return false
	}
	tiles := map[string]Tile{}
	for _, t := range b.Health {
		tiles[t.ID] = t
	}
	for _, d := range laneDefs {
		ln := Lane{Tile: tiles[d.id], Floor: d.floor, Charts: d.charts, Levels: make([]int8, n), Vals: make([]*float64, n), Fails: make([]int, n)}
		for i := range ln.Levels {
			ln.Levels[i] = -1
		}
		rows, err := s.db.Query(fmt.Sprintf("SELECT minute, MAX(%s), %s, MAX(%s), SUM(fails) FROM rollup_1m WHERE %s AND minute>=? AND minute<? GROUP BY minute", d.level, d.several, d.val, d.where), start, b.To)
		if err != nil {
			return err
		}
		var total, slowMin, badMin int
		for rows.Next() {
			var minute int64
			var level, several, fails int
			var val *float64
			if err := rows.Scan(&minute, &level, &several, &val, &fails); err != nil {
				rows.Close()
				return err
			}
			if level == 1 && several >= 2 {
				level = 2
			}
			i := int((minute - start) / bucket)
			if i < 0 || i >= n {
				continue
			}
			if excused(minute) {
				level, fails = 0, 0
			}
			total++
			if level == 2 {
				badMin++
			} else if level == 1 {
				slowMin++
			}
			if int8(level) > ln.Levels[i] {
				ln.Levels[i] = int8(level)
			}
			if val != nil && (ln.Vals[i] == nil || *val > *ln.Vals[i]) {
				ln.Vals[i] = val
			}
			ln.Fails[i] += fails
		}
		rows.Close()
		if d.id == "lan" && b.Stalls != nil {
			ln.Stalls, ln.StallMS = make([]int, n), make([]float64, n)
			for _, x := range b.stallList {
				if i := int((x.At - start) / bucket); i >= 0 && i < n {
					ln.Stalls[i]++
					ln.StallMS[i] = max(ln.StallMS[i], x.MS)
				}
			}
		}
		if ln.ID == "" { // no samples for this layer in the period
			ln.Tile = Tile{ID: d.id, Title: laneTitles[d.id], Status: "na", Value: "No data"}
		}
		// The row's verdict must agree with what the row shows: any failing
		// minute is at least worth a look, and a layer failing 2% of the
		// time is a problem.
		if total > 0 && ln.Status != "na" {
			st := ln.Status
			switch {
			case badMin >= 3 && badMin*50 >= total:
				st = "bad"
			case (badMin > 0 || slowMin*50 >= total) && st == "good":
				st = "watch"
			}
			if st != ln.Status {
				ln.Status = st
				for i := range b.Health {
					if b.Health[i].ID == ln.ID {
						b.Health[i].Status = st
					}
				}
			}
		}
		b.Lanes = append(b.Lanes, ln)
	}
	for _, id := range []string{"load", "router"} {
		if t, ok := tiles[id]; ok {
			ln := Lane{Tile: t}
			if id == "router" {
				ln.Charts = []string{"wan"}
			}
			b.Lanes = append(b.Lanes, ln)
		}
	}
	return nil
}

var laneTitles = map[string]string{"lan": "Home network", "isp": "ISP path", "dns": "DNS lookups", "tcp": "New connections",
	"web": "Web pages", "open": "Open connections", "load": "Under load", "router": "Router"}

// Verdict is the one-sentence answer the dashboard opens with.
type Verdict struct {
	Level string `json:"level"` // good, watch, bad, na
	Title string `json:"title"`
	Sub   string `json:"sub"`
}

func times(n int) string {
	switch n {
	case 1:
		return "once"
	case 2:
		return "twice"
	}
	return fmt.Sprintf("%d times", n)
}

func verdict(b *Bundle) Verdict {
	samples := 0
	for _, r := range b.Summary {
		samples += r.N
	}
	if samples == 0 {
		return Verdict{"na", "No measurements in this period", "pingocchio was not running, or has only just started. The first results appear within a minute."}
	}
	monitored := b.To - b.From
	for _, g := range b.Gaps {
		if s, e := max(g.Start, b.From), min(g.End, b.To); e > s {
			monitored -= e - s
		}
	}
	monitored = max(monitored, 60000)
	if len(b.Incidents) == 0 {
		var watch []string
		for _, t := range b.Health {
			if t.Status == "watch" || t.Status == "bad" {
				watch = append(watch, strings.ToLower(t.Title))
			}
		}
		if len(watch) > 0 {
			return Verdict{"watch", "No incidents, a few slow moments", fmt.Sprintf("Nothing crossed the incident thresholds in %s of monitoring. Worth a look: %s.", fmtDur(monitored), strings.Join(watch, ", "))}
		}
		return Verdict{"good", "The connection held up", fmt.Sprintf("%s checks over %s of monitoring, and every layer answered on time.", commas(samples), fmtDur(monitored))}
	}
	type agg struct {
		n   int
		ms  int64
		key string
	}
	by := map[string]*agg{}
	var degraded int64
	for _, i := range b.Incidents {
		c := i.primary()
		if c != "one-off" { // a single lost packet is not a degraded minute
			degraded += i.End - i.Start
		}
		if by[c] == nil {
			by[c] = &agg{key: c}
		}
		by[c].n++
		by[c].ms += i.End - i.Start
	}
	order := map[string]int{"isp": 0, "lan": 1, "dns": 2, "resolver": 3, "destination": 4, "one-off": 5}
	var list []*agg
	for _, a := range by {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool {
		// One-off failures are the weakest evidence there is. They lead the
		// verdict only when nothing else happened.
		if a, b := list[i].key == "one-off", list[j].key == "one-off"; a != b {
			return b
		}
		if list[i].ms != list[j].ms {
			return list[i].ms > list[j].ms
		}
		return order[list[i].key] < order[list[j].key]
	})
	headline := map[string]string{
		"isp":         "The line beyond your router degraded %s",
		"lan":         "Your home network faltered %s",
		"dns":         "DNS lookups stalled %s",
		"resolver":    "Individual DNS resolvers misbehaved %s",
		"destination": "A single destination was slow %s",
	}
	also := map[string]string{"isp": "the ISP path", "lan": "the home network", "dns": "DNS as a whole", "resolver": "individual DNS resolvers", "destination": "single destinations"}
	if list[0].key == "one-off" {
		last := b.Incidents[0]
		return Verdict{"watch", plural(list[0].n, "one-off failure") + ", nothing sustained",
			fmt.Sprintf("Each was a single probe that lost a packet or got no answer, in a minute when everything else came through clean. That costs a second or so when it happens, and is too little to pin on a resolver, a site or the line. %s of monitoring. Most recent: %s.",
				fmtDur(monitored), time.UnixMilli(last.Start).Format("Mon 15:04"))}
	}
	v := Verdict{Level: "bad", Title: fmt.Sprintf(headline[list[0].key], times(list[0].n))}
	// One resolver or one site misbehaving is not the connection's fault.
	if top := list[0].key; top == "resolver" || top == "destination" || float64(degraded) < 0.01*float64(monitored) {
		v.Level = "watch"
	}
	v.Sub = fmt.Sprintf("%s degraded in %s of monitoring.", fmtDur(degraded), fmtDur(monitored))
	if list[0].key == "resolver" {
		v.Sub = fmt.Sprintf("Each time, at least as many other resolvers and every network check came through clean, so this is those resolvers' doing and not your line's. %s affected in %s of monitoring.", fmtDur(degraded), fmtDur(monitored))
	}
	var rest []string
	oneOffs := 0
	for _, a := range list[1:] {
		if a.key == "one-off" {
			oneOffs = a.n
			continue
		}
		rest = append(rest, fmt.Sprintf("%s %s", also[a.key], times(a.n)))
	}
	if len(rest) > 0 {
		v.Sub += " Also affected: " + strings.Join(rest, ", ") + "."
	}
	if oneOffs > 0 {
		v.Sub += fmt.Sprintf(" Plus %s: a single lost packet or unanswered probe each.", plural(oneOffs, "one-off failure"))
	}
	last := b.Incidents[0]
	v.Sub += " Most recent: " + time.UnixMilli(last.Start).Format("Mon 15:04") + "."
	return v
}

// primaryClass attributes an incident to one cause. Trouble on the home
// network explains trouble everywhere beyond it, and a degraded ISP path
// explains slow DNS and slow sites, so the nearest cause wins. The router's
// own DNS forwarder in trouble while resolvers asked directly were fine is
// one resolver misbehaving, not DNS as a whole.
func primaryClass(class string) string {
	has := func(c string) bool {
		for _, p := range strings.Split(class, "+") {
			if p == c {
				return true
			}
		}
		return false
	}
	switch {
	case has("lan"):
		return "lan"
	case has("isp"):
		return "isp"
	case has("dns"):
		return "dns"
	case has("resolver"), has("dns-router"):
		return "resolver"
	case has("destination"):
		return "destination"
	case has("one-off"):
		return "one-off"
	}
	return "destination"
}

// primaryOf is primaryClass with the incident's count of minutes by cause to
// go on. An incident the home network leads only because stalls on the router
// link caught some of its probes is the home network's when those minutes are
// at least as many as the minutes of every other cause together. Below that
// the stalls were passing through someone else's incident. Minutes in which
// the router itself was degraded keep the rule that the nearest cause wins.
func primaryOf(class, mins string) string {
	p := primaryClass(class)
	t := parseTally(mins)
	if p != "lan" || len(t) == 0 || t["lan"] > 0 {
		return p
	}
	var rest []string
	for _, c := range strings.Split(class, "+") {
		if c != "lan" {
			rest = append(rest, c)
		}
	}
	if t["stall"] >= t["isp"]+t["dns"]+t["dns-router"]+t["resolver"]+t["destination"] || len(rest) == 0 {
		return "lan"
	}
	return primaryClass(strings.Join(rest, "+"))
}

func commas(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func fmtMS(v float64) string {
	switch {
	case v >= 10000:
		return fmt.Sprintf("%.0f s", v/1000)
	case v >= 1000:
		return fmt.Sprintf("%.1f s", v/1000)
	case v >= 10:
		return fmt.Sprintf("%.0f ms", v)
	}
	return fmt.Sprintf("%.1f ms", v)
}

// Note is one thing that stands out in the period, in a sentence. Lane names
// the layer it is about, so the dashboard can link to it.
type Note struct {
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Lane   string `json:"lane"`
}

func notes(b *Bundle, out []Note, explained map[string]bool) []Note {
	if bad, typical := dnsOutliers(b); len(bad) > 0 && !explained[bad[len(bad)-1].name] {
		w := bad[len(bad)-1]
		title := w.label() + " loses far more DNS lookups than the other resolvers"
		if typical.rate() >= 0.02 {
			title = fmt.Sprintf("%s loses %.0f times more DNS lookups than the other resolvers", w.label(), w.rate()/typical.rate())
		}
		title = strings.ToUpper(title[:1]) + title[1:]
		out = append(out, Note{"bad", title,
			fmt.Sprintf("%s of %s lookups to it went unanswered (%.2f%%), against %.2f%% for %s. If this computer or the router uses it as a DNS server, each lost lookup is a pause of a second or more before a page starts loading.",
				commas(w.fails), commas(w.n), w.rate(), typical.rate(), typical.label()), "dns"})
	}
	if peaks, expected := clockPeaks(b); len(peaks) > 0 {
		var parts []string
		for _, p := range peaks {
			parts = append(parts, p.String())
		}
		why := "Trouble on a schedule usually comes from a task on the router, another device on the network, or the provider's equipment."
		for _, p := range peaks {
			if p.commonN*2 > p.count && strings.HasPrefix(p.common, "DNS via") {
				why = "Where one resolver accounts for a slot, the schedule is that resolver's own, and the line is not the cause."
			}
		}
		out = append(out, Note{"watch", "Incidents keep to the clock",
			fmt.Sprintf("Of %d incidents, %s. Chance alone would put about %.0f in any six-minute slot. %s",
				len(b.Incidents), strings.Join(parts, " and "), expected, why), ""})
	}
	var gw, wanLoss, gwN float64
	for _, r := range b.Summary {
		if r.Kind != "icmp" {
			continue
		}
		if r.Target == "gateway" {
			gw, gwN = r.FailPct, float64(r.N)
		} else if r.FailPct > wanLoss {
			wanLoss = r.FailPct
		}
	}
	switch {
	case gwN > 0 && wanLoss >= 0.5 && wanLoss > 2*gw+0.2:
		out = append(out, Note{"bad", "Packets are being lost beyond your router",
			fmt.Sprintf("%.2f%% of pings past the router went unanswered while the router itself lost %.2f%%. The extra loss is on the provider's side.", wanLoss, gw), "isp"})
	case gwN > 0 && gw >= 0.3 && wanLoss <= gw+0.2:
		out = append(out, Note{"watch", "The ping loss starts inside the home",
			fmt.Sprintf("Pings to your own router lose %.2f%%, the same as pings beyond it (%.2f%%). That is Wi-Fi or the home network, not the line, and a provider will say so. A wired connection would remove it from the picture.", gw, wanLoss), "lan"})
	}
	var tcpN, tcpSlow int
	for _, r := range b.Summary {
		if r.Kind == "tcp" {
			tcpN += r.N
			tcpSlow += r.Slow
		}
	}
	if lf := b.lostFirst; lf != nil {
		// Where the raw samples are at hand, each of these connections is
		// checked against the stalls on the link to the router. A SYN lost in
		// one of those was lost inside the home.
		home, alone := lf.atStall+lf.onBeat, lf.alone()
		if home+alone >= 5 {
			level := "watch"
			if alone >= 20 {
				level = "bad"
			}
			title := fmt.Sprintf("%s new connections lost their first packet", commas(lf.n))
			switch {
			case home == lf.n:
				title += ", all in a stall on your own network"
			case home*2 >= lf.n:
				title += fmt.Sprintf(", %s of them in a stall on your own network", commas(home))
			}
			d := fmt.Sprintf("Each took a second or more to open, out of %s attempts.", commas(tcpN))
			if lf.atStall > 0 {
				d += fmt.Sprintf(" %s sent in the instant the link to your router stalled, so that packet was lost inside the home and not on the line.", plural(lf.atStall, "was", "were"))
			}
			if lf.onBeat > 0 {
				d += fmt.Sprintf(" %s more left exactly on the beat those stalls keep, every %s, at moments no ping to the router was in flight to show it.", commas(lf.onBeat), fmtPeriod(lf.period))
			}
			if lf.ownLoad > 0 {
				d += fmt.Sprintf(" %s fell inside pingocchio's own load tests.", commas(lf.ownLoad))
			}
			switch {
			case alone > 0 && home > 0:
				d += fmt.Sprintf(" %s had no such cause in sight. Those are the ones that count against the path beyond the router.", commas(alone))
			case alone > 0:
				d += fmt.Sprintf(" None coincided with trouble on the link to your own router. That is the stall you feel when a page hangs before loading, and ping barely registers it: %.2f%% loss beyond the router over the same period.", wanLoss)
			}
			if home > 0 && lf.period > 0 {
				d += " The probes leave on a five-second grid, so a stall that keeps time catches a whole round of them when the two line up, and none for hours in between."
			}
			out = append(out, Note{level, title, d, "tcp"})
		}
	} else if tcpSlow >= 5 {
		level := "watch"
		if tcpSlow >= 20 {
			level = "bad"
		}
		out = append(out, Note{level, fmt.Sprintf("%s new connections lost their first packet", commas(tcpSlow)),
			fmt.Sprintf("Each took a second or more to open, out of %s attempts. That is the stall you feel when a page hangs before loading, and ping barely registers it: %.2f%% loss beyond the router over the same period.", commas(tcpN), wanLoss), "tcp"})
	}
	for _, t := range b.Health {
		if t.ID == "load" && (t.Status == "watch" || t.Status == "bad") {
			out = append(out, Note{t.Status, "Latency climbs when the line is busy",
				t.Value + ", " + t.Detail + ". Calls and games lag while anything is downloading or uploading.", "load"})
		}
	}
	counts := map[string]int{}
	var order []string
	for _, c := range b.Captures {
		seen := map[string]bool{}
		for _, in := range c.Analysis.Insights {
			if in.Level != "bad" {
				continue
			}
			if key := insightKind(in.Title); !seen[key] {
				seen[key] = true
				if counts[key] == 0 {
					order = append(order, key)
				}
				counts[key]++
			}
		}
	}
	if len(order) > 0 {
		// Of the findings that recur, lead with the one that says most about
		// where the fault lies.
		most := 0
		for _, k := range order {
			most = max(most, counts[k])
		}
		k, prio := "", 0
		for _, c := range order {
			p := len(insightKinds)
			for i, kind := range insightKinds {
				if kind.name == c {
					p = i
				}
			}
			if counts[c]*2 >= most && (k == "" || p < prio) {
				k, prio = c, p
			}
		}
		out = append(out, Note{"bad", "In the packets: " + k,
			fmt.Sprintf("Seen in %d of %s. Open an incident to read what its packets showed.", counts[k], plural(len(b.Captures), "packet capture")), ""})
	}
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}
