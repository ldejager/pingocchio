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
	bad          [][2]int64 // when each failed or slow probe started and ended, unix ms
}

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
			if t, has := slowMS[kind]; has && ms >= t {
				a.slow++
				a.bad = append(a.bad, [2]int64{ts, ts + int64(min(ms, 1500))})
			}
		} else {
			a.fails++
			a.errs[e]++
			a.bad = append(a.bad, [2]int64{ts, ts + 1000})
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
	lan := false
	dnsBad := map[string]bool{}
	netBad := map[string]bool{}
	var reasons []string
	// events counts the probes that failed or ran slow, per thing probed. A
	// minute resting on a single one is a different matter from a minute
	// where a resolver, a site or the path kept failing.
	events := map[string]int{}
	keys := make([]string, 0, len(aggs))
	for k := range aggs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := aggs[k]
		if a.n == 0 {
			continue
		}
		fp := float64(a.fails) / float64(a.n)
		why := ""
		switch a.kind {
		case "icmp":
			if a.target == "gateway" {
				if fp >= 0.10 || a.p95 >= 60 {
					lan = true
					why = fmt.Sprintf("Ping to home router: %.0f%% loss, p95 %.0f ms (home network or Wi-Fi)", fp*100, a.p95)
				}
			} else if fp >= 0.05 || a.p95 >= 150 {
				netBad[a.target] = true
				name := a.target
				if name == "isp-hop" {
					name = "the first ISP router"
				}
				why = fmt.Sprintf("Ping %s: %.0f%% loss, p95 %.0f ms", name, fp*100, a.p95)
			}
		case "dns":
			if a.fails > 0 || a.p95 >= 300 {
				dnsBad[a.target] = true
				why = fmt.Sprintf("DNS via %s: %s, p95 %.0f ms", strings.Replace(a.target, "/", " (", 1)+")", failOrSlow(a), a.p95)
			}
		case "tcp":
			if a.fails > 0 || a.p95 >= 1000 || a.slow > 0 {
				netBad[a.target] = true
				why = fmt.Sprintf("TCP connect to %s: %s, %d took 1 s or more (lost packet), worst %.0f ms", a.target, failOrSlow(a), a.slow, a.max)
			}
		case "http_total":
			if a.fails > 0 || a.p95 >= 3000 {
				e := a.topErr()
				if strings.HasPrefix(e, "dns") {
					dnsBad["http:"+a.target] = true
				} else {
					netBad[a.target] = true
				}
				why = fmt.Sprintf("Web page %s: %s, p95 %.0f ms", a.target, failOrSlow(a), a.p95)
			}
		case "http_ttfb":
			if a.p95 >= 1500 {
				netBad[a.target] = true
				why = fmt.Sprintf("Web page %s: slow first byte, p95 %.0f ms", a.target, a.p95)
			}
		case "heartbeat":
			if a.fails > 0 || a.p95 >= 1000 {
				netBad[a.target] = true
				why = fmt.Sprintf("Open connection to %s: %s, p95 %.0f ms", a.target, failOrSlow(a), a.p95)
			}
		}
		if why != "" {
			reasons = append(reasons, why)
			key, n := a.kind+" "+a.target, a.fails+a.slow
			switch {
			case a.kind == "icmp":
				n = max(n, 2) // ping only counts once several were lost or late
			case strings.HasPrefix(a.kind, "http_"):
				key = "http " + a.target // one slow page shows up in both its timings
			}
			events[key] = max(events[key], n)
		}
	}
	if len(reasons) == 0 {
		return nil
	}
	oneOff := len(events) == 1
	for _, n := range events {
		oneOff = oneOff && n <= 1
	}
	// A freeze of the link to the home router hits every probe in flight at
	// once: a lookup, a connect and a ping or two all fail in the same
	// instant, and then everything is fine again. Counted per minute that
	// looks like trouble on several fronts beyond the router. It is not. If
	// every failure this minute falls in a moment when the router's own
	// pings were held or lost, the cause is the local link.
	linkStall := false
	if !lan {
		var held [][2]int64
		if rows, err := s.db.Query("SELECT ts, ms FROM stalls WHERE ts>=? AND ts<?", minute-2000, minute+60000); err == nil {
			for rows.Next() {
				var ts int64
				var ms float64
				rows.Scan(&ts, &ms)
				held = append(held, [2]int64{ts - 200, ts + int64(ms) + 200})
			}
			rows.Close()
		}
		if gw := aggs["icmp|gateway"]; gw != nil {
			for _, b := range gw.bad {
				held = append(held, [2]int64{b[0] - 300, b[1] + 300})
			}
		}
		total, explained := 0, 0
		for _, a := range aggs {
			if a.kind == "fast" || (a.kind == "icmp" && a.target == "gateway") {
				continue
			}
			for _, b := range a.bad {
				total++
				for _, h := range held {
					if b[0] <= h[1] && b[1] >= h[0] {
						explained++
						break
					}
				}
			}
		}
		if linkStall = total > 0 && explained == total; linkStall {
			reasons = append(reasons, fmt.Sprintf("All %s fell in the same moment as a stall on the link to your own router, so the cause is inside the home (Wi-Fi or the router), not the line", plural(total, "failure", "failures")))
		}
	}
	class := "isp"
	switch {
	case lan:
		class = "lan"
	case len(netBad) >= 2:
		class = "isp"
	case len(netBad) == 1 && len(dnsBad) == 0:
		class = "destination"
	case len(netBad) == 0 && len(dnsBad) > 0:
		class = "dns"
		routerOnly := true
		troubled := map[string]bool{}
		for t := range dnsBad {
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
		switch {
		case routerOnly:
			class = "dns-router"
		case len(troubled) == 1 && len(probed) >= 3:
			// One resolver in trouble while at least two others, and every
			// network check, came through the same minute clean. That is the
			// resolver's own doing, not the line's.
			class = "resolver"
		}
	}
	// One lost or slow probe in a minute when everything else came through
	// clean is real, and costs someone a second, but it is one packet. It
	// does not show a resolver or a site misbehaving.
	switch {
	case linkStall:
		class = "lan"
	case oneOff:
		class = "one-off"
	}
	stamp := time.UnixMilli(minute).Format("15:04")
	for i := range reasons {
		reasons[i] = stamp + " " + reasons[i]
	}

	var id, end int64
	var oldClass, oldReasons string
	err := s.db.QueryRow("SELECT id,end,class,reasons FROM incidents ORDER BY end DESC LIMIT 1").Scan(&id, &end, &oldClass, &oldReasons)
	if err == nil && minute-end <= 3*60000 && minute >= end-60000 {
		merged := mergeClass(oldClass, class)
		lines := strings.Split(oldReasons, "\n")
		lines = append(lines, reasons...)
		if len(lines) > 60 {
			lines = append(lines[:59], "...")
		}
		_, err = s.db.Exec("UPDATE incidents SET end=?, class=?, reasons=? WHERE id=?", minute+60000, merged, strings.Join(lines, "\n"), id)
		return err
	}
	res, err := s.db.Exec("INSERT INTO incidents(start,end,class,reasons) VALUES(?,?,?,?)", minute, minute+60000, class, strings.Join(reasons, "\n"))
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

func mergeClass(a, b string) string {
	set := map[string]bool{}
	for _, p := range strings.Split(a, "+") {
		if p != "" {
			set[p] = true
		}
	}
	set[b] = true
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, "+")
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
