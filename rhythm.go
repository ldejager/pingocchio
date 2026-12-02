package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// A failing line does not keep time. Trouble that recurs on an exact period
// comes from a machine on a timer: a server's maintenance job, a router's
// housekeeping. Finding the beat is often the whole diagnosis.

// regular looks for a beat in event times. It returns the commonest gap
// between consecutive events and how many of the gaps are whole multiples of
// it (up to twenty beats, so runs of missed beats still count). A gap lands
// on a multiple by chance well under one time in ten, so half the gaps doing
// so is far beyond coincidence.
func regular(starts []int64) (period int64, onBeat, gaps int) {
	return regularWithin(starts, 1500, 0.02)
}

// regularWithin is regular with the tolerance spelled out: a gap matches when
// it is within slack milliseconds, or within the fraction rel of its own
// length, of a whole number of beats. Event times known to the second need
// the loose default; stalls timed to the millisecond can be held much tighter.
func regularWithin(starts []int64, slack, rel float64) (period int64, onBeat, gaps int) {
	if len(starts) < 6 {
		return 0, 0, 0
	}
	g := make([]int64, 0, len(starts)-1)
	for i := 1; i < len(starts); i++ {
		g = append(g, starts[i]-starts[i-1])
	}
	near := func(a, b int64) bool { return math.Abs(float64(a-b)) <= math.Max(slack, rel*float64(b)) }
	sorted := append([]int64(nil), g...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	bestN := 0
	for i := range sorted {
		n, sum := 0, int64(0)
		for j := i; j < len(sorted) && near(sorted[j], sorted[i]); j++ {
			n++
			sum += sorted[j]
		}
		if n > bestN {
			bestN, period = n, sum/int64(n)
		}
	}
	if period == 0 {
		return 0, 0, len(g)
	}
	for _, x := range g {
		if m := math.Round(float64(x) / float64(period)); m >= 1 && m <= 20 && near(x, int64(m)*period) {
			onBeat++
		}
	}
	return period, onBeat, len(g)
}

func isRegular(onBeat, gaps int) bool { return gaps >= 5 && onBeat*2 >= gaps }

// beat looks for a beat among events timed to the millisecond that may have
// strays mixed in, which the gap count above handles badly: one stray event
// spoils the gap on either side of it. Here the commonest gap is the
// candidate period, and an event is on the beat when another event sits a
// whole one, two or three periods before or after it. A stray finds such a
// partner by chance about one time in ten at a hundred events an hour.
func beat(ts []int64, slack int64) (period int64, onBeat int) {
	period, _, _ = regularWithin(ts, float64(slack), 0.005)
	if period < 2*slack || len(ts) < 2 {
		return 0, 0
	}
	// When events come so thick that most would find a partner by chance,
	// there is no telling a beat from a crowd.
	if span := float64(ts[len(ts)-1] - ts[0]); float64(len(ts))/span*float64(2*slack)*6 > 0.25 {
		return 0, 0
	}
	has := func(want int64) bool {
		i := sort.Search(len(ts), func(i int) bool { return ts[i] >= want-slack })
		return i < len(ts) && ts[i] <= want+slack
	}
	for _, t := range ts {
		for k := int64(1); k <= 3; k++ {
			if has(t+k*period) || has(t-k*period) {
				onBeat++
				break
			}
		}
	}
	return period, onBeat
}

func fmtPeriod(ms int64) string {
	s := (ms + 500) / 1000
	switch {
	case s < 120:
		return fmt.Sprintf("%d seconds", s)
	case s%60 == 0:
		return fmt.Sprintf("%d minutes", s/60)
	}
	return fmt.Sprintf("%d min %d s", s/60, s%60)
}

// bursts groups event times that fall within join of each other and returns
// the start, end and size of each group.
func bursts(ts []int64, join int64) (out [][3]int64) {
	for _, t := range ts {
		if n := len(out); n > 0 && t-out[n-1][1] <= join {
			out[n-1][1] = t
			out[n-1][2]++
		} else {
			out = append(out, [3]int64{t, t, 1})
		}
	}
	return out
}

// rhythmNotes looks for a beat in two places it is known to turn up: lookups
// a single resolver fails to answer, and hiccups on the link to the home
// router. It reads raw samples, so it covers the last seven days only.
func (s *Store) rhythmNotes(b *Bundle) (notes []Note, resolvers map[string]bool) {
	resolvers = map[string]bool{}
	if b.Approx || b.To-b.From > 7*24*3600_000 {
		return nil, resolvers
	}
	// Unanswered lookups, per resolver. A lookup lost in a stall on the link to
	// the home router says nothing about the resolver it was meant for.
	lost := map[string][]int64{}
	if rows, err := s.db.Query("SELECT ts,target FROM samples WHERE kind='dns' AND ok=0 AND ts>=? AND ts<? ORDER BY ts", b.From, b.To); err == nil {
		for rows.Next() {
			var ts int64
			var target string
			rows.Scan(&ts, &target)
			if heldIn(b.holds, "dns", badProbe{at: ts, ms: 3000, failed: true}) {
				continue
			}
			srv := strings.SplitN(target, "/", 2)[0]
			lost[srv] = append(lost[srv], ts)
		}
		rows.Close()
	}
	servers := make([]string, 0, len(lost))
	for srv := range lost {
		servers = append(servers, srv)
	}
	sort.Strings(servers)
	for _, srv := range servers {
		var starts []int64
		var dur, n, expected int64
		for _, bu := range bursts(lost[srv], 90000) {
			if bu[2] < 3 {
				continue // a stray lost lookup is not a burst
			}
			starts = append(starts, bu[0])
			dur += bu[1] - bu[0]
			n += bu[2]
			expected += 2 * ((bu[1]-bu[0])/5000 + 1) // two lookups every five seconds
		}
		period, onBeat, gaps := regular(starts)
		if !isRegular(onBeat, gaps) || 5*n < expected {
			continue // no beat, or bursts so thin the resolver hardly stopped answering
		}
		resolvers[srv] = true
		name := resolverStat{name: srv}.label()
		notes = append(notes, Note{"watch",
			fmt.Sprintf("%s stops answering for about %d seconds every %s", name, (dur/int64(len(starts))+500)/1000, fmtPeriod(period)),
			fmt.Sprintf("%d bursts in this period, and %d of the %d gaps between them match that beat to within a few seconds. In each, about %d%% of lookups to it went unanswered while the other resolvers were unaffected. A failing line does not keep time; a machine on a timer does. The cause is at that resolver, or on equipment only its traffic passes through.",
				len(starts), onBeat, gaps, 100*n/max(expected, 1)), "dns"})
	}
	// Stalls on the link to the home router. The ten-a-second ping times every
	// one; where it ran for most of the period its word is final.
	if n, ok := stallNote(b.Stalls); ok {
		return append([]Note{n}, notes...), resolvers
	}
	if b.Stalls != nil && b.Stalls.Hours*3600_000 >= 0.5*float64(b.To-b.From) {
		return notes, resolvers
	}
	// Before that ping existed, and where it did not run: hiccups in the
	// once-a-second ping, which catches a brief stall only now and then.
	var bad []int64
	var sizes []float64
	if rows, err := s.db.Query("SELECT ts,ok,ms FROM samples WHERE kind='icmp' AND target='gateway' AND (ok=0 OR ms>=50) AND ts>=? AND ts<? ORDER BY ts", b.From, b.To); err == nil {
		for rows.Next() {
			var ts int64
			var ok int
			var ms float64
			rows.Scan(&ts, &ok, &ms)
			bad = append(bad, ts)
			if ok == 1 {
				sizes = append(sizes, ms)
			}
		}
		rows.Close()
	}
	var starts []int64
	for _, bu := range bursts(bad, 3000) {
		starts = append(starts, bu[0])
	}
	if period, onBeat, gaps := regular(starts); isRegular(onBeat, gaps) && gaps >= 20 && period >= 5000 {
		sort.Float64s(sizes)
		size := ""
		if len(sizes) > 0 {
			size = fmt.Sprintf(" A hiccup is typically %.0f ms and at worst %.0f ms, or a lost ping.", pct(sizes, .5), sizes[len(sizes)-1])
		}
		notes = append(notes, Note{"watch",
			"Your home network hiccups every " + fmtPeriod(period),
			fmt.Sprintf("%d of the %d gaps between hiccups on the link to your own router are a whole number of beats.%s Interference and weak signal do not keep time. A regular beat comes from a device on a timer: the router, a mesh unit on the way to it, or this computer's Wi-Fi radio. Whether it survives a cable straight to the main router tells which.",
				onBeat, gaps, size), "lan"})
	}
	return notes, resolvers
}
