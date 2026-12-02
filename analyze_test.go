package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// minuteAggs is one minute of probes, the way evaluate is handed them.
type minuteAggs map[string]*agg

// add puts in n probes of one kind to one target: the bad ones as given, the
// rest answered in typical ms.
func (m minuteAggs) add(kind, target string, n int, typical float64, bad ...badProbe) minuteAggs {
	a := &agg{kind: kind, target: target, n: n, errs: map[string]int{}, bad: bad}
	for _, b := range bad {
		if b.failed {
			a.fails++
			a.errs["timeout"]++
			continue
		}
		a.vals = append(a.vals, b.ms)
		if t, has := slowMS[kind]; has && b.ms >= t {
			a.slow++
		}
	}
	for len(a.vals) < n-a.fails {
		a.vals = append(a.vals, typical)
	}
	a.finish()
	m[kind+"|"+target] = a
	return m
}

// quiet is a minute in which the router answered every ping on time.
func quiet() minuteAggs { return minuteAggs{}.add("icmp", "gateway", 60, 5) }

func lostAt(at int64) badProbe             { return badProbe{at: at, ms: 3000, failed: true} }
func slowAt(at int64, ms float64) badProbe { return badProbe{at: at, ms: ms} }

// filed runs a minute through evaluate and returns the incident it opened.
// The class is empty when it opened none.
func filed(t *testing.T, st *Store, minute int64, m minuteAggs) (class, reasons string) {
	t.Helper()
	if err := st.evaluate(minute, m, nil, false); err != nil {
		t.Fatal(err)
	}
	st.db.QueryRow("SELECT class, reasons FROM incidents WHERE start=?", minute).Scan(&class, &reasons)
	return
}

func TestHoldExplains(t *testing.T) {
	brief, long := hold{10_000, 10_400}, hold{10_000, 12_000}
	for _, c := range []struct {
		what string
		h    hold
		kind string
		p    badProbe
		want bool
	}{
		{"a lookup lost in it", brief, "dns", lostAt(10_200), true},
		{"a lookup lost a second after it", brief, "dns", lostAt(11_500), false},
		{"a lookup held and then answered", brief, "dns", slowAt(9_900, 450), true},
		{"a lookup slower than the hold accounts for", brief, "dns", slowAt(9_900, 2000), false},
		{"a ping to the internet lost in it", brief, "icmp", lostAt(10_300), true},
		{"a first packet lost in it, the repeat got through", brief, "tcp", slowAt(10_100, 1023), true},
		{"a connect sent a second before it", brief, "tcp", slowAt(9_000, 1023), false},
		{"a connect that took three seconds", brief, "tcp", slowAt(10_100, 3050), false},
		{"a connect that gave up, in a brief hold", brief, "tcp", badProbe{at: 10_100, ms: 5000, failed: true}, false},
		{"a connect that gave up, the link out for seconds", long, "tcp", badProbe{at: 10_500, ms: 5000, failed: true}, true},
		{"a page that lost a packet in it", brief, "http_total", slowAt(9_500, 3600), true},
		{"a page that took ten seconds", brief, "http_total", slowAt(9_500, 10_000), false},
		{"the open connection, shortly after the link was out for seconds", long, "heartbeat", slowAt(20_000, 1500), true},
		{"the open connection, shortly after a brief hold", brief, "heartbeat", slowAt(18_400, 1500), false},
		{"the open connection, a minute after", long, "heartbeat", slowAt(57_000, 1500), false},
	} {
		if got := c.h.explains(c.kind, c.p); got != c.want {
			t.Errorf("%s: explains = %v, want %v", c.what, got, c.want)
		}
	}
}

func TestGatewayHolds(t *testing.T) {
	// Out of order on purpose: one late reply, two losses in a row, one lone loss.
	got := gatewayHolds([]badProbe{lostAt(30_000), lostAt(12_000), slowAt(5_000, 180), lostAt(10_000)})
	want := []hold{{4_700, 5_480}, {9_700, 12_300}, {29_700, 30_300}}
	if len(got) != len(want) {
		t.Fatalf("holds = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("hold %d = %v, want %v", i, got[i], want[i])
		}
	}
	if !got[1].long() || got[2].long() {
		t.Error("two router pings lost in a row are an outage of seconds; one is not")
	}
}

func TestStallsAccountForTheProbesTheyCaught(t *testing.T) {
	st := testStore(t)
	next := t0.UnixMilli()
	// Each case gets a minute of its own, half an hour from the last, with one
	// stall of the router link 20 s in.
	run := func(build func(stall, later int64) minuteAggs) (string, string) {
		next += 30 * 60000
		st.addStall(Stall{At: next + 20_000, MS: 180, Pings: 2, Lost: 1})
		return filed(t, st, next, build(next+20_050, next+40_000))
	}
	const stalled = "fell in a stall on the link to your own router"

	c, r := run(func(stall, _ int64) minuteAggs {
		return quiet().add("dns", "1.1.1.1/cached", 12, 20, lostAt(stall))
	})
	if c != "lan" || !strings.Contains(r, "The one probe that failed or ran slow "+stalled) {
		t.Errorf("one lookup lost in a stall: %q, %s", c, r)
	}

	c, r = run(func(stall, _ int64) minuteAggs {
		return quiet().add("dns", "1.1.1.1/cached", 12, 20, lostAt(stall)).add("tcp", "example.com", 12, 25, slowAt(stall, 1023))
	})
	if c != "lan" || !strings.Contains(r, "Both probes that failed or ran slow "+stalled) {
		t.Errorf("a lookup and a connect caught in one stall: %q, %s", c, r)
	}

	// Two of three in the stall, and the third alone would not have flagged the minute.
	c, r = run(func(stall, later int64) minuteAggs {
		return quiet().add("dns", "1.1.1.1/cached", 12, 20, lostAt(stall)).add("dns", "9.9.9.9/cached", 12, 20, lostAt(stall)).
			add("dns", "8.8.8.8/uncached", 12, 20, slowAt(later, 400))
	})
	if c != "lan" || !strings.Contains(r, "2 of the 3 probes") || !strings.Contains(r, "Without them nothing in this minute crosses a threshold") {
		t.Errorf("two of three probes in a stall, the third harmless: %q, %s", c, r)
	}

	// One of three in the stall. The stall tipped the minute but did not make it.
	c, r = run(func(stall, later int64) minuteAggs {
		return quiet().add("icmp", "1.1.1.1", 60, 20, lostAt(stall), lostAt(later), lostAt(later+9000))
	})
	if c != "destination" || !strings.Contains(r, "1 of the 3 probes") || strings.Contains(r, "Without them") {
		t.Errorf("one of three lost pings in a stall: %q, %s", c, r)
	}

	// What is left over is a stray: it adds nothing to a round of stalled probes.
	c, r = run(func(stall, later int64) minuteAggs {
		return quiet().add("dns", "1.1.1.1/cached", 12, 20, lostAt(stall)).add("dns", "9.9.9.9/cached", 12, 20, lostAt(stall)).
			add("tcp", "example.com", 12, 25, slowAt(later, 1023))
	})
	if c != "lan" || !strings.Contains(r, "the minute is judged on the rest") {
		t.Errorf("stalled lookups and one stray connect: %q, %s", c, r)
	}

	// What is left over is a fault of its own, and is filed as one.
	c, r = run(func(stall, later int64) minuteAggs {
		down := func(at int64) badProbe { return badProbe{at: at, ms: 5000, failed: true} }
		return quiet().add("dns", "1.1.1.1/cached", 12, 20, lostAt(stall)).add("dns", "9.9.9.9/cached", 12, 20, lostAt(stall)).
			add("tcp", "example.com", 12, 25, down(later), down(later+5000), down(later+10000), down(later+15000))
	})
	if c != "destination" || !strings.Contains(r, "2 of the 6 probes") {
		t.Errorf("stalled lookups beside a site that was down: %q, %s", c, r)
	}
}

func TestOneSlowAnswerDoesNotMakeAnIncident(t *testing.T) {
	st := testStore(t)
	next := t0.UnixMilli()
	class := func(m minuteAggs) string {
		next += 30 * 60000
		c, _ := filed(t, st, next, m)
		return c
	}
	at := int64(20_000)
	for what, m := range map[string]minuteAggs{
		"one slow lookup":          quiet().add("dns", "8.8.8.8/uncached", 12, 20, slowAt(at, 450)),
		"one slow page":            quiet().add("http_total", "example.com", 4, 300, slowAt(at, 3500)).add("http_ttfb", "example.com", 4, 150, slowAt(at, 2000)),
		"one slow open connection": quiet().add("heartbeat", "example.com", 12, 40, slowAt(at, 1500)),
	} {
		if c := class(m); c != "" {
			t.Errorf("%s opened an incident filed as %q", what, c)
		}
	}
	for what, m := range map[string]minuteAggs{
		"two slow lookups":              quiet().add("dns", "8.8.8.8/uncached", 12, 20, slowAt(at, 450)).add("dns", "1.1.1.1/uncached", 12, 20, slowAt(at+5000, 380)),
		"two slow pages":                quiet().add("http_total", "example.com", 4, 300, slowAt(at, 3500)).add("http_total", "example.org", 4, 300, slowAt(at+15000, 4100)),
		"an open connection slow twice": quiet().add("heartbeat", "example.com", 12, 40, slowAt(at, 1500), slowAt(at+5000, 1200)),
	} {
		if c := class(m); c == "" {
			t.Errorf("%s opened no incident", what)
		}
	}
	// A probe that got no answer, and a connection that had to send its first
	// packet again, count on their own. One of either is a one-off.
	for what, m := range map[string]minuteAggs{
		"one lost lookup":         quiet().add("dns", "8.8.8.8/cached", 12, 20, lostAt(at)),
		"one connect of a second": quiet().add("tcp", "example.com", 12, 25, slowAt(at, 1023)),
	} {
		if c := class(m); c != "one-off" {
			t.Errorf("%s was filed as %q, want one-off", what, c)
		}
	}
}

func TestSomeResolversInTroubleIsTheirOwnDoing(t *testing.T) {
	st := testStore(t)
	next := t0.UnixMilli()
	// Four resolvers, each asked a name it holds and a name it has to fetch.
	// The ones named are in trouble on the kind of lookup given.
	run := func(all []string, kind string, troubled ...string) (string, string) {
		next += 30 * 60000
		m := quiet()
		for _, srv := range all {
			for _, k := range []string{"cached", "uncached"} {
				var bad []badProbe
				for _, x := range troubled {
					if x == srv && k == kind {
						bad = []badProbe{slowAt(next+10_000, 900), slowAt(next+15_000, 1400), slowAt(next+20_000, 700)}
					}
				}
				m.add("dns", srv+"/"+k, 12, 20, bad...)
			}
		}
		return filed(t, st, next, m)
	}
	four := []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "router"}
	const fresh = "Only lookups of a name not asked before were slow or lost"

	if c, r := run(four, "uncached", "8.8.8.8"); c != "resolver" || !strings.Contains(r, fresh) {
		t.Errorf("one resolver of four slow on fresh names: %q, %s", c, r)
	}
	if c, r := run(four, "cached", "8.8.8.8", "9.9.9.9"); c != "resolver" || strings.Contains(r, fresh) {
		t.Errorf("two resolvers of four slow on names they hold: %q, %s", c, r)
	}
	if c, _ := run(four, "cached", "1.1.1.1", "8.8.8.8", "9.9.9.9"); c != "dns" {
		t.Errorf("three resolvers of four in trouble were filed as %q, want dns", c)
	}
	if c, _ := run(four, "cached", "router"); c != "dns-router" {
		t.Errorf("the router's forwarder alone in trouble was filed as %q, want dns-router", c)
	}
	// With two resolvers there is no telling one of them from DNS as a whole.
	if c, _ := run(four[:2], "cached", "8.8.8.8"); c != "dns" {
		t.Errorf("one resolver of two in trouble was filed as %q, want dns", c)
	}
}

func TestMergeClass(t *testing.T) {
	for _, c := range [][3]string{
		{"lan+resolver", "resolver", "lan+resolver"},
		{"one-off", "isp+lan", "isp+lan+one-off"},
		{"", "dns", "dns"},
		{"destination", "destination", "destination"},
	} {
		if got := mergeClass(c[0], c[1]); got != c[2] {
			t.Errorf("mergeClass(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestLostFirstPacketsAreSortedByTheStalls(t *testing.T) {
	st := testStore(t)
	base := t0.UnixMilli()
	beat := func(k int64) int64 { return base + 13_000 + k*30_000 }
	// Half an hour of a link that stalls every 30 s. The ten-a-second ping
	// timed all of them but the twentieth.
	for k := int64(0); k < 60; k++ {
		if k != 20 {
			st.addStall(Stall{At: beat(k), MS: 180, Pings: 2, Lost: 1})
		}
	}
	connect := func(at int64, ms float64) {
		if _, err := st.db.Exec("INSERT INTO samples(ts,kind,target,ok,ms) VALUES(?,'tcp','example.com',1,?)", at, ms); err != nil {
			t.Fatal(err)
		}
	}
	connect(beat(3)+50, 1023)      // in a stall
	connect(beat(7)+20, 1031)      // in a stall
	connect(beat(20)+40, 1019)     // on the beat, at the stall that went untimed
	connect(beat(10)+17_000, 1040) // between two stalls: nothing local to blame
	connect(beat(30)+9_000, 1027)  // during a load test of our own
	connect(beat(5)+11_000, 180)   // an ordinary connect
	b := &Bundle{From: base, To: base + 30*60000, Stalls: &StallStats{Period: 30_000},
		LoadTests: []LoadResult{{Start: beat(30), End: beat(30) + 20_000}}}
	b.holds = st.periodHolds(b)
	lf := st.lostFirstPackets(b)
	if lf == nil {
		t.Fatal("no answer for a period the raw samples cover")
	}
	if lf.n != 5 || lf.atStall != 2 || lf.onBeat != 1 || lf.ownLoad != 1 || lf.alone() != 1 {
		t.Errorf("sorted as %+v with %d alone, want 5 in all: 2 at a stall, 1 on the beat, 1 in a load test, 1 alone", *lf, lf.alone())
	}
	// Per-minute summaries cannot place a packet to the instant.
	b.Approx = true
	if st.periodHolds(b) != nil {
		t.Error("holds were listed for a period the raw samples no longer cover")
	}
}

func TestLostFirstPacketNoteSaysWhereTheyWereLost(t *testing.T) {
	b := &Bundle{From: t0.UnixMilli() - 24*3600_000, To: t0.UnixMilli(), Summary: []SummaryRow{{Kind: "tcp", Target: "example.com", N: 100_000, Slow: 120}},
		lostFirst: &lostFirst{n: 120, atStall: 90, onBeat: 20, period: 30_000}}
	var note *Note
	for _, n := range notes(b, nil, map[string]bool{}) {
		if strings.Contains(n.Title, "lost their first packet") {
			note = &n
		}
	}
	if note == nil {
		t.Fatal("no note about the connections that lost their first packet")
	}
	if note.Level != "watch" || note.Title != "120 new connections lost their first packet, 110 of them in a stall on your own network" {
		t.Errorf("note = [%s] %s", note.Level, note.Title)
	}
	for _, want := range []string{"90 were sent in the instant", "20 more left exactly on the beat those stalls keep, every 30 seconds", "10 had no such cause in sight"} {
		if !strings.Contains(note.Detail, want) {
			t.Errorf("note lacks %q: %s", want, note.Detail)
		}
	}
	// Twenty or more with nothing local to blame is a problem beyond the router.
	b.lostFirst = &lostFirst{n: 40, atStall: 10}
	for _, n := range notes(b, nil, map[string]bool{}) {
		if strings.Contains(n.Title, "lost their first packet") && n.Level != "bad" {
			t.Errorf("30 connections with no local cause: level %s, want bad", n.Level)
		}
	}
}

func TestLaneNeedsTwoSlowProbesToFail(t *testing.T) {
	st := testStore(t)
	base := t0.UnixMilli() / 60000 * 60000
	row := func(minute int64, kind, target string, fails, slow int, p95 float64) {
		if _, err := st.db.Exec("INSERT INTO rollup_1m(minute,kind,target,n,fails,slow,p50,p95,p99,max) VALUES(?,?,?,12,?,?,20,?,?,?)", minute, kind, target, fails, slow, p95, p95, p95); err != nil {
			t.Fatal(err)
		}
	}
	row(base, "dns", "8.8.8.8/uncached", 0, 1, 450) // one slow answer
	row(base, "dns", "1.1.1.1/uncached", 0, 0, 20)
	row(base+60000, "dns", "8.8.8.8/uncached", 0, 1, 450) // two in the same minute
	row(base+60000, "dns", "1.1.1.1/uncached", 0, 1, 380)
	row(base+120000, "dns", "8.8.8.8/cached", 1, 0, 20) // one lookup never answered
	// One slow page is one fetch, though it shows in both of its timings.
	row(base, "http_total", "example.com", 0, 1, 3500)
	row(base, "http_ttfb", "example.com", 0, 1, 2000)
	row(base+60000, "http_total", "example.com", 0, 1, 3500)
	row(base+60000, "http_total", "example.org", 0, 1, 4100)
	b := &Bundle{From: base, To: base + 180000}
	if err := st.lanes(b); err != nil {
		t.Fatal(err)
	}
	for _, ln := range b.Lanes {
		var want []int8
		switch ln.ID {
		case "dns":
			want = []int8{1, 2, 2}
		case "web":
			want = []int8{1, 2, -1}
		default:
			continue
		}
		for i, w := range want {
			if ln.Levels[i] != w {
				t.Errorf("lane %s, minute %d: level %d, want %d", ln.ID, i, ln.Levels[i], w)
			}
		}
	}
}

func TestRouterName(t *testing.T) {
	for _, c := range [][4]string{
		{"Acme", "Acme RX500", "RX500", "Acme RX500"},
		{"Acme", "RX500", "Living room", "Acme RX500 (Living room)"},
		{"Acme", "RX500", "", "Acme RX500"},
		{"", "", "Home router", "Home router"},
		{" acme ", "ACME RX500", "Acme RX500", "ACME RX500"},
	} {
		if got := routerName(c[0], c[1], c[2]); got != c[3] {
			t.Errorf("routerName(%q, %q, %q) = %q, want %q", c[0], c[1], c[2], got, c[3])
		}
	}
}

func TestResolverBeatIgnoresLookupsLostInStalls(t *testing.T) {
	base := t0.UnixMilli()
	const every = 2_700_000 // 45 minutes
	// Eight bursts on a beat. In a dense one both lookups of every round go
	// unanswered for a minute. In a thin one a lookup is lost now and then.
	build := func(dense bool) (*Store, *Bundle) {
		st := testStore(t)
		for k := int64(0); k < 8; k++ {
			for i := int64(0); i < 12; i++ {
				at := base + k*every + i*5000
				if !dense {
					at = base + k*every + i*30_000
				}
				for _, name := range []string{"cached", "uncached"} {
					if !dense && name == "uncached" {
						continue
					}
					if _, err := st.db.Exec("INSERT INTO samples(ts,kind,target,ok,ms,err) VALUES(?,'dns',?,0,3000,'timeout')", at, "9.9.9.9/"+name); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		return st, &Bundle{From: base - 60000, To: base + 8*every, holds: []hold{}}
	}
	has := func(st *Store, b *Bundle) bool {
		notes, _ := st.rhythmNotes(b)
		for _, n := range notes {
			if strings.Contains(n.Title, "stops answering") {
				return true
			}
		}
		return false
	}
	st, b := build(true)
	if !has(st, b) {
		t.Fatal("a resolver that goes silent for a minute every 45 minutes was not noted")
	}
	// The same lost lookups, each in a stall of the link to the router, say
	// nothing about the resolver.
	for k := int64(0); k < 8; k++ {
		b.holds = append(b.holds, hold{base + k*every - 300, base + k*every + 56_000})
	}
	if has(st, b) {
		t.Error("lookups lost in stalls on the home network were read as the resolver's beat")
	}
	if st, b := build(false); has(st, b) {
		t.Error("a lookup lost now and then was called the resolver going silent")
	}
}

func TestStallsPassingThroughAnIncidentDoNotClaimIt(t *testing.T) {
	st := testStore(t)
	base := t0.UnixMilli()
	down := func(at int64) badProbe { return badProbe{at: at, ms: 5000, failed: true} }
	// The path beyond the router loses packets to two destinations for five minutes.
	ispMinute := func(m int64) minuteAggs {
		return quiet().add("tcp", "example.com", 12, 25, down(m+5000), down(m+10000)).add("tcp", "example.org", 12, 25, down(m+5000), down(m+15000))
	}
	// A minute whose one failure a stall on the router link caught.
	stallMinute := func(m int64) minuteAggs {
		st.addStall(Stall{At: m + 20_000, MS: 180, Pings: 2, Lost: 1})
		return quiet().add("dns", "1.1.1.1/cached", 12, 20, lostAt(m+20_050))
	}
	primary := func(start int64) (string, string) {
		for _, i := range st.incidents(start, start+60000) {
			return i.Primary, i.Class
		}
		return "", ""
	}
	for m := int64(0); m < 6; m++ {
		at := base + m*60000
		build := ispMinute
		if m == 3 {
			build = stallMinute
		}
		if err := st.evaluate(at, build(at), nil, false); err != nil {
			t.Fatal(err)
		}
	}
	if p, c := primary(base); p != "isp" || c != "isp+lan" {
		t.Errorf("five minutes of trouble beyond the router with one stalled minute among them: attributed to %q (classes %q), want isp", p, c)
	}
	// The other way round: stalls for five minutes, and one minute of a single site failing.
	base += 3600_000
	for m := int64(0); m < 6; m++ {
		at := base + m*60000
		agg := stallMinute(at)
		if m == 3 {
			agg = quiet().add("tcp", "example.com", 12, 25, down(at+5000), down(at+10000))
		}
		if err := st.evaluate(at, agg, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	if p, c := primary(base); p != "lan" || c != "destination+lan" {
		t.Errorf("five stalled minutes with one minute of a site failing: attributed to %q (classes %q), want lan", p, c)
	}
	// A minute in which the router itself was degraded puts the whole incident in doubt.
	base += 3600_000
	for m := int64(0); m < 6; m++ {
		at := base + m*60000
		agg := ispMinute(at)
		if m == 3 {
			lost := []badProbe{}
			for i := int64(0); i < 12; i++ {
				lost = append(lost, lostAt(at+i*1000))
			}
			agg = minuteAggs{}.add("icmp", "gateway", 60, 5, lost...).add("tcp", "example.com", 12, 25, down(at+5000))
		}
		if err := st.evaluate(at, agg, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	if p, _ := primary(base); p != "lan" {
		t.Errorf("trouble beyond the router with the router itself degraded for a minute: attributed to %q, want lan", p)
	}
}

func TestPrimaryOf(t *testing.T) {
	for _, c := range [][3]string{
		{"isp+lan", "isp:30,stall:2", "isp"},
		{"isp+lan", "isp:3,stall:3", "lan"},
		{"isp+lan", "isp:30,lan:1,stall:2", "lan"},
		{"lan", "stall:12", "lan"},
		{"lan+one-off", "one-off:4,stall:1", "lan"},
		{"lan+resolver", "resolver:2,stall:20", "lan"},
		{"dns+lan+resolver", "dns:4,resolver:3,stall:2", "dns"},
		{"isp+lan", "", "lan"}, // an incident from before the count was kept
		{"dns+isp", "dns:5,isp:1", "isp"},
	} {
		if got := primaryOf(c[0], c[1]); got != c[2] {
			t.Errorf("primaryOf(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}
