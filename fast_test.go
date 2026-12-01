package main

import (
	"testing"
	"time"
)

// feed runs a second-by-second script of fast pings through a stallFinder.
// Each ping is described by its round trip in ms; -1 is a ping never answered.
func feed(f *stallFinder, start time.Time, rts ...float64) (out []Stall) {
	for i, ms := range rts {
		o := pingOutcome{sent: start.Add(time.Duration(i) * f.every)}
		if ms < 0 {
			o.lost = true
		} else {
			o.rt = time.Duration(ms * float64(time.Millisecond))
		}
		out = append(out, f.add(o)...)
	}
	return out
}

func steady(n int, ms float64) []float64 {
	out := make([]float64, n)
	for i := range out {
		out[i] = ms
	}
	return out
}

func TestStallFinderTimesAStall(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	// The link holds for 180 ms: the ping sent as it begins waits it out, the
	// one sent 100 ms later waits the remaining 80 ms.
	script := append(steady(20, 6), 180, 80)
	script = append(script, steady(5, 6)...)
	got := feed(f, t0, script...)
	if len(got) != 1 {
		t.Fatalf("want 1 stall, got %d: %+v", len(got), got)
	}
	st := got[0]
	if st.MS < 179 || st.MS > 181 || st.Pings != 2 || st.Lost != 0 {
		t.Errorf("stall = %+v, want about 180 ms across 2 pings, none lost", st)
	}
	if want := t0.Add(2 * time.Second).UnixMilli(); st.At != want {
		t.Errorf("stall at %d, want %d (when the first held ping was sent)", st.At, want)
	}
}

func TestStallFinderIgnoresJitterAndLoneLoss(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	script := append(steady(20, 6), 38) // one reply a little late
	script = append(script, steady(5, 6)...)
	script = append(script, -1) // one ping lost, neighbours on time
	script = append(script, steady(5, 6)...)
	if got := feed(f, t0, script...); len(got) != 0 {
		t.Errorf("jitter or a lone lost packet was read as a stall: %+v", got)
	}
}

func TestStallFinderCountsSilence(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	script := append(steady(20, 6), -1, -1, -1, 40) // three pings gone, the fourth held 40 ms
	script = append(script, steady(5, 6)...)
	got := feed(f, t0, script...)
	if len(got) != 1 || got[0].Lost != 3 || got[0].Pings != 4 {
		t.Fatalf("want one stall with 3 of 4 pings lost, got %+v", got)
	}
	if got[0].MS < 300 || got[0].MS > 360 {
		t.Errorf("stall lasted %.0f ms, want about 340", got[0].MS)
	}
}

func TestStallFinderDiscardsOwnDelay(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	feed(f, t0, steady(20, 6)...)
	// The program itself was held up, so these delays are not the link's.
	late := []pingOutcome{
		{sent: t0.Add(2000 * time.Millisecond), rt: 240 * time.Millisecond, suspect: true},
		{sent: t0.Add(2100 * time.Millisecond), rt: 140 * time.Millisecond},
		{sent: t0.Add(2200 * time.Millisecond), rt: 6 * time.Millisecond},
	}
	for _, o := range late {
		if st := f.add(o); len(st) != 0 {
			t.Errorf("a delay caused by this computer was recorded as a stall: %+v", st)
		}
	}
}

func TestStallFinderLeavesOutagesAlone(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	script := append(steady(20, 6), steady(400, -1)...) // 40 s of nothing: an outage
	script = append(script, steady(5, 6)...)
	if got := feed(f, t0, script...); len(got) != 0 {
		t.Errorf("an outage was recorded as a stall: %+v", got)
	}
}

func TestStallFinderLeavesSlowSpellsAlone(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	// Thirty seconds of every ping taking about 100 ms, each answered on its
	// own: a radio sharing its time, not a link holding packets and letting go.
	script := steady(20, 6)
	for i := 0; i < 300; i++ {
		script = append(script, 70+float64(i%7)*11)
	}
	script = append(script, steady(5, 6)...)
	if got := feed(f, t0, script...); len(got) != 0 {
		t.Errorf("a slow spell was recorded as %d stalls, the first %+v", len(got), got[0])
	}
}

func TestStallFinderSeparatesNeighbours(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	// A reply 45 ms late, then straight after it a 180 ms hold. The hold is
	// one stall of 180 ms, and the late reply before it is jitter.
	script := append(steady(20, 6), 45, 180, 80)
	script = append(script, steady(5, 6)...)
	got := feed(f, t0, script...)
	if len(got) != 1 || got[0].MS < 179 || got[0].MS > 181 || got[0].Pings != 2 {
		t.Errorf("want one 180 ms stall across 2 pings, got %+v", got)
	}
}

func TestStallFinderAdaptsToASlowLink(t *testing.T) {
	f := newStallFinder(100 * time.Millisecond)
	t0 := time.Unix(1_800_000_000, 0)
	// A link that always takes 25 ms is slow, not stalled: 60 ms on it is
	// within four times typical and must not count.
	script := append(steady(120, 25), 60)
	script = append(script, steady(5, 25)...)
	if got := feed(f, t0, script...); len(got) != 0 {
		t.Errorf("ordinary variation on a slow link was read as a stall: %+v", got)
	}
}

func TestBeatSurvivesStrays(t *testing.T) {
	// A stall every 40.005 s with a few beats missed, timed to the
	// millisecond, and a stray stall thrown in after every fourth.
	var starts []int64
	for i := int64(0); i < 60; i++ {
		if i%7 == 3 {
			continue
		}
		at := 1_800_000_000_000 + i*40005 + (i%3)*20
		starts = append(starts, at)
		if i%4 == 1 {
			starts = append(starts, at+7300+i*913%19000)
		}
	}
	period, onBeat := beat(starts, 200)
	if period < 39900 || period > 40100 || onBeat < 48 || onBeat*2 < len(starts) {
		t.Errorf("period=%d onBeat=%d of %d, want a 40 s beat that most stalls keep", period, onBeat, len(starts))
	}
	// Stalls at random moments keep no beat, even when frequent.
	rnd := []int64{0, 3100, 4700, 9300, 9900, 15200, 18800, 20100, 26700, 27300, 33900, 35000, 41800, 44400, 49100, 53300, 55900}
	if period, onBeat := beat(rnd, 200); period >= 3000 && onBeat*2 >= len(rnd) {
		t.Errorf("random stalls read as regular: period %d, %d of %d", period, onBeat, len(rnd))
	}
}

func TestStallNote(t *testing.T) {
	if _, ok := stallNote(&StallStats{N: 3, Hours: 10, PerHour: 0.3, Typical: 120, Worst: 200}); ok {
		t.Error("three stalls in ten hours is ordinary and should not be noted")
	}
	n, ok := stallNote(&StallStats{N: 900, Hours: 10, PerHour: 90, Typical: 150, Worst: 190, HeldPct: 0.38, Period: 40005, OnBeat: 880})
	if !ok || n.Level != "watch" || n.Title != "The link to your router stalls every 40 seconds" {
		t.Errorf("note = %+v", n)
	}
	if n, _ := stallNote(&StallStats{N: 900, Hours: 10, PerHour: 90, Typical: 600, Worst: 900, HeldPct: 1.5}); n.Level != "bad" {
		t.Errorf("a link stalled 1.5%% of the time should be a problem, got %q", n.Level)
	}
}
