package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime"
	"sort"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// A ping once a second cannot see a stall shorter than a second: it lands in
// one only by luck, so a link that freezes for a fifth of a second every
// forty seconds passes every ordinary ping test. This probe pings the home
// router ten times a second and records each moment the link held packets.

const (
	fastTimeout = time.Second
	stallMin    = 50 * time.Millisecond // shorter waits are ordinary jitter
	stallMax    = 30 * time.Second      // longer is an outage, which the once-a-second ping records
)

// Stall is one moment the link to the home router held packets back.
type Stall struct {
	At    int64   `json:"at"`    // unix ms: when the first ping caught in it was sent
	MS    float64 `json:"ms"`    // how long packets were held
	Pings int     `json:"pings"` // pings caught in it
	Lost  int     `json:"lost"`  // of those, never answered
}

// pingOutcome is the fate of one fast ping.
type pingOutcome struct {
	sent time.Time
	rt   time.Duration
	lost bool
	// suspect marks pings sent around a moment when this program itself was
	// not running on time (a busy or just-woken computer). Their delays are
	// not the link's.
	suspect bool
}

// stallFinder turns ping outcomes, fed in the order they were sent, into
// stalls. A stall is a short run of pings that were held and then answered
// together, or not answered at all. Its length runs from the first of them
// being sent to their replies arriving, which is when the link let go.
type stallFinder struct {
	every  time.Duration
	recent []float64 // ordinary round trips in ms, a ring
	next   int
	since  int
	limit  time.Duration
	run    []pingOutcome
	over   bool // the run outgrew a stall and became an outage
}

func newStallFinder(every time.Duration) *stallFinder {
	return &stallFinder{every: every, limit: 30 * time.Millisecond}
}

func (f *stallFinder) reset() { f.run, f.over = f.run[:0], false }

// learn keeps the late limit at four times the typical round trip, and never
// under 30 ms, so a slow but steady link is not read as one long stall.
func (f *stallFinder) learn(rt time.Duration) {
	ms := float64(rt.Microseconds()) / 1000
	if len(f.recent) < 300 {
		f.recent = append(f.recent, ms)
	} else {
		f.recent[f.next] = ms
		f.next = (f.next + 1) % len(f.recent)
	}
	if f.since++; f.since >= 50 && len(f.recent) >= 50 {
		f.since = 0
		s := append([]float64(nil), f.recent...)
		sort.Float64s(s)
		f.limit = max(30*time.Millisecond, time.Duration(4*pct(s, .5)*float64(time.Millisecond)))
	}
}

// add takes the next ping in send order and returns the stalls it completes.
func (f *stallFinder) add(o pingOutcome) []Stall {
	if o.lost || o.rt > f.limit {
		if len(f.run) > int(stallMax/f.every) {
			f.over = true
		} else {
			f.run = append(f.run, o)
		}
		return nil
	}
	f.learn(o.rt)
	if len(f.run) == 0 {
		return nil
	}
	run, over := f.run, f.over
	f.reset()
	if over {
		return nil
	}
	// A link that holds packets lets them all go at once: pings sent a tenth
	// of a second apart get their replies in the same instant. Split the run
	// wherever the replies did not arrive together.
	var holds [][]pingOutcome
	var release time.Time
	for _, p := range run {
		if p.suspect {
			return nil
		}
		if p.lost {
			if len(holds) == 0 {
				holds = append(holds, nil)
			}
			holds[len(holds)-1] = append(holds[len(holds)-1], p)
			continue
		}
		at := p.sent.Add(p.rt)
		if len(holds) == 0 || (!release.IsZero() && at.Sub(release) > 40*time.Millisecond) {
			holds = append(holds, nil)
		}
		holds[len(holds)-1] = append(holds[len(holds)-1], p)
		release = at
	}
	// Three or more holds back to back is a link running slow for a spell,
	// not a stall. The per-second record already shows it.
	if len(holds) > 2 {
		return nil
	}
	var out []Stall
	for _, h := range holds {
		first, end := h[0].sent, h[0].sent
		lost := 0
		var worst time.Duration
		for _, p := range h {
			e := p.sent.Add(f.every)
			if p.lost {
				lost++
			} else {
				e = p.sent.Add(p.rt)
				worst = max(worst, p.rt)
			}
			if e.After(end) {
				end = e
			}
		}
		// One lost ping with its neighbours on time is a lost packet, not a
		// stall, and a single reply a little late is jitter.
		if (lost == len(h) && lost < 2) || (lost == 0 && worst < stallMin) {
			continue
		}
		if d := end.Sub(first); d >= stallMin && d <= stallMax {
			out = append(out, Stall{At: first.UnixMilli(), MS: float64(d.Microseconds()) / 1000, Pings: len(h), Lost: lost})
		}
	}
	return out
}

// fastLoop pings the home router every interval on its own socket. Sending
// never waits for a reply, so a held-up reply cannot delay the next ping.
func (c *Collector) fastLoop(ctx context.Context, every time.Duration, id int) {
	gw := net.ParseIP(c.cfg.Gateway)
	if gw == nil {
		return
	}
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		log.Printf("fast ping disabled: %v", err)
		return
	}
	go func() { <-ctx.Done(); conn.Close() }()

	type slot struct {
		seq     int
		sent    time.Time
		rt      time.Duration
		done    bool
		suspect bool
	}
	var mu sync.Mutex
	pend := map[int]*slot{}

	go func() { // replies
		buf := make([]byte, 1500)
		for {
			n, peer, err := conn.ReadFrom(buf)
			now := time.Now()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(200 * time.Millisecond):
				}
				continue
			}
			if pa, ok := peer.(*net.UDPAddr); !ok || !pa.IP.Equal(gw) {
				continue
			}
			data := buf[:n]
			if n > 20 && data[0]>>4 == 4 {
				data = data[int(data[0]&0x0f)*4:]
			}
			m, err := icmp.ParseMessage(1, data)
			if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
				continue
			}
			e, ok := m.Body.(*icmp.Echo)
			if !ok || (runtime.GOOS == "darwin" && e.ID != id) {
				continue
			}
			mu.Lock()
			if s := pend[e.Seq]; s != nil && !s.done {
				s.done, s.rt = true, now.Sub(s.sent)
			}
			mu.Unlock()
		}
	}()

	finder := newStallFinder(every)
	var order []*slot
	var sec struct {
		at      int64
		n, lost int
		worst   float64
		suspect bool
	}
	flushSec := func() {
		if sec.n > 0 && !sec.suspect && !c.offline.Load() {
			s := Sample{TS: time.Unix(sec.at, 0), Kind: "fast", Target: "gateway", OK: sec.lost == 0, MS: sec.worst}
			if sec.lost > 0 {
				s.Err = fmt.Sprintf("%d of %d lost", sec.lost, sec.n)
			}
			c.st.Add(s)
		}
		sec.n, sec.lost, sec.worst, sec.suspect = 0, 0, 0, false
	}
	drop := func() { // forget everything in flight: after a pause its timing means nothing
		mu.Lock()
		clear(pend)
		mu.Unlock()
		order = order[:0]
		finder.reset()
		sec.n, sec.lost, sec.worst, sec.suspect = 0, 0, 0, false
	}

	payload := []byte(appName + "-fast")
	seq := 0
	var last time.Time
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		late := !last.IsZero() && now.Sub(last) > every+every/2
		switch {
		case c.offline.Load(), !last.IsZero() && now.Sub(last) > 2*time.Second:
			drop()
		case late:
			// This program was held up, so replies read in that time carry
			// its delay and not the link's.
			for _, s := range order {
				if last.Sub(s.sent) < 300*time.Millisecond {
					s.suspect = true
				}
			}
		}
		last = now
		if c.offline.Load() {
			continue
		}

		// Settle pings in the order they were sent.
		for len(order) > 0 {
			s := order[0]
			mu.Lock()
			done, rt := s.done, s.rt
			if !done && now.Sub(s.sent) < fastTimeout {
				mu.Unlock()
				break
			}
			delete(pend, s.seq)
			mu.Unlock()
			order = order[1:]
			if at := s.sent.Unix(); at != sec.at {
				flushSec()
				sec.at = at
			}
			sec.n++
			sec.suspect = sec.suspect || s.suspect
			if done {
				sec.worst = max(sec.worst, float64(rt.Microseconds())/1000)
			} else {
				sec.lost++
			}
			for _, st := range finder.add(pingOutcome{sent: s.sent, rt: rt, lost: !done, suspect: s.suspect}) {
				if !c.offline.Load() {
					c.st.addStall(st)
				}
			}
		}

		seq = (seq + 1) & 0xffff
		msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq, Data: payload}}
		b, _ := msg.Marshal(nil)
		s := &slot{seq: seq, sent: time.Now(), suspect: late}
		mu.Lock()
		pend[seq] = s
		mu.Unlock()
		if _, err := conn.WriteTo(b, &net.UDPAddr{IP: gw}); err != nil {
			drop() // no route: the once-a-second ping decides whether this computer is offline
			continue
		}
		order = append(order, s)
	}
}

const stallSchema = `
CREATE TABLE IF NOT EXISTS stalls(ts INTEGER NOT NULL, ms REAL NOT NULL, pings INTEGER NOT NULL, lost INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS stalls_ts ON stalls(ts);
`

func (s *Store) addStall(x Stall) {
	if _, err := s.db.Exec("INSERT INTO stalls(ts,ms,pings,lost) VALUES(?,?,?,?)", x.At, x.MS, x.Pings, x.Lost); err != nil {
		log.Printf("stall: %v", err)
	}
}

// StallStats sums up the stalls of a period.
type StallStats struct {
	N       int     `json:"n"`
	Hours   float64 `json:"hours"`      // how long the fast ping ran in the period
	PerHour float64 `json:"per_hour"`   // stalls per hour of that
	Typical float64 `json:"typical_ms"` // median length
	Worst   float64 `json:"worst_ms"`
	Lost    int     `json:"lost"`      // pings never answered in them
	HeldPct float64 `json:"held_pct"`  // share of the time the link was holding packets
	Period  int64   `json:"period_ms"` // the beat they keep, 0 when they keep none
	OnBeat  int     `json:"on_beat"`   // how many of them fall on it
}

// loadStalls reads the period's stalls and sums them up. Stalls during our
// own load tests, which fill the link on purpose, and in the first minute
// after a gap in monitoring are left out, as they are everywhere else.
func (s *Store) loadStalls(b *Bundle) {
	var secs int
	for _, r := range b.Summary {
		if r.Kind == "fast" {
			secs += r.N
		}
	}
	if secs == 0 {
		return // the fast ping did not run in this period
	}
	rows, err := s.db.Query("SELECT ts,ms,pings,lost FROM stalls WHERE ts>=? AND ts<? ORDER BY ts", b.From, b.To)
	if err != nil {
		return
	}
	defer rows.Close()
	st := &StallStats{Hours: float64(secs) / 3600}
	var sizes []float64
	var held float64
	for rows.Next() {
		var x Stall
		if rows.Scan(&x.At, &x.MS, &x.Pings, &x.Lost) != nil {
			continue
		}
		skip := false
		for _, l := range b.LoadTests {
			skip = skip || (x.At >= l.Start-2000 && x.At <= l.End+2000)
		}
		for _, g := range b.Gaps {
			skip = skip || (x.At >= g.Start-5000 && x.At <= g.End+60000)
		}
		if skip {
			continue
		}
		b.stallList = append(b.stallList, x)
		sizes = append(sizes, x.MS)
		held += x.MS
		st.Lost += x.Lost
	}
	st.N = len(sizes)
	if st.N > 0 {
		sort.Float64s(sizes)
		st.Typical, st.Worst = pct(sizes, .5), sizes[len(sizes)-1]
		st.PerHour = float64(st.N) / st.Hours
		st.HeldPct = 100 * held / (float64(secs) * 1000)
		starts := make([]int64, len(b.stallList))
		for i, x := range b.stallList {
			starts[i] = x.At
		}
		if period, onBeat := beat(starts, 200); onBeat >= 8 && onBeat*2 >= st.N && period >= 3000 {
			st.Period, st.OnBeat = period, onBeat
		}
	}
	b.Stalls = st
}

// worthNoting says whether the period's stalls are more than the odd pause
// every wireless link has.
func (st *StallStats) worthNoting() bool {
	return st != nil && st.N > 0 && (st.Period > 0 || st.PerHour >= 12 || st.HeldPct >= 0.2)
}

// short is the rate for a table cell.
func (st *StallStats) short() string {
	if st.PerHour >= 1 {
		return fmt.Sprintf("%.0f stalls/h", st.PerHour)
	}
	return plural(st.N, "stall")
}

func (st *StallStats) rate() string {
	switch {
	case st.PerHour >= 10:
		return fmt.Sprintf("%.0f stalls an hour", st.PerHour)
	case st.PerHour >= 1:
		return fmt.Sprintf("%.1f stalls an hour", st.PerHour)
	}
	return plural(st.N, "stall")
}

// stallNote is the sentence the dashboard leads with when the link to the
// router keeps stalling.
func stallNote(st *StallStats) (Note, bool) {
	if !st.worthNoting() {
		return Note{}, false
	}
	level := "watch"
	if st.HeldPct >= 1 || (st.Typical >= 500 && st.PerHour >= 12) {
		level = "bad"
	}
	lost := ""
	if st.Lost > 0 {
		lost = fmt.Sprintf(" %s caught in them never got a reply.", plural(st.Lost, "ping"))
		if st.Lost >= 1000 {
			lost = fmt.Sprintf(" %s pings caught in them never got a reply.", commas(st.Lost))
		}
	}
	size := fmt.Sprintf("Each holds up everything this computer sends and receives for about %s (longest %s).%s", fmtMS(st.Typical), fmtMS(st.Worst), lost)
	found := " A ping ten times a second times them all. Once a second lands in only a few, which is why ordinary ping tests call this link clean."
	if st.Period > 0 {
		return Note{level, "The link to your router stalls every " + fmtPeriod(st.Period),
			fmt.Sprintf("%s stalls, %s of them on that beat to within a fifth of a second. %s%s A stall on a timer comes from a device, not from interference and not from the line: the router, a mesh unit on the way to it, or this computer's Wi-Fi radio. Whether it survives a cable straight to the main router tells which.",
				commas(st.N), commas(st.OnBeat), size, found), "lan"}, true
	}
	return Note{level, fmt.Sprintf("The link to your router stalled %s", times(st.N)),
		fmt.Sprintf("That is %s, with no fixed beat. %s%s On Wi-Fi the usual causes are interference, a weak signal or a busy channel, and a cable to the router rules those out.",
			st.rate(), size, found), "lan"}, true
}
