package main

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Insight is one plain-language finding from a packet capture.
type Insight struct {
	Level  string `json:"level"` // bad, watch, info, good
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

type Analysis struct {
	Packets    int       `json:"packets"`
	Start      int64     `json:"start"`
	End        int64     `json:"end"`
	Local      string    `json:"local"`
	TCPFlows   int       `json:"tcp_flows"`
	DNSQueries int       `json:"dns_queries"`
	Pings      int       `json:"pings"`
	Dropped    uint64    `json:"dropped"`
	Insights   []Insight `json:"insights"`
}

type analyzeOpts struct {
	local              net.IP            // this computer's address; inferred when nil
	focusFrom, focusTo time.Time         // the flagged minutes inside the capture, if any
	names              map[string]string // ip -> friendly name
	gateway            string
	dropped            uint64         // packets the kernel dropped before we read them
	load               [][2]time.Time // pingocchio's own load tests inside the capture
}

func seqLT(a, b uint32) bool { return int32(a-b) < 0 }
func seqLE(a, b uint32) bool { return int32(a-b) <= 0 }

type hole struct {
	from, to uint32
	at       time.Time
}
type sentSeg struct {
	end  uint32
	at   time.Time
	retx bool
}
type timed struct {
	at time.Time
	d  time.Duration
}
type rstEv struct {
	at        time.Time
	ttl       uint8
	handshake bool
}

type tcpFlow struct {
	rip             [4]byte
	rport           uint16
	last            time.Time
	synSeq          uint32
	synTS           []uint32 // TCP timestamp carried by each SYN
	eagerSyn        bool     // the SYN was repeated, but the first one was answered
	syns            []time.Time
	synAck          time.Time
	mssIn           uint16
	outInit, inInit bool
	outNxt, inNxt   uint32
	holes           []hole
	pending         []sentSeg
	upRetx          []time.Time
	fills           []timed // gaps in arriving data, repaired later by a retransmission
	reorder         int
	downDup         []time.Time
	rsts            []rstEv
	ttl             map[uint8]int
	rtts            []timed // network round trips measured from ACKs
	resp            []timed // time from sending a request to the first byte of the reply
	respAck         []bool  // whether an ACK came back quickly while waiting for that reply
	reqAt           time.Time
	waiting         bool
	ackedSince      bool
	localClosed     bool
	outSegs, inSegs int // data packets each way, for loss rates
}

func (f *tcpFlow) out(k *pkt) {
	if k.flags&tcpSYN != 0 && k.flags&tcpACK == 0 {
		if !f.synAck.IsZero() {
			// A repeat that left as the answer was arriving. Nothing was lost.
			f.eagerSyn = true
			return
		}
		f.syns = append(f.syns, k.ts)
		if k.hasTS {
			f.synTS = append(f.synTS, k.tsval)
		}
		f.synSeq = k.seq
		f.outNxt, f.outInit = k.seq+1, true
		return
	}
	if k.flags&(tcpRST|tcpFIN) != 0 {
		f.localClosed = true
	}
	if k.plen == 0 {
		return
	}
	end := k.seq + uint32(k.plen)
	if !f.outInit {
		f.outInit, f.outNxt = true, k.seq
	}
	if k.plen == 1 && k.seq+1 == f.outNxt {
		return // keepalive probe
	}
	if seqLT(k.seq, f.outNxt) { // some or all of this was sent before
		f.upRetx = append(f.upRetx, k.ts)
		for i := range f.pending {
			if seqLT(k.seq, f.pending[i].end) {
				f.pending[i].retx = true // ambiguous timing: skip for round-trip samples
			}
		}
		if seqLE(end, f.outNxt) {
			return
		}
	}
	f.pending = append(f.pending, sentSeg{end: end, at: k.ts})
	f.outNxt = end
	f.outSegs++
	// The wait for a reply runs from the most recent thing sent. Trailing
	// protocol chatter followed by an idle keep-alive gap must not look like
	// a slow server.
	f.waiting, f.reqAt, f.ackedSince = true, k.ts, false
}

func (f *tcpFlow) in(k *pkt) {
	f.ttl[k.ttl]++
	if k.flags&tcpSYN != 0 {
		if f.synAck.IsZero() {
			f.synAck, f.mssIn = k.ts, k.mss
			f.inNxt, f.inInit = k.seq+1, true
			// Some systems repeat a SYN after a few tens of milliseconds when
			// the server is a little slow. The reply echoes the timestamp of
			// the SYN it answers, which tells an eager repeat from a loss.
			// A repeat sent within half a second that still got the connection
			// open inside a second cost nothing, whichever SYN was answered. An
			// answer to the first SYN that takes a second to arrive is the
			// server repeating a reply that was lost on the way back.
			if len(f.syns) > 1 {
				took := k.ts.Sub(f.syns[0])
				early := f.syns[1].Sub(f.syns[0]) < 500*time.Millisecond && took < 900*time.Millisecond
				if k.hasTS && len(f.synTS) == len(f.syns) {
					f.eagerSyn = early || (k.tsecr == f.synTS[0] && took < 900*time.Millisecond)
				} else {
					f.eagerSyn = took < 500*time.Millisecond
				}
			}
		}
		return
	}
	if k.flags&tcpRST != 0 {
		if !f.localClosed {
			f.rsts = append(f.rsts, rstEv{at: k.ts, ttl: k.ttl, handshake: f.synAck.IsZero() && len(f.syns) > 0})
		}
		return
	}
	if k.flags&tcpACK != 0 && len(f.pending) > 0 {
		n := 0
		for n < len(f.pending) && seqLE(f.pending[n].end, k.ack) {
			n++
		}
		if n > 0 {
			if s := f.pending[n-1]; !s.retx {
				f.rtts = append(f.rtts, timed{k.ts, k.ts.Sub(s.at)})
				if f.waiting && k.ts.Sub(f.reqAt) < 300*time.Millisecond {
					f.ackedSince = true
				}
			}
			f.pending = f.pending[n:]
		}
	}
	if k.plen == 0 {
		return
	}
	end := k.seq + uint32(k.plen)
	f.inSegs++
	if f.waiting {
		f.resp = append(f.resp, timed{k.ts, k.ts.Sub(f.reqAt)})
		f.respAck = append(f.respAck, f.ackedSince)
		f.waiting = false
	}
	switch {
	case !f.inInit:
		f.inInit, f.inNxt = true, end
	case k.seq == f.inNxt:
		f.inNxt = end
	case seqLT(f.inNxt, k.seq): // data skipped ahead: something before it is missing
		f.holes = append(f.holes, hole{f.inNxt, k.seq, k.ts})
		f.inNxt = end
	default: // starts below the highest byte already seen
		if k.plen == 1 && k.seq+1 == f.inNxt {
			return // keepalive probe
		}
		filled := false
		keep := make([]hole, 0, len(f.holes)+1)
		for _, h := range f.holes {
			if seqLE(end, h.from) || seqLE(h.to, k.seq) {
				keep = append(keep, h)
				continue
			}
			if !filled {
				filled = true
				if d := k.ts.Sub(h.at); d < 3*time.Millisecond {
					f.reorder++
				} else {
					f.fills = append(f.fills, timed{h.at, d})
				}
			}
			if seqLT(h.from, k.seq) {
				keep = append(keep, hole{h.from, k.seq, h.at})
			}
			if seqLT(end, h.to) {
				keep = append(keep, hole{end, h.to, h.at})
			}
		}
		f.holes = keep
		if !filled {
			f.downDup = append(f.downDup, k.ts)
		}
		if seqLT(f.inNxt, end) {
			f.inNxt = end
		}
	}
}

type dnsQ struct {
	at       time.Time
	server   [4]byte
	answered bool
	rt       time.Duration
	rcode    uint8
}
type echoQ struct {
	at       time.Time
	dst      [4]byte
	answered bool
	rt       time.Duration
	ttl      uint8
}
type icmpErr struct {
	at         time.Time
	from       [4]byte
	typ, code  uint8
	mtu        uint16
	about      [4]byte
	hasAbout   bool
	traceroute bool
}
type badEvent struct {
	at time.Time
	ip [4]byte
}

type analyzer struct {
	o      analyzeOpts
	local  [4]byte
	locals map[[4]byte]bool // every address this computer sent probes from
	gw     [4]byte
	hasGW  bool
	fast   bool // the capture holds the ten-a-second ping to the router
	events []badEvent
	gwSlow []time.Time // moments when the home router's own reply was late
	gwOK   []time.Time // router pings answered on time, in the order sent
	end    time.Time
}

func ipStr(ip [4]byte) string { return net.IP(ip[:]).String() }

func (x *analyzer) name(ip [4]byte) string {
	s := ipStr(ip)
	if n := x.o.names[s]; n != "" && n != s {
		return n + " (" + s + ")"
	}
	return s
}

func clock(t time.Time) string { return t.Local().Format("15:04:05") }

func msStr(d time.Duration) string {
	ms := float64(d.Microseconds()) / 1000
	switch {
	case ms >= 1000:
		return fmt.Sprintf("%.1f s", ms/1000)
	case ms >= 10:
		return fmt.Sprintf("%.0f ms", ms)
	}
	return fmt.Sprintf("%.1f ms", ms)
}

func durPct(ts []timed, p float64) time.Duration {
	if len(ts) == 0 {
		return 0
	}
	v := make([]float64, len(ts))
	for i, t := range ts {
		v[i] = float64(t.d)
	}
	sort.Float64s(v)
	return time.Duration(pct(v, p))
}

func worst(ts []timed) (w timed) {
	for _, t := range ts {
		if t.d > w.d {
			w = t
		}
	}
	return w
}

// during says how many of the times fall inside the flagged minutes.
func (x *analyzer) during(ts []time.Time) string {
	if x.o.focusFrom.IsZero() || len(ts) == 0 {
		return ""
	}
	in := 0
	for _, t := range ts {
		if !t.Before(x.o.focusFrom) && t.Before(x.o.focusTo) {
			in++
		}
	}
	return fmt.Sprintf(" %d of %d fell inside the flagged minutes (%s to %s).", in, len(ts),
		x.o.focusFrom.Local().Format("15:04"), x.o.focusTo.Local().Format("15:04"))
}

func (x *analyzer) bad(at time.Time, ip [4]byte) { x.events = append(x.events, badEvent{at, ip}) }

// ours reports whether t falls inside one of pingocchio's own load tests,
// with a little margin for queues to drain. Nothing in those seconds is
// evidence about the line.
func (x *analyzer) ours(t time.Time) bool {
	for _, w := range x.o.load {
		if !t.Before(w[0].Add(-time.Second)) && !t.After(w[1].Add(4*time.Second)) {
			return true
		}
	}
	return false
}

func (x *analyzer) notOurs(ts []time.Time) []time.Time {
	if len(x.o.load) == 0 {
		return ts
	}
	out := ts[:0:0]
	for _, t := range ts {
		if !x.ours(t) {
			out = append(out, t)
		}
	}
	return out
}

func listTop(items []string, n int) string {
	if len(items) > n {
		return strings.Join(items[:n], "; ") + fmt.Sprintf("; and %d more", len(items)-n)
	}
	return strings.Join(items, "; ")
}

func inferLocal(dec []pkt) [4]byte {
	count := map[[4]byte]int{}
	for i := range dec {
		count[dec[i].src]++
		count[dec[i].dst]++
	}
	var best [4]byte
	n := -1
	for ip, c := range count {
		if c > n || (c == n && net.IP(ip[:]).IsPrivate()) {
			best, n = ip, c
		}
	}
	return best
}

func analyzePackets(pkts []Packet, o analyzeOpts) *Analysis {
	a := &Analysis{Packets: len(pkts), Dropped: o.dropped}
	dec := make([]pkt, 0, len(pkts))
	for _, p := range pkts {
		if k, ok := decode(p); ok {
			dec = append(dec, k)
		}
	}
	if len(dec) == 0 {
		a.Insights = []Insight{{"info", "No packets to analyse", "The capture window holds no IPv4 packets from pingocchio's test traffic."}}
		return a
	}
	sort.SliceStable(dec, func(i, j int) bool { return dec[i].ts.Before(dec[j].ts) })
	x := &analyzer{o: o, end: dec[len(dec)-1].ts}
	if ip := o.local.To4(); ip != nil {
		copy(x.local[:], ip)
	} else {
		x.local = inferLocal(dec)
	}
	if ip := net.ParseIP(o.gateway).To4(); ip != nil {
		copy(x.gw[:], ip)
		x.hasGW = true
	}
	a.Start, a.End, a.Local = dec[0].ts.UnixMilli(), x.end.UnixMilli(), ipStr(x.local)
	// A computer that moves from Wi-Fi to a cable mid-capture sends from two
	// addresses. Whatever opens a connection or asks a question from the
	// probes' own ports is this computer, not a stranger on the network.
	x.locals = map[[4]byte]bool{x.local: true}
	for i := range dec {
		k := &dec[i]
		if !k.l4 || k.sport < probeTCPBase || k.sport > probePortEnd {
			continue
		}
		if (k.proto == 6 && k.flags&tcpSYN != 0 && k.flags&tcpACK == 0) || (k.proto == 17 && k.dns && !k.dnsResp) {
			x.locals[k.src] = true
		}
	}

	type flowKey struct {
		rip          [4]byte
		lport, rport uint16
	}
	type dnsKey struct {
		server [4]byte
		lport  uint16
		id     uint16
	}
	type echoKey struct {
		dst     [4]byte
		id, seq uint16
	}
	flows := map[flowKey]*tcpFlow{}
	var flowList []*tcpFlow
	dnsQs := map[dnsKey]*dnsQ{}
	var dnsList []*dnsQ
	echoes := map[echoKey]*echoQ{}
	var echoList []*echoQ
	var errs []icmpErr
	var frags, ceMarks int

	for i := range dec {
		k := &dec[i]
		out := x.locals[k.src]
		if k.frag {
			frags++
		}
		if !out && k.ecn == 3 {
			ceMarks++
		}
		if !k.l4 {
			continue
		}
		switch k.proto {
		case 6:
			key := flowKey{k.dst, k.sport, k.dport}
			if !out {
				key = flowKey{k.src, k.dport, k.sport}
			}
			f := flows[key]
			// The same ports with a fresh SYN and a new sequence number is a
			// new connection, not more of the old one.
			if f != nil && out && k.flags&tcpSYN != 0 && k.flags&tcpACK == 0 && (len(f.syns) == 0 || k.seq != f.synSeq) && !f.last.IsZero() {
				f = nil
			}
			if f == nil {
				f = &tcpFlow{rip: key.rip, rport: key.rport, ttl: map[uint8]int{}}
				flows[key] = f
				flowList = append(flowList, f)
			}
			if out {
				f.out(k)
			} else {
				f.in(k)
			}
			f.last = k.ts
		case 17:
			if !k.dns {
				continue
			}
			if out && !k.dnsResp {
				q := &dnsQ{at: k.ts, server: k.dst}
				dnsQs[dnsKey{k.dst, k.sport, k.dnsID}] = q
				dnsList = append(dnsList, q)
			} else if !out && k.dnsResp {
				if q := dnsQs[dnsKey{k.src, k.dport, k.dnsID}]; q != nil && !q.answered {
					q.answered, q.rt, q.rcode = true, k.ts.Sub(q.at), k.dnsRcode
				}
			}
		case 1:
			switch {
			case out && k.icmpType == 8:
				e := &echoQ{at: k.ts, dst: k.dst}
				echoes[echoKey{k.dst, k.icmpID, k.icmpSeq}] = e
				echoList = append(echoList, e)
			case !out && k.icmpType == 0:
				if e := echoes[echoKey{k.src, k.icmpID, k.icmpSeq}]; e != nil && !e.answered {
					e.answered, e.rt, e.ttl = true, k.ts.Sub(e.at), k.ttl
				}
			case !out && k.inner:
				if !k.aboutOurs() {
					continue // an error about another program's traffic, not this tool's
				}
				// Our own traceroute probes (UDP to ports 33434+) draw these on purpose.
				tr := k.inProto == 17 && k.inDport >= 33434 && k.inDport <= 33600
				errs = append(errs, icmpErr{at: k.ts, from: k.src, typ: k.icmpType, code: k.icmpCode, mtu: k.icmpMTU, about: k.inDst, hasAbout: true, traceroute: tr})
			}
		}
	}
	a.TCPFlows, a.DNSQueries, a.Pings = len(flowList), len(dnsList), len(echoList)

	var ins []Insight
	add := func(level, title, detail string) { ins = append(ins, Insight{level, title, detail}) }

	for _, w := range o.load {
		add("info", "pingocchio's own load test ran during this capture",
			fmt.Sprintf("From %s to %s pingocchio was filling the line on purpose to measure latency under load. Those seconds are left out of every finding here.", clock(w[0]), clock(w[1])))
	}
	if o.dropped > 0 {
		add("watch", "The capture itself missed "+plural(int(o.dropped), "packet"),
			"The computer was too busy to record every packet in this window, so loss counts below may be overstated.")
	}

	// ---- moments when nothing arrived ----
	// The ten-a-second ping to the home router means a reply is due every
	// tenth of a second. A gap in everything arriving is then the local link
	// holding packets, seen directly instead of inferred from late replies.
	type silence struct{ from, to time.Time }
	var silences []silence
	sentTo := map[[4]byte][]time.Time{}
	for _, e := range echoList {
		sentTo[e.dst] = append(sentTo[e.dst], e.at)
	}
	// every is the usual gap between pings to an address.
	every := func(ip [4]byte) time.Duration {
		ts := sentTo[ip]
		if len(ts) < 3 {
			return time.Second
		}
		gaps := make([]timed, 0, len(ts)-1)
		for i := 1; i < len(ts); i++ {
			gaps = append(gaps, timed{ts[i], ts[i].Sub(ts[i-1])})
		}
		return durPct(gaps, .5)
	}
	var fastDst [4]byte
	fastRate := 0.0
	for ip, ts := range sentTo {
		if r := float64(len(ts)) / max(x.end.Sub(dec[0].ts).Seconds(), 1); r > fastRate {
			fastDst, fastRate = ip, r
		}
	}
	if fastRate >= 4 && (!x.hasGW || fastDst == x.gw) {
		// Only the home router is pinged this often, so a capture read
		// without being told the router's address can still tell which it is.
		x.gw, x.hasGW, x.fast = fastDst, true, true
		var last time.Time
		for i := range dec {
			k := &dec[i]
			if x.locals[k.src] {
				continue
			}
			if gap := k.ts.Sub(last); !last.IsZero() && gap >= 150*time.Millisecond && gap < 30*time.Second && !x.ours(last) && !x.ours(k.ts) {
				// A gap only counts when pings were going out during it.
				ts := sentTo[fastDst]
				if i := sort.Search(len(ts), func(i int) bool { return !ts[i].Before(last) }); i < len(ts) && ts[i].Before(k.ts.Add(-20*time.Millisecond)) {
					silences = append(silences, silence{last, k.ts})
				}
			}
			last = k.ts
		}
	}
	// heldBy reports whether a probe sent at t was caught in a stall: sent
	// during it or just before it, with its reply, if any, arriving only
	// once the stall let go.
	heldBy := func(t time.Time, answered bool, rt time.Duration) bool {
		for _, s := range silences {
			if !t.Before(s.to) || t.Before(s.from.Add(-150*time.Millisecond)) {
				continue
			}
			if !answered || (rt >= 50*time.Millisecond && !t.Add(rt).Before(s.to.Add(-time.Millisecond))) {
				return true
			}
		}
		return false
	}
	var heldLostGW, heldLostWAN, heldLate, heldDNS, heldSyn int

	// ---- ping ----
	type pingStat struct {
		sent, lost, late, run, maxRun int
		runFrom                       time.Time
		maxRunDur                     time.Duration
		rts                           []timed
		lostAt                        []time.Time
		ttls                          map[uint8]int
		lateBy                        []timed
	}
	pings := map[[4]byte]*pingStat{}
	var pingOrder [][4]byte
	for _, e := range echoList {
		if x.ours(e.at) {
			continue
		}
		ps := pings[e.dst]
		if ps == nil {
			ps = &pingStat{ttls: map[uint8]int{}}
			pings[e.dst] = ps
			pingOrder = append(pingOrder, e.dst)
		}
		if !e.answered && x.end.Sub(e.at) < 1500*time.Millisecond {
			continue // too close to the end of the capture to judge
		}
		ps.sent++
		if heldBy(e.at, e.answered, e.rt) {
			// Caught in a stall of the whole link. That is reported once, as
			// what it is, and not again as this address losing pings.
			switch {
			case e.answered:
				heldLate++
			case x.hasGW && e.dst == x.gw:
				heldLostGW++
			default:
				heldLostWAN++
			}
			ps.run = 0
			continue
		}
		if e.answered {
			ps.rts = append(ps.rts, timed{e.at, e.rt})
			ps.ttls[e.ttl]++
			ps.run = 0
		} else {
			ps.lost++
			ps.lostAt = append(ps.lostAt, e.at)
			if ps.run == 0 {
				ps.runFrom = e.at
			}
			if ps.run++; ps.run > ps.maxRun {
				ps.maxRun = ps.run
			}
			ps.maxRunDur = max(ps.maxRunDur, e.at.Sub(ps.runFrom)+every(e.dst))
			x.bad(e.at, e.dst)
		}
	}
	lateLimit := func(ps *pingStat) time.Duration {
		m := durPct(ps.rts, .5)
		return max(4*m, m+80*time.Millisecond)
	}
	for ip, ps := range pings {
		lim := lateLimit(ps)
		for _, r := range ps.rts {
			if r.d > lim {
				ps.late++
				ps.lateBy = append(ps.lateBy, r)
				x.bad(r.at, ip)
			}
		}
	}
	// The local link holding packets: the reply from the home router is late
	// in the same moment as replies from everywhere else. The router's own
	// reply is judged against a tight limit, because the claim "the router
	// answered on time, so the fault is beyond it" rests on it.
	type hold struct {
		at     time.Time
		gw     time.Duration
		others int
		worst  time.Duration
	}
	var holds []hold
	if ps := pings[x.gw]; x.hasGW && ps != nil {
		med := map[[4]byte]time.Duration{}
		for ip, p := range pings {
			med[ip] = durPct(p.rts, .5)
		}
		gwLim := max(3*med[x.gw], med[x.gw]+15*time.Millisecond)
		for _, e := range echoList {
			if e.dst == x.gw && e.answered && e.rt <= gwLim {
				x.gwOK = append(x.gwOK, e.at)
			}
			if e.dst != x.gw || !e.answered || e.rt <= gwLim || x.ours(e.at) || heldBy(e.at, true, e.rt) {
				continue
			}
			x.gwSlow = append(x.gwSlow, e.at)
			n, worst := 0, time.Duration(0)
			for _, o := range echoList {
				if d := o.at.Sub(e.at); o.dst == x.gw || !o.answered || d < -500*time.Millisecond || d > 500*time.Millisecond {
					continue
				}
				if extra := o.rt - med[o.dst]; extra > (e.rt-med[x.gw])/2 {
					n++
					worst = max(worst, extra)
				}
			}
			if n >= 2 {
				// The router is pinged ten times a second, so one hold catches
				// several of its replies. Count the hold once.
				if k := len(holds); k > 0 && e.at.Sub(holds[k-1].at) < time.Second {
					continue
				}
				holds = append(holds, hold{e.at, e.rt, n, worst})
			}
		}
		if len(holds) > 0 {
			var parts []string
			for _, h := range holds {
				parts = append(parts, fmt.Sprintf("%s: the router's reply took %s (typical %s) while %d other destinations were held up by as much as %s",
					clock(h.at), msStr(h.gw), msStr(med[x.gw]), h.others, msStr(h.worst)))
			}
			level := "info"
			if len(holds) >= 3 {
				level = "watch"
			}
			add(level, plural(len(holds), "brief hold")+" on the local link",
				listTop(parts, 3)+". When the reply from your own router is late in the same instant as replies from everywhere else, the packets were waiting on the local link and were released together. That is typical of Wi-Fi and says nothing about the line.")
		}
	}
	// pingOK reports whether pings to ip looked normal between from and to (nil = no pings to judge by).
	pingOK := func(ip [4]byte, from, to time.Time) *bool {
		ps := pings[ip]
		if ps == nil {
			return nil
		}
		lim := lateLimit(ps)
		seen, ok := false, true
		for _, e := range echoList {
			if e.dst != ip || e.at.Before(from.Add(-time.Second)) || e.at.After(to.Add(time.Second)) {
				continue
			}
			seen = true
			if !e.answered || e.rt > lim {
				ok = false
			}
		}
		if !seen {
			return nil
		}
		return &ok
	}
	var lostParts, lateParts []string
	var allLost []time.Time
	totalSent, gwLost := 0, 0
	gwRate, wanRate, wanLost, wanRun := 0.0, 0.0, 0, 0
	for _, ip := range pingOrder {
		ps := pings[ip]
		totalSent += ps.sent
		if rate := 100 * float64(ps.lost) / float64(max(ps.sent, 1)); x.hasGW && ip == x.gw {
			gwRate = rate
		} else if rate > wanRate {
			wanRate, wanLost = rate, ps.lost
		}
		if !(x.hasGW && ip == x.gw) {
			wanRun = max(wanRun, ps.maxRun)
		}
		if ps.lost > 0 {
			s := fmt.Sprintf("%s: %d of %d unanswered", x.name(ip), ps.lost, ps.sent)
			if ps.maxRun > 1 {
				s += fmt.Sprintf(", up to %d in a row (about %s of silence)", ps.maxRun, msStr(ps.maxRunDur))
			}
			lostParts = append(lostParts, s)
			allLost = append(allLost, ps.lostAt...)
			if x.hasGW && ip == x.gw {
				gwLost = ps.lost
			}
		}
		if ps.late > 0 {
			w := worst(ps.lateBy)
			lateParts = append(lateParts, fmt.Sprintf("%s: %s late, worst %s at %s (typical %s)", x.name(ip), plural(ps.late, "reply", "replies"), msStr(w.d), clock(w.at), msStr(durPct(ps.rts, .5))))
		}
	}
	if len(lostParts) > 0 {
		d := listTop(lostParts, 5) + "." + x.during(allLost)
		if x.hasGW {
			switch {
			case gwLost > 0:
				d += " The home router missed replies too, so at least part of this loss is inside the home network."
			case x.fast && heldLostGW > 0:
				d += " Outside the stalls reported above, the home router answered every one of its pings, ten a second, so this loss happened beyond it."
			case x.fast || wanRun >= 2:
				d += " The home router answered every ping, so this loss happened beyond it."
			default:
				// One ping a second to the router cannot vouch for the instants between.
				d += " The home router answered every ping sent to it, but that is one a second here, and a stall on the local link shorter than that passes between two of them unseen. This loss is not placed on either side of the router."
			}
		}
		// A lost ping or two is ordinary, and loss the home router shares is
		// the home network's. Only loss beyond the router, at a real rate or
		// in a run, is a problem with the path.
		level, title := "info", "A few pings went unanswered"
		switch {
		case gwLost > 0 && wanRate <= 2*gwRate+0.5:
			level, title = "watch", "Pings went unanswered, your own router's among them"
		case wanRun >= 3 || (wanLost >= 5 && wanRate >= 2):
			level, title = "bad", "Pings went unanswered"
		case wanRate >= 0.5:
			level, title = "watch", "Pings went unanswered"
		}
		add(level, title, d)
	} else if totalSent > 0 && heldLostGW+heldLostWAN > 0 {
		add("good", fmt.Sprintf("No ping was lost outside those stalls (%s sent)", commas(totalSent)), "Every other echo request in this window got its reply.")
	} else if totalSent > 0 {
		add("good", fmt.Sprintf("No ping was lost (%s sent)", commas(totalSent)), "Every echo request in this window got its reply.")
	}
	if len(lateParts) > 0 {
		add("watch", "Some ping replies arrived late", listTop(lateParts, 5)+". The packets were delayed, not lost.")
	}

	// routerSlow reports whether pings to the home router were lost or
	// clearly slow between from and to, and the slowest of them. With ten
	// pings a second it can place a single lost packet on the local link; at
	// one a second it can only when a ping happened to leave in that instant.
	gwMed := time.Duration(0)
	if ps := pings[x.gw]; x.hasGW && ps != nil {
		gwMed = durPct(ps.rts, .5)
	}
	routerSlow := func(from, to time.Time) (bool, time.Duration) {
		if gwMed == 0 {
			return false, 0
		}
		lim := max(3*gwMed, gwMed+15*time.Millisecond)
		slow, worst := false, time.Duration(0)
		for _, e := range echoList {
			if e.dst != x.gw || e.at.Before(from) || e.at.After(to) {
				continue
			}
			if !e.answered || e.rt > lim {
				slow = true
			}
			worst = max(worst, e.rt)
		}
		return slow, worst
	}

	// ---- DNS ----
	type dnsStat struct {
		n, lost, errs   int
		rts, late       []timed
		lostAt          []time.Time
		pathOK, pathBad int
		local           int // lost while the home router's own pings were struggling
		localWorst      time.Duration
	}
	dnsBy := map[[4]byte]*dnsStat{}
	var dnsOrder [][4]byte
	for _, q := range dnsList {
		if x.ours(q.at) {
			continue
		}
		ds := dnsBy[q.server]
		if ds == nil {
			ds = &dnsStat{}
			dnsBy[q.server] = ds
			dnsOrder = append(dnsOrder, q.server)
		}
		if !q.answered && x.end.Sub(q.at) < 3*time.Second {
			continue
		}
		ds.n++
		if heldBy(q.at, q.answered, q.rt) {
			heldDNS++ // caught in a stall of the whole link, reported there
			continue
		}
		if !q.answered {
			ds.lost++
			ds.lostAt = append(ds.lostAt, q.at)
			x.bad(q.at, q.server)
			if slow, worst := routerSlow(q.at.Add(-250*time.Millisecond), q.at.Add(250*time.Millisecond)); slow {
				ds.local++
				ds.localWorst = max(ds.localWorst, worst)
			} else if ok := pingOK(q.server, q.at, q.at.Add(3*time.Second)); ok != nil {
				if *ok {
					ds.pathOK++
				} else {
					ds.pathBad++
				}
			}
			continue
		}
		ds.rts = append(ds.rts, timed{q.at, q.rt})
		if q.rcode == 2 || q.rcode == 5 {
			ds.errs++
		}
	}
	dnsTotal, dnsTrouble := 0, false
	type dnsFinding struct {
		level, who, what string
		at               []time.Time
		lost, late, errs int
	}
	var dnsFound []dnsFinding
	var dnsPathOK, dnsPathBad, dnsLocal int
	var dnsLocalWorst time.Duration
	for _, ip := range dnsOrder {
		ds := dnsBy[ip]
		dnsTotal += ds.n
		med := durPct(ds.rts, .5)
		lim := max(500*time.Millisecond, 6*med)
		for _, r := range ds.rts {
			if r.d >= lim {
				ds.late = append(ds.late, r)
				x.bad(r.at, ip)
				if ok := pingOK(ip, r.at, r.at.Add(r.d)); ok != nil {
					if *ok {
						ds.pathOK++
					} else {
						ds.pathBad++
					}
				}
			}
		}
		if ds.lost == 0 && len(ds.late) == 0 && ds.errs == 0 {
			continue
		}
		dnsTrouble = true
		var parts []string
		if ds.lost > 0 {
			parts = append(parts, fmt.Sprintf("%d of %d queries never got an answer", ds.lost, ds.n))
		}
		if len(ds.late) > 0 {
			w := worst(ds.late)
			parts = append(parts, fmt.Sprintf("%s arrived late, the slowest after %s at %s (typical %s)", plural(len(ds.late), "answer"), msStr(w.d), clock(w.at), msStr(med)))
		}
		if ds.errs > 0 {
			parts = append(parts, plural(ds.errs, "answer was a server error", "answers were server errors"))
		}
		dnsPathOK += ds.pathOK
		dnsPathBad += ds.pathBad
		dnsLocal += ds.local
		dnsLocalWorst = max(dnsLocalWorst, ds.localWorst)
		var at []time.Time
		at = append(at, ds.lostAt...)
		for _, r := range ds.late {
			at = append(at, r.at)
		}
		// One lost or late lookup is one packet: worth a line, and far too
		// little to call trouble with a resolver. Three is a pattern.
		level := "watch"
		switch n := ds.lost + len(ds.late); {
		case n >= 3:
			level = "bad"
		case n == 1 && ds.errs == 0:
			level = "info"
		}
		dnsFound = append(dnsFound, dnsFinding{level, x.name(ip), strings.Join(parts, "; "), at, ds.lost, len(ds.late), ds.errs})
	}
	if len(dnsFound) > 0 {
		// One finding, however many resolvers: several failing together is
		// itself the evidence that the path, not a resolver, was at fault.
		title, level := "DNS trouble with "+dnsFound[0].who, dnsFound[0].level
		d := dnsFound[0].what + "."
		single := len(dnsFound) == 1 && dnsFound[0].lost+dnsFound[0].late == 1 && dnsFound[0].errs == 0
		if single && dnsFound[0].lost == 1 {
			title = "One DNS lookup to " + dnsFound[0].who + " went unanswered"
		} else if single {
			title = "One DNS answer from " + dnsFound[0].who + " arrived late"
		}
		var at []time.Time
		if len(dnsFound) > 1 {
			title = fmt.Sprintf("DNS trouble with %d resolvers at once", len(dnsFound))
			var parts []string
			for _, f := range dnsFound {
				parts = append(parts, f.who+": "+f.what)
				if f.level == "bad" {
					level = "bad"
				}
			}
			d = strings.Join(parts, ". ") + "."
		}
		for _, f := range dnsFound {
			at = append(at, f.at...)
		}
		// Resolvers failing in the same couple of seconds share a cause;
		// resolvers failing minutes apart may not.
		together := false
		for i, f := range dnsFound {
			for _, g := range dnsFound[i+1:] {
				for _, a := range f.at {
					for _, b := range g.at {
						if d := a.Sub(b); d > -2*time.Second && d < 2*time.Second {
							together = true
						}
					}
				}
			}
		}
		switch {
		case dnsLocal > 0 && dnsPathOK == 0 && dnsPathBad == 0:
			if dnsLocalWorst > 0 {
				d += fmt.Sprintf(" Pings to your own router were slow or lost in the same quarter second (%s against a typical %s), so the packet was most likely lost on the local link and not by the resolver.", msStr(dnsLocalWorst), msStr(gwMed))
			} else {
				d += " Pings to your own router went unanswered in the same quarter second, so the packet was most likely lost on the local link and not by the resolver."
			}
			if level == "bad" {
				level = "watch"
			}
		case single && dnsPathOK > 0:
			d += " Pings to the same address around that second came back on time. One packet is too little to place: it may have been lost anywhere along the path, or dropped by the resolver."
		case dnsPathOK > 0 && dnsPathBad == 0 && dnsLocal == 0:
			d += " Pings to the same addresses in those seconds came back on time, so the path was carrying traffic. The lookups were dropped or held up by the resolver, or by equipment that treats DNS differently from ping."
		case dnsPathBad > 0 && dnsPathOK == 0:
			d += " Pings to the same addresses were delayed or lost in those same seconds, so the path stalled, not just DNS."
			if together {
				d += " Independent resolvers failing within the same two seconds points at the path they share."
			}
		case dnsPathBad > 0:
			d += fmt.Sprintf(" In %d of these moments pings to the same address were also delayed or lost; in %d they were fine.", dnsPathBad, dnsPathOK)
		}
		add(level, title, d+x.during(at))
	}
	if dnsTotal > 0 && !dnsTrouble {
		var all []timed
		for _, ds := range dnsBy {
			all = append(all, ds.rts...)
		}
		add("good", fmt.Sprintf("All %d DNS queries were answered", dnsTotal), fmt.Sprintf("Typical answer time %s, slowest %s.", msStr(durPct(all, .5)), msStr(worst(all).d)))
	}

	// ---- TCP ----
	var conns, upRetxFlows, mssSeen, mssLow, outSegs, inSegs int
	var hs, rtts, fills []timed
	var rstParts, slowParts []string
	// A connection that had to send its first packet again, split by where the
	// packet went missing: away from any sign of local trouble, or in the same
	// moment as lost or late pings to the home router.
	var synAway, synLocal []string
	var synAt, awayAt []time.Time
	type synCand struct {
		desc string
		lost []time.Time
	}
	var unplaced []synCand
	synLoss := func(f *tcpFlow, lost []time.Time, desc string) {
		inStall, local := true, true
		for _, t := range lost {
			held := heldBy(t, false, 0)
			slow, _ := routerSlow(t.Add(-250*time.Millisecond), t.Add(250*time.Millisecond))
			inStall, local = inStall && held, local && (held || slow)
		}
		switch {
		case inStall:
			heldSyn++ // caught in a stall of the whole link, reported there
			return
		case local:
			synLocal = append(synLocal, desc)
			x.gwSlow = append(x.gwSlow, lost[0])
		default:
			unplaced = append(unplaced, synCand{desc, lost}) // placed once every stall is known
		}
		synAt = append(synAt, lost[0])
		x.bad(lost[0], f.rip)
	}
	var upAt, dupAt, fillAt []time.Time
	var reorder int
	var worstRTT timed
	var worstRTTip [4]byte
	eager := 0
	for _, f := range flowList {
		if len(f.syns) > 0 && !x.ours(f.syns[0]) {
			conns++
			switch {
			case f.eagerSyn:
				eager++
				hs = append(hs, timed{f.syns[0], f.synAck.Sub(f.syns[0])})
			case f.synAck.IsZero() && x.end.Sub(f.syns[0]) > 3*time.Second && len(f.rsts) == 0:
				synLoss(f, f.syns, fmt.Sprintf("%s at %s: %d SYN packets sent, no answer", x.name(f.rip), clock(f.syns[0]), len(f.syns)))
			case len(f.syns) > 1 && !f.synAck.IsZero():
				// Every SYN but the last went unanswered.
				synLoss(f, f.syns[:len(f.syns)-1], fmt.Sprintf("%s at %s: SYN sent %d times, answered after %s", x.name(f.rip), clock(f.syns[0]), len(f.syns), msStr(f.synAck.Sub(f.syns[0]))))
			case !f.synAck.IsZero():
				hs = append(hs, timed{f.syns[0], f.synAck.Sub(f.syns[0])})
			}
			if f.mssIn > 0 {
				mssSeen++
				if f.mssIn <= 1452 {
					mssLow++
				}
			}
		}
		outSegs += f.outSegs
		inSegs += f.inSegs
		// Resent data is judged by its rate below. It is not counted towards
		// stalls: a retransmission is loss, and three of them in one second
		// are not a stalled path.
		if up := x.notOurs(f.upRetx); len(up) > 0 {
			upRetxFlows++
			upAt = append(upAt, up...)
		}
		dupAt = append(dupAt, x.notOurs(f.downDup)...)
		reorder += f.reorder
		for _, fl := range f.fills {
			if x.ours(fl.at) {
				continue
			}
			fills = append(fills, fl)
			fillAt = append(fillAt, fl.at)
		}
		rtts = append(rtts, f.rtts...)
		if w := worst(f.rtts); w.d > worstRTT.d {
			worstRTT, worstRTTip = w, f.rip
		}
		for _, r := range f.rsts {
			if x.ours(r.at) {
				continue
			}
			s := fmt.Sprintf("from %s at %s", x.name(f.rip), clock(r.at))
			if r.handshake {
				s += " while connecting (connection refused)"
			} else {
				s += " in the middle of an established connection"
				usual, n := uint8(0), 0
				for t, c := range f.ttl {
					if c > n {
						usual, n = t, c
					}
				}
				if n >= 3 && (r.ttl > usual+1 || usual > r.ttl+1) {
					s += fmt.Sprintf("; its hop count differs from the server's other packets (TTL %d against %d), which suggests a device on the path sent it, not the server", r.ttl, usual)
				}
			}
			rstParts = append(rstParts, s)
			x.bad(r.at, f.rip)
		}
		for i, r := range f.resp {
			if r.d < time.Second || x.ours(r.at.Add(-r.d)) {
				continue
			}
			x.bad(r.at.Add(-r.d), f.rip)
			s := fmt.Sprintf("%s waited %s for a reply at %s", x.name(f.rip), msStr(r.d), clock(r.at.Add(-r.d)))
			if f.respAck[i] {
				s += " (the request was acknowledged promptly, so the network delivered it and the server was slow to respond)"
			} else {
				s += " (no prompt acknowledgement either, so the request or its reply was held up on the network)"
			}
			slowParts = append(slowParts, s)
		}
	}
	// A first packet lost in a moment when everything stalled, the home router
	// included, was lost with the rest of it. An outage of seconds takes the
	// router's pings a second apart, and a SYN sent between two of them is as
	// much inside it as one sent beside them.
	outages := x.stalls().local
	for _, c := range unplaced {
		inside := true
		for _, t := range c.lost {
			in := false
			for _, w := range outages {
				in = in || (!t.Before(w.from.Add(-time.Second)) && !t.After(w.to.Add(time.Second)))
			}
			inside = inside && in
		}
		if inside {
			synLocal = append(synLocal, c.desc)
		} else {
			synAway = append(synAway, c.desc)
			awayAt = append(awayAt, c.lost[0])
		}
	}
	if n := len(synAway) + len(synLocal); n > 0 {
		// One lost SYN is one packet: worth a line, and too little to call a
		// fault. Loss the router's own pings share is the local link's.
		d := listTop(append(append([]string(nil), synAway...), synLocal...), 4) + ". A connection opens with a SYN packet; when no reply comes in time the computer sends it again, and the reply shows it answered the repeat. Either the first SYN or the server's reply to it was lost in transit."
		level, title := "watch", fmt.Sprintf("%d of %d new connections lost their first packet", n, conns)
		switch {
		case len(synAway) == 0:
			title += " as your router's own pings faltered"
			d += " Pings to your own router were lost or late in the same moment each time, so the packet was most likely lost on the local link and not beyond it."
		case n == 1:
			level, title = "info", "One new connection lost its first packet"
			d += " One packet is too little to place: it may have been lost anywhere along the path."
			if x.fast {
				d += " Pings to your own router, ten a second, came back on time around it, so the local link was not stalled in that moment."
			}
		default:
			// Several connections losing a SYN in the same instant are one
			// hold-up of the path, reported below as such. Loss that keeps
			// coming back is the problem.
			sort.Slice(awayAt, func(i, j int) bool { return awayAt[i].Before(awayAt[j]) })
			moments := 0
			for i, t := range awayAt {
				if i == 0 || t.Sub(awayAt[i-1]) > time.Second {
					moments++
				}
			}
			if moments >= 3 || (moments >= 2 && len(synAway)*10 >= conns) {
				level = "bad"
			}
			if moments == 1 && len(synAway) > 1 {
				d += " All of them left in the same second, so this was one hold-up of the path and not loss that kept coming back."
			}
			if len(synLocal) > 0 {
				d += fmt.Sprintf(" In %d of these, pings to your own router were lost or late in the same moment, which places that loss on the local link.", len(synLocal))
			}
		}
		add(level, title, d+x.during(synAt))
	} else if heldSyn > 0 && len(hs) > 0 {
		add("good", fmt.Sprintf("No connection lost its first packet outside those stalls (%d opened)", conns),
			fmt.Sprintf("Typical handshake %s, slowest %s.", msStr(durPct(hs, .5)), msStr(worst(hs).d)))
	} else if len(hs) > 0 {
		add("good", fmt.Sprintf("All %d TCP connections opened on the first try", len(hs)),
			fmt.Sprintf("Typical handshake %s, slowest %s.", msStr(durPct(hs, .5)), msStr(worst(hs).d)))
	}
	// A stray retransmission is ordinary internet weather. Judge loss by its
	// rate, and stay quiet about what falls inside the normal range.
	lossLevel := func(n, of int) (string, float64) {
		rate := 100 * float64(n) / float64(max(of, n, 1))
		switch {
		case n >= 5 && rate >= 2:
			return "bad", rate
		case rate >= 0.5:
			return "watch", rate
		}
		return "info", rate
	}
	if len(upAt) > 0 {
		level, rate := lossLevel(len(upAt), outSegs)
		add(level, "This computer had to resend "+plural(len(upAt), "data packet"),
			fmt.Sprintf("That is %.1f%% of the %d data packets it sent, across %d connections. A packet is sent again when no acknowledgement comes back in time: either it was lost on the way out or its acknowledgement was lost on the way back.", rate, max(outSegs, len(upAt)), upRetxFlows)+x.during(upAt))
	}
	if len(fills) > 0 {
		level, rate := lossLevel(len(fills), inSegs)
		add(level, plural(len(fills), "gap")+" in data arriving from servers",
			fmt.Sprintf("That is %.1f%% of the %d data packets received. Data arrived with a piece missing, and the missing piece came later as a retransmission (typically %s later, worst %s). Those packets were lost on the way to this computer.", rate, inSegs, msStr(durPct(fills, .5)), msStr(worst(fills).d))+x.during(fillAt))
	}
	if n := len(dupAt); n >= 5 && 100*float64(n)/float64(max(inSegs, 1)) >= 3 {
		add("watch", "Servers resent "+plural(n, "packet")+" this computer already had",
			"That happens when acknowledgements travelling out from this computer are lost or badly delayed."+x.during(dupAt))
	}
	if len(rstParts) > 0 {
		add("bad", plural(len(rstParts), "connection was reset", "connections were reset"), "A reset packet arrived "+listTop(rstParts, 3)+".")
	}
	if len(slowParts) > 0 {
		add("watch", plural(len(slowParts), "long wait")+" on open connections", listTop(slowParts, 3)+".")
	}
	if eager > 0 {
		add("info", plural(eager, "connection")+" repeated the first packet early",
			"The operating system sent the opening SYN a second time within half a second, before any answer had arrived, and the connection still opened without the one-second wait a lost SYN costs. Nothing was held up.")
	}
	if len(rtts) >= 5 {
		med := durPct(rtts, .5)
		d := fmt.Sprintf("Median %s, 95th percentile %s, worst %s (to %s at %s). This is the time for a packet to reach the server and its acknowledgement to return, independent of how fast the server answers.",
			msStr(med), msStr(durPct(rtts, .95)), msStr(worstRTT.d), x.name(worstRTTip), clock(worstRTT.at))
		level := "info"
		if worstRTT.d > max(8*med, 500*time.Millisecond) {
			level = "watch"
		}
		add(level, "Network round trip measured from TCP acknowledgements", d)
	}
	if reorder > 0 {
		add("info", plural(reorder, "packet")+" arrived out of order", "Harmless in small numbers; nothing was lost.")
	}

	// ---- the whole link stalling ----
	if len(silences) > 0 {
		var starts []int64
		var parts []string
		var at []time.Time
		var total time.Duration
		for _, sl := range silences {
			starts = append(starts, sl.from.UnixMilli())
			parts = append(parts, fmt.Sprintf("%s for %s", clock(sl.from), msStr(sl.to.Sub(sl.from))))
			at = append(at, sl.from)
			total += sl.to.Sub(sl.from)
		}
		title := "The link to your router stalled " + times(len(silences))
		why := " Everything pausing at once, your own router included, is the local link: Wi-Fi or the router."
		// The odd stall off the beat, or a beat too brief to register, must not
		// hide the timer behind the rest.
		if period, onBeat := beat(starts, 150); period >= 3000 && onBeat >= 4 && onBeat*3 >= len(starts)*2 {
			title += ", every " + fmtPeriod(period)
			why = " A stall that keeps time is a device on a timer, not the line: the access point, the router, or this computer's own radio."
			if onBeat < len(starts) {
				why = fmt.Sprintf(" %d of the %d keep that beat.", onBeat, len(starts)) + why
			}
		}
		d := listTop(parts, 3) + ". Each time, nothing at all reached this computer, and then the held replies arrived together."
		var caught []string
		switch {
		case heldLostGW > 0 && heldLostWAN > 0:
			caught = append(caught, fmt.Sprintf("%s to your router and %d beyond it that never got a reply", plural(heldLostGW, "ping"), heldLostWAN))
		case heldLostGW+heldLostWAN > 0:
			caught = append(caught, plural(heldLostGW+heldLostWAN, "ping")+" that never got a reply")
		}
		if heldLate > 0 {
			caught = append(caught, plural(heldLate, "reply that came late", "replies that came late"))
		}
		if heldDNS > 0 {
			caught = append(caught, plural(heldDNS, "DNS lookup"))
		}
		if heldSyn > 0 {
			caught = append(caught, plural(heldSyn, "new connection that had to send its first packet again", "new connections that had to send their first packet again"))
		}
		if len(caught) > 0 {
			d += " Caught in them: " + strings.Join(caught, ", ") + "."
		}
		level := "watch"
		if total*50 >= x.end.Sub(dec[0].ts) { // stalled 2% of the time or more
			level = "bad"
		}
		add(level, title, d+why+x.during(at))
	}

	// ---- several destinations stalling at once ----
	if w := x.stalls(); len(w.shared)+len(w.local)+len(w.unplaced) > 0 {
		desc := func(ws []stallWin) string {
			var parts []string
			for _, s := range ws {
				parts = append(parts, fmt.Sprintf("%s for about %d s (%s)", clock(s.from), int(s.to.Sub(s.from).Seconds())+1, strings.Join(s.who, ", ")))
			}
			return listTop(parts, 3)
		}
		if len(w.shared) > 0 {
			var at []time.Time
			for _, s := range w.shared {
				at = append(at, s.from)
			}
			note := " The home router kept answering on time during them, so the stall was beyond it: on the router's WAN side or in the ISP's network."
			if !x.hasGW || pings[x.gw] == nil {
				note = " Unrelated destinations stalling in the same second points at the path they share."
			}
			add("bad", plural(len(w.shared), "moment")+" when unrelated destinations stalled together", desc(w.shared)+"."+note+x.during(at))
		}
		if len(w.local) > 0 {
			add("watch", plural(len(w.local), "moment")+" when everything stalled, the home router included",
				desc(w.local)+". When the router on your own network is slow at the same instant as everything else, the cause is inside the home: Wi-Fi or the router.")
		}
		if len(w.unplaced) > 0 {
			why := "The home router is pinged once a second in this capture and no ping to it was in flight in that instant"
			if pings[x.gw] == nil {
				why = "No ping to the home router is in this capture"
			}
			add("watch", plural(len(w.unplaced), "moment")+" when several destinations stalled at once, side of the router unknown",
				desc(w.unplaced)+". "+why+", so the packets cannot say whether the hold-up was on the local link or beyond the router. The ten-a-second ping to the router settles this where it runs.")
		}
	}

	// ---- ICMP errors, path notes ----
	type errKey struct {
		from      [4]byte
		typ, code uint8
		mtu       uint16
	}
	errCount := map[errKey]int{}
	var errOrder []errKey
	for _, e := range errs {
		if e.traceroute {
			continue
		}
		k := errKey{e.from, e.typ, e.code, e.mtu}
		if errCount[k] == 0 {
			errOrder = append(errOrder, k)
		}
		errCount[k]++
	}
	if len(errOrder) > 0 {
		var parts []string
		level := "watch"
		for _, k := range errOrder {
			what := fmt.Sprintf("ICMP type %d code %d", k.typ, k.code)
			switch {
			case k.typ == 3 && k.code == 4:
				what = fmt.Sprintf("\"packet too big, largest allowed is %d bytes\"", k.mtu)
				level = "bad"
			case k.typ == 3 && k.code <= 1:
				what = "\"destination unreachable\""
				level = "bad"
			case k.typ == 3 && k.code == 3:
				what = "\"port unreachable\""
			case k.typ == 3 && (k.code == 9 || k.code == 10 || k.code == 13):
				what = "\"blocked by a filter\""
			case k.typ == 11:
				what = "\"time exceeded\" (a packet ran out of hops, which can mean a routing loop)"
			}
			parts = append(parts, fmt.Sprintf("%d x %s from %s", errCount[k], what, x.name(k.from)))
		}
		add(level, "Routers on the path sent back error messages", listTop(parts, 4)+".")
	}
	var ttlParts []string
	for _, ip := range pingOrder {
		ps := pings[ip]
		var vals []string
		for t, c := range ps.ttls {
			if c >= 3 {
				vals = append(vals, fmt.Sprint(t))
			}
		}
		if len(vals) > 1 {
			sort.Strings(vals)
			ttlParts = append(ttlParts, fmt.Sprintf("%s (TTL %s)", x.name(ip), strings.Join(vals, " and ")))
		}
	}
	if len(ttlParts) > 0 {
		add("info", "Replies arrived over paths of different lengths", "Ping replies from "+listTop(ttlParts, 3)+" carried different hop counts within this window. That can mean the route changed mid-capture, or that the ISP balances traffic across two paths.")
	}
	if mssSeen >= 3 && mssLow == mssSeen {
		add("info", "The path carries less than a full-size packet", "Every server advertised a maximum segment size of 1452 bytes or less, the signature of PPPoE or a tunnel between you and the internet. That is normal on some lines, and a common source of trouble when a router blocks the \"packet too big\" messages.")
	}
	if ceMarks > 0 {
		add("info", plural(ceMarks, "packet")+" arrived marked \"congestion experienced\"", "A router on the path flagged these packets because its queue was filling up.")
	}
	if frags > 0 {
		add("info", plural(frags, "fragmented packet"), "Packets were split in transit, which usually points at a mismatch in packet size limits along the path.")
	}

	hasProblem := false
	for _, i := range ins {
		if i.Level == "bad" || i.Level == "watch" {
			hasProblem = true
		}
	}
	stray := false // a single packet went missing, noted above and too little to be a finding
	for _, i := range ins {
		stray = stray || (i.Level == "info" && (strings.Contains(i.Title, "went unanswered") || strings.Contains(i.Title, "lost its first packet")))
	}
	const allClear = "Nothing was lost in this window"
	const noPattern = "No pattern of loss in this window"
	switch {
	case hasProblem:
	case stray:
		add("info", noPattern, "A stray packet went missing, which every connection sees now and then. Nothing else in pingocchio's test traffic shows loss, resets or errors.")
	default:
		add("info", allClear, "The packets show no loss, resets or errors for pingocchio's test traffic. If the connection felt slow here, the cause was replies taking longer, not packets going missing; the timings above show by how much.")
	}
	rank := map[string]int{"bad": 0, "watch": 1, "info": 2, "good": 3}
	sort.SliceStable(ins, func(i, j int) bool {
		if rank[ins[i].Level] != rank[ins[j].Level] {
			return rank[ins[i].Level] < rank[ins[j].Level]
		}
		return insightPrio(ins[i].Title) < insightPrio(ins[j].Title)
	})
	if !hasProblem { // lead with the conclusion, which was added last
		for i := range ins {
			if ins[i].Title == allClear || ins[i].Title == noPattern {
				top := ins[i]
				copy(ins[1:i+1], ins[:i])
				ins[0] = top
				break
			}
		}
	}
	a.Insights = ins
	return a
}

// insightKinds lists the kinds of finding by the words that mark their
// titles, with a name for each that reads without its counts. The order ranks
// findings of equal severity: what says most about where the fault lies
// comes first.
var insightKinds = []struct{ mark, name string }{
	{"link to your router stalled", "the link to your router stalled"},
	{"stalled together", "unrelated destinations stalled together"},
	{"everything stalled", "everything stalled, the home router included"},
	{"stalled at once", "several destinations stalled at once"},
	{"on the local link", "brief holds on the local link"},
	{"lost their first packet", "new connections lost their first packet"},
	{"lost its first packet", "a new connection lost its first packet"},
	{" reset", "connections were reset"},
	{"ings went unanswered", "pings went unanswered"},
	{"in data arriving", "gaps in data arriving from servers"},
	{"had to resend", "this computer had to resend data"},
	{"DNS trouble", "DNS trouble"},
	{"One DNS", "a single DNS lookup"},
	{"error messages", "routers on the path sent back error messages"},
	{"long wait", "long waits on open connections"},
	{"already had", "servers resent packets this computer already had"},
	{"arrived late", "ping replies arrived late"},
	{"capture itself missed", "the capture itself missed packets"},
}

func insightPrio(title string) int {
	for i, k := range insightKinds {
		if strings.Contains(title, k.mark) {
			return i
		}
	}
	return len(insightKinds)
}

// insightKind names the kind of finding a title belongs to, so the same
// finding in several captures can be counted as one.
func insightKind(title string) string {
	if i := insightPrio(title); i < len(insightKinds) {
		return insightKinds[i].name
	}
	return strings.TrimLeft(title, "0123456789 ")
}

type stallWin struct {
	from, to time.Time
	who      []string
}
type stallSets struct{ shared, local, unplaced []stallWin }

// routerSeen reports whether a ping to the home router left between from and
// to and came back on time: the one thing that shows the local link was
// carrying traffic in that moment.
func (x *analyzer) routerSeen(from, to time.Time) bool {
	i := sort.Search(len(x.gwOK), func(i int) bool { return !x.gwOK[i].Before(from) })
	return i < len(x.gwOK) && !x.gwOK[i].After(to)
}

// stalls finds moments when three or more unrelated destinations had trouble
// within the same second or two, and splits them by whether the home router
// was caught up in it. A stall is placed beyond the router only when a ping
// to the router went out during it and came back on time. Pinged once a
// second, the router is silent through most brief stalls, and silence is not
// an alibi.
func (x *analyzer) stalls() stallSets {
	var out stallSets
	ev := x.events
	sort.Slice(ev, func(i, j int) bool { return ev[i].at.Before(ev[j].at) })
	for i := 0; i < len(ev); {
		j := i + 1
		for j < len(ev) && ev[j].at.Sub(ev[j-1].at) <= 1200*time.Millisecond {
			j++
		}
		set := map[[4]byte]bool{}
		gw := false
		for _, t := range x.gwSlow { // the router itself was slow around this moment
			if !t.Before(ev[i].at.Add(-time.Second)) && !t.After(ev[j-1].at.Add(time.Second)) {
				gw = true
			}
		}
		for _, e := range ev[i:j] {
			if x.hasGW && e.ip == x.gw {
				gw = true
			} else {
				set[e.ip] = true
			}
		}
		if len(set) >= 3 {
			var who []string
			for ip := range set {
				who = append(who, x.name(ip))
			}
			sort.Strings(who)
			if len(who) > 4 {
				who = append(who[:4], fmt.Sprintf("%d more", len(who)-4))
			}
			w := stallWin{ev[i].at, ev[j-1].at, who}
			switch {
			case gw:
				out.local = append(out.local, w)
			case !x.hasGW || x.fast || x.routerSeen(w.from, w.to):
				out.shared = append(out.shared, w)
			default:
				out.unplaced = append(out.unplaced, w)
			}
		}
		i = j
	}
	return out
}

// text renders the analysis for the terminal and the evidence pack.
func (a *Analysis) text() string {
	var w strings.Builder
	fmt.Fprintf(&w, "%d packets, %s to %s, %d TCP connections, %d DNS queries, %d pings\n",
		a.Packets, time.UnixMilli(a.Start).Format("15:04:05"), time.UnixMilli(a.End).Format("15:04:05"), a.TCPFlows, a.DNSQueries, a.Pings)
	label := map[string]string{"bad": "PROBLEM", "watch": "WATCH", "info": "NOTE", "good": "OK"}
	for _, i := range a.Insights {
		fmt.Fprintf(&w, "  [%s] %s\n      %s\n", label[i.Level], i.Title, i.Detail)
	}
	return w.String()
}
