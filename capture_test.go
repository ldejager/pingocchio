package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/bpf"
)

var (
	tLocal = ip4("192.168.1.50")
	tGW    = ip4("192.168.1.1")
	tA     = ip4("1.1.1.1")
	tB     = ip4("8.8.8.8")
	tC     = ip4("140.82.112.3")
	t0     = time.Date(2026, 11, 30, 20, 0, 0, 0, time.UTC)
)

func at(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }

func opts() analyzeOpts {
	return analyzeOpts{local: net.IP(tLocal[:]), gateway: "192.168.1.1", names: map[string]string{"140.82.112.3": "github.com", "192.168.1.1": "home router"}}
}

// find returns the first insight whose title contains want.
func find(a *Analysis, want string) *Insight {
	for i := range a.Insights {
		if strings.Contains(a.Insights[i].Title, want) {
			return &a.Insights[i]
		}
	}
	return nil
}

func mustFind(t *testing.T, a *Analysis, want, level string) *Insight {
	t.Helper()
	in := find(a, want)
	if in == nil {
		t.Fatalf("no insight titled %q in:\n%s", want, a.text())
	}
	if in.Level != level {
		t.Fatalf("insight %q has level %s, want %s:\n%s", want, in.Level, level, a.text())
	}
	return in
}

// handshake returns a clean three-packet connection setup starting at ms.
func handshake(ms int, remote [4]byte, lport uint16, rtt int) []Packet {
	return []Packet{
		synTCP(at(ms), tLocal, remote, lport, 443, 1000, 0, tcpSYN, 0, 64, 1460),
		synTCP(at(ms+rtt), remote, tLocal, 443, lport, 5000, 1001, tcpSYN|tcpACK, 0, 55, 1460),
		synTCP(at(ms+rtt+1), tLocal, remote, lport, 443, 1001, 5001, tcpACK, 0, 64, 0),
	}
}

func TestFilterKeepsOnlyProbeTraffic(t *testing.T) {
	prog, err := captureFilter()
	if err != nil {
		t.Fatal(err)
	}
	vm, err := bpf.NewVM(func() []bpf.Instruction {
		ins, _ := bpf.Disassemble(prog)
		return ins
	}())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		p    Packet
		keep bool
	}{
		{"tcp from probe port", synTCP(t0, tLocal, tA, 20123, 443, 1, 0, tcpSYN, 0, 64, 1460), true},
		{"tcp reply to probe port", synTCP(t0, tA, tLocal, 443, 20999, 1, 2, tcpSYN|tcpACK, 0, 55, 1460), true},
		{"udp dns from probe port", synDNS(t0, tLocal, tA, 21500, 53, 7, false, 0, "example.com"), true},
		{"udp dns reply to probe port", synDNS(t0, tA, tLocal, 53, 21999, 7, true, 0, "example.com"), true},
		{"icmp echo", synEcho(t0, tLocal, tA, false, 1, 1, 64), true},
		{"browser tcp on an ephemeral port", synTCP(t0, tLocal, tC, 55123, 443, 1, 0, tcpSYN, 0, 64, 1460), false},
		{"system dns on an ephemeral port", synDNS(t0, tLocal, tA, 61234, 53, 7, false, 0, "private.example"), false},
		{"just below the range", synTCP(t0, tLocal, tA, 19999, 443, 1, 0, tcpSYN, 0, 64, 0), false},
		{"just above the range", synTCP(t0, tLocal, tA, 22000, 443, 1, 0, tcpSYN, 0, 64, 0), false},
		{"icmp echo reply", synEcho(t0, tA, tLocal, true, 1, 1, 55), true},
		{"icmp error about a probe's connection", synICMPErrFrom(t0, tGW, tLocal, 3, 1, 0, tA, 6, 20500, 443), true},
		{"icmp error about a probe's lookup", synICMPErrFrom(t0, tGW, tLocal, 3, 3, 0, tA, 17, 21500, 53), true},
		{"icmp error about a traceroute probe", synICMPErrFrom(t0, tGW, tLocal, 11, 0, 0, tA, 17, 39584, 33436), true},
		{"icmp error about a ping", synICMPErrFrom(t0, tGW, tLocal, 11, 0, 0, tA, 1, 0, 0), true},
		{"icmp error about a browser's connection", synICMPErrFrom(t0, tGW, tLocal, 3, 4, 1279, tC, 6, 63535, 443), false},
		{"icmp error about a browser's QUIC", synICMPErrFrom(t0, tC, tLocal, 3, 3, 0, tC, 17, 61466, 443), false},
	}
	for _, c := range cases {
		n, err := vm.Run(c.p.Data)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (n > 0) != c.keep {
			t.Errorf("%s: kept=%v, want %v", c.name, n > 0, c.keep)
		}
	}
	arp := make([]byte, 42)
	arp[12], arp[13] = 0x08, 0x06
	if n, _ := vm.Run(arp); n != 0 {
		t.Error("non-IPv4 frame was kept")
	}
}

func TestPcapRoundTrip(t *testing.T) {
	in := handshake(0, tA, 20001, 20)
	var buf bytes.Buffer
	if err := writePcap(&buf, in, capSnap); err != nil {
		t.Fatal(err)
	}
	out, err := readPcap(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != len(in) {
		t.Fatalf("read %d packets, wrote %d", len(out), len(in))
	}
	for i := range in {
		if !bytes.Equal(in[i].Data, out[i].Data) || !in[i].TS.Equal(out[i].TS) || in[i].Orig != out[i].Orig {
			t.Fatalf("packet %d differs after round trip", i)
		}
	}
	if _, err := readPcap(strings.NewReader("\x0a\x0d\x0d\x0a" + strings.Repeat("x", 30))); err == nil || !strings.Contains(err.Error(), "pcapng") {
		t.Errorf("pcapng should be refused with a clear message, got %v", err)
	}
}

func TestCleanTrafficReportsNoProblems(t *testing.T) {
	var p []Packet
	for i := 0; i < 5; i++ {
		p = append(p, handshake(i*1000, tA, uint16(20000+i), 20)...)
		p = append(p, synEcho(at(i*1000), tLocal, tB, false, 9, uint16(i), 64), synEcho(at(i*1000+21), tB, tLocal, true, 9, uint16(i), 57))
		p = append(p, synDNS(at(i*1000), tLocal, tA, uint16(21000+i), 53, uint16(i), false, 0, "www.example.com"),
			synDNS(at(i*1000+18), tA, tLocal, 53, uint16(21000+i), uint16(i), true, 0, "www.example.com"))
	}
	p = append(p, synEcho(at(8000), tLocal, tB, false, 9, 99, 64), synEcho(at(8020), tB, tLocal, true, 9, 99, 57))
	a := analyzePackets(p, opts())
	mustFind(t, a, "All 5 TCP connections opened on the first try", "good")
	mustFind(t, a, "No ping was lost", "good")
	mustFind(t, a, "All 5 DNS queries were answered", "good")
	mustFind(t, a, "Nothing was lost", "info")
	for _, in := range a.Insights {
		if in.Level == "bad" || in.Level == "watch" {
			t.Errorf("clean traffic produced a problem: %s", in.Title)
		}
	}
}

func TestSynRetransmit(t *testing.T) {
	p := handshake(0, tA, 20001, 20)
	p = append(p,
		synTCP(at(2000), tLocal, tC, 20002, 443, 1000, 0, tcpSYN, 0, 64, 1460),
		synTCP(at(3000), tLocal, tC, 20002, 443, 1000, 0, tcpSYN, 0, 64, 1460),
		synTCP(at(3030), tC, tLocal, 443, 20002, 5000, 1001, tcpSYN|tcpACK, 0, 50, 1460),
		// A connection that never gets an answer.
		synTCP(at(4000), tLocal, tB, 20003, 443, 1000, 0, tcpSYN, 0, 64, 1460),
		synTCP(at(5000), tLocal, tB, 20003, 443, 1000, 0, tcpSYN, 0, 64, 1460),
		synEcho(at(9000), tLocal, tA, false, 1, 1, 64), synEcho(at(9020), tA, tLocal, true, 1, 1, 57))
	in := mustFind(t, analyzePackets(p, opts()), "2 of 3 new connections lost their first packet", "bad")
	if !strings.Contains(in.Detail, "github.com (140.82.112.3)") || !strings.Contains(in.Detail, "SYN sent 2 times") || !strings.Contains(in.Detail, "no answer") {
		t.Errorf("detail lacks the specifics: %s", in.Detail)
	}
}

func TestDownstreamLossAndUpstreamRetransmit(t *testing.T) {
	p := handshake(0, tA, 20001, 20)
	// Server data: segment 2 goes missing and arrives 250 ms later.
	p = append(p,
		synTCP(at(100), tA, tLocal, 443, 20001, 5001, 1001, tcpACK, 1000, 55, 0),
		synTCP(at(101), tA, tLocal, 443, 20001, 7001, 1001, tcpACK, 1000, 55, 0), // 6001-7000 skipped
		synTCP(at(350), tA, tLocal, 443, 20001, 6001, 1001, tcpACK, 1000, 55, 0), // repaired
		// A harmless reorder: 9001 arrives before 8001, 1 ms apart.
		synTCP(at(400), tA, tLocal, 443, 20001, 9001, 1001, tcpACK, 1000, 55, 0),
		synTCP(at(401), tA, tLocal, 443, 20001, 8001, 1001, tcpACK, 1000, 55, 0),
		// This computer sends 500 bytes, then sends them again.
		synTCP(at(500), tLocal, tA, 20001, 443, 1001, 10001, tcpACK, 500, 64, 0),
		synTCP(at(900), tLocal, tA, 20001, 443, 1001, 10001, tcpACK, 500, 64, 0),
		synTCP(at(920), tA, tLocal, 443, 20001, 10001, 1501, tcpACK, 0, 55, 0))
	a := analyzePackets(p, opts())
	in := mustFind(t, a, "1 gap in data arriving from servers", "watch")
	if !strings.Contains(in.Detail, "lost on the way to this computer") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
	mustFind(t, a, "This computer had to resend 1 data packet", "watch")
	mustFind(t, a, "1 packet arrived out of order", "info")
}

func TestResetFromMiddlebox(t *testing.T) {
	p := handshake(0, tC, 20001, 20)
	for i := 0; i < 4; i++ {
		p = append(p, synTCP(at(100+i*10), tC, tLocal, 443, 20001, uint32(5001+i*100), 1001, tcpACK, 100, 50, 0))
	}
	p = append(p, synTCP(at(5000), tC, tLocal, 443, 20001, 5401, 1001, tcpRST, 0, 250, 0))
	in := mustFind(t, analyzePackets(p, opts()), "1 connection was reset", "bad")
	if !strings.Contains(in.Detail, "a device on the path sent it") {
		t.Errorf("TTL mismatch not called out: %s", in.Detail)
	}
	// A reset after this computer closed the connection is routine and not reported.
	q := handshake(0, tC, 20002, 20)
	q = append(q, synTCP(at(100), tLocal, tC, 20002, 443, 1001, 5001, tcpFIN|tcpACK, 0, 64, 0),
		synTCP(at(120), tC, tLocal, 443, 20002, 5001, 1002, tcpRST, 0, 50, 0))
	if in := find(analyzePackets(q, opts()), "reset"); in != nil {
		t.Errorf("reset after local close reported: %s", in.Title)
	}
}

func TestDNSLateBlamesResolverWhenPingsAreFine(t *testing.T) {
	var p []Packet
	for i := 0; i < 10; i++ {
		ms := i * 1000
		p = append(p, synEcho(at(ms), tLocal, tB, false, 9, uint16(i), 64), synEcho(at(ms+22), tB, tLocal, true, 9, uint16(i), 57))
		lag := 25
		if i == 4 || i == 5 || i == 6 {
			lag = 1800 // the resolver is slow; the path is not
		}
		p = append(p, synDNS(at(ms), tLocal, tB, uint16(21000+i), 53, uint16(i), false, 0, "www.example.com"),
			synDNS(at(ms+lag), tB, tLocal, 53, uint16(21000+i), uint16(i), true, 0, "www.example.com"))
	}
	p = append(p, synEcho(at(13000), tLocal, tB, false, 9, 50, 64), synEcho(at(13022), tB, tLocal, true, 9, 50, 57))
	o := opts()
	o.focusFrom, o.focusTo = at(4000), at(7000)
	in := mustFind(t, analyzePackets(p, o), "DNS trouble with 8.8.8.8", "bad")
	if !strings.Contains(in.Detail, "3 answers arrived late") || !strings.Contains(in.Detail, "dropped or held up by the resolver") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
	if !strings.Contains(in.Detail, "3 of 3 fell inside the flagged minutes") {
		t.Errorf("focus window not reported: %s", in.Detail)
	}
}

func TestDNSLostBlamesPathWhenPingsAlsoFail(t *testing.T) {
	var p []Packet
	for i := 0; i < 10; i++ {
		ms := i * 1000
		stall := i >= 4 && i <= 6
		p = append(p, synEcho(at(ms), tLocal, tB, false, 9, uint16(i), 64))
		p = append(p, synDNS(at(ms), tLocal, tB, uint16(21000+i), 53, uint16(i), false, 0, "www.example.com"))
		if !stall {
			p = append(p, synEcho(at(ms+22), tB, tLocal, true, 9, uint16(i), 57),
				synDNS(at(ms+25), tB, tLocal, 53, uint16(21000+i), uint16(i), true, 0, "www.example.com"))
		}
	}
	p = append(p, synEcho(at(15000), tLocal, tB, false, 9, 50, 64), synEcho(at(15022), tB, tLocal, true, 9, 50, 57))
	a := analyzePackets(p, opts())
	in := mustFind(t, a, "DNS trouble with 8.8.8.8", "bad")
	if !strings.Contains(in.Detail, "3 of 10 queries never got an answer") || !strings.Contains(in.Detail, "the path stalled") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
	in = mustFind(t, a, "Pings went unanswered", "bad")
	if !strings.Contains(in.Detail, "up to 3 in a row") {
		t.Errorf("loss run not reported: %s", in.Detail)
	}
}

// stallScenario pings the router and three unrelated destinations once a
// second; between seconds 5 and 7 the chosen targets go silent.
func stallScenario(routerToo bool) []Packet {
	var p []Packet
	targets := [][4]byte{tGW, tA, tB, tC}
	for i := 0; i < 12; i++ {
		for j, dst := range targets {
			ms := i*1000 + j*10
			p = append(p, synEcho(at(ms), tLocal, dst, false, uint16(j), uint16(i), 64))
			if i >= 5 && i <= 7 && (j > 0 || routerToo) {
				continue
			}
			p = append(p, synEcho(at(ms+15), dst, tLocal, true, uint16(j), uint16(i), 57))
		}
	}
	return p
}

func TestSharedStallBeyondTheRouter(t *testing.T) {
	a := analyzePackets(stallScenario(false), opts())
	in := mustFind(t, a, "1 moment when unrelated destinations stalled together", "bad")
	if !strings.Contains(in.Detail, "The home router kept answering") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
	if in := mustFind(t, a, "Pings went unanswered", "bad"); !strings.Contains(in.Detail, "this loss happened beyond it") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
}

func TestStallInsideTheHome(t *testing.T) {
	a := analyzePackets(stallScenario(true), opts())
	mustFind(t, a, "1 moment when everything stalled, the home router included", "watch")
	if in := find(a, "unrelated destinations stalled together"); in != nil {
		t.Errorf("local stall blamed on the ISP: %s", in.Detail)
	}
}

func TestICMPErrorsIgnoreOurOwnTraceroute(t *testing.T) {
	router := ip4("203.0.113.9")
	p := []Packet{
		synEcho(at(0), tLocal, tA, false, 1, 1, 64), synEcho(at(20), tA, tLocal, true, 1, 1, 57),
		synICMPErr(at(100), router, tLocal, 11, 0, 0, tA, 17, 33435), // traceroute hop
		synICMPErr(at(200), tA, tLocal, 3, 3, 0, tA, 17, 33440),      // traceroute end
	}
	if in := find(analyzePackets(p, opts()), "error messages"); in != nil {
		t.Errorf("traceroute replies reported as errors: %s", in.Detail)
	}
	p = append(p, synICMPErr(at(300), router, tLocal, 3, 4, 1492, tC, 6, 443))
	in := mustFind(t, analyzePackets(p, opts()), "Routers on the path sent back error messages", "bad")
	if !strings.Contains(in.Detail, "largest allowed is 1492 bytes") || !strings.Contains(in.Detail, "203.0.113.9") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
}

func TestSlowReplyBlamesServerWhenRequestWasAcked(t *testing.T) {
	p := handshake(0, tC, 20001, 20)
	p = append(p,
		synTCP(at(100), tLocal, tC, 20001, 443, 1001, 5001, tcpACK, 300, 64, 0),  // request
		synTCP(at(121), tC, tLocal, 443, 20001, 5001, 1301, tcpACK, 0, 50, 0),    // acknowledged at once
		synTCP(at(2600), tC, tLocal, 443, 20001, 5001, 1301, tcpACK, 800, 50, 0)) // reply 2.5 s later
	in := mustFind(t, analyzePackets(p, opts()), "1 long wait on open connections", "watch")
	if !strings.Contains(in.Detail, "the server was slow to respond") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
}

func TestInferLocalAddress(t *testing.T) {
	p := handshake(0, tA, 20001, 20)
	p = append(p, handshake(1000, tB, 20002, 20)...)
	o := opts()
	o.local = nil
	if a := analyzePackets(p, o); a.Local != "192.168.1.50" {
		t.Errorf("inferred local address %s", a.Local)
	}
}

func TestReusedPortsAreTwoConnections(t *testing.T) {
	p := handshake(0, tA, 20001, 20)
	for i := 0; i < 5; i++ {
		p = append(p, synTCP(at(100+i), tA, tLocal, 443, 20001, uint32(5001+i*1000), 1001, tcpACK, 1000, 55, 0))
	}
	// Minutes later the same ports carry a new connection with unrelated sequence numbers.
	p = append(p,
		synTCP(at(240000), tLocal, tA, 20001, 443, 777000, 0, tcpSYN, 0, 64, 1460),
		synTCP(at(240020), tA, tLocal, 443, 20001, 1500, 777001, tcpSYN|tcpACK, 0, 55, 1460))
	for i := 0; i < 5; i++ {
		p = append(p, synTCP(at(240100+i), tA, tLocal, 443, 20001, uint32(1501+i*1000), 777001, tcpACK, 1000, 55, 0))
	}
	a := analyzePackets(p, opts())
	mustFind(t, a, "All 2 TCP connections opened on the first try", "good")
	for _, bad := range []string{"lost their first packet", "already had", "gaps in data"} {
		if in := find(a, bad); in != nil {
			t.Errorf("port reuse misread as %q: %s", in.Title, in.Detail)
		}
	}
}

func synWithTS(ms int, src, dst [4]byte, sport, dport uint16, seq, ack uint32, flags uint8, tsval, tsecr uint32) Packet {
	p := synTCP(at(ms), src, dst, sport, dport, seq, ack, flags, 0, 64, 0)
	// Rebuild the TCP header with a timestamp option: two NOPs, then kind 8.
	h := make([]byte, 32)
	copy(h, p.Data[34:54])
	h[12] = 8 << 4
	h[20], h[21], h[22], h[23] = 1, 1, 8, 10
	h[24], h[25], h[26], h[27] = byte(tsval>>24), byte(tsval>>16), byte(tsval>>8), byte(tsval)
	h[28], h[29], h[30], h[31] = byte(tsecr>>24), byte(tsecr>>16), byte(tsecr>>8), byte(tsecr)
	return frame(at(ms), src, dst, 6, 64, h, 0)
}

func TestEagerSynRepeatIsNotALoss(t *testing.T) {
	// The system repeats the SYN after 34 ms; the answer echoes the first SYN.
	eager := []Packet{
		synWithTS(0, tLocal, tC, 20001, 443, 1000, 0, tcpSYN, 500, 0),
		synWithTS(34, tLocal, tC, 20001, 443, 1000, 0, tcpSYN, 534, 0),
		synWithTS(38, tC, tLocal, 443, 20001, 9000, 1001, tcpSYN|tcpACK, 77, 500),
	}
	a := analyzePackets(eager, opts())
	if in := find(a, "lost their first packet"); in != nil {
		t.Errorf("eager repeat reported as a loss: %s", in.Detail)
	}
	mustFind(t, a, "1 connection repeated the first packet early", "info")

	// Here the answer echoes the second SYN: the first one really was lost.
	lost := []Packet{
		synWithTS(0, tLocal, tC, 20002, 443, 1000, 0, tcpSYN, 500, 0),
		synWithTS(1000, tLocal, tC, 20002, 443, 1000, 0, tcpSYN, 1500, 0),
		synWithTS(1020, tC, tLocal, 443, 20002, 9000, 1001, tcpSYN|tcpACK, 77, 1500),
	}
	a = analyzePackets(lost, opts())
	if in := mustFind(t, a, "One new connection lost its first packet", "info"); !strings.Contains(in.Detail, "too little to place") {
		t.Errorf("a single lost SYN was given a cause: %s", in.Detail)
	}
	if in := find(a, "Nothing was lost"); in != nil {
		t.Error("the capture is called free of loss next to a lost SYN")
	}

	// A repeat a few tens of milliseconds in costs nothing, even when it is
	// the repeat that gets the answer.
	second := []Packet{
		synWithTS(0, tLocal, tC, 20003, 443, 1000, 0, tcpSYN, 500, 0),
		synWithTS(30, tLocal, tC, 20003, 443, 1000, 0, tcpSYN, 530, 0),
		synWithTS(37, tC, tLocal, 443, 20003, 9000, 1001, tcpSYN|tcpACK, 77, 530),
	}
	if in := find(analyzePackets(second, opts()), "first packet"); in == nil || in.Level != "info" || !strings.Contains(in.Title, "early") {
		t.Errorf("a connection open in 37 ms was reported as losing its first packet: %+v", in)
	}

	// The answer echoes the first SYN but arrives a second late: the server's
	// first reply was lost on the way back, and that is a loss.
	replyLost := []Packet{
		synWithTS(0, tLocal, tC, 20004, 443, 1000, 0, tcpSYN, 500, 0),
		synWithTS(1000, tLocal, tC, 20004, 443, 1000, 0, tcpSYN, 1500, 0),
		synWithTS(1020, tC, tLocal, 443, 20004, 9000, 1001, tcpSYN|tcpACK, 77, 500),
	}
	mustFind(t, analyzePackets(replyLost, opts()), "One new connection lost its first packet", "info")
}

func TestRetransmissionsAloneAreNotAStall(t *testing.T) {
	var p []Packet
	for i, dst := range [][4]byte{tA, tB, tC} {
		lp := uint16(20010 + i)
		p = append(p, handshake(i*10, dst, lp, 20)...)
		// Each connection resends one data packet within the same second.
		p = append(p, synTCP(at(500+i*10), tLocal, dst, lp, 443, 1001, 5001, tcpACK, 400, 64, 0),
			synTCP(at(700+i*10), tLocal, dst, lp, 443, 1001, 5001, tcpACK, 400, 64, 0))
	}
	if in := find(analyzePackets(p, opts()), "stalled"); in != nil {
		t.Errorf("three retransmissions reported as a stall: %s", in.Detail)
	}
}

func TestOwnLoadTestIsLeftOut(t *testing.T) {
	p := stallScenario(false) // destinations beyond the router go silent in seconds 5 to 7
	o := opts()
	o.load = [][2]time.Time{{at(4500), at(7500)}}
	a := analyzePackets(p, o)
	mustFind(t, a, "pingocchio's own load test ran during this capture", "info")
	for _, bad := range []string{"stalled together", "Pings went unanswered"} {
		if in := find(a, bad); in != nil {
			t.Errorf("trouble during our own load test was reported: %s", in.Title)
		}
	}
}

// pingRound sends one ping to the router and three other destinations, each
// answered after its usual time plus extra.
func pingRound(sec int, gwExtra, wanExtra int, wanAnswered bool) []Packet {
	var p []Packet
	for j, dst := range [][4]byte{tGW, tA, tB, tC} {
		ms, usual, extra := sec*1000+j*20, 6, gwExtra
		if j > 0 {
			usual, extra = 20, wanExtra
		}
		p = append(p, synEcho(at(ms), tLocal, dst, false, uint16(j), uint16(sec), 64))
		if j == 0 || wanAnswered {
			p = append(p, synEcho(at(ms+usual+extra), dst, tLocal, true, uint16(j), uint16(sec), 57))
		}
	}
	return p
}

func TestLocalLinkHold(t *testing.T) {
	var p []Packet
	for sec := 0; sec < 12; sec++ {
		if sec == 5 { // the router's reply takes 31 ms and everything else waits with it
			p = append(p, pingRound(sec, 25, 60, true)...)
		} else {
			p = append(p, pingRound(sec, 0, 0, true)...)
		}
	}
	a := analyzePackets(p, opts())
	in := mustFind(t, a, "1 brief hold on the local link", "info")
	if !strings.Contains(in.Detail, "typical of Wi-Fi") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
	if in := find(a, "stalled together"); in != nil {
		t.Errorf("a local hold was blamed on the path beyond the router: %s", in.Detail)
	}
}

func TestStallWithASlowRouterIsLocal(t *testing.T) {
	var p []Packet
	for sec := 0; sec < 12; sec++ {
		if sec >= 5 && sec <= 7 { // destinations beyond the router go silent, and the router is slow too
			p = append(p, pingRound(sec, 40, 0, false)...)
		} else {
			p = append(p, pingRound(sec, 0, 0, true)...)
		}
	}
	a := analyzePackets(p, opts())
	mustFind(t, a, "1 moment when everything stalled, the home router included", "watch")
	if in := find(a, "unrelated destinations stalled together"); in != nil {
		t.Errorf("blamed beyond the router although the router itself was slow: %s", in.Detail)
	}
}

func TestRegularFindsTheBeat(t *testing.T) {
	// A beat of 40 s with two missed beats and three strays.
	var ts []int64
	for i := 0; i < 30; i++ {
		if i == 7 || i == 19 {
			continue
		}
		ts = append(ts, int64(i)*40000+int64(i%3)*300)
	}
	ts = append(ts, 123456, 555555, 901234)
	sort.Slice(ts, func(i, j int) bool { return ts[i] < ts[j] })
	period, on, gaps := regular(ts)
	if period < 39000 || period > 41000 || !isRegular(on, gaps) {
		t.Errorf("period %d ms, %d of %d gaps on the beat", period, on, gaps)
	}
	// Events with no beat at all.
	irregular := []int64{0, 7000, 31000, 33000, 90000, 140000, 141000, 260000, 300000, 470000}
	if _, on, gaps := regular(irregular); isRegular(on, gaps) {
		t.Errorf("found a beat in irregular events: %d of %d", on, gaps)
	}
	if got := fmtPeriod(3675000); got != "61 min 15 s" {
		t.Errorf("fmtPeriod = %q", got)
	}
}

func TestPrimaryClass(t *testing.T) {
	for class, want := range map[string]string{"resolver": "resolver", "dns+resolver": "dns", "destination+resolver": "resolver", "lan+resolver": "lan", "dns+isp": "isp",
		"one-off": "one-off", "one-off+resolver": "resolver", "destination+one-off": "destination",
		"dns-router": "resolver", "dns-router+one-off": "resolver", "dns+dns-router": "dns", "destination+dns-router": "resolver"} {
		if got := primaryClass(class); got != want {
			t.Errorf("primaryClass(%q) = %q, want %q", class, got, want)
		}
	}
}

func TestPingLossSharedWithTheRouterIsNotThePath(t *testing.T) {
	var p []Packet
	for sec := 0; sec < 300; sec++ {
		// The router and one destination each miss a reply now and then, in different seconds.
		for j, dst := range [][4]byte{tGW, tA} {
			ms := sec*1000 + j*20
			p = append(p, synEcho(at(ms), tLocal, dst, false, uint16(j), uint16(sec), 64))
			if (j == 0 && sec%75 == 10) || (j == 1 && sec%60 == 30) {
				continue
			}
			p = append(p, synEcho(at(ms+8), dst, tLocal, true, uint16(j), uint16(sec), 57))
		}
	}
	a := analyzePackets(p, opts())
	mustFind(t, a, "Pings went unanswered, your own router's among them", "watch")
	for _, in := range a.Insights {
		if in.Level == "bad" {
			t.Errorf("ordinary Wi-Fi loss graded as a problem: %s", in.Title)
		}
	}
}

func TestHeadersOnlyDropsPayloadNotMeaning(t *testing.T) {
	// A full data packet as captured: headers plus the start of its payload.
	p := synTCP(at(0), tLocal, tA, 20001, 443, 1000, 2000, 0x18, 1200, 64, 0)
	p.Data = append(p.Data, make([]byte, 60)...)
	cut := headersOnly(p.Data)
	if len(cut) >= len(p.Data) {
		t.Fatalf("payload was kept: %d of %d bytes", len(cut), len(p.Data))
	}
	a, okA := decode(p)
	b, okB := decode(Packet{TS: p.TS, Orig: p.Orig, Data: cut})
	if !okA || !okB || a.plen != b.plen || a.seq != b.seq || a.flags != b.flags || a.sport != b.sport {
		t.Errorf("the trimmed packet reads differently: %+v vs %+v", a, b)
	}
	// Pings and DNS are small and wanted whole.
	for _, q := range []Packet{synEcho(at(0), tLocal, tA, false, 7, 1, 64), synDNS(at(0), tLocal, tA, 21001, 53, 9, false, 0, "www.example.com.")} {
		if len(headersOnly(q.Data)) != len(q.Data) {
			t.Errorf("a packet that is not TCP was cut")
		}
	}
}

func TestPruneCapturesBySizeAndAge(t *testing.T) {
	dir := t.TempDir()
	st, err := OpenStore(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now()
	add := func(name string, age time.Duration, mb int) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, make([]byte, 1024), 0o644); err != nil {
			t.Fatal(err)
		}
		at := now.Add(-age).UnixMilli()
		st.db.Exec(`INSERT INTO captures(incident_id,reason,start,end,file,packets,bytes,analysis,created) VALUES(0,'incident',?,?,?,1,?,'{}',?)`, at, at+1000, path, int64(mb)<<20, at)
		return path
	}
	fresh := add("fresh.pcap", time.Hour, 4)
	recent := add("recent.pcap", 30*time.Hour, 4)
	bulky := add("bulky.pcap", 50*time.Hour, 4) // the newest file that no longer fits in 10 MB
	stale := add("stale.pcap", 40*24*time.Hour, 1)
	st.setCaptureLimits(10, 30)
	if n := st.pruneCaptures(); n != 2 {
		t.Errorf("removed %d files, want 2", n)
	}
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	if !exists(fresh) || !exists(recent) || exists(bulky) || exists(stale) {
		t.Errorf("kept fresh=%v recent=%v bulky=%v stale=%v, want the two newest only", exists(fresh), exists(recent), exists(bulky), exists(stale))
	}
	var withFile, rows int
	st.db.QueryRow("SELECT count(*), sum(file<>'') FROM captures").Scan(&rows, &withFile)
	if rows != 4 || withFile != 2 {
		t.Errorf("%d records with %d files, want all 4 records kept and 2 files", rows, withFile)
	}
}

// linkWithStalls builds a capture of a link that holds everything for a
// fifth of a second every forty: the router pinged ten times a second, three
// addresses beyond it once a second, replies held until each stall ends, and
// the first router ping caught in each stall lost.
func linkWithStalls(seconds int, stallEveryMS, stallMS int) []Packet {
	var out []Packet
	held := func(ms int) (bool, int) { // is ms inside a stall, and when does that stall end
		if ms < 13000 {
			return false, 0
		}
		into := (ms - 13000) % stallEveryMS
		return into < stallMS, ms - into + stallMS
	}
	reply := func(sent, rtt int) int {
		if in, end := held(sent + rtt); in {
			return end
		}
		return sent + rtt
	}
	seq := uint16(0)
	for ms := 0; ms < seconds*1000; ms += 100 {
		seq++
		out = append(out, synEcho(at(ms), tLocal, tGW, false, 0x4c40, seq, 64))
		in, _ := held(ms)
		if lostFirst := in && (ms-13000)%stallEveryMS < 100; !lostFirst {
			out = append(out, synEcho(at(reply(ms, 5)), tGW, tLocal, true, 0x4c40, seq, 64))
		}
		if ms%1000 == 0 {
			for i, dst := range [][4]byte{tA, tB, tC} {
				out = append(out, synEcho(at(ms+i), tLocal, dst, false, uint16(0x4c02+i), seq, 64),
					synEcho(at(reply(ms+i, 19)), dst, tLocal, true, uint16(0x4c02+i), seq, 55))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS.Before(out[j].TS) })
	return out
}

func TestWholeLinkStallsAreCountedAndTimed(t *testing.T) {
	a := analyzePackets(linkWithStalls(300, 40000, 200), opts())
	in := mustFind(t, a, "The link to your router stalled 8 times, every 40 seconds", "watch")
	for _, want := range []string{"for 2", "pings that never got a reply", "came late", "device on a timer"} {
		if !strings.Contains(in.Detail, want) {
			t.Errorf("stall finding lacks %q: %s", want, in.Detail)
		}
	}
	// What the stalls explain is not reported a second time as loss or lateness.
	for _, title := range []string{"went unanswered", "arrived late", "everything stalled", "stalled together"} {
		if in := find(a, title); in != nil && (in.Level == "bad" || in.Level == "watch") {
			t.Errorf("the stalls were reported again as %q: %s", in.Title, in.Detail)
		}
	}
	mustFind(t, a, "No ping was lost outside those stalls", "good")
}

func TestStallsNeedTheFastPing(t *testing.T) {
	// Pings once a second leave natural gaps of several hundred milliseconds
	// between arrivals. Those are not stalls.
	var pkts []Packet
	for s := 0; s < 120; s++ {
		pkts = append(pkts, synEcho(at(s*1000), tLocal, tGW, false, 0x4c00, uint16(s), 64), synEcho(at(s*1000+5), tGW, tLocal, true, 0x4c00, uint16(s), 64),
			synEcho(at(s*1000+300), tLocal, tA, false, 0x4c02, uint16(s), 64), synEcho(at(s*1000+319), tA, tLocal, true, 0x4c02, uint16(s), 55))
	}
	if in := find(analyzePackets(pkts, opts()), "link to your router stalled"); in != nil {
		t.Errorf("gaps between once-a-second pings were read as stalls: %s", in.Detail)
	}
}

func TestOneLostLookupIsNotResolverTrouble(t *testing.T) {
	// A quiet link pinged ten times a second, one hundred lookups, and one
	// of them lost in a moment when the router's own pings ran slow.
	var pkts []Packet
	seq := uint16(0)
	for ms := 0; ms < 100000; ms += 100 {
		seq++
		rtt := 5
		if ms >= 50000 && ms < 50300 {
			rtt = 45
		}
		pkts = append(pkts, synEcho(at(ms), tLocal, tGW, false, 0x4c40, seq, 64), synEcho(at(ms+rtt), tGW, tLocal, true, 0x4c40, seq, 64))
		if ms%1000 == 0 {
			pkts = append(pkts, synDNS(at(ms+20), tLocal, tA, 21000+seq, 53, seq, false, 0, "www.example.com."))
			if ms != 50000 {
				pkts = append(pkts, synDNS(at(ms+45), tA, tLocal, 53, 21000+seq, seq, true, 0, "www.example.com."))
			}
		}
	}
	sort.SliceStable(pkts, func(i, j int) bool { return pkts[i].TS.Before(pkts[j].TS) })
	a := analyzePackets(pkts, opts())
	in := mustFind(t, a, "One DNS lookup to 1.1.1.1 went unanswered", "info")
	if !strings.Contains(in.Detail, "local link") {
		t.Errorf("the slow router pings beside it were not taken into account: %s", in.Detail)
	}
	if in := find(a, "DNS trouble"); in != nil {
		t.Errorf("one lost packet was called DNS trouble: %s", in.Detail)
	}
}

func TestOneBadProbeIsAOneOff(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	clean := func(kind, target string) *agg {
		return &agg{kind: kind, target: target, n: 12, p95: 30, errs: map[string]int{}}
	}
	minute := func(lost int) map[string]*agg {
		m := map[string]*agg{}
		for _, srv := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"} {
			m["dns|"+srv+"/uncached"] = clean("dns", srv+"/uncached")
		}
		m["tcp|github.com"] = clean("tcp", "github.com")
		a := m["dns|1.1.1.1/uncached"]
		a.fails, a.errs = lost, map[string]int{"timeout": lost}
		return m
	}
	class := func(at int64, lost int) string {
		if err := st.evaluate(at, minute(lost), nil, false); err != nil {
			t.Fatal(err)
		}
		var c string
		st.db.QueryRow("SELECT class FROM incidents WHERE start=?", at).Scan(&c)
		return c
	}
	base := t0.UnixMilli()
	if got := class(base, 1); got != "one-off" {
		t.Errorf("one lost lookup among clean probes was filed as %q, want one-off", got)
	}
	// Half an hour later, so it is not merged into the first.
	if got := class(base+30*60000, 5); got != "resolver" {
		t.Errorf("five lost lookups to one resolver were filed as %q, want resolver", got)
	}
}

func TestVerdictDoesNotLeadWithOneOffs(t *testing.T) {
	now := t0.UnixMilli()
	b := &Bundle{From: now - 24*3600_000, To: now, Summary: []SummaryRow{{Kind: "dns", Target: "1.1.1.1/uncached", N: 1000}}}
	for i := int64(1); i <= 6; i++ {
		b.Incidents = append(b.Incidents, Incident{ID: i, Start: now - i*3600_000, End: now - i*3600_000 + 60000, Class: "one-off"})
	}
	v := verdict(b)
	if v.Level != "watch" || v.Title != "6 one-off failures, nothing sustained" {
		t.Errorf("only one-offs: got %q (%s)", v.Title, v.Level)
	}
	// Two minutes of a failing resolver outrank any number of one-offs.
	b.Incidents = append(b.Incidents, Incident{ID: 9, Start: now - 9*3600_000, End: now - 9*3600_000 + 120000, Class: "resolver"})
	v = verdict(b)
	if !strings.Contains(v.Title, "DNS resolver") || !strings.Contains(v.Sub, "6 one-off failures") || !strings.Contains(v.Sub, "2 min affected") {
		t.Errorf("a resolver incident with one-offs: got %q / %q", v.Title, v.Sub)
	}
}

func TestErrorsAboutOtherProgramsAreIgnored(t *testing.T) {
	pkts := handshake(0, tA, 20001, 20)
	pkts = append(pkts,
		synICMPErrFrom(at(500), tGW, tLocal, 3, 4, 1279, tC, 6, 63535, 443), // a browser's connection: not ours
		synICMPErrFrom(at(600), tC, tLocal, 3, 3, 0, tC, 17, 61466, 443))    // a browser's QUIC: not ours
	a := analyzePackets(pkts, opts())
	if in := find(a, "error messages"); in != nil {
		t.Errorf("errors about another program's traffic were reported: %s", in.Detail)
	}
	if !foreignError(pkts[len(pkts)-1]) || foreignError(synICMPErrFrom(at(700), tGW, tLocal, 3, 1, 0, tA, 6, 20500, 443)) {
		t.Error("foreignError does not separate other programs' errors from this tool's")
	}
	// An error about one of the tool's own connections is still reported.
	ours := append(handshake(0, tA, 20001, 20), synICMPErrFrom(at(500), tGW, tLocal, 3, 1, 0, tA, 6, 20500, 443))
	mustFind(t, analyzePackets(ours, opts()), "error messages", "bad")
}

func TestEverythingFailingWithTheRouterIsTheLocalLink(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	base := t0.UnixMilli()
	minute := func(at int64, routerToo bool) map[string]*agg {
		m := map[string]*agg{}
		lost := func(target string) { // a lookup that got no answer
			m["dns|"+target] = &agg{kind: "dns", target: target, n: 12, fails: 1, errs: map[string]int{"timeout": 1}, p95: 30, bad: []badProbe{{at: at + 45000, ms: 3000, failed: true}}}
		}
		resent := func(target string) { // a connection that needed its first packet sent again
			m["tcp|"+target] = &agg{kind: "tcp", target: target, n: 12, slow: 1, errs: map[string]int{}, p95: 1023, max: 1023, bad: []badProbe{{at: at + 45010, ms: 1023}}}
		}
		lost("1.1.1.1/cached")
		lost("9.9.9.9/cached")
		resent("github.com")
		resent("8.8.8.8")
		gw := &agg{kind: "icmp", target: "gateway", n: 60, p95: 8, errs: map[string]int{}}
		if routerToo { // the router's own ping was lost in that same second
			gw.fails, gw.bad = 1, []badProbe{{at: at + 45070, ms: 1000, failed: true}}
		}
		m["icmp|gateway"] = gw
		return m
	}
	class := func(at int64, routerToo bool) (c, reasons string) {
		if err := st.evaluate(at, minute(at, routerToo), nil, false); err != nil {
			t.Fatal(err)
		}
		st.db.QueryRow("SELECT class, reasons FROM incidents WHERE start=?", at).Scan(&c, &reasons)
		return
	}
	if c, r := class(base, true); c != "lan" || !strings.Contains(r, "stall on the link to your own router") {
		t.Errorf("failures in the instant the router's ping was lost were filed as %q: %s", c, r)
	}
	if c, _ := class(base+30*60000, false); c != "isp" {
		t.Errorf("the same failures with the router answering were filed as %q, want isp", c)
	}
}

// A computer that moves from Wi-Fi to a cable mid-capture probes from two
// addresses. Both are this computer.
func TestSecondLocalAddressIsStillThisComputer(t *testing.T) {
	other := ip4("192.168.1.60")
	var p []Packet
	for i := 0; i < 6; i++ {
		src, ms, lport := tLocal, i*2000, uint16(20001+i)
		if i >= 3 {
			src = other
		}
		p = append(p,
			synTCP(at(ms), src, tC, lport, 443, 1000, 0, tcpSYN, 0, 64, 1460),
			synTCP(at(ms+20), tC, src, 443, lport, 5000, 1001, tcpSYN|tcpACK, 0, 55, 1460),
			synTCP(at(ms+21), src, tC, lport, 443, 1001, 5001, tcpACK, 0, 64, 0),
			// The probe hangs up with a reset of its own once it has its answer.
			synTCP(at(ms+25), src, tC, lport, 443, 1001, 5001, tcpRST|tcpACK, 0, 64, 0))
	}
	a := analyzePackets(p, opts())
	if in := find(a, " reset"); in != nil {
		t.Errorf("this computer hanging up from its second address was read as a reset from outside: %s", in.Detail)
	}
	mustFind(t, a, "All 6 TCP connections opened on the first try", "good")
}

// lossyConnect is a connection whose first packet got no answer and whose
// repeat a second later did.
func lossyConnect(ms int, remote [4]byte, lport uint16) []Packet {
	return append([]Packet{synTCP(at(ms), tLocal, remote, lport, 443, 1000, 0, tcpSYN, 0, 64, 1460)}, handshake(ms+1000, remote, lport, 20)...)
}

func TestFirstPacketLostInAStallBelongsToTheStall(t *testing.T) {
	// A connection opened in the instant of the third stall of the link, and
	// two opened while it was carrying traffic.
	p := append(linkWithStalls(300, 40000, 200), lossyConnect(13000+2*40000+50, tC, 20001)...)
	p = append(append(p, handshake(5000, tA, 20002, 20)...), handshake(150000, tB, 20003, 20)...)
	sort.SliceStable(p, func(i, j int) bool { return p[i].TS.Before(p[j].TS) })
	a := analyzePackets(p, opts())
	in := mustFind(t, a, "The link to your router stalled", "watch")
	if !strings.Contains(in.Detail, "1 new connection that had to send its first packet again") {
		t.Errorf("the stall finding does not count the connection it caught: %s", in.Detail)
	}
	mustFind(t, a, "No connection lost its first packet outside those stalls (3 opened)", "good")
	for _, title := range []string{"new connection lost its first packet", "lost their first packet"} {
		if in := find(a, title); in != nil {
			t.Errorf("a first packet lost in a stall of the whole link was reported apart from it: %s", in.Title)
		}
	}
}

func TestLostFirstPacketsAreGradedByHowOftenNotHowMany(t *testing.T) {
	clean := func(n int) (p []Packet) {
		for i := 0; i < n; i++ {
			p = append(p, handshake(i*2000, tA, uint16(20100+i), 20)...)
		}
		return
	}
	analyze := func(p []Packet) *Analysis {
		sort.SliceStable(p, func(i, j int) bool { return p[i].TS.Before(p[j].TS) })
		return analyzePackets(p, opts())
	}
	// Three connections to three places lose their first packet in the same
	// instant: one hold-up, however many it caught.
	p := append(clean(10), lossyConnect(7300, tA, 20001)...)
	p = append(append(p, lossyConnect(7310, tB, 20002)...), lossyConnect(7320, tC, 20003)...)
	a := analyze(p)
	if in := mustFind(t, a, "3 of 13 new connections lost their first packet", "watch"); !strings.Contains(in.Detail, "one hold-up of the path and not loss that kept coming back") {
		t.Errorf("three losses in one instant: %s", in.Detail)
	}
	// No ping to the router is in these packets, so nothing places the hold-up.
	if in := mustFind(t, a, "1 moment when several destinations stalled at once, side of the router unknown", "watch"); !strings.Contains(in.Detail, "No ping to the home router is in this capture") {
		t.Errorf("unplaced stall: %s", in.Detail)
	}
	// The same three losses at three separate moments keep coming back.
	p = append(clean(10), lossyConnect(3300, tA, 20001)...)
	p = append(append(p, lossyConnect(9300, tB, 20002)...), lossyConnect(15300, tC, 20003)...)
	mustFind(t, analyze(p), "3 of 13 new connections lost their first packet", "bad")
	// Two moments among forty connections is a watch. Among a dozen it is a problem.
	two := append(lossyConnect(3300, tB, 20001), lossyConnect(9300, tC, 20002)...)
	mustFind(t, analyze(append(clean(38), two...)), "2 of 40 new connections lost their first packet", "watch")
	mustFind(t, analyze(append(clean(10), two...)), "2 of 12 new connections lost their first packet", "bad")
}

func TestFirstPacketLostWithTheRoutersPingIsLocal(t *testing.T) {
	var p []Packet
	for sec := 0; sec < 30; sec++ {
		p = append(p, synEcho(at(sec*1000), tLocal, tGW, false, 0, uint16(sec), 64))
		if sec != 7 && sec != 19 { // the router's own ping is lost in those two seconds
			p = append(p, synEcho(at(sec*1000+5), tGW, tLocal, true, 0, uint16(sec), 64))
		}
		p = append(p, handshake(sec*1000+500, tA, uint16(20100+sec), 20)...)
	}
	p = append(append(p, lossyConnect(7050, tB, 20001)...), lossyConnect(19050, tC, 20002)...)
	sort.SliceStable(p, func(i, j int) bool { return p[i].TS.Before(p[j].TS) })
	in := mustFind(t, analyzePackets(p, opts()), "2 of 32 new connections lost their first packet as your router's own pings faltered", "watch")
	if !strings.Contains(in.Detail, "most likely lost on the local link") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
}

// Pinged once a second, the router is silent through most brief stalls, and
// silence is not an alibi.
func TestStallWithNoRouterPingInFlightIsNotPlaced(t *testing.T) {
	var p []Packet
	for sec := 0; sec < 12; sec++ {
		p = append(p, synEcho(at(sec*1000), tLocal, tGW, false, 0, uint16(sec), 64), synEcho(at(sec*1000+5), tGW, tLocal, true, 0, uint16(sec), 64))
		for j, dst := range [][4]byte{tA, tB, tC} {
			ms := sec*1000 + 500 + j*10 // half a second after the router's ping
			p = append(p, synEcho(at(ms), tLocal, dst, false, uint16(j+1), uint16(sec), 64))
			if sec != 5 {
				p = append(p, synEcho(at(ms+15), dst, tLocal, true, uint16(j+1), uint16(sec), 57))
			}
		}
	}
	a := analyzePackets(p, opts())
	if in := mustFind(t, a, "1 moment when several destinations stalled at once, side of the router unknown", "watch"); !strings.Contains(in.Detail, "no ping to it was in flight in that instant") {
		t.Errorf("unexpected detail: %s", in.Detail)
	}
	if in := find(a, "stalled together"); in != nil {
		t.Errorf("a stall the router's ping never saw was placed beyond the router: %s", in.Detail)
	}
	if in := find(a, "went unanswered"); in == nil || in.Level == "bad" || !strings.Contains(in.Detail, "not placed on either side of the router") {
		t.Errorf("one lost round of pings was placed on one side of the router: %+v", in)
	}
}

func TestInsightKind(t *testing.T) {
	same := [][2]string{
		{"3 of 40 new connections lost their first packet", "12 of 55 new connections lost their first packet as your router's own pings faltered"},
		{"The link to your router stalled 8 times, every 40 seconds", "The link to your router stalled twice"},
		{"1 moment when unrelated destinations stalled together", "4 moments when unrelated destinations stalled together"},
	}
	for _, s := range same {
		if insightKind(s[0]) != insightKind(s[1]) {
			t.Errorf("%q and %q are the same finding, counted as %q and %q", s[0], s[1], insightKind(s[0]), insightKind(s[1]))
		}
	}
	if insightKind("One new connection lost its first packet") == insightKind("3 of 40 new connections lost their first packet") {
		t.Error("a single lost first packet is counted with loss that keeps coming back")
	}
	if got := insightKind("17 odd things"); got != "odd things" {
		t.Errorf("a finding of no listed kind is named %q, want its title without the count", got)
	}
	if insightPrio("The link to your router stalled twice") >= insightPrio("2 pings arrived late") {
		t.Error("a stalled link should rank above late pings")
	}
}

// An outage of seconds that takes the home router with it also takes the
// connections opened during it. Those are not loss beyond the router.
func TestFirstPacketsLostInALocalOutageAreLocal(t *testing.T) {
	var p []Packet
	for sec := 0; sec < 30; sec++ {
		out := sec >= 5 && sec <= 10 // nothing answers for six seconds, the router included
		for j, dst := range [][4]byte{tGW, tA, tB, tC} {
			ms := sec*1000 + j*10
			p = append(p, synEcho(at(ms), tLocal, dst, false, uint16(j), uint16(sec), 64))
			if !out {
				p = append(p, synEcho(at(ms+15), dst, tLocal, true, uint16(j), uint16(sec), 57))
			}
		}
		if !out {
			p = append(p, handshake(sec*1000+500, tA, uint16(20100+sec), 20)...)
		}
	}
	// Three connections opened as the outage began never get an answer.
	for i, dst := range [][4]byte{tA, tB, tC} {
		for n := 0; n < 5; n++ {
			p = append(p, synTCP(at(5300+i*10+n*1000), tLocal, dst, uint16(20001+i), 443, 1000, 0, tcpSYN, 0, 64, 1460))
		}
	}
	// One opened in its last second gets through on the repeat.
	p = append(p, lossyConnect(10400, tC, 20010)...)
	sort.SliceStable(p, func(i, j int) bool { return p[i].TS.Before(p[j].TS) })
	a := analyzePackets(p, opts())
	mustFind(t, a, "1 moment when everything stalled, the home router included", "watch")
	mustFind(t, a, "4 of 28 new connections lost their first packet as your router's own pings faltered", "watch")
}
