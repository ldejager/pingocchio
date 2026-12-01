package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// demoCmd serves the dashboard over a day of generated data, so anyone can
// see what pingocchio shows without waiting for their own line to misbehave.
// The data goes through the same rollup, incident and packet-analysis code as
// real measurements. Every address in it comes from the documentation ranges.
func demoCmd(args []string) {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8378", "dashboard listen address")
	fs.Parse(args)
	dir, err := os.MkdirTemp("", "pingocchio-demo-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)
	st, err := OpenStore(filepath.Join(dir, "demo.db"))
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	fmt.Println("Generating a day of sample data...")
	if err := generateDemo(st, time.Now()); err != nil {
		log.Fatal(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fmt.Printf("Demo dashboard: http://%s  (Ctrl-C to stop; nothing here was measured on your network)\n", *listen)
	serveWeb(ctx, *listen, st, nil)
}

const (
	demoGW   = "192.168.1.1"
	demoHop  = "198.51.100.1"
	demoSelf = "192.168.1.50"
)

var demoSites = []struct {
	host, ip string
	ttfb     float64
}{
	{"www.google.com", "203.0.113.10", 95}, {"www.cloudflare.com", "203.0.113.20", 80}, {"www.amazon.com", "203.0.113.30", 210},
	{"github.com", "203.0.113.40", 130}, {"www.wikipedia.org", "203.0.113.50", 150},
}

// demoStory is what happens on the made-up line, in hours before "now".
type demoStory struct {
	asleepFrom, asleepTo float64 // computer asleep: not monitored
	wifiAt               float64 // a 70-second Wi-Fi dropout
	dnsFrom, dnsTo       float64 // one resolver answers slowly
	ispFrom, ispTo       float64 // evening congestion beyond the router
}

var story = demoStory{asleepFrom: 19.6, asleepTo: 18.9, wifiAt: 9.8, dnsFrom: 14.55, dnsTo: 14.5, ispFrom: 5.2, ispTo: 3.4}

func generateDemo(st *Store, now time.Time) error {
	r := rand.New(rand.NewPCG(42, 7))
	end := now.Truncate(time.Minute)
	start := end.Add(-24 * time.Hour)
	ago := func(t time.Time) float64 { return end.Sub(t).Hours() }
	at := func(hoursAgo float64) time.Time { return end.Add(-time.Duration(hoursAgo * float64(time.Hour))) }
	norm := func(mean, sd float64) float64 { return math.Max(mean*0.4, mean+r.NormFloat64()*sd) }

	var vals []any
	var n int
	tx, err := st.db.Begin()
	if err != nil {
		return err
	}
	flush := func() error {
		if n == 0 {
			return nil
		}
		q := "INSERT INTO samples(ts,kind,target,ok,ms,err) VALUES " + strings.TrimSuffix(strings.Repeat("(?,?,?,?,?,?),", n), ",")
		_, err := tx.Exec(q, vals...)
		vals, n = vals[:0], 0
		return err
	}
	add := func(t time.Time, kind, target string, ok bool, ms float64, e string) {
		var ev any
		if e != "" {
			ev = e
		}
		vals = append(vals, t.UnixMilli(), kind, target, b2i(ok), math.Round(ms*10)/10, ev)
		if n++; n == 200 {
			if err := flush(); err != nil {
				log.Fatal(err)
			}
		}
	}

	// The access point on the made-up network scans for a quieter channel on a
	// timer, and the link holds everything while it does. Each stall is far
	// shorter than a second, so the once-a-second ping lands in one only when
	// the two timers happen to line up.
	const stallEvery = 30004 * time.Millisecond
	stall0 := start.Add(370 * time.Millisecond)
	var stalls []Stall
	var stallEnd time.Time

	for t := start; t.Before(end); t = t.Add(time.Second) {
		h := ago(t)
		if h <= story.asleepFrom && h > story.asleepTo {
			continue
		}
		sec := int(t.Unix())
		held := 0.0 // how long a ping sent this second waits for a stall to end
		if t.Before(stallEnd) {
			held = float64(stallEnd.Sub(t).Microseconds()) / 1000
		}
		fastWorst := norm(2.3, 0.4)
		if s := stall0.Add(time.Duration(math.Ceil(float64(t.Sub(stall0))/float64(stallEvery))) * stallEvery); s.Before(t.Add(time.Second)) {
			first := s.Add(time.Duration(r.Float64() * float64(100*time.Millisecond))) // the first fast ping to land in it
			stallEnd = s.Add(time.Duration((150 + r.Float64()*60) * float64(time.Millisecond)))
			ms := float64(stallEnd.Sub(first).Microseconds()) / 1000
			stalls = append(stalls, Stall{At: first.UnixMilli(), MS: math.Round(ms*10) / 10, Pings: int(ms/100) + 1})
			fastWorst = ms
		}
		// k is how hard the evening congestion bites: 0 outside it, 1 at its peak.
		k := 0.0
		if h <= story.ispFrom && h > story.ispTo {
			x := (story.ispFrom - h) / (story.ispFrom - story.ispTo)
			k = math.Sin(x*math.Pi) * (0.55 + 0.45*math.Sin(x*23))
			k = math.Max(k, 0)
		}
		wifi := h <= story.wifiAt && h > story.wifiAt-70.0/3600
		wifiLost := wifi && r.Float64() < 0.5
		dnsSlow := h <= story.dnsFrom && h > story.dnsTo

		// ping, once a second, and the slowest of ten each second
		if wifiLost {
			add(t, "icmp", "gateway", false, 1000, "timeout")
			add(t, "fast", "gateway", false, 0, "10 of 10 lost")
			if n := len(stalls); n > 0 && stalls[n-1].At >= t.UnixMilli() {
				stalls = stalls[:n-1] // an outage, not a stall
			}
		} else {
			add(t, "icmp", "gateway", true, norm(1.6, 0.4)+held, "")
			add(t, "fast", "gateway", true, fastWorst, "")
		}
		for _, p := range []struct {
			name string
			base float64
		}{{"isp-hop", 7}, {"1.1.1.1", 11}, {"8.8.8.8", 12}} {
			switch {
			case wifiLost, k > 0 && r.Float64() < 0.07*k:
				add(t, "icmp", p.name, false, 1000, "timeout")
			default:
				ms := norm(p.base, p.base*0.12) + held
				if r.Float64() < 0.004 {
					ms += 20 + r.Float64()*60
				}
				if k > 0 {
					ms += k * (30 + r.ExpFloat64()*70)
				}
				add(t, "icmp", p.name, true, ms, "")
			}
		}
		if sec%5 == 0 {
			for _, srv := range []string{"1.1.1.1", "9.9.9.9", "8.8.8.8"} {
				for _, q := range []struct {
					label string
					base  float64
				}{{"cached", 15}, {"uncached", 42}} {
					switch {
					case wifiLost, k > 0 && r.Float64() < 0.03*k:
						add(t, "dns", srv+"/"+q.label, false, 3000, "timeout")
					case dnsSlow && srv == "8.8.8.8" && r.Float64() < 0.75:
						add(t, "dns", srv+"/"+q.label, true, 1300+r.Float64()*1300, "")
					default:
						add(t, "dns", srv+"/"+q.label, true, norm(q.base, q.base*0.3)+k*r.Float64()*140, "")
					}
				}
			}
			for i, tgt := range []string{"1.1.1.1", "8.8.8.8", "www.google.com", "www.amazon.com", "github.com"} {
				base := 12 + float64(i)*3
				switch {
				case wifiLost && r.Float64() < 0.3:
					add(t, "tcp", tgt, false, 5000, "timeout")
				case wifiLost, k > 0 && r.Float64() < 0.06*k:
					add(t, "tcp", tgt, true, 1000+norm(base, 3), "") // SYN lost and resent
				default:
					add(t, "tcp", tgt, true, norm(base, base*0.15)+k*r.Float64()*90, "")
				}
			}
			for _, hb := range []struct {
				host string
				base float64
			}{{"www.google.com", 32}, {"www.cloudflare.com", 44}} {
				switch {
				case wifiLost:
					add(t, "heartbeat", hb.host, false, 10000, "timeout")
				case k > 0 && r.Float64() < 0.04*k:
					add(t, "heartbeat", hb.host, true, 1100+r.Float64()*1700, "")
				default:
					add(t, "heartbeat", hb.host, true, norm(hb.base, hb.base*0.2)+k*r.Float64()*120, "")
				}
			}
		}
		if sec%15 == 0 {
			for _, s := range demoSites {
				if wifiLost || (k > 0 && r.Float64() < 0.035*k) {
					add(t, "http_total", s.host, false, 20000, "ttfb: timeout")
					continue
				}
				slow := 1 + 1.6*k*r.Float64()
				dns, tcp, tls := norm(22, 7)*slow, norm(14, 3)*slow, norm(31, 7)*slow
				if k > 0 && r.Float64() < 0.07*k {
					tcp += 1000
				}
				ttfb := dns + tcp + tls + norm(s.ttfb, s.ttfb*0.2)*slow
				add(t, "http_dns", s.host, true, dns, "")
				add(t, "http_tcp", s.host, true, tcp, "")
				add(t, "http_tls", s.host, true, tls, "")
				add(t, "http_ttfb", s.host, true, ttfb, "")
				add(t, "http_total", s.host, true, ttfb+norm(140, 60)*slow, "")
			}
		}
	}
	if err := flush(); err != nil {
		return err
	}
	for _, x := range stalls {
		if _, err := tx.Exec("INSERT INTO stalls(ts,ms,pings,lost) VALUES(?,?,?,?)", x.At, x.MS, x.Pings, x.Lost); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	ev := func(t time.Time, kind, detail string) {
		st.db.Exec("INSERT INTO events(ts,kind,detail) VALUES(?,?,?)", t.UnixMilli(), kind, detail)
	}
	st.db.Exec("INSERT INTO gaps(start,end) VALUES(?,?)", at(story.asleepFrom).UnixMilli(), at(story.asleepTo).UnixMilli())
	ev(start, "start", "gateway="+demoGW+" os=demo")
	ev(start.Add(time.Second), "isp-hop", fmt.Sprintf("first ISP hop is now %s (was \"\")", demoHop))
	ev(start.Add(2*time.Second), "public-ip", "public IP is 203.0.113.42 (was \"\")")
	ev(start.Add(3*time.Second), "router", "UPnP gateway found: Example Fiber Gateway")
	trace := "traceroute to 1.1.1.1 (1.1.1.1), 15 hops max\n 1  192.168.1.1  1.5 ms\n 2  198.51.100.1  6.9 ms\n 3  198.51.100.33  8.2 ms\n 4  198.51.100.90  9.7 ms\n 5  1.1.1.1  11.1 ms"
	for t := start; t.Before(end); t = t.Add(3 * time.Hour) {
		ev(t.Add(5*time.Second), "traceroute", "reason=periodic incident=0\n"+trace)
	}
	for _, h := range []float64{16.2, 4.6, 4.1} {
		ev(at(h), "reconnect", "www.cloudflare.com: kept-alive connection was dropped and re-established")
	}
	st.setMeta("public_ip", "203.0.113.42")
	st.setMeta("router", "Example Fiber Gateway")
	st.setMeta("router_wan_ip", "203.0.113.42")
	st.setMeta("capture_on", "0")
	st.setMeta("capture_status", "Demo data. Nothing on this page was measured on your network, and the packet captures are simulated.")
	for i, l := range []LoadResult{
		{IdleP50: 11, DownP50: 13, DownP95: 19, UpP50: 13, UpP95: 21, DownMbps: 912, UpMbps: 884, Grade: "A"},
		{IdleP50: 11, DownP50: 14, DownP95: 22, UpP50: 14, UpP95: 24, DownMbps: 905, UpMbps: 871, Grade: "A"},
		{IdleP50: 12, DownP50: 19, DownP95: 41, UpP50: 16, UpP95: 33, DownMbps: 897, UpMbps: 880, Grade: "A"},
		{IdleP50: 38, DownP50: 190, DownP95: 362, UpP50: 120, UpP95: 215, DownMbps: 412, UpMbps: 655, LossPct: 1.8, Grade: "D"},
	} {
		// spaced six hours apart, so the last one lands in the evening congestion
		l.Start = at([]float64{22.3, 16.3, 10.3, 4.3}[i]).UnixMilli()
		l.End = l.Start + 27000
		st.saveLoad(&l)
		ev(time.UnixMilli(l.End), "load-test", describeLoad(&l))
	}

	// The real pipeline turns the samples into rollups and incidents.
	st.rollupUpTo(end, nil)

	// A simulated packet capture for the first incident of each kind.
	names := map[string]string{demoGW: "home router", demoHop: "first ISP router"}
	for _, s := range demoSites {
		names[s.ip] = s.host
	}
	done := map[string]int{}
	for _, inc := range st.incidents(0, math.MaxInt64) {
		kind := primaryClass(inc.Class)
		if kind == "resolver" {
			kind = "dns" // one slow resolver: the packets show late answers from it alone
		}
		if kind == "destination" || done[kind] >= map[string]int{"isp": 3, "lan": 1, "dns": 1}[kind] {
			continue
		}
		done[kind]++
		from := time.UnixMilli(inc.Start).Add(-90 * time.Second)
		focusEnd := time.UnixMilli(min(inc.End, inc.Start+150000))
		pkts := demoPackets(r, kind, from, time.UnixMilli(inc.Start), focusEnd)
		an := analyzePackets(pkts, analyzeOpts{local: ip4s(demoSelf), focusFrom: time.UnixMilli(inc.Start), focusTo: focusEnd, names: names, gateway: demoGW})
		st.saveCapture(&CaptureInfo{Incident: inc.ID, Reason: "incident", Start: pkts[0].TS.UnixMilli(), End: pkts[len(pkts)-1].TS.UnixMilli(), Packets: len(pkts), Analysis: an})
	}
	return nil
}

func ip4s(s string) []byte { a := ip4(s); return a[:] }

// demoPackets builds four to five minutes of probe traffic around an
// incident: steady before it, misbehaving in the manner of its kind during it.
func demoPackets(r *rand.Rand, kind string, from, focusFrom, focusTo time.Time) []Packet {
	self, gw := ip4(demoSelf), ip4(demoGW)
	wan := [][4]byte{ip4(demoHop), ip4("1.1.1.1"), ip4("8.8.8.8")}
	wanRTT := []int{7, 11, 12}
	var p []Packet
	ms := func(t time.Time, d float64) time.Time { return t.Add(time.Duration(d * float64(time.Millisecond))) }
	end := focusTo.Add(60 * time.Second)
	inFocus := func(t time.Time) bool { return !t.Before(focusFrom) && t.Before(focusTo) }
	// Three short stalls inside the incident.
	span := focusTo.Sub(focusFrom).Seconds()
	stalls := []time.Time{focusFrom.Add(time.Duration(span*0.18) * time.Second), focusFrom.Add(time.Duration(span*0.52) * time.Second), focusFrom.Add(time.Duration(span*0.8) * time.Second)}
	stalled := func(t time.Time) bool {
		for _, s := range stalls {
			if d := t.Sub(s); d >= 0 && d < 3*time.Second {
				return true
			}
		}
		return false
	}
	seq, port := uint16(0), uint16(0)
	for t := from; t.Before(end); t = t.Add(time.Second) {
		seq++
		local := kind == "lan" && stalled(t)
		beyond := kind == "isp" && stalled(t)
		p = append(p, synEcho(t, self, gw, false, 1, seq, 64))
		if !local {
			p = append(p, synEcho(ms(t, 1.2+r.Float64()), gw, self, true, 1, seq, 64))
		}
		for i, dst := range wan {
			ts := ms(t, float64(3+i))
			p = append(p, synEcho(ts, self, dst, false, uint16(2+i), seq, 64))
			if local || beyond {
				continue
			}
			rtt := float64(wanRTT[i]) + r.Float64()*2
			if kind == "isp" && inFocus(t) && r.Float64() < 0.2 {
				rtt += 120 + r.Float64()*260
			}
			p = append(p, synEcho(ms(ts, rtt), dst, self, true, uint16(2+i), seq, 57))
		}
		if t.Second()%5 == 0 {
			for i, srv := range [][4]byte{ip4("1.1.1.1"), ip4("9.9.9.9"), ip4("8.8.8.8")} {
				port++
				ts := ms(t, float64(20+i*4))
				lp := 21000 + port%1000
				p = append(p, synDNS(ts, self, srv, lp, 53, port, false, 0, "www.example.com"))
				lag := 14 + r.Float64()*10
				switch {
				case local || beyond:
					continue
				case kind == "dns" && i == 2 && inFocus(t):
					lag = 1300 + r.Float64()*1200
				}
				p = append(p, synDNS(ms(ts, lag), srv, self, 53, lp, port, true, 0, "www.example.com"))
			}
			for i, s := range demoSites[:3] {
				port++
				dst, lp, ts := ip4(s.ip), 20000+port%1000, ms(t, float64(40+i*6))
				rtt := 14 + r.Float64()*4
				p = append(p, synTCP(ts, self, dst, lp, 443, 1000, 0, tcpSYN, 0, 64, 1460))
				if local || beyond || (kind == "isp" && inFocus(t) && r.Float64() < 0.12) {
					// The first SYN is lost; the retry a second later gets through.
					ts = ms(ts, 1000)
					p = append(p, synTCP(ts, self, dst, lp, 443, 1000, 0, tcpSYN, 0, 64, 1460))
				}
				p = append(p, synTCP(ms(ts, rtt), dst, self, 443, lp, 9000, 1001, tcpSYN|tcpACK, 0, 52, 1460),
					synTCP(ms(ts, rtt+0.3), self, dst, lp, 443, 1001, 9001, tcpACK, 0, 64, 0),
					synTCP(ms(ts, rtt+1), self, dst, lp, 443, 1001, 9001, tcpACK, 320, 64, 0),
					synTCP(ms(ts, 2*rtt+1), dst, self, 443, lp, 9001, 1321, tcpACK, 0, 52, 0))
				// The reply: six segments. During ISP trouble one sometimes goes missing and is resent.
				drop := -1
				if kind == "isp" && inFocus(t) && r.Float64() < 0.25 {
					drop = 1 + r.IntN(4)
				}
				for j := 0; j < 6; j++ {
					if j == drop {
						continue
					}
					p = append(p, synTCP(ms(ts, 2*rtt+30+float64(j)*0.4), dst, self, 443, lp, uint32(9001+j*1400), 1321, tcpACK, 1400, 52, 0))
				}
				if drop >= 0 {
					p = append(p, synTCP(ms(ts, 2*rtt+230+r.Float64()*80), dst, self, 443, lp, uint32(9001+drop*1400), 1321, tcpACK, 1400, 52, 0))
				}
			}
		}
	}
	return p
}
