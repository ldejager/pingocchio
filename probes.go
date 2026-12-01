package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type Collector struct {
	cfg      Config
	st       *Store
	ispHop   atomic.Value // string
	publicIP atomic.Value // string
	resolve  *hostCache
	traceMu  sync.Mutex
	capture  *Capture
	ipNames  sync.Map // remote IP -> the probe target it belongs to
	ctx      context.Context
	offline  atomic.Bool
	offMu    sync.Mutex
	offGap   int64
	offSince time.Time
}

func (c *Collector) noteIP(addr net.Addr, name string) {
	if t, ok := addr.(*net.TCPAddr); ok && t.IP.String() != name {
		c.ipNames.Store(t.IP.String(), name)
	}
}

// names maps addresses seen by the probes to names a person recognises.
func (c *Collector) names() map[string]string {
	out := map[string]string{}
	c.ipNames.Range(func(k, v any) bool { out[k.(string)] = v.(string); return true })
	c.resolve.mu.Lock()
	for host, e := range c.resolve.m {
		out[e.ip] = host
	}
	c.resolve.mu.Unlock()
	if hop := c.ispHop.Load().(string); hop != "" {
		out[hop] = "first ISP router"
	}
	out[c.cfg.Gateway] = "home router"
	return out
}

func NewCollector(cfg Config, st *Store) *Collector {
	c := &Collector{cfg: cfg, st: st, resolve: newHostCache()}
	c.ispHop.Store("")
	c.publicIP.Store("")
	return c
}

func (c *Collector) Start(ctx context.Context) {
	c.ctx = ctx
	id := 0x4c00
	gw := c.cfg.Gateway
	go c.pingLoop(ctx, "gateway", func() string { return gw }, id)
	if c.cfg.Fast > 0 {
		go c.fastLoop(ctx, c.cfg.Fast, id+0x40)
	}
	go c.pingLoop(ctx, "isp-hop", func() string { return c.ispHop.Load().(string) }, id+1)
	for i, t := range c.cfg.ICMPTargets {
		t := t
		go c.pingLoop(ctx, t, func() string { return c.resolve.get(t) }, id+2+i)
	}
	for _, s := range c.cfg.DNSServers {
		go c.dnsLoop(ctx, s)
		if s != "router" {
			go c.dnsTCPLoop(ctx, s)
		}
	}
	for _, t := range c.cfg.TCPTargets {
		go c.tcpLoop(ctx, t)
	}
	go c.httpLoop(ctx)
	for _, u := range c.cfg.HeartbeatURLs {
		go c.heartbeatLoop(ctx, u)
	}
	go c.pathLoop(ctx)
}

// noLocalNetwork reports errors that mean this computer itself has no network:
// the interface is down or there is no route out. They say nothing about the line.
func noLocalNetwork(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

// setOffline tracks periods when this computer has no network at all (Wi-Fi
// off, cable out, mid-roam). They are recorded as "not monitored" so a local
// disconnect is never counted against the line.
func (c *Collector) setOffline(off bool, routerSilentSince time.Time) {
	now := time.Now()
	c.offMu.Lock()
	defer c.offMu.Unlock()
	switch {
	case off && c.offGap == 0:
		// A connection usually dies a little before the route disappears. The
		// gap starts when the router stopped answering, not when sends began to fail.
		since := now
		if !routerSilentSince.IsZero() && now.Sub(routerSilentSince) < 3*time.Minute {
			since = routerSilentSince
		}
		res, err := c.st.db.Exec("INSERT INTO gaps(start,end) VALUES(?,?)", since.UnixMilli(), now.UnixMilli())
		if err == nil {
			c.offGap, _ = res.LastInsertId()
			c.offSince = since
			c.offline.Store(true)
			log.Printf("this computer has no network connection; pausing measurements")
		}
	case off:
		c.st.db.Exec("UPDATE gaps SET end=? WHERE rowid=?", now.UnixMilli(), c.offGap)
	case c.offGap != 0:
		c.st.db.Exec("UPDATE gaps SET end=? WHERE rowid=?", now.UnixMilli(), c.offGap)
		c.st.db.Exec("DELETE FROM samples WHERE ts>=? AND ts<=?", c.offSince.UnixMilli(), now.UnixMilli())
		c.st.db.Exec("DELETE FROM stalls WHERE ts>=? AND ts<=?", c.offSince.UnixMilli(), now.UnixMilli())
		c.st.Event("offline", fmt.Sprintf("This computer could not reach its own router from %s to %s. That time is not counted against the line.",
			c.offSince.Format("15:04:05"), now.Format("15:04:05")))
		log.Printf("network connection is back after %s", now.Sub(c.offSince).Round(time.Second))
		c.offGap = 0
		c.offline.Store(false)
	}
}

func (c *Collector) add(kind, target string, start time.Time, err error) {
	if err != nil && (c.offline.Load() || noLocalNetwork(err)) {
		return // a local disconnect, not a measurement of the line
	}
	s := Sample{TS: start, Kind: kind, Target: target, OK: err == nil, MS: msSince(start)}
	if err != nil {
		s.Err = shortErr(err)
	}
	c.st.Add(s)
}

func msSince(t time.Time) float64 { return float64(time.Since(t).Microseconds()) / 1000 }

func shortErr(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// sleepTick waits for the next aligned tick with a small per-probe jitter.
func sleepTick(ctx context.Context, every time.Duration) bool {
	next := time.Now().Truncate(every).Add(every).Add(time.Duration(rand.IntN(200)) * time.Millisecond)
	select {
	case <-ctx.Done():
		return false
	case <-time.After(time.Until(next)):
		return true
	}
}

// ---------- ICMP (unprivileged datagram sockets, no root needed) ----------

func (c *Collector) pingLoop(ctx context.Context, label string, ipFn func() string, id int) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		log.Printf("icmp %s disabled: %v", label, err)
		return
	}
	defer conn.Close()
	buf := make([]byte, 1500)
	seq := 0
	var silentSince time.Time // gateway loop only: start of the current run of unanswered pings
	for sleepTick(ctx, time.Second) {
		ip := net.ParseIP(ipFn())
		if ip == nil {
			continue
		}
		seq = (seq + 1) & 0xffff
		start := time.Now()
		_, err := pingOnce(conn, buf, ip, id, seq, time.Second)
		if label == "gateway" {
			// The router ping is the authority on whether this computer is
			// online: failing to even send means there is no local network.
			sendFailed := err != nil && (noLocalNetwork(err) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EHOSTDOWN))
			if sendFailed || (err == nil && c.offline.Load()) {
				c.setOffline(sendFailed, silentSince)
			}
			if err == nil {
				silentSince = time.Time{}
			} else if silentSince.IsZero() {
				silentSince = start
			}
		}
		c.add("icmp", label, start, err)
	}
}

// pingOnce sends one echo request and waits for the matching reply.
func pingOnce(conn *icmp.PacketConn, buf []byte, ip net.IP, id, seq int, timeout time.Duration) (float64, error) {
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("pingocchio-probe")}}
	b, _ := msg.Marshal(nil)
	start := time.Now()
	if _, err := conn.WriteTo(b, &net.UDPAddr{IP: ip}); err != nil {
		return 0, err
	}
	conn.SetReadDeadline(start.Add(timeout))
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return 0, errors.New("timeout")
		}
		if pa, ok := peer.(*net.UDPAddr); !ok || !pa.IP.Equal(ip) {
			continue
		}
		data := buf[:n]
		if n > 20 && data[0]>>4 == 4 { // some platforms include the IP header
			data = data[int(data[0]&0x0f)*4:]
		}
		m, err := icmp.ParseMessage(1, data)
		if err != nil || m.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		e, ok := m.Body.(*icmp.Echo)
		// macOS delivers every ICMP reply to every datagram socket and keeps our ID;
		// Linux rewrites the ID and only delivers our own replies.
		if !ok || e.Seq != seq || (runtime.GOOS == "darwin" && e.ID != id) {
			continue
		}
		return msSince(start), nil
	}
}

// ---------- DNS ----------

func resolverFor(server string) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		d := net.Dialer{Control: probeControl}
		return d.DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
	}}
}

func (c *Collector) dnsLoop(ctx context.Context, name string) {
	server := name
	if name == "router" {
		server = c.cfg.Gateway
	}
	r := resolverFor(server)
	warned := false
	for sleepTick(ctx, 5*time.Second) {
		if name == "router" && localNetworkBlocked(server) {
			if !warned {
				msg := "router DNS probe paused: macOS Local Network privacy is blocking this process from the LAN. Allow it in System Settings > Privacy & Security > Local Network, or run pingocchio from Terminal and accept the prompt"
				log.Print(msg)
				c.st.Event("local-network-blocked", msg)
				warned = true
			}
			continue
		}
		if warned {
			c.st.Event("local-network-allowed", "router DNS probe resumed")
			warned = false
		}
		for _, q := range []struct{ label, host string }{
			// The trailing dot makes each name fully qualified. Without it the
			// resolver retries a missing name with the system's search domain
			// appended, which sends that domain to a public resolver and makes
			// one lookup into two.
			{"cached", "www.google.com."},
			{"uncached", fmt.Sprintf("pg%08x.wikipedia.org.", rand.Uint32())},
		} {
			qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			start := time.Now()
			_, err := r.LookupIP(qctx, "ip4", q.host)
			cancel()
			var de *net.DNSError
			if errors.As(err, &de) && de.IsNotFound {
				err = nil // NXDOMAIN is a valid, timed answer
			}
			c.add("dns", name+"/"+q.label, start, err)
		}
	}
}

// dnsTCPLoop asks each public resolver the same question over TCP. It is the
// control for the UDP lookups: when UDP fails or stalls and TCP to the same
// resolver in the same seconds does not, the resolver and the path are fine
// and something is dropping or delaying UDP port 53 in particular.
func (c *Collector) dnsTCPLoop(ctx context.Context, server string) {
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Control: probeControl}
		return d.DialContext(ctx, "tcp4", net.JoinHostPort(server, "53"))
	}}
	for sleepTick(ctx, 5*time.Second) {
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		start := time.Now()
		_, err := r.LookupIP(qctx, "ip4", "www.google.com.")
		cancel()
		c.add("dns_tcp", server, start, err)
	}
}

// localNetworkBlocked reports whether macOS Local Network privacy is denying
// this process access to a LAN address (EPIPE on UDP send, EHOSTUNREACH on TCP).
func localNetworkBlocked(ip string) bool {
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort(ip, "53"), 2*time.Second)
	if conn != nil {
		conn.Close()
	}
	return errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EPIPE)
}

// hostCache resolves TCP/ICMP targets via a public resolver so those probes
// measure the network path, not DNS.
type hostCache struct {
	mu sync.Mutex
	m  map[string]cacheEntry
	r  *net.Resolver
}
type cacheEntry struct {
	ip string
	at time.Time
}

func newHostCache() *hostCache {
	return &hostCache{m: map[string]cacheEntry{}, r: resolverFor("1.1.1.1")}
}

func (h *hostCache) get(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	h.mu.Lock()
	e, ok := h.m[host]
	h.mu.Unlock()
	if ok && time.Since(e.at) < 10*time.Minute {
		return e.ip
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := h.r.LookupIP(ctx, "ip4", strings.TrimSuffix(host, ".")+".") // fully qualified: no search domain
	if err != nil || len(ips) == 0 {
		return e.ip // stale is better than nothing
	}
	h.mu.Lock()
	h.m[host] = cacheEntry{ips[0].String(), time.Now()}
	h.mu.Unlock()
	return ips[0].String()
}

// ---------- TCP connect ----------

func (c *Collector) tcpLoop(ctx context.Context, target string) {
	for sleepTick(ctx, 5*time.Second) {
		ip := c.resolve.get(target)
		if ip == "" {
			continue
		}
		start := time.Now()
		conn, err := (&net.Dialer{Timeout: 5 * time.Second, Control: probeControl}).Dial("tcp4", net.JoinHostPort(ip, "443"))
		c.add("tcp", target, start, err)
		if conn != nil {
			conn.Close()
		}
	}
}

// ---------- HTTPS on a fresh connection, per phase ----------

func (c *Collector) httpLoop(ctx context.Context) {
	for sleepTick(ctx, 15*time.Second) {
		for _, host := range c.cfg.HTTPTargets {
			go c.httpProbe(ctx, host)
		}
	}
}

func (c *Collector) httpProbe(ctx context.Context, host string) {
	var mu sync.Mutex
	var dnsS, dnsE, conS, conE, tlsS, tlsE, first time.Time
	set := func(p *time.Time) { mu.Lock(); *p = time.Now(); mu.Unlock() }
	trace := &httptrace.ClientTrace{
		DNSStart:             func(httptrace.DNSStartInfo) { set(&dnsS) },
		DNSDone:              func(httptrace.DNSDoneInfo) { set(&dnsE) },
		ConnectStart:         func(string, string) { set(&conS) },
		ConnectDone:          func(string, string, error) { set(&conE) },
		TLSHandshakeStart:    func() { set(&tlsS) },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { set(&tlsE) },
		GotFirstResponseByte: func() { set(&first) },
		GotConn:              func(i httptrace.GotConnInfo) { c.noteIP(i.Conn.RemoteAddr(), host) },
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second, Control: probeControl}).DialContext(ctx, "tcp4", addr)
		},
		TLSHandshakeTimeout: 10 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rctx := httptrace.WithClientTrace(ctx, trace)
	req, _ := http.NewRequestWithContext(rctx, "GET", "https://"+host+"/", nil)
	req.Header.Set("User-Agent", "pingocchio/1.0")
	start := time.Now()
	resp, err := client.Do(req)
	if err == nil {
		_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 2<<20))
		resp.Body.Close()
	}
	total := msSince(start)
	mu.Lock()
	defer mu.Unlock()
	d := func(a, b time.Time) (float64, bool) {
		if a.IsZero() || b.IsZero() {
			return 0, false
		}
		return float64(b.Sub(a).Microseconds()) / 1000, true
	}
	phase := func(kind string, a, b time.Time) {
		if v, ok := d(a, b); ok {
			c.st.Add(Sample{TS: start, Kind: kind, Target: host, OK: true, MS: v})
		}
	}
	if err != nil && (c.offline.Load() || noLocalNetwork(err)) {
		return
	}
	// Phase timings describe a fetch that completed. A failed fetch is
	// recorded once, as a failure, with the stage it died in.
	if err == nil {
		phase("http_dns", dnsS, dnsE)
		phase("http_tcp", conS, conE)
		phase("http_tls", tlsS, tlsE)
		phase("http_ttfb", start, first)
	}
	s := Sample{TS: start, Kind: "http_total", Target: host, OK: err == nil, MS: total}
	if err != nil {
		stage := "http"
		switch {
		case !dnsS.IsZero() && dnsE.IsZero():
			stage = "dns"
		case !conS.IsZero() && conE.IsZero():
			stage = "tcp"
		case !tlsS.IsZero() && tlsE.IsZero():
			stage = "tls"
		case first.IsZero():
			stage = "ttfb"
		}
		s.Err = stage + ": " + shortErr(err)
	}
	c.st.Add(s)
}

// ---------- keep-alive heartbeat: detects stalls and silent connection drops ----------

func (c *Collector) heartbeatLoop(ctx context.Context, url string) {
	tr := &http.Transport{
		ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 1, IdleConnTimeout: 0,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second, Control: probeControl}).DialContext(ctx, "tcp4", addr)
		},
	}
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	label := strings.TrimPrefix(url, "https://")
	if i := strings.Index(label, "/"); i > 0 {
		label = label[:i]
	}
	had := false
	for sleepTick(ctx, 5*time.Second) {
		var reused bool
		trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused; c.noteIP(i.Conn.RemoteAddr(), label) }}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", url, nil)
		req.Header.Set("User-Agent", "pingocchio/1.0")
		start := time.Now()
		resp, err := client.Do(req)
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			resp.Body.Close()
		}
		c.add("heartbeat", label, start, err)
		if err != nil {
			tr.CloseIdleConnections()
			continue
		}
		if had && !reused {
			c.st.Event("reconnect", label+": kept-alive connection was dropped and re-established")
		}
		had = true
	}
}

// ---------- path: traceroute + public IP ----------

func (c *Collector) pathLoop(ctx context.Context) {
	for {
		c.runTrace("periodic", 0)
		c.checkPublicIP()
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Minute):
		}
	}
}

type hop struct {
	n  int
	ip string
	ms string
}

func traceroute(target string) ([]hop, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "traceroute", "-n", "-q", "1", "-w", "1", "-m", "15", target).CombinedOutput()
	var hops []hop
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		var n int
		if _, e := fmt.Sscanf(f[0], "%d", &n); e != nil {
			continue
		}
		h := hop{n: n, ip: f[1]}
		if len(f) >= 3 {
			h.ms = f[2]
		}
		hops = append(hops, h)
	}
	return hops, string(out), err
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func (c *Collector) runTrace(why string, incident int64) {
	if !c.traceMu.TryLock() {
		return
	}
	defer c.traceMu.Unlock()
	hops, out, err := traceroute("1.1.1.1")
	if err != nil && len(hops) == 0 {
		log.Printf("traceroute: %v", err)
		return
	}
	detail := fmt.Sprintf("reason=%s incident=%d\n%s", why, incident, out)
	c.st.Event("traceroute", detail)
	for _, h := range hops {
		if h.n >= 2 && h.ip != "*" && h.ip != c.cfg.Gateway {
			if old := c.ispHop.Load().(string); old != h.ip {
				c.ispHop.Store(h.ip)
				c.st.Event("isp-hop", fmt.Sprintf("first ISP hop is now %s (was %q)", h.ip, old))
				if ip := net.ParseIP(h.ip); ip != nil && cgnat.Contains(ip) {
					c.st.Event("cgnat", h.ip+" is in 100.64.0.0/10: carrier-grade NAT is in the path")
				}
				log.Printf("first ISP hop: %s", h.ip)
			}
			break
		}
	}
}

func (c *Collector) checkPublicIP() {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	ip := strings.TrimSpace(string(b))
	if net.ParseIP(ip) == nil {
		return
	}
	if old := c.publicIP.Load().(string); old != ip {
		c.publicIP.Store(ip)
		c.st.Event("public-ip", fmt.Sprintf("public IP is %s (was %q)", ip, old))
		c.st.setMeta("public_ip", ip)
	}
}
