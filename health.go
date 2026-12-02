package main

import (
	"fmt"
	"strings"
	"time"
)

// Tile is one at-a-glance verdict per layer.
type Tile struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Status  string `json:"status"` // good, watch, bad, na
	Value   string `json:"value"`
	Detail  string `json:"detail"`
	Explain string `json:"explain"`
}

type kindTotals struct {
	n, fails, slow int
	p95, max       float64
	worstTarget    string
}

func totals(rows []SummaryRow, match func(SummaryRow) bool) kindTotals {
	var t kindTotals
	for _, r := range rows {
		if !match(r) {
			continue
		}
		t.n += r.N
		t.fails += r.Fails
		t.slow += r.Slow
		if r.P95 > t.p95 {
			t.p95, t.worstTarget = r.P95, r.Target
		}
		if r.Max > t.max {
			t.max = r.Max
		}
	}
	return t
}

func (t kindTotals) failPct() float64 {
	if t.n == 0 {
		return 0
	}
	return 100 * float64(t.fails) / float64(t.n)
}
func (t kindTotals) slowPct() float64 {
	if t.n == 0 {
		return 0
	}
	return 100 * float64(t.slow) / float64(t.n)
}

func status(bad, watch bool) string {
	switch {
	case bad:
		return "bad"
	case watch:
		return "watch"
	}
	return "good"
}

func health(b *Bundle) []Tile {
	var out []Tile
	gw := totals(b.Summary, func(r SummaryRow) bool { return r.Kind == "icmp" && r.Target == "gateway" })
	wan := totals(b.Summary, func(r SummaryRow) bool { return r.Kind == "icmp" && r.Target != "gateway" })
	worstWanLoss := 0.0
	for _, r := range b.Summary {
		if r.Kind == "icmp" && r.Target != "gateway" && r.FailPct > worstWanLoss {
			worstWanLoss = r.FailPct
		}
	}
	slowFailed := func(t kindTotals) string {
		return fmt.Sprintf("%s slow, %s failed", commas(t.slow), commas(t.fails))
	}

	if gw.n > 0 {
		t := Tile{ID: "lan", Title: laneTitles["lan"],
			Status: status(gw.failPct() >= 2 || gw.p95 >= 100, gw.failPct() >= 0.5 || gw.p95 >= 40),
			Value:  fmtMS(gw.p95), Detail: fmt.Sprintf("%.2f%% loss", gw.failPct()),
			Explain: "Ping to your own router, once a second. This is the control measurement: trouble here is inside the home (Wi-Fi, cabling or the router), not the ISP."}
		if st := b.Stalls; st != nil {
			t.Explain = "Ping to your own router once a second, and ten times a second to catch stalls too brief for the slower ping to land in. This is the control measurement: trouble here is inside the home (Wi-Fi, cabling or the router), not the ISP."
			if st.N > 0 {
				t.Detail += ", " + st.short()
			}
			if st.worthNoting() && t.Status == "good" {
				t.Status = "watch"
			}
			if st.HeldPct >= 1 {
				t.Status = "bad"
			}
		}
		out = append(out, t)
	}
	if wan.n > 0 {
		explain := "Ping beyond your router: the first ISP router and two public servers."
		if gw.n > 0 {
			if worstWanLoss <= gw.failPct()+0.2 {
				explain += " Loss here matches the home network, so it starts inside the home."
			} else {
				explain += fmt.Sprintf(" Loss beyond the router (%.2f%%) exceeds the home network (%.2f%%); the extra loss is on the ISP side.", worstWanLoss, gw.failPct())
			}
		}
		out = append(out, Tile{ID: "isp", Title: laneTitles["isp"],
			// Judge only the loss the home network does not already explain.
			Status: status(worstWanLoss-gw.failPct() >= 2 || wan.p95 >= 150, worstWanLoss-gw.failPct() >= 0.5 || wan.p95 >= 80),
			Value:  fmtMS(wan.p95), Detail: fmt.Sprintf("%.2f%% loss", worstWanLoss), Explain: explain})
	}
	dns := totals(b.Summary, func(r SummaryRow) bool { return r.Kind == "dns" })
	if dns.n > 0 {
		out = append(out, Tile{ID: "dns", Title: laneTitles["dns"],
			Status: status(dns.failPct() >= 1 || dns.slowPct() >= 2, dns.fails > 0 || dns.slow > 0),
			Value:  fmtMS(dns.p95), Detail: slowFailed(dns),
			Explain: "Name lookups against three public resolvers every 5 seconds. A lookup happens before every new page or connection, so slow DNS feels like a pause before anything starts loading. Slow means 300 ms or more."})
	}
	tcp := totals(b.Summary, func(r SummaryRow) bool { return r.Kind == "tcp" })
	if tcp.n > 0 {
		out = append(out, Tile{ID: "tcp", Title: laneTitles["tcp"],
			Status: status(tcp.failPct() >= 1 || tcp.slowPct() >= 1, tcp.fails > 0 || tcp.slow > 0),
			Value:  fmtMS(tcp.p95), Detail: slowFailed(tcp),
			Explain: "Opening a TCP connection to five well-known services every 5 seconds. A connection that takes 1 second or more had its first packet lost and resent, a kind of loss ping often misses."})
	}
	web := totals(b.Summary, func(r SummaryRow) bool { return r.Kind == "http_total" })
	if web.n > 0 {
		out = append(out, Tile{ID: "web", Title: laneTitles["web"],
			Status: status(web.failPct() >= 1, web.fails > 0 || web.p95 >= 3000),
			Value:  fmtMS(web.p95), Detail: fmt.Sprintf("%s failed", commas(web.fails)),
			Explain: "Fetching five sites' front pages on fresh connections every 15 seconds, timed through DNS, connect, TLS and first byte."})
	}
	hb := totals(b.Summary, func(r SummaryRow) bool { return r.Kind == "heartbeat" })
	reconnects := 0
	for _, e := range b.Events {
		if e.Kind == "reconnect" {
			reconnects++
		}
	}
	if hb.n > 0 {
		// Servers close long-lived connections on their own now and then, so a
		// few drops are normal; more than one an hour is worth a look.
		hours := max(float64(hb.n)*5/3600/2, 1) // two heartbeat targets every 5 s
		out = append(out, Tile{ID: "open", Title: laneTitles["open"],
			Status: status(hb.failPct() >= 1 || hb.slowPct() >= 1, hb.fails > 0 || hb.slow > 0 || float64(reconnects) > hours),
			Value:  fmtMS(hb.p95), Detail: fmt.Sprintf("%s stalled, %s dropped", commas(hb.fails+hb.slow), commas(reconnects)),
			Explain: "A request every 5 seconds on a connection that stays open, the way video calls, streams and games work. Stalls or silent drops here break them even when new connections look fine."})
	}
	if len(b.LoadTests) > 0 {
		worst := b.LoadTests[0]
		rank := map[string]int{"A+": 0, "A": 1, "B": 2, "C": 3, "D": 4, "F": 5, "?": -1}
		for _, r := range b.LoadTests {
			if rank[r.Grade] > rank[worst.Grade] {
				worst = r
			}
		}
		st := "good"
		if rank[worst.Grade] >= 4 {
			st = "bad"
		} else if rank[worst.Grade] >= 2 {
			st = "watch"
		}
		out = append(out, Tile{ID: "load", Title: laneTitles["load"], Status: st,
			Value:   "Grade " + worst.Grade,
			Detail:  fmt.Sprintf("+%.0f ms when busy", max(worst.DownP95, worst.UpP95)-worst.IdleP50),
			Explain: fmt.Sprintf("How far latency climbs while the line is full (bufferbloat), tested every 6 hours. Worst of %s: %.0f Mbps down, %.0f Mbps up. A big rise makes calls and games lag whenever anyone downloads or uploads.", plural(len(b.LoadTests), "test"), worst.DownMbps, worst.UpMbps)})
	} else {
		out = append(out, Tile{ID: "load", Title: laneTitles["load"], Status: "na", Value: "Not tested", Detail: "runs every 6 hours",
			Explain: "How far latency climbs while the line is full (bufferbloat). No test fell inside this period."})
	}
	router := Tile{ID: "router", Title: laneTitles["router"], Explain: "Read from the router over UPnP: WAN link drops, session restarts, the router's own WAN address and its traffic counters."}
	if b.Info["router"] == "" {
		router.Status, router.Value = "na", "Not available"
		router.Detail = "no UPnP answer"
		if d := b.Info["router_status"]; d != "" {
			router.Explain += " " + strings.TrimPrefix(d, "router stats unavailable: ") + "."
		}
	} else {
		n := 0
		for _, e := range b.Events {
			if e.Kind == "wan-reconnect" || e.Kind == "wan-link" || e.Kind == "wan-status" {
				n++
			}
		}
		router.Status = status(n >= 2, n == 1)
		router.Value = "No drops"
		if n > 0 {
			router.Value = plural(n, "drop")
		}
		router.Detail = "WAN link"
		router.Explain += " Router: " + b.Info["router"] + "."
	}
	out = append(out, router)
	return out
}

var methodology = []string{
	"Ping (ICMP) once a second to the home router, the first ISP router, 1.1.1.1 and 8.8.8.8. The home router is the control: a problem seen beyond it but not at it starts outside the home.",
	"Ping ten times a second to the home router as well. Each second's slowest reply is kept, and any moment the link holds packets for 50 ms or more is recorded as a stall with its length. A stall shorter than a second is invisible to a ping sent once a second except by luck.",
	"DNS lookups every 5 s against 1.1.1.1, 9.9.9.9 and 8.8.8.8 (and the router when reachable), for a cached name and a random uncached name.",
	"TCP connection setup to port 443 every 5 s on five well-known services, using pre-resolved addresses so DNS is excluded. A connect of 1 s or more means the first packet was lost and retransmitted.",
	"HTTPS page fetches every 15 s on fresh connections, timed by phase: DNS, TCP connect, TLS handshake, first byte and total.",
	"A request every 5 s on one long-lived connection, to catch stalls and connections silently dropped by network equipment.",
	"Traceroute every 15 minutes and at the start of each incident; the public IP is checked every 15 minutes.",
	"A rolling packet capture of pingocchio's own test traffic (headers only, never other traffic on the computer). When an incident opens, the packets from 90 seconds before it to a few minutes after are saved and analysed for lost and resent packets, late replies, resets and router error messages.",
	"Latency under load every 6 hours: ping while saturating the download and then the upload (speed.cloudflare.com). These windows are excluded from incident detection.",
	"Each minute is checked against thresholds: ping loss of 5% or more or p95 of 150 ms or more beyond the router; any DNS lookup, page fetch or request on the open connection that got no answer; any TCP connect that failed or took 1 s or more; and two or more slow answers of one kind in the minute (DNS at 300 ms, a page at 3 s in total or 1.5 s to first byte, the open connection at 1 s). One slow answer on its own opens nothing. Flagged minutes within 3 minutes of each other form one incident.",
	"A minute that rests on one probe that lost a packet or got no answer, with everything else clean, is recorded as a one-off: a real delay of a second or so, and too little to attribute to a resolver, a site or the line.",
	"An incident is attributed to the home network when the router itself is degraded (loss of 10% or more or p95 of 60 ms or more). Every failed or slow probe is also checked against the stalls on the link to the home router: one sent in the instant of a stall is the home network's doing, and the minute is judged on what is left.",
	"DNS trouble confined to some resolvers, while at least as many others answered on time in the same minute, is attributed to those resolvers and not to the line.",
	"Time when the computer slept or the collector was not running is marked as not monitored and never counted as an outage.",
}

// ticket renders plain text ready to paste into a support chat or email.
func ticket(b *Bundle, tiles []Tile) string {
	var w strings.Builder
	zone, off := time.Now().Zone()
	tf := "2006-01-02 15:04"
	fmt.Fprintf(&w, "Internet connection quality evidence\n")
	fmt.Fprintf(&w, "Period: %s to %s (%s, UTC%+03d:00)\n", time.UnixMilli(b.From).Format(tf), time.UnixMilli(b.To).Format(tf), zone, off/3600)
	fmt.Fprintf(&w, "Measured continuously by pingocchio on a computer on the home network.\n")
	var ids []string
	if v := b.Info["public_ip"]; v != "" {
		ids = append(ids, "public IP "+v)
	}
	if v := b.Info["gateway"]; v != "" {
		ids = append(ids, "home router "+v)
	}
	if v := b.Info["isp_hop_ip"]; v != "" {
		ids = append(ids, "first ISP hop "+v)
	}
	if len(ids) > 0 {
		fmt.Fprintf(&w, "%s.\n", strings.Join(ids, ", "))
	}
	label := map[string]string{"good": "OK", "watch": "WATCH", "bad": "PROBLEM", "na": "N/A"}
	fmt.Fprintf(&w, "\nVerdict: %s. %s\n", b.Verdict.Title, b.Verdict.Sub)
	if len(b.Notes) > 0 {
		fmt.Fprintf(&w, "\nWhat stands out\n")
		for _, n := range b.Notes {
			fmt.Fprintf(&w, "- %s. %s\n", n.Title, n.Detail)
		}
	}
	fmt.Fprintf(&w, "\nSummary by layer\n")
	for _, t := range tiles {
		if t.ID == "load" || t.ID == "router" || t.Status == "na" {
			fmt.Fprintf(&w, "- %s: %s. %s, %s\n", t.Title, label[t.Status], t.Value, t.Detail)
		} else {
			fmt.Fprintf(&w, "- %s: %s. 95th percentile %s, %s\n", t.Title, label[t.Status], t.Value, t.Detail)
		}
	}
	fmt.Fprintf(&w, "\nFindings\n")
	for _, f := range b.Findings {
		fmt.Fprintf(&w, "- %s\n", f)
	}
	fmt.Fprintf(&w, "\nIncidents (%d, most recent first)\n", len(b.Incidents))
	if len(b.Incidents) == 0 {
		fmt.Fprintf(&w, "- none\n")
	}
	for i, inc := range b.Incidents {
		if i == 30 {
			fmt.Fprintf(&w, "- ... %d more in the attached report\n", len(b.Incidents)-30)
			break
		}
		first := strings.SplitN(inc.Reasons, "\n", 2)[0]
		fmt.Fprintf(&w, "- %s to %s (%d min), %s: %s\n", time.UnixMilli(inc.Start).Format(tf), time.UnixMilli(inc.End).Format("15:04"),
			(inc.End-inc.Start)/60000, classLabel(inc.Class), first)
	}
	if len(b.Captures) > 0 {
		fmt.Fprintf(&w, "\nWhat the packets show (%s, most recent first)\n", plural(len(b.Captures), "capture"))
		for i, c := range b.Captures {
			if i == 5 {
				fmt.Fprintf(&w, "- ... %d more in the attached report\n", len(b.Captures)-5)
				break
			}
			what := "captured on request"
			if c.Incident > 0 {
				what = fmt.Sprintf("incident %d", c.Incident)
			}
			fmt.Fprintf(&w, "- %s, %s, %s packets:\n", time.UnixMilli(c.Start).Format(tf), what, commas(c.Packets))
			for _, in := range c.Analysis.Insights {
				if in.Level == "bad" || in.Level == "watch" {
					fmt.Fprintf(&w, "    %s. %s\n", in.Title, in.Detail)
				}
			}
		}
	}
	fmt.Fprintf(&w, "\nHow this was measured\n")
	for _, m := range methodology {
		fmt.Fprintf(&w, "- %s\n", m)
	}
	fmt.Fprintf(&w, "\nThe full report with charts, per-minute data (CSV) and SHA-256 checksums is attached.\n")
	return w.String()
}
