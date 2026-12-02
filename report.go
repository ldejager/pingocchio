package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func parseWhen(s string, def time.Time) time.Time {
	if s == "" {
		return def
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02 15:04", "2006-01-02"} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t
		}
	}
	var days int
	if _, err := fmt.Sscanf(s, "%dd", &days); err == nil && strings.HasSuffix(s, "d") {
		return time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	}
	if d, err := time.ParseDuration(s); err == nil {
		return time.Now().Add(-d)
	}
	log.Fatalf("cannot parse time %q (use 2006-01-02, 2006-01-02T15:04 or a duration like 24h)", s)
	return def
}

func reportCmd(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	db := fs.String("db", defaultDB(), "SQLite database path")
	fromS := fs.String("from", "24h", "start: date, date-time, or how far back from now (24h, 7d)")
	toS := fs.String("to", "", "end (default now)")
	out := fs.String("out", ".", "output directory")
	agg := fs.String("agg", "max", "latency aggregation per chart interval: max or avg")
	fs.Parse(args)

	now := time.Now()
	from := parseWhen(*fromS, now.Add(-24*time.Hour))
	to := parseWhen(*toS, now)
	st, err := OpenStore(*db)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	ev, err := st.evidence(from.UnixMilli(), to.UnixMilli(), *agg)
	if err != nil {
		log.Fatal(err)
	}
	os.MkdirAll(*out, 0o755)
	htmlPath := filepath.Join(*out, ev.stem+".html")
	zipPath := filepath.Join(*out, ev.stem+".zip")
	if err := os.WriteFile(htmlPath, ev.html, 0o644); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(zipPath, ev.zip, 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Println("Evidence written:")
	for _, p := range []string{htmlPath, zipPath} {
		abs, _ := filepath.Abs(p)
		fmt.Println("  " + abs)
	}
	fmt.Println("\nThe zip holds the report, CSV data, ticket.txt and SHA256SUMS. Ticket text:")
	fmt.Println(ev.bundle.Ticket)
}

type evidencePack struct {
	stem   string
	html   []byte
	zip    []byte
	bundle *Bundle
}

func f1(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }

func csvBytes(header []string, fill func(func(...string))) []byte {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write(header)
	fill(func(v ...string) { w.Write(v) })
	w.Flush()
	return buf.Bytes()
}

// evidence builds everything a support agent needs for one period: the
// self-contained HTML report and a zip with CSV data, ticket text and checksums.
func (s *Store) evidence(from, to int64, agg string) (*evidencePack, error) {
	if agg == "" {
		agg = "max"
	}
	b, err := s.bundle(from, to, agg, true)
	if err != nil {
		return nil, err
	}
	b.Static = true
	page, err := renderPage(b)
	if err != nil {
		return nil, err
	}
	ft, tt := time.UnixMilli(from), time.UnixMilli(to)
	stem := fmt.Sprintf("pingocchio-%s_to_%s", ft.Format("20060102-1504"), tt.Format("20060102-1504"))
	rfc := func(ms int64) string { return time.UnixMilli(ms).Format(time.RFC3339) }

	files := []struct {
		name string
		data []byte
	}{
		{"report.html", page},
		{"ticket.txt", []byte(b.Ticket)},
		{"summary.csv", csvBytes([]string{"layer", "target", "samples", "failures", "fail_pct", "slow_count", "slow_threshold_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms", "top_error"}, func(w func(...string)) {
			for _, r := range b.Summary {
				w(r.Kind, r.Target, fmt.Sprint(r.N), fmt.Sprint(r.Fails), fmt.Sprintf("%.2f", r.FailPct), fmt.Sprint(r.Slow), fmt.Sprint(r.SlowMS),
					f1(r.P50), f1(r.P95), f1(r.P99), f1(r.Max), r.TopErr)
			}
		})},
		{"incidents.csv", csvBytes([]string{"id", "start", "end", "minutes", "likely_cause", "evidence"}, func(w func(...string)) {
			for _, i := range b.Incidents {
				w(fmt.Sprint(i.ID), rfc(i.Start), rfc(i.End), fmt.Sprint((i.End-i.Start)/60000), classLabel(i.Class), i.Reasons)
			}
		})},
		{"loadtests.csv", csvBytes([]string{"start", "end", "down_mbps", "up_mbps", "idle_p50_ms", "download_p50_ms", "download_p95_ms", "upload_p50_ms", "upload_p95_ms", "loss_pct", "grade", "error"}, func(w func(...string)) {
			for _, l := range b.LoadTests {
				w(rfc(l.Start), rfc(l.End), f1(l.DownMbps), f1(l.UpMbps), f1(l.IdleP50), f1(l.DownP50), f1(l.DownP95), f1(l.UpP50), f1(l.UpP95), f1(l.LossPct), l.Grade, l.Err)
			}
		})},
		{"events.csv", csvBytes([]string{"time", "event", "detail"}, func(w func(...string)) {
			for _, e := range b.Events {
				w(rfc(e.TS), e.Kind, e.Detail)
			}
		})},
		{"stalls.csv", csvBytes([]string{"time", "held_ms", "pings_caught", "pings_lost"}, func(w func(...string)) {
			for _, x := range b.stallList {
				w(time.UnixMilli(x.At).Format("2006-01-02T15:04:05.000Z07:00"), f1(x.MS), fmt.Sprint(x.Pings), fmt.Sprint(x.Lost))
			}
		})},
		{"not-monitored.csv", csvBytes([]string{"start", "end", "minutes"}, func(w func(...string)) {
			for _, g := range b.Gaps {
				w(rfc(g.Start), rfc(g.End), fmt.Sprint((g.End-g.Start)/60000))
			}
		})},
		{"minutes.csv", csvBytes([]string{"minute", "layer", "target", "samples", "failures", "slow", "p50", "p95", "p99", "max"}, func(w func(...string)) {
			rows, err := s.db.Query("SELECT minute,kind,target,n,fails,slow,p50,p95,p99,max FROM rollup_1m WHERE minute>=? AND minute<? ORDER BY minute,kind,target", from, to)
			if err != nil {
				return
			}
			defer rows.Close()
			for rows.Next() {
				var m int64
				var k, t string
				var n, f, sl int
				var p50, p95, p99, mx float64
				rows.Scan(&m, &k, &t, &n, &f, &sl, &p50, &p95, &p99, &mx)
				w(rfc(m), k, t, fmt.Sprint(n), fmt.Sprint(f), fmt.Sprint(sl), f1(p50), f1(p95), f1(p99), f1(mx))
			}
		})},
	}
	// Packet captures: the analysis as text, and the pcap files themselves
	// for anyone who wants to open them in Wireshark.
	if len(b.Captures) > 0 {
		var txt strings.Builder
		var pcapBytes int64
		for _, c := range b.Captures {
			what := "captured on request"
			if c.Incident > 0 {
				what = fmt.Sprintf("incident %d", c.Incident)
			}
			name := ""
			if c.HasFile && pcapBytes+c.Bytes <= 64<<20 {
				if data, err := os.ReadFile(c.File); err == nil {
					name = "captures/" + filepath.Base(c.File)
					pcapBytes += int64(len(data))
					files = append(files, struct {
						name string
						data []byte
					}{name, data})
				}
			}
			fmt.Fprintf(&txt, "Capture %s to %s (%s)", rfc(c.Start), time.UnixMilli(c.End).Format("15:04:05"), what)
			if name != "" {
				fmt.Fprintf(&txt, ", file %s", name)
			}
			fmt.Fprintf(&txt, "\n%s\n", c.Analysis.text())
		}
		files = append(files, struct {
			name string
			data []byte
		}{"packet-analysis.txt", []byte(txt.String())})
	}
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	var sums strings.Builder
	for _, f := range files {
		h := sha256.Sum256(f.data)
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), f.name)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: stem + "/" + f.name, Method: zip.Deflate, Modified: time.Now()})
		if err != nil {
			return nil, err
		}
		w.Write(f.data)
	}
	w, _ := zw.CreateHeader(&zip.FileHeader{Name: stem + "/SHA256SUMS", Method: zip.Deflate, Modified: time.Now()})
	w.Write([]byte(sums.String()))
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return &evidencePack{stem: stem, html: page, zip: zbuf.Bytes(), bundle: b}, nil
}

// findings turns the numbers into plain sentences a support agent can follow.
func findings(b *Bundle) []string {
	var out []string
	period := b.To - b.From
	var gapMS int64
	for _, g := range b.Gaps {
		s, e := max(g.Start, b.From), min(g.End, b.To)
		if e > s {
			gapMS += e - s
		}
	}
	if period > 0 {
		out = append(out, fmt.Sprintf("Monitored %.1f%% of the period (%s). Unmonitored time is excluded, never counted as an outage.",
			100*float64(max(period-gapMS, 0))/float64(period), fmtDur(period)))
	}

	byClass := map[string][2]int64{}
	for _, i := range b.Incidents {
		v := byClass[i.Class]
		v[0]++
		v[1] += i.End - i.Start
		byClass[i.Class] = v
	}
	if len(b.Incidents) == 0 {
		out = append(out, "No degraded minutes detected in this period.")
	} else {
		classes := make([]string, 0, len(byClass))
		for k := range byClass {
			classes = append(classes, k)
		}
		sort.Strings(classes)
		var parts []string
		for _, k := range classes {
			parts = append(parts, fmt.Sprintf("%s: %d (%s)", classLabel(k), byClass[k][0], fmtDur(byClass[k][1])))
		}
		out = append(out, fmt.Sprintf("%s of degraded service. %s.", plural(len(b.Incidents), "incident"), strings.Join(parts, "; ")))
	}

	get := func(kind, target string) *SummaryRow {
		for i := range b.Summary {
			if b.Summary[i].Kind == kind && b.Summary[i].Target == target {
				return &b.Summary[i]
			}
		}
		return nil
	}
	if gw := get("icmp", "gateway"); gw != nil && gw.N > 0 {
		var wanParts []string
		for _, r := range b.Summary {
			if r.Kind == "icmp" && r.Target != "gateway" && r.N > 0 {
				wanParts = append(wanParts, fmt.Sprintf("%s %.2f%% loss, p95 %.0fms", r.Target, r.FailPct, r.P95))
			}
		}
		out = append(out, fmt.Sprintf("Local control: gateway ping %.2f%% loss, p95 %.0fms. Beyond the router: %s.", gw.FailPct, gw.P95, strings.Join(wanParts, "; ")))
	}
	if st := b.Stalls; st != nil {
		line := fmt.Sprintf("Link to the home router, pinged ten times a second for %.1f h: ", st.Hours)
		if st.N == 0 {
			line += "no stall of 50 ms or more."
		} else {
			lost := "no ping lost in them"
			if st.Lost > 0 {
				lost = plural(st.Lost, "ping") + " lost in them"
			}
			line += fmt.Sprintf("%s stalls (%s), typically %s, longest %s, %s.", commas(st.N), st.rate(), fmtMS(st.Typical), fmtMS(st.Worst), lost)
			if st.Period > 0 {
				line += fmt.Sprintf(" They recur every %s (%s of them on the beat), which is a timer, not the line.", fmtPeriod(st.Period), commas(st.OnBeat))
			}
		}
		out = append(out, line)
	}
	var dnsParts []string
	for _, r := range b.Summary {
		if r.Kind == "dns" && strings.HasSuffix(r.Target, "/uncached") {
			dnsParts = append(dnsParts, fmt.Sprintf("%s %d failed of %d (%.2f%%), p95 %.0fms, max %.0fms",
				strings.TrimSuffix(r.Target, "/uncached"), r.Fails, r.N, r.FailPct, r.P95, r.Max))
		}
	}
	if len(dnsParts) > 0 {
		out = append(out, "DNS (uncached lookups): "+strings.Join(dnsParts, "; ")+".")
	}
	if o := dnsOutlier(b); o != "" {
		out = append(out, o)
	}
	if o := incidentRhythm(b); o != "" {
		out = append(out, o)
	}
	var tcpN, tcpSlow, tcpFail int
	for _, r := range b.Summary {
		if r.Kind == "tcp" {
			tcpN += r.N
			tcpSlow += r.Slow
			tcpFail += r.Fails
		}
	}
	if tcpN > 0 {
		line := fmt.Sprintf("TCP: %d of %d connection attempts took 1s or longer (a SYN packet was lost and retransmitted) and %d failed outright.", tcpSlow, tcpN, tcpFail)
		if lf := b.lostFirst; lf != nil && lf.n > 0 {
			// Loss the home network explains is kept apart from loss it does not.
			if home := lf.atStall + lf.onBeat; home > 0 {
				line += fmt.Sprintf(" %d of the %d were sent while the link to the home router was stalled, which is loss inside the home.", home, lf.n)
			}
			if lf.ownLoad > 0 {
				line += fmt.Sprintf(" %d fell inside pingocchio's own load tests.", lf.ownLoad)
			}
			line += fmt.Sprintf(" %d had no local cause in sight.", lf.alone())
		} else if tcpSlow > 0 {
			line += " Ping does not show this loss."
		}
		out = append(out, line)
	}
	var hN, hF int
	stages := map[string]int{}
	for _, r := range b.Summary {
		if r.Kind == "http_total" {
			hN += r.N
			hF += r.Fails
			if r.TopErr != "" {
				stages[strings.SplitN(r.TopErr, ":", 2)[0]] += r.Fails
			}
		}
	}
	if hN > 0 {
		s := fmt.Sprintf("HTTPS: %d of %d fresh page fetches failed", hF, hN)
		if len(stages) > 0 {
			var p []string
			for k, v := range stages {
				p = append(p, fmt.Sprintf("%s stage %d", k, v))
			}
			sort.Strings(p)
			s += " (" + strings.Join(p, ", ") + ")"
		}
		out = append(out, s+".")
	}
	var hbN, hbF int
	for _, r := range b.Summary {
		if r.Kind == "heartbeat" {
			hbN += r.N
			hbF += r.Fails
		}
	}
	reconnects := 0
	for _, e := range b.Events {
		if e.Kind == "reconnect" {
			reconnects++
		}
	}
	if hbN > 0 {
		out = append(out, fmt.Sprintf("Open connections: %d of %d requests on an established connection failed or stalled, and %s dropped and re-established.", hbF, hbN, plural(reconnects, "connection was", "connections were")))
	}
	if len(b.Captures) > 0 {
		problems := map[string]int{}
		var order []string
		for _, c := range b.Captures {
			seen := map[string]bool{}
			for _, in := range c.Analysis.Insights {
				if in.Level != "bad" {
					continue
				}
				// Group by the kind of finding, counting each capture once.
				key := insightKind(in.Title)
				if seen[key] {
					continue
				}
				seen[key] = true
				if problems[key] == 0 {
					order = append(order, key)
				}
				problems[key]++
			}
		}
		line := fmt.Sprintf("Packet capture: %s analysed.", plural(len(b.Captures), "capture"))
		if len(order) == 0 {
			line += " None showed lost packets, resets or router errors in pingocchio's test traffic."
		} else {
			var parts []string
			for _, k := range order {
				parts = append(parts, fmt.Sprintf("%s (in %s)", k, plural(problems[k], "capture")))
			}
			line += " Seen in the packets: " + strings.Join(parts, "; ") + "."
		}
		out = append(out, line)
	}
	if len(b.LoadTests) > 0 {
		worst := b.LoadTests[0]
		rank := map[string]int{"A+": 0, "A": 1, "B": 2, "C": 3, "D": 4, "F": 5, "?": -1}
		for _, r := range b.LoadTests {
			if rank[r.Grade] > rank[worst.Grade] {
				worst = r
			}
		}
		out = append(out, fmt.Sprintf("Latency under load: %s. Worst at %s: %s.", plural(len(b.LoadTests), "test"),
			time.UnixMilli(worst.Start).Format("Jan 2 15:04"), describeLoad(&worst)))
	}
	if r := b.Info["router"]; r != "" {
		var wanEv []string
		for _, e := range b.Events {
			if e.Kind == "wan-reconnect" || e.Kind == "wan-link" || e.Kind == "wan-status" {
				wanEv = append(wanEv, time.UnixMilli(e.TS).Format("Jan 2 15:04")+" "+e.Detail)
			}
		}
		if len(wanEv) == 0 {
			out = append(out, "Router ("+r+") reported no WAN link drops or session restarts.")
		} else {
			out = append(out, fmt.Sprintf("Router (%s) reported %d WAN events: %s.", r, len(wanEv), strings.Join(wanEv, "; ")))
		}
	}
	if c := b.Info["cgnat"]; c != "" {
		out = append(out, "Carrier-grade NAT detected: "+c+".")
	}
	if b.Approx {
		out = append(out, "Percentiles for periods older than 7 days are approximated from 1-minute rollups; failure counts are exact.")
	}
	return out
}

func classLabel(c string) string {
	labels := map[string]string{"lan": "local network/Wi-Fi", "isp": "ISP network", "dns": "DNS", "dns-router": "router DNS forwarding", "resolver": "individual DNS resolvers", "destination": "single destination", "one-off": "one-off (a single lost packet or unanswered probe)"}
	var parts []string
	for _, p := range strings.Split(c, "+") {
		if l, ok := labels[p]; ok {
			parts = append(parts, l)
		} else {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, " + ")
}

func fmtDur(ms int64) string {
	d := time.Duration(ms) * time.Millisecond
	if d >= 24*time.Hour {
		return fmt.Sprintf("%.1f days", d.Hours()/24)
	}
	if d >= time.Hour {
		return fmt.Sprintf("%.1f h", d.Hours())
	}
	return fmt.Sprintf("%d min", int(d.Minutes()))
}

// plural renders "1 incident" / "3 incidents"; an explicit plural form may follow.
func plural(n int, one string, many ...string) string {
	if n == 1 {
		return "1 " + one
	}
	if len(many) > 0 {
		return fmt.Sprintf("%d %s", n, many[0])
	}
	return fmt.Sprintf("%d %ss", n, one)
}

type resolverStat struct {
	name     string
	n, fails int
}

func (r resolverStat) rate() float64 { return 100 * float64(r.fails) / float64(max(r.n, 1)) }

func (r resolverStat) label() string {
	if r.name == "router" {
		return "the home router's DNS"
	}
	return r.name
}

// dnsOutliers finds resolvers that fail far more often than the best one. A
// lossy resolver among the ones a computer uses shows up as multi-second stalls.
func dnsOutliers(b *Bundle) (bad []resolverStat, best resolverStat) {
	by := map[string]*resolverStat{}
	for _, r := range b.Summary {
		if r.Kind != "dns" {
			continue
		}
		server := strings.SplitN(r.Target, "/", 2)[0]
		if by[server] == nil {
			by[server] = &resolverStat{name: server}
		}
		by[server].n += r.N
		by[server].fails += r.Fails
	}
	var list []resolverStat
	for _, s := range by {
		if s.n >= 200 {
			list = append(list, *s)
		}
	}
	if len(list) < 3 {
		return nil, best
	}
	sort.Slice(list, func(i, j int) bool { return list[i].rate() < list[j].rate() })
	// Compare against the middle of the pack, not a single lucky resolver.
	best = list[(len(list)-1)/2]
	for _, s := range list {
		if s.rate() >= 0.3 && s.rate() >= 3*(best.rate()+0.02) {
			bad = append(bad, s)
		}
	}
	return bad, best
}

func dnsOutlier(b *Bundle) string {
	bad, best := dnsOutliers(b)
	if len(bad) == 0 {
		return ""
	}
	var parts []string
	for _, s := range bad {
		parts = append(parts, fmt.Sprintf("%s lost %s of %s lookups (%.2f%%)", s.label(), commas(s.fails), commas(s.n), s.rate()))
	}
	return fmt.Sprintf("DNS resolvers differ sharply: %s, against %.2f%% for %s. A computer or router that uses a lossy resolver sees each lost lookup as a pause of a second or more before a page loads.",
		strings.Join(parts, " and "), best.rate(), "a typical resolver ("+best.label()+")")
}

// clockPeak is a six-minute slot of the hour where incidents pile up.
type clockPeak struct {
	from, count int // from is the first minute past the hour
	common      string
	commonN     int // how many of them share the commonest subject
}

func (p clockPeak) String() string {
	to := (p.from + 5) % 60
	what := ""
	if p.commonN*2 > p.count {
		what = fmt.Sprintf(", %d of them %s", p.commonN, p.common)
	}
	if p.from > to || p.from == 0 {
		return fmt.Sprintf("%d around the top of the hour (:%02d to :%02d%s)", p.count, p.from, to, what)
	}
	return fmt.Sprintf("%d between :%02d and :%02d past the hour%s", p.count, p.from, to, what)
}

// incidentSubject is what an incident was about, from its first line of
// evidence: "DNS via 8.8.8.8", "Ping to home router".
func incidentSubject(i Incident) string {
	line := strings.SplitN(i.Reasons, "\n", 2)[0]
	if len(line) > 6 && line[2] == ':' {
		line = line[6:]
	}
	line = strings.SplitN(line, ":", 2)[0]
	if j := strings.Index(line, " ("); j > 0 {
		line = line[:j]
	}
	return line
}

// clockPeaks finds up to two slots of the hour holding far more incident
// starts than chance would put there. Trouble that keeps to the clock points
// at something scheduled.
func clockPeaks(b *Bundle) (peaks []clockPeak, expected float64) {
	var hist [60]int
	for _, i := range b.Incidents {
		hist[time.UnixMilli(i.Start).Minute()]++
	}
	expected = float64(len(b.Incidents)) * 6 / 60
	for len(peaks) < 2 {
		best := clockPeak{}
		for from := 0; from < 60; from++ {
			n := 0
			for k := 0; k < 6; k++ {
				n += hist[(from+k)%60]
			}
			if n > best.count {
				best = clockPeak{from: from, count: n}
			}
		}
		if best.count < 5 || float64(best.count) < 2*expected {
			break
		}
		// Centre the slot on its incidents by trimming empty leading minutes.
		for hist[best.from] == 0 {
			best.from = (best.from + 1) % 60
		}
		subjects := map[string]int{}
		for _, i := range b.Incidents {
			if m := (time.UnixMilli(i.Start).Minute() - best.from + 60) % 60; m < 6 {
				sub := incidentSubject(i)
				if subjects[sub]++; subjects[sub] > best.commonN {
					best.common, best.commonN = sub, subjects[sub]
				}
			}
		}
		peaks = append(peaks, best)
		for k := 0; k < 6; k++ {
			hist[(best.from+k)%60] = 0
		}
	}
	return peaks, expected
}

func incidentRhythm(b *Bundle) string {
	peaks, expected := clockPeaks(b)
	if len(peaks) == 0 {
		return ""
	}
	var parts []string
	for _, p := range peaks {
		parts = append(parts, p.String())
	}
	return fmt.Sprintf("Incidents keep to the clock: of %d, %s. Chance alone would put about %.0f in any six-minute slot.",
		len(b.Incidents), strings.Join(parts, " and "), expected)
}
