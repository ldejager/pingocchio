package main

import (
	"context"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed web/*
var webFS embed.FS

type chartSpec struct {
	ID     string            `json:"id"`
	Title  string            `json:"title"`
	Hint   string            `json:"hint"`
	Kinds  []string          `json:"-"`
	Where  string            `json:"-"` // optional extra SQL condition
	Group  string            `json:"-"`
	Metric string            `json:"metric"`
	Unit   string            `json:"unit"`
	Labels map[string]string `json:"-"` // series names to show in place of the grouped value
}

var charts = []chartSpec{
	{ID: "gateway", Title: "Ping to your own router", Kinds: []string{"icmp", "fast"}, Where: "target='gateway'", Group: "kind",
		Labels: map[string]string{"icmp": "Once a second", "fast": "Ten times a second, slowest of each second"},
		Hint:   "On a cable this sits under 2 ms. Spikes and gaps here are Wi-Fi or the home network. The ten-a-second line shows stalls too brief for the once-a-second ping to land in."},
	{ID: "icmp", Title: "Ping beyond your router", Kinds: []string{"icmp"}, Group: "target",
		Hint: "Low and flat is good. Where the home router's line spikes at the same moment, the cause is inside the home, not the ISP."},
	{ID: "tcp", Title: "New connection setup (TCP to port 443)", Kinds: []string{"tcp"}, Group: "target",
		Hint: "Should sit close to the ping time. Points at about 1,000 or 3,000 ms are lost packets that had to be resent."},
	{ID: "dns", Title: "DNS lookup time", Kinds: []string{"dns"}, Group: "target",
		Hint: "Uncached lookups are naturally slower. Spikes over 300 ms are felt as a pause before a page starts loading."},
	{ID: "dns_tcp", Title: "DNS over TCP, the control", Kinds: []string{"dns_tcp"}, Group: "target",
		Hint: "The same question asked over TCP, which costs one extra round trip. If UDP lookups fail or stall while these stay flat, something is treating UDP port 53 differently."},
	{ID: "phases", Title: "Web page load on a fresh connection, by phase", Kinds: []string{"http_dns", "http_tcp", "http_tls", "http_ttfb", "http_total"}, Group: "kind",
		Hint: "Shows where page-load time goes: DNS, connect, TLS handshake, first byte, total."},
	{ID: "http", Title: "Web page load, total per site", Kinds: []string{"http_total"}, Group: "target",
		Hint: "Time to fetch each site's front page. One site slow alone is that site; all slow together is the connection."},
	{ID: "heartbeat", Title: "Requests on an already-open connection", Kinds: []string{"heartbeat"}, Group: "target",
		Hint: "Spikes are stalls you would feel in video calls, streams and games."},
	{ID: "fails", Title: "Failed probes", Kinds: []string{"icmp", "dns", "tcp", "http_total", "heartbeat"}, Group: "kind", Metric: "fails",
		Hint: "Any bar is a probe that got no answer at all, per layer."},
	{ID: "wan", Title: "Router WAN traffic (from the router over UPnP)", Kinds: []string{"wan_rx_mbps", "wan_tx_mbps"}, Group: "kind", Unit: "Mbps",
		Hint: "Household traffic through the router. Low traffic during an incident rules out a saturated line."},
}

type Series struct {
	Name   string     `json:"name"`
	Values []*float64 `json:"values"`
}

type SeriesResp struct {
	chartSpec
	Bucket int64    `json:"bucket"`
	T      []int64  `json:"t"`
	Series []Series `json:"series"`
}

func (s *Store) series(spec chartSpec, agg string, from, to int64) (*SeriesResp, error) {
	// Past six hours an interval is wider than a minute, so the per-minute
	// rollups lose nothing and are far cheaper than raw samples.
	useRollup := from < time.Now().Add(-7*24*time.Hour).UnixMilli() || to-from > 6*3600_000
	bucket := (to - from) / 600
	bucket = (bucket/1000 + 1) * 1000
	if useRollup && bucket < 60000 {
		bucket = 60000
	}
	metric := spec.Metric
	if metric == "" {
		metric = agg
	}
	var expr, table, tcol string
	if useRollup {
		table, tcol = "rollup_1m", "minute"
		switch metric {
		case "fails":
			expr = "SUM(fails)"
		case "avg":
			expr = "AVG(p50)"
		default:
			expr = "MAX(max)"
		}
	} else {
		table, tcol = "samples", "ts"
		switch metric {
		case "fails":
			expr = "SUM(1-ok)"
		case "avg":
			expr = "AVG(CASE WHEN ok=1 THEN ms END)"
		default:
			expr = "MAX(CASE WHEN ok=1 THEN ms END)"
		}
	}
	ph := strings.TrimSuffix(strings.Repeat("?,", len(spec.Kinds)), ",")
	where := ""
	if spec.Where != "" {
		where = " AND " + spec.Where
	}
	q := fmt.Sprintf(`SELECT (%[1]s/%[2]d)*%[2]d AS b, %[3]s, %[4]s FROM %[5]s WHERE kind IN (%[6]s)%[7]s AND %[1]s>=? AND %[1]s<? GROUP BY b, %[3]s`,
		tcol, bucket, spec.Group, expr, table, ph, where)
	args := []any{}
	for _, k := range spec.Kinds {
		args = append(args, k)
	}
	args = append(args, from, to)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	start := (from / bucket) * bucket
	n := int((to-start)/bucket) + 1
	resp := &SeriesResp{chartSpec: spec, Bucket: bucket, T: make([]int64, n)}
	for i := range resp.T {
		resp.T[i] = start + int64(i)*bucket
	}
	idx := map[string]int{}
	for rows.Next() {
		var b int64
		var g string
		var v *float64
		if err := rows.Scan(&b, &g, &v); err != nil {
			return nil, err
		}
		i, ok := idx[g]
		if !ok {
			i = len(resp.Series)
			idx[g] = i
			resp.Series = append(resp.Series, Series{Name: g, Values: make([]*float64, n)})
		}
		if p := int((b - start) / bucket); p >= 0 && p < n {
			resp.Series[i].Values[p] = v
		}
	}
	order := map[string]int{"gateway": 0, "isp-hop": 1, "http_dns": 0, "http_tcp": 1, "http_tls": 2, "http_ttfb": 3, "http_total": 4}
	if spec.Labels != nil {
		order = map[string]int{"icmp": 0, "fast": 1}
	}
	sort.SliceStable(resp.Series, func(a, b int) bool {
		oa, okA := order[resp.Series[a].Name]
		ob, okB := order[resp.Series[b].Name]
		if okA && okB {
			return oa < ob
		}
		if okA != okB {
			return okA
		}
		return resp.Series[a].Name < resp.Series[b].Name
	})
	for i := range resp.Series {
		if l, ok := spec.Labels[resp.Series[i].Name]; ok {
			resp.Series[i].Name = l
		}
	}
	return resp, rows.Err()
}

type SummaryRow struct {
	Kind    string  `json:"kind"`
	Target  string  `json:"target"`
	N       int     `json:"n"`
	Fails   int     `json:"fails"`
	FailPct float64 `json:"fail_pct"`
	Slow    int     `json:"slow"`
	SlowMS  float64 `json:"slow_ms"`
	P50     float64 `json:"p50"`
	P95     float64 `json:"p95"`
	P99     float64 `json:"p99"`
	Max     float64 `json:"max"`
	TopErr  string  `json:"top_err"`
}

var kindOrder = map[string]int{"icmp": 0, "dns": 1, "dns_tcp": 1, "tcp": 2, "http_dns": 3, "http_tcp": 4, "http_tls": 5, "http_ttfb": 6, "http_total": 7, "heartbeat": 8}

func (s *Store) summary(from, to int64) ([]SummaryRow, bool, error) {
	var out []SummaryRow
	approx := from < time.Now().Add(-7*24*time.Hour).UnixMilli()
	if !approx {
		aggs, err := s.aggregate(from, to)
		if err != nil {
			return nil, false, err
		}
		for _, a := range aggs {
			out = append(out, SummaryRow{Kind: a.kind, Target: a.target, N: a.n, Fails: a.fails, Slow: a.slow,
				SlowMS: slowMS[a.kind], P50: a.p50, P95: a.p95, P99: a.p99, Max: a.max, TopErr: a.topErr()})
		}
	} else {
		rows, err := s.db.Query(`SELECT kind,target,SUM(n),SUM(fails),SUM(slow),AVG(p50),AVG(p95),MAX(p99),MAX(max) FROM rollup_1m WHERE minute>=? AND minute<? GROUP BY kind,target`, from, to)
		if err != nil {
			return nil, true, err
		}
		defer rows.Close()
		for rows.Next() {
			var r SummaryRow
			rows.Scan(&r.Kind, &r.Target, &r.N, &r.Fails, &r.Slow, &r.P50, &r.P95, &r.P99, &r.Max)
			r.SlowMS = slowMS[r.Kind]
			out = append(out, r)
		}
	}
	kept := out[:0]
	for _, r := range out {
		if !strings.HasPrefix(r.Kind, "wan_") {
			kept = append(kept, r)
		}
	}
	out = kept
	for i := range out {
		if out[i].N > 0 {
			out[i].FailPct = 100 * float64(out[i].Fails) / float64(out[i].N)
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Kind != out[b].Kind {
			return kindOrder[out[a].Kind] < kindOrder[out[b].Kind]
		}
		return out[a].Target < out[b].Target
	})
	return out, approx, nil
}

type Incident struct {
	ID      int64  `json:"id"`
	Start   int64  `json:"start"`
	End     int64  `json:"end"`
	Class   string `json:"class"`
	Reasons string `json:"reasons"`
	Primary string `json:"primary"` // the one cause it is attributed to
}

func (i Incident) primary() string {
	if i.Primary != "" {
		return i.Primary
	}
	return primaryClass(i.Class)
}

type Event struct {
	TS     int64  `json:"ts"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}
type Gap struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}

func (s *Store) incidents(from, to int64) []Incident {
	var out []Incident
	rows, err := s.db.Query("SELECT id,start,end,class,reasons,COALESCE(mins,'') FROM incidents WHERE end>=? AND start<=? ORDER BY start DESC", from, to)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var i Incident
		var mins string
		rows.Scan(&i.ID, &i.Start, &i.End, &i.Class, &i.Reasons, &mins)
		i.Primary = primaryOf(i.Class, mins)
		out = append(out, i)
	}
	return out
}

func (s *Store) events(from, to int64) []Event {
	var out []Event
	rows, err := s.db.Query("SELECT ts,kind,detail FROM events WHERE ts>=? AND ts<=? ORDER BY ts DESC LIMIT 2000", from, to)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var e Event
		rows.Scan(&e.TS, &e.Kind, &e.Detail)
		out = append(out, e)
	}
	return out
}

func (s *Store) gaps(from, to int64) []Gap {
	var out []Gap
	rows, err := s.db.Query("SELECT start,end FROM gaps WHERE end>=? AND start<=? ORDER BY start", from, to)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var g Gap
		rows.Scan(&g.Start, &g.End)
		out = append(out, g)
	}
	return out
}

type Bundle struct {
	Generated   int64             `json:"generated"`
	From        int64             `json:"from"`
	To          int64             `json:"to"`
	Agg         string            `json:"agg"`
	Static      bool              `json:"static"`
	Charts      []*SeriesResp     `json:"charts"`
	Summary     []SummaryRow      `json:"summary"`
	Approx      bool              `json:"approx"`
	Incidents   []Incident        `json:"incidents"`
	Events      []Event           `json:"events"`
	Gaps        []Gap             `json:"gaps"`
	LoadTests   []LoadResult      `json:"loadtests"`
	Findings    []string          `json:"findings"`
	Info        map[string]string `json:"info"`
	Health      []Tile            `json:"health"`
	Ticket      string            `json:"ticket"`
	Methodology []string          `json:"methodology"`
	Timezone    string            `json:"timezone"`
	Verdict     Verdict           `json:"verdict"`
	LaneT       []int64           `json:"lane_t"`
	LaneBucket  int64             `json:"lane_bucket"`
	Lanes       []Lane            `json:"lanes"`
	Captures    []CaptureInfo     `json:"captures"`
	Notes       []Note            `json:"notes"`
	Version     string            `json:"version"`
	Stalls      *StallStats       `json:"stalls,omitempty"`
	stallList   []Stall
	holds       []hold // moments the link to the router held packets; nil when raw samples do not cover the period
	lostFirst   *lostFirst
}

// bundle gathers everything the dashboard shows for a period. The live page
// fetches detail charts one at a time as lanes are opened; a static report
// carries them all.
func (s *Store) bundle(from, to int64, agg string, withCharts bool) (*Bundle, error) {
	if agg != "avg" {
		agg = "max"
	}
	b := &Bundle{Generated: time.Now().UnixMilli(), From: from, To: to, Agg: agg, Info: map[string]string{}, Version: version}
	if withCharts {
		for _, c := range charts {
			r, err := s.series(c, agg, from, to)
			if err != nil {
				return nil, err
			}
			b.Charts = append(b.Charts, r)
		}
	}
	var err error
	if b.Summary, b.Approx, err = s.summary(from, to); err != nil {
		return nil, err
	}
	b.Incidents = s.incidents(from, to)
	b.Events = s.events(from, to)
	b.Gaps = s.gaps(from, to)
	// Time before the very first sample was never monitored; show it as such.
	var first sql.NullInt64
	s.db.QueryRow("SELECT min(ts) FROM samples").Scan(&first)
	if !first.Valid {
		b.Gaps = append(b.Gaps, Gap{Start: from, End: to})
	} else if first.Int64 > from {
		b.Gaps = append([]Gap{{Start: from, End: min(first.Int64, to)}}, b.Gaps...)
	}
	b.LoadTests = s.loadTests(from, to)
	s.loadStalls(b)
	b.holds = s.periodHolds(b)
	b.lostFirst = s.lostFirstPackets(b)
	b.Captures = s.captures(from, to)
	b.Info["capture_status"] = s.getMeta("capture_status")
	b.Info["capture_on"] = s.getMeta("capture_on")
	b.Info["capture_disk"] = s.captureDisk()
	b.Info["public_ip"] = s.getMeta("public_ip")
	b.Info["router"] = s.getMeta("router")
	b.Info["router_wan_ip"] = s.getMeta("router_wan_ip")
	for _, e := range s.events(0, to) { // newest first
		switch {
		case e.Kind == "isp-hop" && b.Info["isp_hop_ip"] == "":
			if f := strings.Fields(e.Detail); len(f) >= 6 {
				b.Info["isp_hop_ip"] = f[5]
			}
		case e.Kind == "start" && b.Info["gateway"] == "":
			for _, kv := range strings.Fields(e.Detail) {
				if v, ok := strings.CutPrefix(kv, "gateway="); ok {
					b.Info["gateway"] = v
				}
			}
		case e.Kind == "cgnat" && b.Info["cgnat"] == "":
			b.Info["cgnat"] = e.Detail
		case e.Kind == "router" && b.Info["router_status"] == "":
			b.Info["router_status"] = e.Detail
		}
	}
	zone, off := time.Now().Zone()
	b.Timezone = fmt.Sprintf("%s (UTC%+03d:00)", zone, off/3600)
	b.Findings = findings(b)
	b.Health = health(b)
	if err := s.lanes(b); err != nil {
		return nil, err
	}
	b.Verdict = verdict(b)
	rhythm, explained := s.rhythmNotes(b)
	b.Notes = notes(b, rhythm, explained)
	b.Methodology = methodology
	b.Ticket = ticket(b, b.Health)
	return b, nil
}

func parseRange(r *http.Request) (int64, int64) {
	now := time.Now().UnixMilli()
	to, _ := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
	if to == 0 {
		to = now
	}
	from, _ := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
	if from == 0 {
		from = to - 3600_000
	}
	return from, to
}

func serveWeb(ctx context.Context, addr string, s *Store, cp *Capture) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		page, err := renderPage(nil)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	mux.HandleFunc("/api/bundle", func(w http.ResponseWriter, r *http.Request) {
		from, to := parseRange(r)
		agg := r.URL.Query().Get("agg")
		b, err := s.bundle(from, to, agg, false)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(b)
	})
	mux.HandleFunc("/api/chart", func(w http.ResponseWriter, r *http.Request) {
		from, to := parseRange(r)
		agg := r.URL.Query().Get("agg")
		if agg != "avg" {
			agg = "max"
		}
		for _, c := range charts {
			if c.ID == r.URL.Query().Get("id") {
				resp, err := s.series(c, agg, from, to)
				if err != nil {
					http.Error(w, err.Error(), 500)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				json.NewEncoder(w).Encode(resp)
				return
			}
		}
		http.NotFound(w, r)
	})
	// Saving a capture writes to disk, so it must be a deliberate request from
	// this page: a POST carrying a header no cross-site form can set.
	mux.HandleFunc("/api/capture", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Pingocchio") == "" {
			http.Error(w, "POST with the X-Pingocchio header required", http.StatusMethodNotAllowed)
			return
		}
		if cp == nil {
			http.Error(w, "Packet capture is not running in this mode.", http.StatusConflict)
			return
		}
		info, err := cp.manual(5)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(info)
	})
	mux.HandleFunc("/captures/", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/captures/"), ".pcap"), 10, 64)
		var file string
		if err == nil {
			s.db.QueryRow("SELECT file FROM captures WHERE id=?", id).Scan(&file)
		}
		if file == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(file)+`"`)
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		http.ServeFile(w, r, file)
	})
	export := func(w http.ResponseWriter, r *http.Request, zipped bool) {
		from, to := parseRange(r)
		ev, err := s.evidence(from, to, r.URL.Query().Get("agg"))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		name, body, ctype := ev.stem+".html", ev.html, "text/html; charset=utf-8"
		if zipped {
			name, body, ctype = ev.stem+".zip", ev.zip, "application/zip"
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Write(body)
	}
	mux.HandleFunc("/export/report.html", func(w http.ResponseWriter, r *http.Request) { export(w, r, false) })
	mux.HandleFunc("/export/evidence.zip", func(w http.ResponseWriter, r *http.Request) { export(w, r, true) })
	srv := &http.Server{Addr: addr, Handler: mux}
	go func() { <-ctx.Done(); srv.Close() }()
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("dashboard: %v", err)
	}
}

// renderPage builds the single HTML page. With a bundle it is a static,
// self-contained evidence report; without one it is the live dashboard.
func renderPage(b *Bundle) ([]byte, error) {
	html, err := webFS.ReadFile("web/index.html")
	if err != nil {
		return nil, err
	}
	js, _ := webFS.ReadFile("web/uplot.min.js")
	css, _ := webFS.ReadFile("web/uplot.min.css")
	font, _ := webFS.ReadFile("web/instrument-sans.woff2")
	data := []byte("null")
	if b != nil {
		if data, err = json.Marshal(b); err != nil {
			return nil, err
		}
		data = []byte(strings.ReplaceAll(string(data), "</", "<\\/"))
	}
	out := strings.Replace(string(html), "/*UPLOT_CSS*/", string(css), 1)
	out = strings.Replace(out, "/*UPLOT_JS*/", string(js), 1)
	out = strings.Replace(out, "PG_FONT_B64", base64.StdEncoding.EncodeToString(font), 1)
	out = strings.Replace(out, "/*PG_DATA*/null", string(data), 1)
	out = strings.Replace(out, "PG_NOTICES", strings.ReplaceAll(embeddedNotices(), "</", "<\\/"), 1)
	return []byte(out), nil
}
