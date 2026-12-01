package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
)

// Latency under load ("bufferbloat"): ping while saturating the link in each
// direction. A healthy line keeps latency close to idle; a bloated queue in
// the ISP's equipment or the router makes it climb by hundreds of ms.

const loadSchema = `
CREATE TABLE IF NOT EXISTS loadtests(start INTEGER, end INTEGER, idle_p50 REAL, down_p50 REAL, down_p95 REAL,
  up_p50 REAL, up_p95 REAL, down_mbps REAL, up_mbps REAL, loss_pct REAL, grade TEXT, err TEXT);
`

type LoadResult struct {
	Start    int64   `json:"start"`
	End      int64   `json:"end"`
	IdleP50  float64 `json:"idle_p50"`
	DownP50  float64 `json:"down_p50"`
	DownP95  float64 `json:"down_p95"`
	UpP50    float64 `json:"up_p50"`
	UpP95    float64 `json:"up_p95"`
	DownMbps float64 `json:"down_mbps"`
	UpMbps   float64 `json:"up_mbps"`
	LossPct  float64 `json:"loss_pct"`
	Grade    string  `json:"grade"`
	Err      string  `json:"err"`
}

const (
	speedHost   = "speed.cloudflare.com"
	streams     = 6
	byteCapLoad = 500 << 20 // per direction: enough to fill a queue, small enough to be a polite guest
)

func gradeFor(increase float64) string {
	switch {
	case increase < 5:
		return "A+"
	case increase < 30:
		return "A"
	case increase < 60:
		return "B"
	case increase < 200:
		return "C"
	case increase < 400:
		return "D"
	}
	return "F"
}

type pingStats struct {
	vals []float64
	sent int
}

func pingDuring(ctx context.Context, conn *icmp.PacketConn, ip net.IP, id int, seq *int) pingStats {
	var ps pingStats
	buf := make([]byte, 1500)
	for ctx.Err() == nil {
		*seq = (*seq + 1) & 0xffff
		ps.sent++
		t := time.Now()
		if ms, err := pingOnce(conn, buf, ip, id, *seq, time.Second); err == nil {
			ps.vals = append(ps.vals, ms)
		}
		if d := 100*time.Millisecond - time.Since(t); d > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
	sort.Float64s(ps.vals)
	return ps
}

func noH2Client() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DisableCompression: true,
		MaxConnsPerHost:    0,
		TLSNextProto:       map[string]func(string, *tls.Conn) http.RoundTripper{}, // force one TCP connection per stream
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", addr)
		},
	}}
}

type zeroReader struct {
	n     *atomic.Int64
	left  int64
	ctx   context.Context
	limit int64
}

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.ctx.Err() != nil || z.left <= 0 || z.n.Load() >= z.limit {
		return 0, io.EOF
	}
	if int64(len(p)) > z.left {
		p = p[:z.left]
	}
	clear(p)
	z.left -= int64(len(p))
	z.n.Add(int64(len(p)))
	return len(p), nil
}

// saturate runs parallel transfers for dur and returns Mbps.
// saturate runs parallel transfers for dur and returns Mbps. refused reports
// that the test server turned the transfers away (it rate-limits heavy use).
func saturate(ctx context.Context, dur time.Duration, upload bool) (mbps float64, refused bool) {
	ctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	var total atomic.Int64
	var turnedAway atomic.Bool
	client := noH2Client()
	defer client.Transport.(*http.Transport).CloseIdleConnections()
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64<<10)
			for ctx.Err() == nil && total.Load() < byteCapLoad {
				var req *http.Request
				if upload {
					body := &zeroReader{n: &total, left: 50 << 20, ctx: ctx, limit: byteCapLoad}
					req, _ = http.NewRequestWithContext(ctx, "POST", "https://"+speedHost+"/__up", body)
					req.ContentLength = -1
				} else {
					req, _ = http.NewRequestWithContext(ctx, "GET", "https://"+speedHost+"/__down?bytes=25000000", nil) // larger requests get HTTP 403
				}
				req.Header.Set("User-Agent", "pingocchio/1.0")
				resp, err := client.Do(req)
				if err == nil && resp.StatusCode != 200 {
					resp.Body.Close()
					if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden {
						turnedAway.Store(true)
						cancel() // asking again would only make it worse
					}
					err = fmt.Errorf("HTTP %d", resp.StatusCode)
				}
				if err != nil {
					if ctx.Err() == nil {
						time.Sleep(200 * time.Millisecond)
					}
					continue
				}
				for {
					n, err := resp.Body.Read(buf)
					if !upload {
						total.Add(int64(n))
					}
					if err != nil || total.Load() >= byteCapLoad {
						break
					}
				}
				resp.Body.Close()
			}
		}()
	}
	wg.Wait()
	secs := time.Since(start).Seconds()
	return float64(total.Load()) * 8 / secs / 1e6, turnedAway.Load()
}

func runLoadTest(ctx context.Context, dur time.Duration) (*LoadResult, error) {
	conn, err := icmp.ListenPacket("udp4", "0.0.0.0")
	if err != nil {
		return nil, fmt.Errorf("icmp: %w", err)
	}
	defer conn.Close()
	ip := net.ParseIP("1.1.1.1")
	id, seq := 0x4cfe, 0
	r := &LoadResult{Start: time.Now().UnixMilli()}

	ictx, cancel := context.WithTimeout(ctx, 5*time.Second)
	idle := pingDuring(ictx, conn, ip, id, &seq)
	cancel()

	phase := func(upload bool) (pingStats, float64, bool) {
		pctx, cancel := context.WithCancel(ctx)
		ch := make(chan pingStats, 1)
		go func() { ch <- pingDuring(pctx, conn, ip, id, &seq) }()
		mbps, refused := saturate(ctx, dur, upload)
		cancel()
		return <-ch, mbps, refused
	}
	down, dm, downRefused := phase(false)
	time.Sleep(2 * time.Second)
	up, um, upRefused := phase(true)

	r.End = time.Now().UnixMilli()
	r.IdleP50 = pct(idle.vals, .5)
	r.DownP50, r.DownP95 = pct(down.vals, .5), pct(down.vals, .95)
	r.UpP50, r.UpP95 = pct(up.vals, .5), pct(up.vals, .95)
	r.DownMbps, r.UpMbps = dm, um
	if sent := idle.sent + down.sent + up.sent; sent > 0 {
		r.LossPct = 100 * float64(sent-len(idle.vals)-len(down.vals)-len(up.vals)) / float64(sent)
	}
	// Grade only the directions that actually loaded the line.
	worst := 0.0
	if dm >= 1 {
		worst = max(worst, r.DownP95)
	}
	if um >= 1 {
		worst = max(worst, r.UpP95)
	}
	r.Grade = gradeFor(worst - r.IdleP50)
	switch {
	case dm < 1 && um < 1 && (downRefused || upRefused):
		r.Err, r.Grade = "the test server is rate-limiting this address; no test ran", "?"
	case dm < 1 && um < 1:
		r.Err, r.Grade = "transfers failed (test server unreachable?)", "?"
	case dm < 1:
		r.Err = "download not tested (the test server refused it); graded on upload only"
	case um < 1:
		r.Err = "upload not tested (the test server refused it); graded on download only"
	}
	return r, nil
}

func (s *Store) saveLoad(r *LoadResult) {
	_, err := s.db.Exec(`INSERT INTO loadtests(start,end,idle_p50,down_p50,down_p95,up_p50,up_p95,down_mbps,up_mbps,loss_pct,grade,err) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.Start, r.End, r.IdleP50, r.DownP50, r.DownP95, r.UpP50, r.UpP95, r.DownMbps, r.UpMbps, r.LossPct, r.Grade, r.Err)
	if err != nil {
		log.Printf("save load test: %v", err)
	}
}

func (s *Store) loadTests(from, to int64) []LoadResult {
	var out []LoadResult
	rows, err := s.db.Query(`SELECT start,end,idle_p50,down_p50,down_p95,up_p50,up_p95,down_mbps,up_mbps,loss_pct,grade,COALESCE(err,'') FROM loadtests WHERE end>=? AND start<=? AND COALESCE(err,'')<>'running' ORDER BY start DESC`, from, to)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var r LoadResult
		rows.Scan(&r.Start, &r.End, &r.IdleP50, &r.DownP50, &r.DownP95, &r.UpP50, &r.UpP95, &r.DownMbps, &r.UpMbps, &r.LossPct, &r.Grade, &r.Err)
		out = append(out, r)
	}
	return out
}

func describeLoad(r *LoadResult) string {
	return fmt.Sprintf("down %.0f Mbps, up %.0f Mbps; latency idle %.0fms, downloading p95 %.0fms, uploading p95 %.0fms; loss %.1f%%; bufferbloat grade %s",
		r.DownMbps, r.UpMbps, r.IdleP50, r.DownP95, r.UpP95, r.LossPct, r.Grade)
}

// loadLoop runs a test shortly after start and then every interval.
func (s *Store) loadLoop(ctx context.Context, every, dur time.Duration, busy *sync.Mutex) {
	// The schedule follows the last test on record, not the last start, so
	// restarting pingocchio never triggers an extra test.
	wait := 5 * time.Minute
	var last int64
	if s.db.QueryRow("SELECT COALESCE(max(start),0) FROM loadtests").Scan(&last); last > 0 {
		wait = max(wait, time.Until(time.UnixMilli(last).Add(every)))
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = every
		// Record the test before it starts. Incident detection reads this
		// table, and must not judge a minute the test is busy spoiling.
		now := time.Now().UnixMilli()
		res, _ := s.db.Exec("INSERT INTO loadtests(start,end,grade,err) VALUES(?,?,'','running')", now, now+2*dur.Milliseconds()+15000)
		busy.Lock()
		r, err := runLoadTest(ctx, dur)
		busy.Unlock()
		if res != nil {
			if id, e := res.LastInsertId(); e == nil {
				s.db.Exec("DELETE FROM loadtests WHERE rowid=?", id)
			}
		}
		if err != nil {
			log.Printf("load test: %v", err)
			continue
		}
		s.saveLoad(r)
		s.Event("load-test", describeLoad(r))
		log.Printf("load test: %s", describeLoad(r))
	}
}

func loadtestCmd(args []string) {
	fs := flag.NewFlagSet("loadtest", flag.ExitOnError)
	db := fs.String("db", defaultDB(), "SQLite database path")
	dur := fs.Duration("duration", 10*time.Second, "saturation time per direction")
	fs.Parse(args)
	st, err := OpenStore(*db)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	fmt.Printf("Testing latency under load against %s (%s per direction)...\n", speedHost, *dur)
	r, err := runLoadTest(context.Background(), *dur)
	if err != nil {
		log.Fatal(err)
	}
	st.saveLoad(r)
	st.Event("load-test", describeLoad(r))
	fmt.Println(describeLoad(r))
}
