package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/bpf"
)

// Packet capture records pingocchio's own test traffic and nothing else. Every
// probe socket binds a source port in a reserved range that sits outside the
// operating system's ephemeral range, and the kernel filter passes only those
// ports plus ICMP. Other traffic on the machine never reaches this process.
const (
	probeTCPBase = 20000 // TCP probes use 20000-20999
	probeUDPBase = 21000 // UDP probes use 21000-21999
	probePortEnd = 21999
	capSnap      = 128 // bytes kept per packet: headers only
	ringKeep     = 10 * time.Minute
	ringMaxBytes = 48 << 20
)

const captureSchema = `
CREATE TABLE IF NOT EXISTS captures(id INTEGER PRIMARY KEY, incident_id INTEGER, reason TEXT, start INTEGER, end INTEGER,
  file TEXT, packets INTEGER, bytes INTEGER, analysis TEXT, created INTEGER, opts TEXT);
CREATE INDEX IF NOT EXISTS captures_start ON captures(start);
`

var tcpPortSeq atomic.Uint32

func init() { tcpPortSeq.Store(rand.Uint32N(1000)) }

// probeControl binds a probe socket into the capture port range before it
// connects. If no port in the range is free the kernel picks one as usual and
// that flow is simply not captured; the probe itself is unaffected.
func probeControl(network, _ string, c syscall.RawConn) error {
	if !strings.HasSuffix(network, "4") {
		return nil
	}
	udp := strings.HasPrefix(network, "udp")
	c.Control(func(fd uintptr) {
		for i := 0; i < 16; i++ {
			// TCP ports rotate so a port is not reused towards the same server
			// for many minutes; UDP ports are random, as DNS expects.
			p := probeUDPBase + rand.IntN(1000)
			if !udp {
				p = probeTCPBase + int(tcpPortSeq.Add(1)%1000)
			}
			if syscall.Bind(int(fd), &syscall.SockaddrInet4{Port: p}) == nil {
				return
			}
		}
	})
	return nil
}

// captureFilter is a classic BPF program. It keeps TCP and UDP with a source
// or destination port in the probe range, pings, and ICMP error messages
// that quote one of this tool's own packets. An error about another
// program's traffic quotes that program's addresses and ports, so it is
// dropped in the kernel like the traffic itself.
func captureFilter() ([]bpf.RawInstruction, error) {
	type step struct {
		label   string // set when something jumps here
		ins     bpf.Instruction
		yes, no string // where a test goes when it holds or fails; "" falls through
	}
	test := func(c bpf.JumpTest, v uint32, yes, no string) step {
		return step{ins: bpf.JumpIf{Cond: c, Val: v}, yes: yes, no: no}
	}
	prog := []step{
		{ins: bpf.LoadAbsolute{Off: 12, Size: 2}},
		test(bpf.JumpNotEqual, 0x0800, "drop", ""),
		{ins: bpf.LoadAbsolute{Off: 23, Size: 1}},
		test(bpf.JumpEqual, 1, "icmp", ""),
		test(bpf.JumpEqual, 6, "ports", ""),
		test(bpf.JumpEqual, 17, "ports", "drop"),

		{label: "icmp", ins: bpf.LoadAbsolute{Off: 20, Size: 2}},
		test(bpf.JumpBitsSet, 0x1fff, "drop", ""),
		{ins: bpf.LoadMemShift{Off: 14}},
		{ins: bpf.LoadIndirect{Off: 14, Size: 1}}, // ICMP type
		test(bpf.JumpEqual, 8, "accept", ""),
		test(bpf.JumpEqual, 0, "accept", ""),
		// Anything else is an error message. The packet it quotes starts
		// eight bytes in; its own IP header is taken to be twenty bytes, as
		// every probe's is.
		{ins: bpf.LoadIndirect{Off: 14 + 8 + 9, Size: 1}}, // quoted protocol
		test(bpf.JumpEqual, 1, "accept", ""),
		test(bpf.JumpEqual, 6, "quoted", ""),
		test(bpf.JumpEqual, 17, "", "drop"),
		{ins: bpf.LoadIndirect{Off: 14 + 8 + 20 + 2, Size: 2}}, // quoted UDP destination port: traceroute
		test(bpf.JumpLessThan, 33434, "quoted", ""),
		test(bpf.JumpLessOrEqual, 33600, "accept", ""),
		{label: "quoted", ins: bpf.LoadIndirect{Off: 14 + 8 + 20, Size: 2}}, // quoted source port
		test(bpf.JumpLessThan, probeTCPBase, "drop", ""),
		test(bpf.JumpGreaterThan, probePortEnd, "drop", "accept"),

		{label: "ports", ins: bpf.LoadAbsolute{Off: 20, Size: 2}},
		test(bpf.JumpBitsSet, 0x1fff, "drop", ""),
		{ins: bpf.LoadMemShift{Off: 14}},
		{ins: bpf.LoadIndirect{Off: 14, Size: 2}},
		test(bpf.JumpLessThan, probeTCPBase, "dport", ""),
		test(bpf.JumpLessOrEqual, probePortEnd, "accept", ""),
		{label: "dport", ins: bpf.LoadIndirect{Off: 16, Size: 2}},
		test(bpf.JumpLessThan, probeTCPBase, "drop", ""),
		test(bpf.JumpGreaterThan, probePortEnd, "drop", ""),

		{label: "accept", ins: bpf.RetConstant{Val: capSnap}},
		{label: "drop", ins: bpf.RetConstant{Val: 0}},
	}
	at := map[string]int{}
	for i, st := range prog {
		if st.label != "" {
			at[st.label] = i
		}
	}
	out := make([]bpf.Instruction, len(prog))
	for i, st := range prog {
		out[i] = st.ins
		j, ok := st.ins.(bpf.JumpIf)
		if !ok {
			continue
		}
		for _, to := range []string{st.yes, st.no} {
			if _, known := at[to]; to != "" && (!known || at[to] <= i) {
				return nil, fmt.Errorf("capture filter: bad jump to %q at step %d", to, i)
			}
		}
		if st.yes != "" {
			j.SkipTrue = uint8(at[st.yes] - i - 1)
		}
		if st.no != "" {
			j.SkipFalse = uint8(at[st.no] - i - 1)
		}
		out[i] = j
	}
	return bpf.Assemble(out)
}

// capHandle is the per-OS packet source (BPF device on macOS, AF_PACKET on Linux).
type capHandle interface {
	// Read blocks for at most half a second and calls fn for each packet read.
	// The data slice is only valid during the call.
	Read(fn func(ts time.Time, orig int, data []byte)) error
	Drops() uint64 // packets the kernel dropped since open
	Close()
}

var errCapPermission = errors.New("no permission to capture packets")

func capturePermissionHelp() string {
	if runtime.GOOS == "darwin" {
		return "Packet capture is off: this user cannot read /dev/bpf*. Installing Wireshark adds a helper (ChmodBPF) that grants it; or run pingocchio with sudo."
	}
	exe, _ := os.Executable()
	return "Packet capture is off: the binary needs the CAP_NET_RAW capability. Run: sudo setcap cap_net_raw+ep " + exe
}

var ifRe = regexp.MustCompile(`(?m)interface:\s*(\S+)`)
var devRe = regexp.MustCompile(`default via \S+ dev (\S+)`)

// defaultInterface returns the interface carrying the default route and its IPv4 address.
func defaultInterface() (string, net.IP) {
	name := ""
	if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
		if m := ifRe.FindSubmatch(out); m != nil {
			name = string(m[1])
		}
	}
	if name == "" {
		if out, err := exec.Command("ip", "route", "show", "default").Output(); err == nil {
			if m := devRe.FindSubmatch(out); m != nil {
				name = string(m[1])
			}
		}
	}
	if name == "" {
		return "", nil
	}
	if ifi, err := net.InterfaceByName(name); err == nil {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				return name, n.IP.To4()
			}
		}
	}
	return name, nil
}

type dropMark struct {
	at    time.Time
	total uint64
}

// Capture keeps the last few minutes of probe traffic in memory and writes a
// pcap file plus an analysis when an incident opens or the user asks.
type Capture struct {
	st  *Store
	c   *Collector
	dir string

	mu         sync.Mutex
	ring       []Packet
	bytes      int
	on         bool
	status     string
	iface      string
	local      net.IP
	drops      []dropMark
	lastManual time.Time
}

func NewCapture(st *Store, c *Collector, dir string) *Capture {
	return &Capture{st: st, c: c, dir: dir, status: "starting"}
}

func (cp *Capture) setStatus(on bool, msg string) {
	cp.mu.Lock()
	changed := cp.status != msg
	cp.on, cp.status = on, msg
	cp.mu.Unlock()
	if changed {
		log.Printf("capture: %s", msg)
		cp.st.setMeta("capture_status", msg)
		cp.st.setMeta("capture_on", fmt.Sprint(b2i(on)))
	}
}

func (cp *Capture) add(ts time.Time, orig int, data []byte) {
	p := Packet{TS: ts, Orig: orig, Data: append([]byte(nil), headersOnly(data)...)}
	if foreignError(p) {
		return // the kernel filter already drops these; this is the second lock
	}
	cp.mu.Lock()
	cp.ring = append(cp.ring, p)
	cp.bytes += len(p.Data)
	cut := 0
	limit := ts.Add(-ringKeep)
	for cut < len(cp.ring) && (cp.ring[cut].TS.Before(limit) || cp.bytes > ringMaxBytes) {
		cp.bytes -= len(cp.ring[cut].Data)
		cut++
	}
	if cut > 0 && (cut > 4096 || cut == len(cp.ring)) {
		cp.ring = append(cp.ring[:0:0], cp.ring[cut:]...)
	} else if cut > 0 {
		cp.ring = cp.ring[cut:]
	}
	cp.mu.Unlock()
}

func (cp *Capture) snapshot(from, to time.Time) ([]Packet, uint64) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	var out []Packet
	for _, p := range cp.ring {
		if !p.TS.Before(from) && !p.TS.After(to) {
			out = append(out, p)
		}
	}
	var first, last uint64
	seen := false
	for _, d := range cp.drops {
		if d.at.Before(from) || d.at.After(to.Add(5*time.Second)) {
			continue
		}
		if !seen {
			first, seen = d.total, true
		}
		last = d.total
	}
	return out, last - first
}

func (cp *Capture) run(ctx context.Context) {
	filter, err := captureFilter()
	if err != nil {
		cp.setStatus(false, "Packet capture is off: "+err.Error())
		return
	}
	for ctx.Err() == nil {
		iface, local := defaultInterface()
		if iface == "" || local == nil {
			cp.setStatus(false, "Packet capture is waiting for a network connection.")
			if !waitCtx(ctx, 30*time.Second) {
				return
			}
			continue
		}
		h, err := openCapture(iface, filter)
		if err != nil {
			wait := time.Minute
			if errors.Is(err, errCapPermission) {
				cp.setStatus(false, capturePermissionHelp())
				wait = 5 * time.Minute
			} else {
				cp.setStatus(false, "Packet capture is off: "+err.Error())
			}
			if !waitCtx(ctx, wait) {
				return
			}
			continue
		}
		cp.mu.Lock()
		cp.iface, cp.local = iface, local
		cp.mu.Unlock()
		cp.setStatus(true, fmt.Sprintf("Packet capture is on (%s). It records pingocchio's own test traffic only, headers only, and keeps the last %d minutes in memory.", iface, int(ringKeep.Minutes())))
		lastCheck := time.Now()
		for ctx.Err() == nil {
			if err := h.Read(func(ts time.Time, orig int, data []byte) { cp.add(ts, orig, data) }); err != nil {
				log.Printf("capture: read: %v", err)
				break
			}
			if time.Since(lastCheck) > 5*time.Second {
				lastCheck = time.Now()
				cp.mu.Lock()
				cp.drops = append(cp.drops, dropMark{lastCheck, h.Drops()})
				if len(cp.drops) > 240 {
					cp.drops = cp.drops[len(cp.drops)-240:]
				}
				cp.mu.Unlock()
				if now, _ := defaultInterface(); now != "" && now != iface {
					log.Printf("capture: default interface changed from %s to %s", iface, now)
					break
				}
			}
		}
		h.Close()
		if !waitCtx(ctx, 5*time.Second) {
			return
		}
	}
}

// onIncident waits for the minutes after an incident opens to be in the ring,
// then saves the window around it.
func (cp *Capture) onIncident(ctx context.Context, id int64) {
	cp.mu.Lock()
	on := cp.on
	cp.mu.Unlock()
	if !on || !waitCtx(ctx, 150*time.Second) {
		return
	}
	var start, end int64
	if err := cp.st.db.QueryRow("SELECT start,end FROM incidents WHERE id=?", id).Scan(&start, &end); err != nil {
		return
	}
	from := time.UnixMilli(start).Add(-90 * time.Second)
	if _, err := cp.save("incident", id, from, time.Now(), time.UnixMilli(start), time.UnixMilli(end)); err != nil {
		log.Printf("capture: incident %d: %v", id, err)
	}
}

// manual saves the last few minutes on request, for "it feels slow right now".
func (cp *Capture) manual(minutes int) (*CaptureInfo, error) {
	cp.mu.Lock()
	on, status, wait := cp.on, cp.status, time.Until(cp.lastManual.Add(20*time.Second))
	if on && wait <= 0 {
		cp.lastManual = time.Now()
	}
	cp.mu.Unlock()
	if !on {
		return nil, errors.New(status)
	}
	if wait > 0 {
		return nil, fmt.Errorf("a capture was just saved; try again in %d seconds", int(wait.Seconds())+1)
	}
	now := time.Now()
	return cp.save("manual", 0, now.Add(-time.Duration(minutes)*time.Minute), now, time.Time{}, time.Time{})
}

func (cp *Capture) save(reason string, incident int64, from, to, focusFrom, focusTo time.Time) (*CaptureInfo, error) {
	pkts, dropped := cp.snapshot(from, to)
	if len(pkts) == 0 {
		return nil, errors.New("no packets were captured in that window")
	}
	if err := os.MkdirAll(cp.dir, 0o755); err != nil {
		return nil, err
	}
	name := "capture-" + pkts[0].TS.Format("20060102-150405")
	if incident > 0 {
		name += fmt.Sprintf("-incident-%d", incident)
	}
	// The packets are always analysed. The file is written only when there
	// is room for it: never onto a disk that is nearly full, and not at all
	// when the allowance for capture files is zero.
	path := filepath.Join(cp.dir, name+".pcap")
	keep, _, _ := cp.st.captureLimits()
	if free, ok := freeBytes(cp.dir); keep <= 0 || (ok && free < captureMinFree) {
		if keep > 0 {
			log.Printf("capture: less than %d GB free on the disk, so the packets were analysed but no file was saved", captureMinFree>>30)
		}
		path = ""
	} else {
		f, err := os.Create(path)
		if err != nil {
			return nil, err
		}
		if err := writePcap(f, pkts, capSnap); err != nil {
			f.Close()
			return nil, err
		}
		f.Close()
	}
	cp.mu.Lock()
	local := cp.local
	cp.mu.Unlock()
	opts := analyzeOpts{local: local, focusFrom: focusFrom, focusTo: focusTo, names: cp.c.names(), gateway: cp.c.cfg.Gateway, dropped: dropped,
		load: cp.st.loadWindows(pkts[0].TS, pkts[len(pkts)-1].TS)}
	an := analyzePackets(pkts, opts)
	info := &CaptureInfo{Incident: incident, Reason: reason, Start: pkts[0].TS.UnixMilli(), End: pkts[len(pkts)-1].TS.UnixMilli(),
		File: path, Packets: len(pkts), HasFile: path != "", Analysis: an, opts: opts}
	if st, err := os.Stat(path); path != "" && err == nil {
		info.Bytes = st.Size()
	}
	id, err := cp.st.saveCapture(info)
	if err != nil {
		return nil, err
	}
	info.ID = id
	log.Printf("capture: saved %s (%d packets, %s)", name, len(pkts), reason)
	if len(an.Insights) > 0 {
		log.Printf("capture: %s: %s", an.Insights[0].Level, an.Insights[0].Title)
	}
	cp.st.pruneCaptures()
	return info, nil
}

// loadWindows returns pingocchio's own load tests overlapping a period.
func (s *Store) loadWindows(from, to time.Time) [][2]time.Time {
	var out [][2]time.Time
	rows, err := s.db.Query("SELECT start,end FROM loadtests WHERE end>=? AND start<=?", from.UnixMilli(), to.UnixMilli())
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var a, b int64
		rows.Scan(&a, &b)
		out = append(out, [2]time.Time{time.UnixMilli(a), time.UnixMilli(b)})
	}
	return out
}

// CaptureInfo is a saved capture and what the packets showed.
type CaptureInfo struct {
	ID       int64     `json:"id"`
	Incident int64     `json:"incident"`
	Reason   string    `json:"reason"`
	Start    int64     `json:"start"`
	End      int64     `json:"end"`
	Packets  int       `json:"packets"`
	Bytes    int64     `json:"bytes"`
	HasFile  bool      `json:"has_file"`
	File     string    `json:"-"`
	Analysis *Analysis `json:"analysis"`
	opts     analyzeOpts
}

// savedOpts is what a capture needs to be analysed again later, when the
// analysis has improved: the context that is not in the packets themselves.
type savedOpts struct {
	Local     string            `json:"local"`
	Gateway   string            `json:"gateway"`
	Names     map[string]string `json:"names"`
	FocusFrom int64             `json:"focus_from"`
	FocusTo   int64             `json:"focus_to"`
	Dropped   uint64            `json:"dropped"`
}

func (o analyzeOpts) saved() string {
	s := savedOpts{Gateway: o.gateway, Names: o.names, Dropped: o.dropped}
	if o.local != nil {
		s.Local = o.local.String()
	}
	if !o.focusFrom.IsZero() {
		s.FocusFrom, s.FocusTo = o.focusFrom.UnixMilli(), o.focusTo.UnixMilli()
	}
	js, _ := json.Marshal(s)
	return string(js)
}

func (s savedOpts) opts() analyzeOpts {
	o := analyzeOpts{local: net.ParseIP(s.Local), gateway: s.Gateway, names: s.Names, dropped: s.Dropped}
	if s.FocusFrom > 0 {
		o.focusFrom, o.focusTo = time.UnixMilli(s.FocusFrom), time.UnixMilli(s.FocusTo)
	}
	return o
}

// reanalyzeCaptures runs the current analysis over every capture whose pcap
// file is still on disk.
func (s *Store) reanalyzeCaptures() int {
	rows, err := s.db.Query("SELECT id, file, COALESCE(opts,'') FROM captures WHERE file<>''")
	if err != nil {
		return 0
	}
	type item struct {
		id         int64
		file, opts string
	}
	var items []item
	for rows.Next() {
		var it item
		rows.Scan(&it.id, &it.file, &it.opts)
		items = append(items, it)
	}
	rows.Close()
	n := 0
	for _, it := range items {
		f, err := os.Open(it.file)
		if err != nil {
			continue
		}
		pkts, _ := readPcap(f)
		f.Close()
		if len(pkts) == 0 {
			continue
		}
		// Captures saved before the filter learned to drop them may hold ICMP
		// errors about other programs' traffic. Take those out of the file.
		kept := pkts[:0:0]
		for _, p := range pkts {
			if !foreignError(p) {
				kept = append(kept, p)
			}
		}
		if len(kept) < len(pkts) && len(kept) > 0 {
			if tmp, err := os.Create(it.file + ".tmp"); err == nil {
				err = writePcap(tmp, kept, capSnap)
				tmp.Close()
				if err == nil && os.Rename(it.file+".tmp", it.file) == nil {
					if st, err := os.Stat(it.file); err == nil {
						s.db.Exec("UPDATE captures SET packets=?, bytes=? WHERE id=?", len(kept), st.Size(), it.id)
					}
				} else {
					os.Remove(it.file + ".tmp")
				}
			}
			pkts = kept
		}
		var so savedOpts
		json.Unmarshal([]byte(it.opts), &so)
		if so.Gateway == "" {
			so.Gateway = detectGateway()
		}
		o := so.opts()
		o.load = s.loadWindows(pkts[0].TS, pkts[len(pkts)-1].TS)
		js, _ := json.Marshal(analyzePackets(pkts, o))
		if _, err := s.db.Exec("UPDATE captures SET analysis=? WHERE id=?", string(js), it.id); err == nil {
			n++
		}
	}
	return n
}

func (s *Store) saveCapture(c *CaptureInfo) (int64, error) {
	js, _ := json.Marshal(c.Analysis)
	res, err := s.db.Exec(`INSERT INTO captures(incident_id,reason,start,end,file,packets,bytes,analysis,created,opts) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.Incident, c.Reason, c.Start, c.End, c.File, c.Packets, c.Bytes, string(js), time.Now().UnixMilli(), c.opts.saved())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) captures(from, to int64) []CaptureInfo {
	var out []CaptureInfo
	rows, err := s.db.Query(`SELECT id,incident_id,reason,start,end,COALESCE(file,''),packets,bytes,analysis FROM captures WHERE end>=? AND start<=? ORDER BY start DESC LIMIT 500`, from, to)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var c CaptureInfo
		var js string
		rows.Scan(&c.ID, &c.Incident, &c.Reason, &c.Start, &c.End, &c.File, &c.Packets, &c.Bytes, &js)
		c.Analysis = &Analysis{}
		json.Unmarshal([]byte(js), c.Analysis)
		if c.File != "" {
			if _, err := os.Stat(c.File); err == nil {
				c.HasFile = true
			}
		}
		out = append(out, c)
	}
	return out
}

// captureMinFree is the free disk space below which no capture file is
// written. A monitoring tool must never be what fills the disk.
const captureMinFree = 2 << 30

// freeBytes reports the space available to this user on the disk holding dir.
func freeBytes(dir string) (uint64, bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, false
	}
	return uint64(st.Bavail) * uint64(st.Bsize), true
}

// setCaptureLimits records how much disk the capture files may use and how
// long they are kept. Zero megabytes saves no files; zero days sets no age limit.
func (s *Store) setCaptureLimits(mb, days int) {
	s.setMeta("capture_keep_mb", strconv.Itoa(mb))
	s.setMeta("capture_keep_days", strconv.Itoa(days))
}

// captureLimits returns the allowance set at start, and whether one was set.
// A database that never had one (an old report, the demo) keeps the defaults.
func (s *Store) captureLimits() (bytes int64, age time.Duration, set bool) {
	mb, err := strconv.Atoi(s.getMeta("capture_keep_mb"))
	if err != nil {
		return 250 << 20, 30 * 24 * time.Hour, false
	}
	days, _ := strconv.Atoi(s.getMeta("capture_keep_days"))
	return int64(mb) << 20, time.Duration(days) * 24 * time.Hour, true
}

// pruneCaptures deletes capture files older than the age limit, then the
// oldest of the rest until they fit the size allowance. Only the file goes:
// what the packets showed stays in the database and in every report.
func (s *Store) pruneCaptures() (removed int) {
	maxBytes, maxAge, _ := s.captureLimits()
	rows, err := s.db.Query("SELECT id,file,bytes,start FROM captures WHERE file<>'' ORDER BY start DESC")
	if err != nil {
		return 0
	}
	type row struct {
		id           int64
		file         string
		bytes, start int64
	}
	var all []row
	for rows.Next() {
		var r row
		rows.Scan(&r.id, &r.file, &r.bytes, &r.start)
		all = append(all, r)
	}
	rows.Close()
	var total int64
	oldest := int64(0)
	if maxAge > 0 {
		oldest = time.Now().Add(-maxAge).UnixMilli()
	}
	for _, r := range all {
		if total += r.bytes; total > maxBytes || r.start < oldest {
			os.Remove(r.file)
			s.db.Exec("UPDATE captures SET file='' WHERE id=?", r.id)
			removed++
		}
	}
	return removed
}

// captureDisk says in a sentence how much room the capture files take.
func (s *Store) captureDisk() string {
	var n int
	var bytes sql.NullInt64
	s.db.QueryRow("SELECT count(*), sum(bytes) FROM captures WHERE file<>''").Scan(&n, &bytes)
	maxBytes, maxAge, set := s.captureLimits()
	if !set {
		return ""
	}
	if maxBytes <= 0 {
		return "Capture files are not saved; each capture is analysed and its findings kept."
	}
	limit := fmt.Sprintf("%d MB", maxBytes>>20)
	if maxAge > 0 {
		limit += fmt.Sprintf(" or %d days", int(maxAge.Hours()/24))
	}
	return fmt.Sprintf("%s on disk, %.0f MB. Files are deleted oldest first beyond %s; what their packets showed is kept.", plural(n, "capture file"), float64(bytes.Int64)/(1<<20), limit)
}

// captureCmd records for a few seconds and prints what the packets show. With
// the collector running it sees the collector's probes, so it doubles as a
// check that capture works on this machine.
func captureCmd(args []string) {
	fs := flag.NewFlagSet("capture", flag.ExitOnError)
	secs := fs.Int("seconds", 20, "how long to capture")
	out := fs.String("out", "", "pcap file to write (default pingocchio-capture-<time>.pcap)")
	fs.Parse(args)
	filter, err := captureFilter()
	if err != nil {
		log.Fatal(err)
	}
	iface, local := defaultInterface()
	if iface == "" {
		log.Fatal("no default network interface found")
	}
	h, err := openCapture(iface, filter)
	if errors.Is(err, errCapPermission) {
		log.Fatal(capturePermissionHelp())
	} else if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Capturing pingocchio test traffic on %s for %d seconds...\n", iface, *secs)
	var pkts []Packet
	for end := time.Now().Add(time.Duration(*secs) * time.Second); time.Now().Before(end); {
		if err := h.Read(func(ts time.Time, orig int, data []byte) {
			pkts = append(pkts, Packet{TS: ts, Orig: orig, Data: append([]byte(nil), data...)})
		}); err != nil {
			log.Fatal(err)
		}
	}
	dropped := h.Drops()
	h.Close()
	if len(pkts) == 0 {
		fmt.Println("No packets seen. Capture only records the collector's own probes, so start `pingocchio run` first.")
		return
	}
	if *out == "" {
		*out = "pingocchio-capture-" + time.Now().Format("20060102-150405") + ".pcap"
	}
	f, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	writePcap(f, pkts, capSnap)
	f.Close()
	fmt.Printf("Wrote %s\n\n", *out)
	fmt.Print(analyzePackets(pkts, analyzeOpts{local: local, gateway: detectGateway(), dropped: dropped}).text())
}

// analyzeCmd runs the same analysis over any classic pcap file.
func analyzeCmd(args []string) {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	local := fs.String("local", "", "this computer's IP address in the capture (inferred if empty)")
	gw := fs.String("gateway", "", "home router IP address, to tell local trouble from upstream trouble")
	fs.Parse(args)
	if fs.NArg() != 1 {
		log.Fatal("usage: pingocchio analyze [-local ip] [-gateway ip] file.pcap")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	pkts, err := readPcap(f)
	if err != nil && len(pkts) == 0 {
		log.Fatal(err)
	}
	fmt.Print(analyzePackets(pkts, analyzeOpts{local: net.ParseIP(*local), gateway: *gw}).text())
}
