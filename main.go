// pingocchio collects layered connection-quality evidence (ICMP, DNS, TCP,
// HTTPS phases, keep-alive heartbeat, traceroute) into a local SQLite
// database and serves a dashboard and evidence reports.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"
)

const usage = `pingocchio watches every layer of an internet connection and keeps the evidence.

Usage: pingocchio [command] [flags]

  run         collect and serve the dashboard at http://127.0.0.1:8377 (the default)
  demo        open the dashboard over a day of sample data
  report      write an evidence pack for a period: pingocchio report -from 7d
  capture     record and analyse pingocchio's own test traffic for a few seconds
  analyze     analyse an existing pcap file
  loadtest    measure latency while the line is saturated
  install     start at login (launchd on macOS, systemd on Linux)
  uninstall   stop starting at login; data is kept
  reindex     rebuild incidents from raw samples with the current rules
  licenses    print the license and third-party notices
  version     print the version

Each command lists its flags with -h.
`

// version is set at build time with -ldflags "-X main.version=...". A build
// made with "go install module@version" has no such flag, so it takes the
// version the Go toolchain recorded.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = bi.Main.Version
	}
}

type Config struct {
	DBPath        string
	Listen        string
	Gateway       string
	ICMPTargets   []string
	DNSServers    []string
	TCPTargets    []string
	HTTPTargets   []string
	HeartbeatURLs []string
	Fast          time.Duration // gap between fast pings to the home router; 0 turns them off
}

// appName is the name the tool gives itself on the wire.
const appName = "pingocchio"

func defaultDB() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".pingocchio", "pingocchio.db")
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func main() {
	log.SetFlags(log.LstdFlags)
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 && (args[0] == "-v" || args[0] == "-version" || args[0] == "--version") {
		args[0] = "version"
	}
	if len(args) > 0 && (args[0] == "-h" || args[0] == "-help" || args[0] == "--help") {
		args[0] = "help"
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "run":
		runCmd(args)
	case "report":
		reportCmd(args)
	case "loadtest":
		loadtestCmd(args)
	case "version":
		fmt.Println("pingocchio", version)
	case "help", "-h", "--help", "-help":
		fmt.Print(usage)
	case "licenses":
		licensesCmd()
	case "demo":
		demoCmd(args)
	case "reindex":
		reindexCmd(args)
	case "capture":
		captureCmd(args)
	case "analyze":
		analyzeCmd(args)
	case "install":
		installCmd(args)
	case "uninstall":
		uninstallCmd()
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func runCmd(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfg := Config{}
	fs.StringVar(&cfg.DBPath, "db", defaultDB(), "SQLite database path")
	fs.StringVar(&cfg.Listen, "listen", "127.0.0.1:8377", "dashboard listen address")
	fs.StringVar(&cfg.Gateway, "gateway", "", "gateway IP (auto-detected if empty)")
	icmpT := fs.String("icmp", "1.1.1.1,8.8.8.8,9.9.9.9", "extra ICMP targets (gateway and first ISP hop are added automatically)")
	dnsS := fs.String("dns", "1.1.1.1,9.9.9.9,8.8.8.8,router", "DNS servers to compare ('router' = gateway)")
	tcpT := fs.String("tcp", "1.1.1.1,8.8.8.8,9.9.9.9,www.google.com,www.amazon.com,github.com", "TCP :443 connect targets")
	httpT := fs.String("http", "www.google.com,www.cloudflare.com,www.amazon.com,github.com,www.wikipedia.org", "HTTPS fresh-connection targets")
	hbU := fs.String("heartbeat", "https://www.google.com/generate_204,https://www.cloudflare.com/cdn-cgi/trace", "keep-alive heartbeat URLs")
	loadEvery := fs.Duration("load-every", 6*time.Hour, "latency-under-load test interval (0 disables; each test moves up to 1 GB)")
	loadDur := fs.Duration("load-duration", 8*time.Second, "saturation time per direction in each load test")
	fs.DurationVar(&cfg.Fast, "fast", 100*time.Millisecond, "gap between the fast pings to the home router that catch sub-second stalls (0 disables)")
	router := fs.Bool("router", true, "poll router stats over UPnP")
	capture := fs.Bool("capture", true, "keep a rolling packet capture of pingocchio's own test traffic and analyse it when an incident opens")
	capMB := fs.Int("capture-mb", 250, "disk space for saved capture files, in MB; the oldest are deleted first (0 saves no files, the findings are still kept)")
	capDays := fs.Int("capture-days", 30, "delete capture files older than this many days (0 sets no age limit)")
	summaryDays := fs.Int("summary-days", 60, "days of per-minute summaries to keep (0 keeps them forever)")
	fs.Parse(args)
	cfg.ICMPTargets, cfg.DNSServers = splitList(*icmpT), splitList(*dnsS)
	cfg.TCPTargets, cfg.HTTPTargets, cfg.HeartbeatURLs = splitList(*tcpT), splitList(*httpT), splitList(*hbU)
	if cfg.Fast > 0 && cfg.Fast < 20*time.Millisecond {
		cfg.Fast = 20 * time.Millisecond // fifty a second is plenty, and kind to the router
	}

	if cfg.Gateway == "" {
		cfg.Gateway = detectGateway()
	}
	if cfg.Gateway == "" {
		log.Fatal("could not detect default gateway; pass -gateway")
	}

	st, err := OpenStore(cfg.DBPath)
	if err != nil {
		log.Fatal(err)
	}
	st.setCaptureLimits(max(*capMB, 0), max(*capDays, 0))
	st.summaryKeep = time.Duration(max(*summaryDays, 0)) * 24 * time.Hour
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	log.Printf("pingocchio: db=%s gateway=%s dashboard=http://%s", cfg.DBPath, cfg.Gateway, cfg.Listen)
	st.Event("start", fmt.Sprintf("gateway=%s os=%s", cfg.Gateway, runtime.GOOS))

	go st.writer(ctx)
	c := NewCollector(cfg, st)
	if *capture {
		c.capture = NewCapture(st, c, filepath.Join(filepath.Dir(cfg.DBPath), "captures"))
		go c.capture.run(ctx)
	} else {
		st.setMeta("capture_status", "Packet capture is turned off (-capture=false).")
		st.setMeta("capture_on", "0")
	}
	c.Start(ctx)
	go st.rollupLoop(ctx, c)
	go st.gapLoop(ctx)
	go st.retentionLoop(ctx)
	go serveWeb(ctx, cfg.Listen, st, c.capture)
	if *router {
		go c.routerLoop(ctx)
	}
	if *loadEvery > 0 {
		go st.loadLoop(ctx, *loadEvery, *loadDur, &sync.Mutex{})
	}

	<-ctx.Done()
	log.Println("shutting down")
	st.Event("stop", "")
	st.Close()
}

var gwRe = regexp.MustCompile(`(?m)gateway:\s*(\S+)`)
var ipRouteRe = regexp.MustCompile(`default via (\S+)`)

func detectGateway() string {
	if out, err := exec.Command("route", "-n", "get", "default").Output(); err == nil {
		if m := gwRe.FindSubmatch(out); m != nil {
			return string(m[1])
		}
	}
	if out, err := exec.Command("ip", "route", "show", "default").Output(); err == nil {
		if m := ipRouteRe.FindSubmatch(out); m != nil {
			return string(m[1])
		}
	}
	return ""
}
