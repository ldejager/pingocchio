package main

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Router stats over UPnP IGD. No credentials are needed and most consumer
// gateways answer it. It gives WAN link status and uptime
// (catches silent WAN reconnects), the router's own WAN IP (exposes CGNAT or
// double NAT) and byte counters (shows the link was not saturated).

type igd struct {
	common string // WANCommonInterfaceConfig control URL
	conn   string // WANIPConnection or WANPPPConnection control URL
	connST string
	name   string
}

type upnpDevice struct {
	FriendlyName string        `xml:"friendlyName"`
	ModelName    string        `xml:"modelName"`
	Manufacturer string        `xml:"manufacturer"`
	Services     []upnpService `xml:"serviceList>service"`
	Devices      []upnpDevice  `xml:"deviceList>device"`
}
type upnpService struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}
type upnpRoot struct {
	URLBase string     `xml:"URLBase"`
	Device  upnpDevice `xml:"device"`
}

func discoverIGD(ctx context.Context) (*igd, error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dst := &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	for _, st := range []string{"urn:schemas-upnp-org:device:InternetGatewayDevice:2", "urn:schemas-upnp-org:device:InternetGatewayDevice:1"} {
		msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
		if _, err := conn.WriteTo([]byte(msg), dst); err != nil {
			return nil, err
		}
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	seen := map[string]bool{}
	locRe := regexp.MustCompile(`(?i)\r\nlocation:\s*(\S+)`)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			break
		}
		m := locRe.FindSubmatch(buf[:n])
		if m == nil || seen[string(m[1])] {
			continue
		}
		seen[string(m[1])] = true
		if g, err := describeIGD(ctx, string(m[1])); err == nil && g.common != "" {
			return g, nil
		}
	}
	return nil, fmt.Errorf("no UPnP internet gateway answered (UPnP may be disabled on the router)")
}

func describeIGD(ctx context.Context, loc string) (*igd, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", loc, nil)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var root upnpRoot
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&root); err != nil {
		return nil, err
	}
	base, _ := url.Parse(loc)
	if root.URLBase != "" {
		if b, err := url.Parse(root.URLBase); err == nil {
			base = b
		}
	}
	g := &igd{name: routerName(root.Device.Manufacturer, root.Device.ModelName, root.Device.FriendlyName)}
	var walk func(d upnpDevice)
	walk = func(d upnpDevice) {
		for _, s := range d.Services {
			u, err := base.Parse(s.Control)
			if err != nil {
				continue
			}
			switch {
			case strings.Contains(s.Type, "WANCommonInterfaceConfig") && g.common == "":
				g.common = u.String()
			case (strings.Contains(s.Type, "WANIPConnection") || strings.Contains(s.Type, "WANPPPConnection")) && g.conn == "":
				g.conn, g.connST = u.String(), s.Type
			}
		}
		for _, c := range d.Devices {
			walk(c)
		}
	}
	walk(root.Device)
	return g, nil
}

const commonST = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"

func soap(ctx context.Context, control, st, action string) (map[string]string, error) {
	body := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s"/></s:Body></s:Envelope>`, action, st)
	req, _ := http.NewRequestWithContext(ctx, "POST", control, strings.NewReader(body))
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", fmt.Sprintf(`"%s#%s"`, st, action))
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", action, resp.StatusCode)
	}
	out := map[string]string{}
	dec := xml.NewDecoder(bytes.NewReader(b))
	var cur string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			cur = t.Name.Local
		case xml.CharData:
			if strings.HasPrefix(cur, "New") {
				out[cur] = strings.TrimSpace(string(t))
			}
		case xml.EndElement:
			cur = ""
		}
	}
	return out, nil
}

func (c *Collector) routerLoop(ctx context.Context) {
	var g *igd
	var lastRx, lastTx uint64
	var lastAt time.Time
	var lastUptime int64 = -1
	lastStatus, lastWANIP := "", ""
	warned := false
	for {
		if g == nil {
			var err error
			g, err = discoverIGD(ctx)
			if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EPIPE) {
				err = fmt.Errorf("macOS Local Network privacy is blocking this process; allow pingocchio in System Settings > Privacy & Security > Local Network")
			}
			if err != nil {
				if !warned {
					log.Printf("router stats: %v", err)
					c.st.Event("router", "router stats unavailable: "+err.Error())
					warned = true
				}
				if !waitCtx(ctx, 10*time.Minute) {
					return
				}
				continue
			}
			warned = false
			log.Printf("router stats: found %s", g.name)
			c.st.Event("router", "UPnP gateway found: "+g.name)
			c.st.setMeta("router", g.name)
		}
		now := time.Now()
		ok := false
		rx, err1 := soap(ctx, g.common, commonST, "GetTotalBytesReceived")
		tx, err2 := soap(ctx, g.common, commonST, "GetTotalBytesSent")
		if err1 == nil && err2 == nil {
			ok = true
			r, _ := strconv.ParseUint(rx["NewTotalBytesReceived"], 10, 64)
			t, _ := strconv.ParseUint(tx["NewTotalBytesSent"], 10, 64)
			if !lastAt.IsZero() {
				secs := now.Sub(lastAt).Seconds()
				c.st.Add(Sample{TS: now, Kind: "wan_rx_mbps", Target: "router", OK: true, MS: float64(counterDelta(lastRx, r)) * 8 / secs / 1e6})
				c.st.Add(Sample{TS: now, Kind: "wan_tx_mbps", Target: "router", OK: true, MS: float64(counterDelta(lastTx, t)) * 8 / secs / 1e6})
			}
			lastRx, lastTx, lastAt = r, t, now
		}
		if link, err := soap(ctx, g.common, commonST, "GetCommonLinkProperties"); err == nil {
			ok = true
			if s := link["NewPhysicalLinkStatus"]; s != "" && s != lastStatus {
				if lastStatus != "" {
					c.st.Event("wan-link", fmt.Sprintf("router WAN physical link %s -> %s", lastStatus, s))
				}
				lastStatus = s
			}
		}
		if g.conn != "" {
			if si, err := soap(ctx, g.conn, g.connST, "GetStatusInfo"); err == nil {
				ok = true
				up, _ := strconv.ParseInt(si["NewUptime"], 10, 64)
				if lastUptime >= 0 && up+60 < lastUptime {
					c.st.Event("wan-reconnect", fmt.Sprintf("router WAN session restarted (uptime %ds -> %ds, status %s)", lastUptime, up, si["NewConnectionStatus"]))
				}
				if lastUptime < 0 && up > 0 {
					// Says when the internet side last came up, which dates any
					// restart that happened before pingocchio could see the router.
					since := now.Add(-time.Duration(up) * time.Second)
					c.st.Event("router", fmt.Sprintf("the router reports its internet connection has been up since %s (%s)", since.Format("Mon 2 Jan 15:04:05"), fmtDur(up*1000)))
					c.st.setMeta("router_wan_since", strconv.FormatInt(since.UnixMilli(), 10))
					// If that moment falls inside the time pingocchio has been
					// measuring, it was a restart of the internet connection
					// that happened while the router could not be asked. Record
					// it at the time it happened, once.
					var first, dup int64
					c.st.db.QueryRow("SELECT COALESCE(min(ts),0) FROM samples").Scan(&first)
					c.st.db.QueryRow("SELECT count(*) FROM events WHERE kind='wan-reconnect' AND ts BETWEEN ? AND ?", since.UnixMilli()-120000, since.UnixMilli()+120000).Scan(&dup)
					if first > 0 && since.UnixMilli() > first && dup == 0 {
						c.st.db.Exec("INSERT INTO events(ts,kind,detail) VALUES(?,?,?)", since.UnixMilli(), "wan-reconnect",
							fmt.Sprintf("the router's internet connection restarted at %s (reported afterwards by the router)", since.Format("15:04:05")))
					}
				}
				lastUptime = up
				if st := si["NewConnectionStatus"]; st != "" && st != "Connected" {
					c.st.Event("wan-status", "router WAN connection status: "+st)
				}
			}
			if ext, err := soap(ctx, g.conn, g.connST, "GetExternalIPAddress"); err == nil {
				if ip := ext["NewExternalIPAddress"]; ip != "" && ip != lastWANIP {
					lastWANIP = ip
					c.st.setMeta("router_wan_ip", ip)
					detail := "router WAN IP " + ip
					if pub := c.publicIP.Load().(string); pub != "" && pub != ip {
						detail += " differs from public IP " + pub + ": the ISP is applying carrier-grade or double NAT"
						c.st.Event("cgnat", detail)
					}
					c.st.Event("router-wan-ip", detail)
				}
			}
		}
		if !ok {
			log.Printf("router stats: gateway stopped answering, rediscovering")
			g = nil
		}
		if !waitCtx(ctx, 30*time.Second) {
			return
		}
	}
}

// counterDelta handles 32-bit counter wrap, common on consumer IGDs.
func counterDelta(prev, cur uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	if prev < 1<<32 {
		return (1<<32 - prev) + cur
	}
	return 0
}

func waitCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// routerName puts a router's maker, model and given name together without
// saying the same thing twice. Many routers repeat the maker in the model and
// the model in the name.
func routerName(maker, model, friendly string) string {
	maker, model, friendly = strings.TrimSpace(maker), strings.TrimSpace(model), strings.TrimSpace(friendly)
	name := model
	if !strings.HasPrefix(strings.ToLower(model), strings.ToLower(maker)) {
		name = strings.TrimSpace(maker + " " + model)
	}
	switch {
	case name == "":
		return friendly
	case friendly != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(friendly)):
		name += " (" + friendly + ")"
	}
	return name
}
