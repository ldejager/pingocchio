<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img src="assets/wordmark.svg" alt="pingocchio" width="340">
  </picture>
</p>

<p align="center"><b>Ping says your line is fine. Ping lies.</b></p>

pingocchio measures every layer of a home internet connection around the clock and turns what it finds into evidence an ISP's support desk has to take seriously. It is one binary. Nothing leaves your computer.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <img src="docs/screenshots/dashboard-light.png" alt="The pingocchio dashboard: a one-sentence verdict, then one row per layer of the connection along a shared timeline">
</picture>

## Why it exists

A connection can pass every ping test and still stall. A page hangs for two seconds before loading, a call freezes, a game rubber-bands. Support runs a ping, sees no loss, and closes the ticket.

Ping sees one thing: whether small ICMP packets make the round trip, once a second. It misses a DNS resolver that drops one lookup in a hundred, a lost first packet that makes a connection take a full second to open, a long-lived connection that goes quiet, latency that triples whenever someone starts a download, and a link that freezes for a fifth of a second twice a minute. pingocchio measures each of those separately, all day, and keeps a control measurement to your own router so "it's your Wi-Fi" can be checked instead of argued.

## What it measures

| Layer | How | What it catches |
|---|---|---|
| Home network | Ping to your router every second, and ten times a second to time stalls | The control. Trouble here is inside the home, not the ISP. Stalls of a fraction of a second, which a ping once a second steps over. |
| ISP path | Ping to the first ISP router and two public servers, every second | Loss and delay that start beyond your router |
| DNS | Lookups against three public resolvers and your router, cached and uncached, every 5 s, plus the same question over TCP as a control | Slow or unanswered lookups, one resolver behaving worse than the rest, and UDP port 53 being treated differently from everything else |
| New connections | TCP handshake to five services, every 5 s | A connect that takes a second or more: its first packet was lost and resent |
| Web pages | HTTPS fetches on fresh connections, timed by phase, every 15 s | Whether the time goes to DNS, connect, TLS or the server's first byte |
| Open connections | A request every 5 s on a connection that stays open | Stalls and silent drops that break calls, streams and games |
| Under load | Ping while the line is saturated, every 6 hours | Bufferbloat: latency that climbs when the line is busy |
| Router | UPnP, if the router offers it | WAN link drops, session restarts, carrier-grade NAT |

Minutes that cross a threshold become incidents. Each incident is attributed to the nearest cause that explains it: the home network before the ISP path, the ISP path before DNS or a single site. Every failed or slow probe is checked against the stalls on the link to your own router, and the ones a stall caught are filed under the home network, not the line. Resolvers misbehaving while the others and every network check stay clean are filed as those resolvers' doing. A minute that rests on a single lost probe is filed as a one-off: a real delay of a second or so, and too little to blame on anyone. One slow answer on its own opens no incident.

## It looks for the beat

A failing line does not keep time. Trouble that recurs on an exact period comes from a machine on a timer, and finding the period is often the whole diagnosis. pingocchio checks for it and says so in a sentence:

- a link to your router that stalls for a fifth of a second every 30 seconds, the signature of a background Wi-Fi scan
- a resolver that stops answering for a minute at the same point every hour
- incidents that cluster at the top of the hour, and which resolver or destination each cluster belongs to

The first of those is the one ping hides best. A ping once a second lands in a stall that short only when the two timers happen to line up, so the link looks clean for hours at a time. The ten-a-second ping times every stall, and the dashboard draws both lines on one chart.

## What the packets show

pingocchio keeps the last ten minutes of its own test traffic in memory. When an incident opens it saves the packets from 90 seconds before to a few minutes after, and reads them for you:

- which connections had to resend their first packet, and to whom
- whether packets were lost on the way out or on the way in
- whether a slow DNS answer was the resolver's fault or the path's, judged by pings to the same address in the same second
- moments when unrelated destinations stalled together while your own router kept answering, which places the fault beyond it
- resets that did not come from the server, and error messages from routers on the path

The capture is restricted in the kernel to pingocchio's own probes, and TCP packets are cut down to their headers before they are held, so no payload is kept, encrypted or not. Your browsing never reaches the process. Each capture is a standard pcap file you can open in Wireshark, and the dashboard has a button to save the last five minutes when the connection feels slow right now.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/incident-dark.png">
  <img src="docs/screenshots/incident-light.png" alt="An incident opened to show what the probes saw and what the packets show">
</picture>

## Try it

See the dashboard on a day of sample data, without installing anything permanent:

```bash
pingocchio demo
```

Then run it for real:

```bash
pingocchio
```

The dashboard is at http://127.0.0.1:8377. Data lives in `~/.pingocchio`. To start at every login:

```bash
pingocchio install
```

### Install

With Go 1.26 or newer:

```bash
go install github.com/ldejager/pingocchio@latest
```

Or with the install script, which downloads the release for your machine and verifies its checksum:

```bash
curl -fsSL https://raw.githubusercontent.com/ldejager/pingocchio/main/install.sh | sh
```

Or from source:

```bash
git clone https://github.com/ldejager/pingocchio && cd pingocchio && make build
```

## Evidence for support

The Export button covers whatever period is on screen. Pick 7 days, or set custom dates around the bad evenings.

- The evidence pack is one zip: the report, the packet captures and their analysis, CSV data, ticket text and SHA-256 checksums.
- The report alone is a single HTML file that opens offline.
- The ticket text is a plain-language summary with a section on how everything was measured, ready to paste into a support chat.
- Print gives a clean layout for paper or PDF.

From the command line:

```bash
pingocchio report -from 7d -out reports
```

Time when the computer was asleep, offline or not running pingocchio is marked as not monitored. It is never counted as an outage, so the numbers hold up when someone checks them.

## Permissions

pingocchio runs as an ordinary user. Two features need a one-time grant:

- **Packet capture on macOS** needs read access to `/dev/bpf*`. Installing Wireshark adds a helper that grants it. Without it, everything else works and the dashboard says capture is off.
- **Packet capture on Linux** needs one capability: `sudo setcap cap_net_raw+ep $(which pingocchio)`. Unprivileged ping needs `sudo sysctl -w net.ipv4.ping_group_range='0 2147483647'`.
- **macOS local network access:** the first run asks whether pingocchio may find devices on your local network. Allow it, or the router's DNS and UPnP checks stay paused.

## Data use and privacy

- Everything is stored locally in SQLite. There is no account, no telemetry and no cloud.
- The probes talk to public services: 1.1.1.1, 8.8.8.8, 9.9.9.9 and the front pages of a few large sites. Change them with `-icmp`, `-dns`, `-tcp`, `-http` and `-heartbeat`.
- The ten-a-second ping goes to your own router and nowhere else. `-fast 0` turns it off.
- Each load test moves up to 1 GB through speed.cloudflare.com. Four a day is the default; `-load-every 0` turns them off.
- Raw samples are kept for 7 days and per-minute summaries for 60 (`-summary-days`). Incidents and what the packets showed are kept until you delete them.
- Capture files are kept up to 250 MB or 30 days, oldest deleted first (`-capture-mb`, `-capture-days`). None is written while the disk has under 2 GB free; the packets are still analysed and the findings kept.
- With the defaults the data folder settles at about 1.4 GB.

## Getting the most from it

- Run it on a wired computer if you can. Wi-Fi loss is the first thing an ISP will point at, and the home network row shows exactly how much of the trouble is local.
- Leave it running for several days so the slow periods fall inside the window.
- Watch for patterns the dashboard calls out: incidents that keep to the clock, or one resolver failing far more often than the others.

## Status

Version 0.1. Developed and tested on macOS. The Linux builds (amd64, arm64, armv7) share all measurement and analysis code and compile in CI, but the Linux packet-capture backend has not been exercised on real hardware yet. Windows is not supported.

`pingocchio help` lists every command. `make all` cross-compiles every platform into `dist/bin`.

## License

MIT. See [LICENSE](LICENSE). Third-party notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), and `pingocchio licenses` prints them from the binary.

The name is ping plus Pinocchio, whose nose grows when he lies. "Occhio" is also Italian for eye, and for "watch out". pingocchio is the successor to [VMSuperHub](https://github.com/ldejager/VMSuperHub), which did the same job for one cable modem in 2015.
