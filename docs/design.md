# pingocchio design

## Background

A home connection can pass every ping test and still stall. Support desks test with ping, see no loss, and close the ticket. The person on the line has no way to show what is wrong, where, or how often.

pingocchio exists to produce evidence that survives that conversation: which layer degrades, when, for how long, and proof that the home network is not the cause.

## Goals

- One self-contained binary: pure Go, no cgo, no root, no external services.
- Measure each layer separately: ping, DNS, TCP connect, HTTPS by phase, a long-lived connection, latency under load, the router's own view.
- Time stalls on the local link that are too brief for a ping once a second to land in.
- Keep a control measurement to the home router, so local trouble and line trouble can be told apart.
- Capture and analyse the packets around each incident.
- Store everything locally and export it in a form a support agent can read and an engineer can check.

## Non-goals

- Monitoring anything other than the connection the computer sits on.
- Alerting. pingocchio builds a case over days; it does not page anyone.
- Capturing traffic other than its own probes.
- Windows support.

## Design decisions

### Storage

SQLite through modernc.org/sqlite in WAL mode. Raw samples are kept for 7 days. Per-minute rollups (count, failures, slow count, p50, p95, p99, max), incidents, events, gaps and packet analyses are kept until deleted.

An alternative was evaluated and not chosen: Prometheus with the blackbox exporter and Grafana. It measures the right things, but it is three services to install and operate, which rules out "download one file and run it".

### Probes

- ICMP uses unprivileged datagram sockets, so ping needs no root on macOS and one sysctl on Linux.
- TCP and ping targets are resolved through 1.1.1.1 and cached for 10 minutes. Those probes then measure the path and not DNS.
- Traceroute shells out to the system `traceroute`. Reimplementing it without privileges is possible on macOS only, and the system tool is present on both platforms.

### Incidents

Each minute is checked against fixed thresholds per layer. Flagged minutes within three minutes of each other form one incident.

An incident is attributed to the nearest cause that explains it: the home network if the router itself is degraded, then the ISP path if two or more destinations beyond the router fail together, then DNS, then a single destination. The cost is that a real ISP fault during a Wi-Fi dropout is filed under the home network. This trade is accepted because a claim against an ISP that includes home-network trouble is the claim support will reject.

One resolver in trouble while at least two others and every network check came through the same minute clean is its own cause, "one resolver", and never counts against the line.

Trouble that recurs on an exact period is called out with the period. The detector takes the commonest gap between events and counts how many gaps are whole multiples of it; a gap lands on a multiple by chance well under one time in ten, so half the gaps doing so is the threshold. It runs on unanswered lookups per resolver and on stalls in the link to the home router.

## One packet is not a pattern

A minute in which exactly one probe failed or ran slow, with everything else clean, is recorded as a one-off and attributed to nothing. One lost lookup does not show a resolver misbehaving, and one resent SYN does not show a site failing. One-offs are listed, because each cost someone a second, but they never lead the verdict when anything sustained happened, and their minutes do not count as degraded time.

The packet analysis follows the same rule. One lost or late lookup is a note, two are worth a look, three are a problem. Where the ten-a-second ping shows the home router struggling in the same quarter second, the loss is placed on the local link.

When a capture holds the ten-a-second ping, a stall of the whole link is read directly: nothing arrives from anywhere for 150 ms or more while pings are going out. Those stalls are counted, timed and checked for a beat, and the pings and lookups caught in them are reported there once, not again as loss to each address.

## Stalls shorter than a second

A ping once a second samples the link too sparsely to see a stall shorter than a second. It lands in one only when the stall's timer and the ping's happen to line up, so a link that freezes for a fifth of a second every forty seconds looks clean for hours and then looks bad for half an hour.

Decision: ping the home router ten times a second on a separate socket, with sending decoupled from receiving so a held reply cannot delay the next ping. Each second's slowest reply is stored as one sample, which keeps the cost at one row a second. A stall is recorded when pings sent a tenth of a second apart get their replies in the same instant, or get none: the link held them and let go. Its length runs from the first held ping to the release.

Three things are deliberately not stalls. One late reply or one lost ping with its neighbours on time is jitter. A run where every ping is slow but each is answered on its own is a link running slow for a spell, and the per-second record already shows that. A run that follows this program itself being scheduled late is the computer's doing, and is discarded.

An alternative was considered and not chosen: raising the main ping to ten a second for every target. It would send ten times the traffic to public servers to find a fault that lives on the local link.

Three kinds of time are never counted against the line: the computer asleep or pingocchio not running, the computer itself without a network (detected when it cannot even send to its own router, and backdated to when the router stopped answering), and pingocchio's own load tests.

### Packet capture

Capture is limited to pingocchio's own traffic by construction. Every probe socket binds a source port in a reserved range (TCP 20000 to 20999, UDP 21000 to 21999) that sits outside the operating system's ephemeral range, and a classic BPF filter in the kernel passes only those ports plus ICMP. Other traffic on the machine never reaches the process. Packets are truncated to 128 bytes: headers only.

An alternative was evaluated and not chosen: capturing all traffic and filtering in user space. It would show how real applications fared during an incident, but it puts the user's browsing into evidence files meant for a third party, and on a fast line it costs real CPU.

The last ten minutes are held in memory, with TCP packets cut to their headers on arrival: the analysis reads nothing past them, and a capture takes about half the space. Saved files have an allowance (250 MB or 30 days by default, oldest deleted first), and no file is written when the disk has under 2 GB free. Pruning removes only the file. What the packets showed stays in the database, because the finding is the evidence most people use and the file is there for whoever doubts it.

An incident is detected about a minute after it starts, so capture cannot begin at detection; the ring is what makes the minutes before an incident available.

TCP source ports rotate through the range so a port is not reused towards the same server for about twelve minutes, longer than any capture window and any TIME_WAIT state.

The analysis reads only what an endpoint capture can prove: resent first packets, gaps in arriving data later filled by retransmissions, data this computer had to resend, late and unanswered DNS queries judged against pings to the same address in the same seconds, moments when three or more unrelated destinations stall together (with the home router as the control), resets with a hop count unlike the server's, and ICMP errors from routers. Loss is judged by rate, because a stray retransmission is ordinary.

It cannot see Wi-Fi radio retries, and it cannot say which router on the path dropped a packet.

### Dashboard

One page, served by the binary, with every asset embedded. The same page with its data inlined is the exported report.

The layout answers three questions in order: is there a problem (one sentence), what stands out (two to four notes), and where and when (one row per layer on a shared timeline). Charts and tables open from the rows. Status colour is reserved for trouble; a healthy layer is drawn in neutral ink.

### Distribution

The binary embeds its own license and the notices for everything compiled or embedded into it, and prints them with `pingocchio licenses`. Exported reports carry the notices for the charting library and the typeface inside the file.

`pingocchio demo` generates a day of data and runs it through the real rollup, incident and packet-analysis code. Every address in it comes from the documentation ranges. Screenshots and the website use the demo, never a real network.

## Trade-off summary

| Decision | Chosen | Rejected | Why |
|---|---|---|---|
| Stack | Single Go binary with SQLite | Prometheus, blackbox exporter, Grafana | One file to run |
| Capture scope | Own probes only, by kernel filter | All traffic, filtered in user space | Evidence files must be safe to hand over |
| Capture trigger | Rolling in-memory ring | Start capturing on detection | Detection lags the event by a minute |
| Attribution | Nearest cause wins | Report every affected layer equally | Keeps home-network trouble out of the ISP claim |
| Load test | Small, rate-limit aware, on a 6-hour schedule tied to the last test | Frequent full-speed tests | The test server is someone else's |

## Known limits

- The Linux packet-capture backend compiles in CI and shares the analysis code, but has not been exercised on real hardware.
- On Linux, capture timestamps are taken in user space, which adds jitter of up to about a millisecond under load.
- IPv6 is not probed.
- Load tests depend on speed.cloudflare.com and are skipped when it rate-limits the address.
