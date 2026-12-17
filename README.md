# Network Traffic Analyzer with Anomaly Detection

A Python/Scapy network traffic analyzer that captures IPv4 and IPv6 packets, classifies
them by protocol, visualizes activity on a dashboard, and detects
port scans, SYN floods, ICMP floods, UDP floods, brute-force attempts,
horizontal scans and beaconing using tunable, explainable thresholds, plus a
statistical baseline detector and alert-to-incident correlation. There are
8 detectors in total: 7 rule-based detectors plus the baseline.

**Synthetic validation:** the eight detector types can be tested together
against attack-specific ground-truth labels. Incident correlation groups
related alerts without modifying the underlying alert records.

![Architecture](docs/architecture.png)

![Dashboard overview](docs/dashboard-overview.png)

![Alerts and incidents](docs/dashboard-alerts.png)

![Detection accuracy on synthetic traffic](docs/dashboard-results.png)

*Precision and recall above are measured on generated traffic with injected ground truth, not on real networks.*

---

## Files

| File | Purpose |
|---|---|
| `capture.py` | Packet capture: live sniffing, .pcap reading, synthetic traffic generator |
| `classifier.py` | Protocol classification, top talkers, bandwidth timeline |
| `detector.py` | Port scan + SYN flood detection, accuracy evaluation |
| `base.py` | Common detector interface (`BaseDetector`, `make_alert`) |
| `detectors_extra.py` | ICMP/UDP flood, statistical baseline, brute-force, horizontal-scan and beaconing detectors + evaluation |
| `correlator.py` | Union-find grouping of related alerts into incidents |
| `realtime.py` | Rolling-buffer near-real-time analysis, pcap replay and atomic JSON writes |
| `test_icmp_flood.py`, `test_udp_flood.py`, `test_baseline.py`, `test_brute_force.py`, `test_horizontal_scan.py`, `test_correlator.py`, `test_ipv6.py`, `test_beaconing.py`, `test_realtime.py` | Unit, pcap and regression tests |
| `validate_detection.py` | Automated scenario/threshold testing → CSV |
| `plot_threshold_sweep.py` | Plots the threshold sensitivity graph |
| `main.py` | CLI orchestration: capture → classify → detect → JSON |
| `dashboard.py` + `templates/dashboard.html` | Flask dashboard |
| `make_test_pcap.py` | Builds a local synthetic .pcap file for the --pcap path |
| `demo_attacks.sh` | Guided attack traffic demo script (requires a target argument) |
| `REAL_TESTING.md` | Real-traffic testing guide |
| `static/chart.umd.js` | Bundled Chart.js (no CDN dependency — works even on locked-down lab networks) |

---

## IPv4 and IPv6 support

The common packet parser accepts both IPv4 (`IP`) and native IPv6 (`IPv6`) packets
from live capture and pcap replay. TCP and UDP-based detectors operate on either
address family; the baseline and incident correlator also treat IPv4/IPv6 address
strings as source/destination identifiers. ICMPv6 is represented separately as
`ICMPv6` in protocol charts, and ICMP flood detection recognises Echo Request type
128 (while ignoring Echo Reply type 129). IPv4 ICMP Echo Request type 8 continues
to behave as before. The dashboard assigns ICMPv6 a stable protocol colour.

To test IPv6 on your own Mac, capture loopback and scan only the IPv6 loopback
address `::1`:

```bash
sudo tcpdump -i lo0 -w my_ipv6_scan.pcap
# In another terminal, while the capture is running:
sudo nmap -6 -sS -p 1-200 ::1
# Stop tcpdump with Ctrl+C, then analyze the capture:
python3 main.py --pcap my_ipv6_scan.pcap
```

Expected: the parser preserves IPv6 source/destination addresses, and a sufficiently
large qualifying scan can produce a `port_scan` alert for `::1`. Live IPv6 capture
still depends on the selected interface exposing the traffic and Scapy/libpcap
permissions being configured correctly.

---

## Setup

```bash
pip install -r requirements.txt
```

**Note on `--live` mode:** live packet capture requires root/admin privileges
and Npcap (Windows) or libpcap (Linux/Mac) to already be installed — the
same thing Wireshark needs. If your lab PCs don't allow this, use `--pcap`
mode instead: capture once with Wireshark (which most labs do allow), save
as a `.pcap` file, then analyze it with this tool. Both paths produce
identical results downstream — the whole point of the packet record format.

---

## Quick Start

**Step 1 — Run analysis** (pick one source mode):

```bash
# Option A: synthetic traffic (no privileges needed, good for development)
python3 main.py --synthetic --duration 60 --inject-port-scan --inject-syn-flood

# ...or with all four attack types (same seed = same traffic every time):
python3 main.py --synthetic --duration 60 --inject-port-scan --inject-syn-flood \
                --inject-icmp-flood --inject-udp-flood --seed 5

# ...and the statistical baseline scenario on top (a normal host suddenly probes
# 15 hosts per second on port 445; run_analysis avoids duplicate horizontal-scan
# classification when the baseline detector identifies that same source):
python3 main.py --synthetic --duration 60 --inject-baseline-anomaly --seed 5

# Add the new brute-force and horizontal-scan scenarios:
python3 main.py --synthetic --duration 60 --inject-brute-force --inject-horizontal-scan --seed 5

# Option B: a .pcap file you captured with Wireshark
python3 main.py --pcap my_capture.pcap

# Option C: live capture (needs sudo/admin)
sudo python3 main.py --live --interface eth0 --duration 60
```

This writes `analysis_result.json` and prints a summary + any alerts to the console.

**Step 2 — View the dashboard:**

```bash
python3 dashboard.py
```

Open `http://127.0.0.1:5000` in a browser. It reads `analysis_result.json`,
so re-run Step 1 and refresh the page to see new data.

---

## Brute-force and horizontal-scan detectors

`BruteForceDetector` counts distinct source ports from one source to one
(destination IP, login-service port) in a 30-second sliding window. It defaults
to 10 attempts and covers FTP, SSH, Telnet, SMTP, POP3, IMAP, SMB, MSSQL, MySQL,
RDP, PostgreSQL and VNC. Ports 80 and 443 are not login services, so ordinary
web connections do not count. The service map can be configured when creating
the detector in Python.

`HorizontalScanDetector` looks for at least 15 distinct destination IPs on one
port in 10 seconds, but counts only bare SYNs that do not receive a matching
SYN-ACK within two seconds. Ports 80 and 443 are ignored by default to avoid
mistaking browsers contacting many web servers for a scan. These protections
reduce the false-alarm risk; the real Wi-Fi capture check below remains the
required verification against your own traffic.

The new CLI settings are `--brute-force-threshold`, `--brute-force-window`,
`--horizontal-scan-threshold`, `--horizontal-scan-window`, and
`--correlation-gap` (default 60 seconds). Synthetic injections are enabled with
`--inject-brute-force` and `--inject-horizontal-scan`. Each injection uses an
independent RNG stream so enabling it does not alter existing seeded scenarios.

Run the whole test suite from this folder:

```bash
python3 -m unittest discover -p "test_*.py" -q
```

## The Statistical Baseline Detector

The seven rule-based detectors compare each host with fixed
thresholds. `StatisticalBaselineDetector` (in `detectors_extra.py`)
compares each source IP with **its own history**. It is plain statistics, with no
machine learning and no dependencies beyond the standard library.

- Per source IP and per 1-second bucket it measures three **behaviours**, never raw
  traffic volume: bare SYNs sent, distinct destination ports contacted, distinct
  destination IPs contacted. A big download is one long connection and moves none of them.
- For each measure it keeps an exponentially weighted moving average and variance
  (`--baseline-alpha`, default 0.1).
- A bucket is unusual when it is more than `--baseline-k` (4) standard deviations above
  the average **and** at least `--baseline-min-increase` (10) above it.
- It alerts after `--baseline-consecutive-buckets` (2) unusual buckets in a row, once per
  episode, and not before `--baseline-warmup-seconds` (10) of history exist.
- The baseline is frozen while a host is in an unusual episode, so a long attack cannot
  become the new normal.
- Destination diversity only counts packets a host initiates (TCP without ACK, UDP, echo
  requests), not replies, so a busy server answering many clients is not flagged.
- `--baseline-allow-list IP ...` exempts hosts that are known to be busy and legitimate.

The alert says **"unusual behaviour"**, not "attack": it is a hint for a person to look at.

Limitations to state honestly:
- A legitimate burst of new behaviour (a page that loads from 25 different servers at once)
  can raise an alert. The false-alarm rate on real browsing has to be measured (REAL_TESTING.md, Test 6).
- It needs a learning period, so it cannot judge a host in its first seconds.
- UDP replies cannot be told apart from UDP requests, so a DNS server answering many
  clients would still be counted.
- On loopback there is almost no "normal" history; its fair test is a real Wi-Fi capture.

---

## Generating Real Attack Traffic

Synthetic traffic is for development and for producing clean, reproducible
precision/recall numbers (since you control the ground truth). For your
actual demo and final validation, generate **real** attack traffic against
a machine you own/control (never someone else's system):

```bash
# Port scan (from a second machine or VM on the same network):
nmap -p 1-200 <target-ip>

# Floods, with nping (installed together with nmap). Use a machine you
# control as the target; floods affect its responsiveness while running:
sudo nping --tcp -p 80 --flags syn --rate 100 -c 500 <target-ip>    # SYN flood
sudo nping --icmp --rate 100 -c 500 <target-ip>                      # ICMP flood
sudo nping --udp -p 9999 --rate 100 -c 500 <target-ip>               # UDP flood
```

The exact commands used against 127.0.0.1 on a Mac are in `REAL_TESTING.md`.

Capture this traffic with Wireshark, save as `.pcap`, then run:
```bash
python3 main.py --pcap real_scan_capture.pcap
```
and confirm the detector flags it.

---

## Running the Experiments

**Accuracy numbers (precision/recall) across multiple scenarios and thresholds:**
```bash
python3 validate_detection.py
```
Produces `validation_results.csv` — clean traffic, port-scan-only,
SYN-flood-only, and both-attacks scenarios, each tested at several
port-scan thresholds. Note: `AnomalyDetector.__init__` in `detector.py`
takes `port_scan_threshold`, `port_scan_window_s`, `syn_flood_threshold`,
and `syn_flood_window_s` — tune these and re-run to explore your own
scenarios beyond the defaults in the script.

**Threshold sensitivity graph** (the "why we picked this threshold" graph):
```bash
python3 plot_threshold_sweep.py
```
In our own test run, recall stayed at 1.0 for thresholds up to 40 distinct
ports, then dropped to 0.0 at threshold 150 — because our injected scan only
hits ~119 ports. That's a real, explainable trade-off curve: too strict a
threshold and a real scan slips through; too loose and you'll flag
legitimate bursty clients. Use this graph to explain why you chose the final
threshold.

---

## Design Note: Detecting Spoofed SYN Floods

Our first version of SYN flood detection grouped suspicious activity by
`(source_ip, destination_ip)` pairs. It completely failed to catch a
simulated flood using randomized (spoofed) source IPs — each fake source
only ever sent one or two packets, never crossing the per-source threshold,
even though the victim was receiving hundreds of SYNs per second overall.

We fixed this by re-keying detection on the **destination** (ip, port)
instead, counting all incoming bare SYNs regardless of claimed source —
which is how real SYN-cookie defenses actually work, since a real attacker
has no reason not to spoof their source address. We also added a
`likely_spoofed` flag (true when distinct source count is close to total
SYN count) as a secondary signal.

A real bug, a real fix grounded in how production systems actually defend
against this attack, and a measurable before/after (0% recall → 100% recall
against the same flood).

---

## Beaconing detection

`BeaconingDetector` looks for at least 8 bare TCP SYN connection starts from
one source to one destination IP and port. It alerts when the mean gap between
starts is 5–600 seconds and the gap coefficient of variation (`std / mean`)
is below 0.1. The alert evidence reports connection count, mean gap, CV, and
first/last timestamps. Severity is based on the connection count relative to
the minimum: low at 8–15, medium at 16–39, and high at 40 or more (with the
default minimum of 8).

The detector deliberately uses TCP SYNs only. UDP is connectionless, and an
arbitrary datagram cannot safely be inferred to be a new connection start;
therefore DNS (UDP 53), NTP (UDP 123), and mDNS (UDP 5353) traffic cannot
trigger this TCP-only rule. Multicast and broadcast destinations are ignored,
and an optional `allow_list` passed to `BeaconingDetector` exempts trusted
source or destination IPs. IPv4 addresses ending in `.255` are conservatively
treated as possible directed broadcasts because packet records do not include
subnet masks. These are risk-reducing defaults, not a guarantee of zero false
positives on every network. Configure `--beaconing-min-connections` (default
8) and `--beaconing-max-cv` (default 0.1) to tune the rule.

A deterministic test scenario is available with `--inject-beaconing`. It uses
an independent random stream (`seed + 6000`) and injects a roughly ten-minute
sequence of TCP check-ins at 30 ± 1 second gaps plus an irregular negative
host. The beaconing scenario spans about ten minutes even when the usual demo
command uses `--duration 60`, so the detector can be tested at the specified
cadence.

## Rolling-buffer near-real-time mode

Rolling mode reuses the existing packet parser and `run_analysis()` pipeline.
It continuously captures (or replays a pcap), holds the most recent 120 seconds
by default, reruns the detectors every 5 seconds, and atomically updates
`analysis_result.json`. The dashboard refreshes every 5 seconds and displays a
LIVE label and buffer size. Traffic charts, protocol distribution, top talkers,
and top conversations describe the current rolling window; their values can
rise or fall as packets enter and age out. Separate session counters accumulate
all packets and bytes captured since the rolling analyzer started. Alerts and
correlated incidents are retained in the session history even when their packet
records leave the buffer. The dashboard highlights alerts first seen after the
page was opened and keeps their NEW banner until acknowledged; the alert history
remains visible after acknowledgement. Session history is in memory and in the
current `analysis_result.json` only, so it is not a permanent archive across
analyzer restarts. When capture is run with sudo, results are written with
readable file permissions so a normal-user Flask dashboard can access them.

This is near-real-time, not per-packet detection: detection delay can be up to
`--interval-seconds`, and attacks longer than the buffer may be only partially
visible to the detectors. The cumulative alert list identifies an ongoing alert
by alert type, source, destination and destination port; if the same
sliding-window alert appears again, the existing entry is updated instead of
adding a duplicate.

Live capture requires sudo/root and a working Scapy/libpcap capture interface:

```bash
sudo .venv/bin/python3 main.py --live-rolling --interface en0 --buffer-seconds 120 --interval-seconds 5
```

For a privilege-free replay through the same rolling buffer, use a pcap captured
with Wireshark/tcpdump or generated by `make_test_pcap.py`. Packet times are
replayed at their original relative timing divided by `--replay-speed` and
remapped to the current clock:

```bash
python3 make_test_pcap.py
python3 main.py --live-rolling --replay-pcap test_capture.pcap --replay-speed 5
```

Useful verification commands from the project directory:

```bash
python3 -m unittest discover -p "test_*.py" -q
python3 make_test_pcap.py
python3 main.py --pcap test_capture.pcap
python3 main.py --synthetic --duration 60 --seed 5
python3 main.py --synthetic --duration 60 --inject-port-scan --inject-syn-flood \
  --inject-icmp-flood --inject-udp-flood --inject-baseline-anomaly \
  --inject-brute-force --inject-horizontal-scan --inject-beaconing --seed 5
python3 main.py --live-rolling --replay-pcap test_capture.pcap --replay-speed 5
```

Expected checks: the full test discovery ends in `OK`; `test_capture.pcap`
produces 2 alerts (port scan and SYN flood); clean synthetic traffic with
`--seed 5` produces 0 alerts and 0 incidents; with all eight injected scenarios
enabled, each detector has precision and recall 1.0 with no false positives/false
negatives. Replay should process the pcap and write a valid `analysis_result.json`
with `"live": true`, the selected buffer size, cumulative alerts, and incidents.
The live command requires sudo/root, writes an initial result and then updates it
at each interval; press Ctrl+C to stop and write a final result.

## Known limitations

- Beaconing detection needs a rolling buffer longer than about 210 seconds at a
  30-second cadence.
- Sustained-attack cooldown is not tracked.
- The statistical baseline needs at least 5 non-empty buckets before it can alert.
- Seeded synthetic traffic is deterministic in its fields and relative timing, but
  not in absolute clock time.
- Live capture needs root and has been tested only on macOS.
