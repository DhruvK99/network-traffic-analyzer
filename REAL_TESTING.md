# Real-World Testing Guide (macOS)

Only scan or flood machines **you own**. Everything below targets your own Mac (127.0.0.1).

## 0. Setup
```bash
pip3 install -r requirements.txt
brew install nmap                  # also installs nping
brew install --cask wireshark      # also installs the capture permissions helper (ChmodBPF)
```

## 1. Test 1 - pcap pipeline with no network at all (2 minutes)
```bash
python3 make_test_pcap.py
python3 main.py --pcap test_capture.pcap
python3 dashboard.py               # open http://127.0.0.1:5000
```
EXPECT: 1014 packets, 2 alerts (a port_scan from the synthetic attacker and a syn_flood on port 80 of the synthetic target).

## 2. Test 2 - real nmap scan, captured with tcpdump
Use **127.0.0.1** for the IPv4 test below. IPv6 is supported too; a separate test for `::1` follows this section.

Terminal A (start capture on the loopback interface):
```bash
sudo tcpdump -i lo0 -w real_scan.pcap
```
Terminal B (run the scan, then wait 2 seconds):
```bash
sudo nmap -sS -p 1-200 127.0.0.1
```
Back in Terminal A press Ctrl+C, then:
```bash
python3 main.py --pcap real_scan.pcap
```
EXPECT: a `port_scan` alert with source 127.0.0.1.
Also try without sudo (`nmap -sT -p 1-200 127.0.0.1`) - a connect scan, should still be flagged.

If NOT flagged: nmap on loopback is very fast, so check the alert window with
`python3 main.py --pcap real_scan.pcap --port-scan-threshold 10` and note the result.

## 2b. Test IPv6 loopback

This checks the IPv6 packet parser and the existing port-scan detector against your own loopback address only.

Terminal A:
```bash
sudo tcpdump -i lo0 -w real_scan_ipv6.pcap
```

Terminal B:
```bash
sudo nmap -6 -sS -p 1-200 ::1
```

Stop tcpdump with Ctrl+C, then run:
```bash
python3 main.py --pcap real_scan_ipv6.pcap
```

EXPECT: IPv6 source/destination addresses are preserved, and a qualifying scan can raise a `port_scan` alert involving `::1`. If your capture is empty, check that `lo0` is the correct interface and that tcpdump has permission to capture.

## 3. Test 3 - real SYN flood against yourself
Use Nping (`nping`), which is installed with Nmap; no separate packet-generator tool is needed.
```bash
sudo tcpdump -i lo0 -w real_flood.pcap                                        # terminal A
sudo nping --tcp -p 80 --flags syn --rate 100 -c 500 127.0.0.1           # terminal B (500 SYNs, ~100/sec)
python3 main.py --pcap real_flood.pcap
```
EXPECT: a `syn_flood` alert on 127.0.0.1:80. (Spoofed sources do not work on loopback,
so `likely_spoofed` will be false here - that is correct.)

## 3b. Test 3b - real ICMP flood against yourself
```bash
sudo tcpdump -i lo0 -w real_icmp.pcap                                         # terminal A
sudo nping --icmp -c 500 --rate 100 127.0.0.1                            # terminal B (500 pings, ~100/sec)
python3 main.py --pcap real_icmp.pcap
```
Alternative if nping misbehaves: `sudo ping -c 500 -i 0.01 127.0.0.1`
EXPECT: one `icmp_flood` alert with destination 127.0.0.1. On loopback the replies also go to
127.0.0.1, so this test shows why the detector counts only echo REQUESTS (ICMP type 8).
Normal ping must stay quiet: `ping -c 20 127.0.0.1` should give 0 alerts.

## 3c. Test 3c - real UDP flood against yourself
```bash
sudo tcpdump -i lo0 -w real_udp.pcap                                          # terminal A
sudo nping --udp -p 9999 --rate 100 -c 500 127.0.0.1                     # terminal B (500 UDP packets, ~100/sec)
python3 main.py --pcap real_udp.pcap
```
Wait until nping prints its summary before pressing Ctrl+C in terminal A.
EXPECT: one `udp_flood` alert with destination 127.0.0.1, top_dst_port 9999 and reply_ratio 0.0
(nothing answers over UDP; the closed port answers with ICMP "port unreachable", which is not UDP).
Severity will be `low` at ~100 packets/sec, because the threshold is 100 packets in 2 seconds.
If nping sends fewer packets than you asked for (it did for the ICMP test), the alert still
appears as long as the rate stays above ~50 packets/sec; to see the threshold at work, try
`--udp-flood-threshold 300` and the alert should disappear.

Why the detector looks at replies: a video stream (QUIC) also delivers hundreds of UDP packets
per second, but the receiver answers with acknowledgements. A flood is one-way. The detector
therefore ignores a burst when the victim sends back 20% or more of that many UDP packets
(`--udp-flood-max-reply-ratio`, default 0.2). Test 4 below is the check for this.

Quick check that normal UDP stays quiet: `dig example.com` a few times while capturing,
or watch a YouTube video in Chrome (QUIC) during Test 4. Neither should produce a `udp_flood` alert.

## 3d. Test 3d - brute-force and horizontal-scan scenarios (synthetic)
No live attack traffic is needed for these checks:
```bash
python3 main.py --synthetic --duration 60 --inject-brute-force --seed 5
python3 main.py --synthetic --duration 60 --inject-horizontal-scan --seed 5
```
EXPECT: one `brute_force` alert for the injected SSH burst and one
`horizontal_scan` alert for the unanswered probes across many hosts. The built-in
benign examples (three SSH connections and 100 HTTPS connections) should stay
quiet. The horizontal detector requires missing SYN-ACK replies and ignores
ports 80 and 443 by default.

## 3e. Test 3e - complete synthetic regression and incident correlation
```bash
python3 -m unittest discover -p "test_*.py" -q
python3 main.py --synthetic --duration 60 --inject-port-scan --inject-syn-flood \
  --inject-icmp-flood --inject-udp-flood --inject-baseline-anomaly \
  --inject-brute-force --inject-horizontal-scan --inject-beaconing --seed 5
```
EXPECT: all eight detector evaluation entries (seven rule-based detectors plus the baseline) show precision 1.0 and recall 1.0
with empty per-detector false-positive/false-negative lists. The JSON output
contains `incidents`; alerts that share an IP and fall within `--correlation-gap`
(default 60 seconds) are grouped, including transitive chains. The baseline
fixture has the same raw probing signature as a horizontal scan, so integration
keeps the baseline detector's alert as the single label for that fixture.

## 4. Test 4 - normal traffic must NOT raise alerts
Capture 60 seconds of ordinary browsing on Wi-Fi:
```bash
sudo tcpdump -i en0 -w real_normal.pcap          # Ctrl+C after ~60s of browsing/YouTube
python3 main.py --pcap real_normal.pcap
```
EXPECT: 0 alerts and an empty `incidents` list. Any alert here is a false positive - copy the
alert text; it is exactly the kind of finding to report and tune thresholds for.
The new detectors default to 10 distinct login-service attempts in 30s and 15
unanswered destination hosts on one non-web port in 10s. If ordinary traffic
raises either, inspect the evidence before adjusting `--brute-force-threshold`,
`--brute-force-window`, `--horizontal-scan-threshold`, or `--horizontal-scan-window`.

## 5. Test 5 - live mode
```bash
sudo python3 main.py --live --interface lo0 --duration 20 --packet-count 5000
```
(The default packet-count is 200, which stops capture almost immediately.)
If `sudo` cannot find scapy, run `sudo python3 -m pip install scapy` or use `sudo -E`.

## 6. Test 6 - statistical baseline detector on real browsing (the important one)
The baseline detector is the one most likely to raise a false alarm, so measure it:
```bash
python3 main.py --pcap real_normal.pcap
```
It should print no `baseline_anomaly` alert on ordinary browsing. If it does, copy the alert: the
evidence shows which measure moved (`syn_attempts`, `distinct_dst_ports` or `distinct_dst_ips`),
the observed value, the expected value and how many standard deviations. Typical causes are a page
that opens connections to many servers at once, or a torrent. Report the number of alerts per
minute as the false-alarm rate, then try a less sensitive setting and report the trade-off:
```bash
python3 main.py --pcap real_normal.pcap --baseline-k 6 --baseline-min-increase 20
python3 main.py --pcap real_normal.pcap --baseline-allow-list 192.0.2.10
```
(Replace 192.0.2.10 with your own Mac's IP for the allow-list; the first test is meaningful with `--baseline-allow-list` omitted.)
Record 5 to 10 minutes of browsing that includes a video and a download for a fair figure.

The scenario the baseline catches and the rules miss is synthetic:
`python3 main.py --synthetic --duration 60 --inject-baseline-anomaly --seed 5` (one baseline alert, no other alert).

## Known limitations
- Port-scan detection counts TCP SYN/FIN/NULL/Xmas probes only. UDP scans are not detected.
- UDP flood detection needs the flood to be one-way. A flood against a service that answers every
  packet (an open DNS or NTP server) looks like a normal conversation and is not flagged.
  Multicast and broadcast destinations are ignored.
- Protocol labels are guessed from port numbers (HTTP = port 80/8080, DNS = 53).
- IPv6 packets are parsed and IPv6 addresses flow through the TCP/UDP detectors and ICMPv6 echo
  request detection; IPv6 live capture depends on the interface and libpcap permissions.
- Batch detection is post-hoc (capture, then analyze). Rolling mode is near-real-time, not
  per-packet detection, and thresholds are hand-tuned.
- Beaconing detection needs a rolling buffer longer than about 210 seconds at a 30-second cadence.
- Sustained-attack cooldown is not tracked.
- The statistical baseline needs at least 5 non-empty buckets before it can alert.
- Seeded synthetic traffic is deterministic in its fields and relative timing, but not in absolute
  clock time.
- Live capture needs root and has been tested only on macOS.
