"""
plot_threshold_sweep.py
--------------------------
Plots port-scan detection recall vs. threshold value, using
validation_results.csv (produced by validate_detection.py). This is the
"why we picked this threshold" graph.

Usage:
    python validate_detection.py       # produces validation_results.csv
    python plot_threshold_sweep.py     # plots it
"""

import csv
import matplotlib.pyplot as plt
from collections import defaultdict

rows = []
with open("validation_results.csv", newline="") as f:
    reader = csv.DictReader(f)
    for row in reader:
        rows.append(row)

# We care about scenarios where a port scan was actually present
relevant = [r for r in rows if r["port_scan_recall"] not in ("", "None")]

by_threshold = defaultdict(list)
for r in relevant:
    by_threshold[int(r["port_scan_threshold"])].append(float(r["port_scan_recall"]))

thresholds = sorted(by_threshold.keys())
avg_recall = [sum(by_threshold[t]) / len(by_threshold[t]) for t in thresholds]

plt.figure(figsize=(8, 5))
plt.plot(thresholds, avg_recall, marker="o", color="tab:red")
plt.xlabel("Port scan threshold (distinct ports required to trigger alert)")
plt.ylabel("Detection recall")
plt.title("Port Scan Detection Recall vs. Threshold")
plt.ylim(-0.05, 1.05)
plt.grid(alpha=0.3)
plt.tight_layout()
plt.savefig("threshold_sweep_plot.png", dpi=150)
print("Saved threshold_sweep_plot.png")
