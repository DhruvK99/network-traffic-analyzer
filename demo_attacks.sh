#!/bin/bash
if [ $# -lt 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <target-ip> [scan-range]" >&2
    exit 1
fi

TARGET="$1"
PREFIX="${TARGET%.*}"
RANGE="${2:-${PREFIX}.1-30}"

echo "This demo sends attack traffic to $TARGET (horizontal scan range: $RANGE)."
echo "Use it only against machines you own or control."
read -r -p "Type yes to continue: " confirm
if [ "$confirm" != "yes" ]; then
    echo "Aborted."
    exit 1
fi

sudo -v

echo "[1/7] Port scan";      sudo nmap -sS -p 1-200 "$TARGET";                              sleep 10
echo "[2/7] SYN flood";      sudo nping --tcp -p 80 --flags syn --rate 100 -c 500 "$TARGET"; sleep 10
echo "[3/7] ICMP flood";     sudo nping --icmp --rate 100 -c 200 "$TARGET";                  sleep 10
echo "[4/7] UDP flood";      sudo nping --udp -p 9999 --rate 100 -c 500 "$TARGET";           sleep 10
echo "[5/7] Brute force";    for i in $(seq 1 15); do nc -z -w1 "$TARGET" 22; sleep 1; done; sleep 10
echo "[6/7] Horizontal scan"; sudo nmap -sS -p 445 -n "$RANGE";                              sleep 10
echo "[7/7] Beaconing";      for i in $(seq 1 9); do nc -z -w1 "$TARGET" 8080; sleep 6; done; sleep 10

echo "Done. Check the dashboard."