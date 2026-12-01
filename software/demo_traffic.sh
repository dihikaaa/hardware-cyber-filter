#!/bin/sh
# Generates traffic that triggers each live-IDS rule, ONLY on this computer
# (127.0.0.1 / ::1), so nothing attack-like goes onto a real network.
# Run live_ids.py -i lo0 in another terminal first.

pause() { sleep "${1:-1.5}"; }

echo "1) Normal: a TCP connection attempt to port 8080 (allowed)"
nc -z -G 1 127.0.0.1 8080 2>/dev/null; pause

echo "2) Telnet: TCP to port 23 (blocked port)"
nc -z -G 1 127.0.0.1 23 2>/dev/null; pause

echo "3) UDP: a UDP packet to port 9999 (all UDP blocked)"
echo test | nc -u -w 1 127.0.0.1 9999 2>/dev/null; pause

echo "4) ICMP flood: 6 fast pings (4th ICMP in a window is dropped)"
ping -c 6 -i 0.2 127.0.0.1 >/dev/null; pause

echo "5) SYN flood: 6 quick TCP connection attempts (4th SYN in a window is dropped)"
for i in 1 2 3 4 5 6; do nc -z -G 1 127.0.0.1 8081 2>/dev/null; done; pause

echo "6) IPv6: ICMPv6 pings to ::1"
ping6 -c 6 -i 0.2 ::1 >/dev/null 2>&1; pause

echo "Done. Press Ctrl+C in the IDS terminal to see the summary."
