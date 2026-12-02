"""
Builds a synthetic capture for the adaptive demo. No packets are sent on any
network: they are only written to a .pcap file.

Timeline (seconds):
  0  - 15   normal user 10.0.0.9 -> server 10.0.0.1:443, 10 packets/s
  1.0- 4.0  port scan from 10.0.0.5: 300 SYNs to ports 1000-1299 (100/s)
  5.0- 7.0  flood from 10.0.0.7: 400 packets to port 80 (200/s)
  8.0-10.0  IPv6 port scan from 2001:db8::bad:99: 100 ports (50/s)
  9.5       10.0.0.5 sends one packet after its rule has expired

Usage: python make_attack_pcap.py [out.pcap]
"""
import sys
from pathlib import Path

from scapy.all import IP, IPv6, TCP, Ether, wrpcap

SERVER, SERVER6 = "10.0.0.1", "2001:db8::10"
T0 = 1_700_000_000.0          # fixed start time so the file is reproducible


def pkt(t, layer):
	frame = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01") / layer   # same link type for IPv4 and IPv6
	frame.time = T0 + t
	return frame


def main():
	out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "data" / "attack_demo.pcap"
	out.parent.mkdir(exist_ok=True)
	p = []

	# normal user: established connection (ACK packets, not SYN)
	for k in range(150):
		p.append(pkt(k * 0.1, IP(src="10.0.0.9", dst=SERVER) / TCP(sport=50000, dport=443, flags="A")))

	# port scan: one SYN to each of 300 ports over 3 s
	for k in range(300):
		p.append(pkt(1.0 + k * 0.01, IP(src="10.0.0.5", dst=SERVER) / TCP(sport=40000, dport=1000 + k, flags="S")))

	# flood: 400 packets to one port over 2 s (ACK flood, so the SYN rule does not see it)
	for k in range(400):
		p.append(pkt(5.0 + k * 0.005, IP(src="10.0.0.7", dst=SERVER) / TCP(sport=41000, dport=80, flags="A")))

	# IPv6 port scan
	for k in range(100):
		p.append(pkt(8.0 + k * 0.02, IPv6(src="2001:db8::bad:99", dst=SERVER6) / TCP(sport=42000, dport=2000 + k, flags="A")))

	# scanner comes back after its rule expired
	p.append(pkt(9.5, IP(src="10.0.0.5", dst=SERVER) / TCP(sport=40000, dport=8080, flags="A")))

	p.sort(key=lambda x: x.time)
	wrpcap(str(out), p)
	print(f"wrote {len(p)} packets to {out}")


if __name__ == "__main__":
	main()
