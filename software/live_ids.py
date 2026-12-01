"""
Live IDS: capture packets in real time and apply the same 7 rules as the
hardware filter (IPv4 and IPv6), using golden_filter.py.

This only WATCHES traffic and reports what the chip would do. It does not
block anything on your computer.

Usage:
	python live_ids.py                      # default interface (Wi-Fi)
	python live_ids.py -i lo0 --demo        # loopback, only the demo_traffic.sh packets
	python live_ids.py -i en0 --drops-only  # print only dropped packets
	python live_ids.py -c 200               # stop after 200 packets

Stop with Ctrl+C; a summary is printed at the end.
Capturing needs permission to read network packets: on macOS, membership of
the access_bpf group (installed with Wireshark) or sudo.
"""
import argparse
import time
from collections import Counter
from datetime import datetime

from scapy.all import conf, sniff

from golden_filter import PacketFilter, print_alert, proto_name
from live_hw import is_demo_packet

GREEN = "\033[32m"
ORANGE = "\033[33m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"


def main():
	ap = argparse.ArgumentParser(description="Live packet IDS with the hardware filter's rules")
	ap.add_argument("-i", "--iface", default=None, help="interface to capture on (default: system default)")
	ap.add_argument("-c", "--count", type=int, default=0, help="stop after this many packets (0 = run until Ctrl+C)")
	ap.add_argument("--drops-only", action="store_true", help="print only dropped packets")
	ap.add_argument("--no-alerts", action="store_true", help="no alert boxes, one line per packet")
	ap.add_argument("--bpf", default=None, help='optional capture filter, e.g. "ip or ip6"')
	ap.add_argument("--demo", action="store_true", help="keep only ICMP/ICMPv6 and ports 23, 8080, 8081, 9999 (the demo traffic)")
	args = ap.parse_args()

	iface = args.iface or conf.iface
	pf = PacketFilter()
	counts = Counter()
	alerts = Counter()
	start = time.time()
	n = 0

	print(f"{BOLD}Live IDS on {iface}{RESET}  (Ctrl+C to stop)")
	print(f"{DIM}Rules: blocked IPv4/IPv6 addresses, port 23, UDP, SYN flood, ICMP/ICMPv6 flood{RESET}\n")

	def handle(pkt):
		nonlocal n
		if args.demo and not is_demo_packet(pkt):
			return
		fields, action, reason = pf.classify(pkt)
		counts[action] += 1
		if fields is None:
			return
		i = n
		n += 1
		if action == "DROP":
			alerts[reason] += 1
		if args.drops_only and action != "DROP":
			return
		stamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
		syn = " SYN" if fields["tcp_syn"] else ""
		colour = ORANGE if action == "DROP" else GREEN
		print(f"{DIM}{stamp}{RESET} IPv{fields['ip_version']} "
			  f"{fields['src_ip']}:{fields['src_port']} -> {fields['dst_ip']}:{fields['dst_port']} "
			  f"{proto_name(fields['protocol'], fields['ip_version'])}{syn}  "
			  f"{colour}{action} {reason}{RESET}".rstrip())
		if action == "DROP" and not args.no_alerts:
			print(ORANGE, end="")
			print_alert(i, fields, reason)
			print(RESET, end="")

	try:
		sniff(iface=iface, prn=handle, store=False, count=args.count, filter=args.bpf)
	except KeyboardInterrupt:
		pass
	except PermissionError:
		print("No permission to capture packets. Run with sudo, or install Wireshark's ChmodBPF on macOS.")
		return

	secs = time.time() - start
	print(f"\n{BOLD}================ LIVE IDS SUMMARY ================{RESET}")
	print(f"  Interface    : {iface}   Duration: {secs:.1f} s")
	print(f"  IP packets   : {n}")
	print(f"  {GREEN}Allowed      : {counts['ALLOW']}{RESET}")
	print(f"  {ORANGE}Dropped      : {counts['DROP']}{RESET}")
	print(f"  Skipped      : {counts['SKIP']}  (not IP)")
	if alerts:
		print("\n  Alerts by type:")
		for reason, k in alerts.most_common():
			print(f"    {reason:<24} {k:6}")
	print(f"{BOLD}=================================================={RESET}")


if __name__ == "__main__":
	main()
