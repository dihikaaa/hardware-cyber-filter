"""
Control plane logic: decides WHAT the chip should block.

Two parts, both plain Python with no packet capture or simulator, so they
can be read and tested on their own:

  Detector   watches traffic in fixed time windows (default 1 s) and reports
             source IPs that behave like attackers.
  RuleTable  mirrors the chip's 4 learned rule slots. It turns "block this
             IP" into slot writes, renews rules while an attack continues,
             frees rules that have gone quiet (TTL), and replaces the oldest
             rule when all slots are full.

The chip (data plane) never waits for any of this. It keeps checking every
packet with whatever rules are in its slots at that moment.
"""
import ipaddress
from collections import Counter, defaultdict


class Detector:
	"""Finds attackers by looking at a whole window of packets at once."""

	def __init__(self, window=1.0, scan_ports=20, flood_packets=100):
		self.window = window                # window length in seconds
		self.scan_ports = scan_ports        # distinct ports per window that count as a scan
		self.flood_packets = flood_packets  # packets per window from one source that count as a flood
		self.window_start = None
		self.ports = defaultdict(set)       # (src_ip, version) -> destination ports seen
		self.packets = Counter()            # (src_ip, version) -> packet count

	def observe(self, t, fields):
		"""Add one packet seen at time t (seconds).

		Returns the attackers found in every window that ENDED before t, as a
		list of (src_ip, ip_version, reason). A window is judged only once it
		is complete, so detection always lags the attack by up to one window.
		"""
		found = []
		if self.window_start is None:
			self.window_start = t
		if t >= self.window_start + self.window:
			found = self._close_window()
			# skip ahead over any empty windows
			gap = int((t - self.window_start) // self.window)
			self.window_start += gap * self.window

		key = (fields["src_ip"], fields["ip_version"])
		self.packets[key] += 1
		if fields["dst_port"]:              # only TCP/UDP have ports
			self.ports[key].add(fields["dst_port"])
		return found

	def _close_window(self):
		found = []
		for key, count in self.packets.items():
			n_ports = len(self.ports[key])
			if n_ports >= self.scan_ports:
				found.append((*key, f"port scan: {n_ports} ports in {self.window:g} s"))
			elif count >= self.flood_packets:
				found.append((*key, f"flood: {count} packets in {self.window:g} s"))
		self.ports.clear()
		self.packets.clear()
		return found


class RuleTable:
	"""Software copy of the chip's learned rule slots."""

	def __init__(self, slots=4, ttl=5.0, never_block=()):
		self.slots = [None] * slots         # each: dict(ip, version, reason, added, last_seen)
		self.ttl = ttl                      # seconds without new evidence before a rule is removed
		self.never_block = set(never_block) # e.g. your own gateway: never lock it out

	def slot_of(self, ip):
		for i, s in enumerate(self.slots):
			if s and s["ip"] == ip:
				return i
		return None

	def is_blocked(self, ip):
		return self.slot_of(ip) is not None

	def block(self, ip, version, reason, now):
		"""Returns (writes, message). writes is a list of slot writes for the chip."""
		if ip in self.never_block:
			return [], f"{ip} looks like an attack ({reason}) but is on the never-block list"
		i = self.slot_of(ip)
		if i is not None:                   # attack still going: keep the rule alive
			self.slots[i]["last_seen"] = now
			return [], None
		free = [k for k, s in enumerate(self.slots) if s is None]
		if free:
			i, note = free[0], ""
		else:                               # table full: replace the rule seen least recently
			i = min(range(len(self.slots)), key=lambda k: self.slots[k]["last_seen"])
			note = f" (table full, replaced {self.slots[i]['ip']})"
		self.slots[i] = {"ip": ip, "version": version, "reason": reason, "added": now, "last_seen": now}
		return [write(i, ip, version)], f"BLOCK {ip} in slot {i}: {reason}{note}"

	def expire(self, now):
		"""Clear rules with no new evidence for ttl seconds. Returns (writes, messages)."""
		writes, msgs = [], []
		for i, s in enumerate(self.slots):
			if s and now - s["last_seen"] >= self.ttl:
				writes.append(clear(i))
				msgs.append(f"UNBLOCK {s['ip']} from slot {i}: quiet for {self.ttl:g} s")
				self.slots[i] = None
		return writes, msgs


def write(index, ip, version):
	"""One slot write: (index, valid, is_ipv6, address as integer)."""
	return (index, 1, 1 if version == 6 else 0, int(ipaddress.ip_address(ip)))


def clear(index):
	return (index, 0, 0, 0)
