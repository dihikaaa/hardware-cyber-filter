"""Checks for the control plane logic (no simulator needed). Run: python test_control_plane.py"""
from control_plane import Detector, RuleTable


def f(src, port, v=4):
	return {"src_ip": src, "ip_version": v, "dst_port": port}


def test_scan_found_only_after_window_ends():
	d = Detector(window=1.0, scan_ports=20, flood_packets=100)
	for k in range(30):
		assert d.observe(0.01 * k, f("10.0.0.5", 1000 + k)) == []   # window still open
	found = d.observe(1.0, f("10.0.0.9", 443))                       # first packet of next window
	assert found == [("10.0.0.5", 4, "port scan: 30 ports in 1 s")]


def test_normal_user_not_flagged():
	d = Detector()
	for k in range(50):
		d.observe(0.01 * k, f("10.0.0.9", 443))
	assert d.observe(1.5, f("10.0.0.9", 443)) == []


def test_table_full_replaces_least_recent():
	t = RuleTable(slots=4, ttl=100)
	for i in range(4):
		w, _ = t.block(f"10.0.0.{i}", 4, "x", now=i)
		assert w[0][0] == i                                  # slots 0..3 in order
	t.block("10.0.0.0", 4, "x", now=10)                      # renew slot 0, no write
	w, msg = t.block("10.0.0.99", 4, "x", now=11)
	assert w[0][0] == 1 and "replaced 10.0.0.1" in msg       # slot 1 was least recently seen


def test_ttl_expiry_and_never_block():
	t = RuleTable(slots=4, ttl=5, never_block=["10.0.0.1"])
	assert t.block("10.0.0.1", 4, "x", now=0)[0] == []
	t.block("10.0.0.5", 4, "x", now=0)
	assert t.expire(4.9)[0] == []
	writes, _ = t.expire(5.0)
	assert writes == [(0, 0, 0, 0)] and not t.is_blocked("10.0.0.5")


if __name__ == "__main__":
	for name, fn in list(globals().items()):
		if name.startswith("test_"):
			fn()
			print("PASS", name)
