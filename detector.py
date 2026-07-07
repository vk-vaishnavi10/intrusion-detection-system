# detector.py — detection engines
# Each detector keeps a per-source sliding window, checks it against the
# thresholds in config.py, scores a SEVERITY, tags a MITRE ATT&CK technique,
# and fires a rate-limited alert. Idle sources are evicted to bound memory.

import time
from collections import defaultdict, deque

from config import (
    TRUSTED_IPS,
    PORTSCAN_PORT_THRESHOLD, PORTSCAN_WINDOW,
    SLOWSCAN_PORT_THRESHOLD, SLOWSCAN_WINDOW,
    BRUTEFORCE_ATTEMPT_THRESHOLD, BRUTEFORCE_WINDOW, BRUTEFORCE_PORTS,
    SPIKE_PACKET_THRESHOLD, SPIKE_WINDOW,
    ALERT_COOLDOWN, IDLE_EVICTION_SECONDS,
)
from database import insert_alert

# --- MITRE ATT&CK mapping: every detection ties to a known technique ---
MITRE = {
    "PORT_SCAN":      ("T1046", "Network Service Discovery"),
    "SLOW_PORT_SCAN": ("T1046", "Network Service Discovery"),
    "BRUTE_FORCE":    ("T1110", "Brute Force"),
    "TRAFFIC_SPIKE":  ("T1498", "Network Denial of Service"),
}

_last_alert = {}                 # (alert_type, ip) -> last alert time
_fast_scan_fired = {}            # ip -> time the loud port scan last fired
                                 # (lets the slow detector suppress duplicates)


def _should_alert(alert_type, ip):
    """Rate-limit duplicate alerts for the same (type, ip)."""
    key = (alert_type, ip)
    now = time.time()
    if now - _last_alert.get(key, 0) >= ALERT_COOLDOWN:
        _last_alert[key] = now
        return True
    return False


def _severity(count, threshold):
    """How far past the threshold are we? Turns a raw count into a triage level."""
    ratio = count / threshold
    if ratio >= 6:   return "critical"
    if ratio >= 3:   return "high"
    if ratio >= 1.5: return "medium"
    return "low"


def _fire(alert_type, ip, details, count, threshold):
    """Build and store one alert with severity + MITRE technique attached."""
    sev = _severity(count, threshold)
    mid, mname = MITRE.get(alert_type, ("", ""))
    insert_alert(alert_type, ip, details, severity=sev, mitre_id=mid, mitre_name=mname)


def _prune(dq, window, now):
    while dq and now - dq[0][0] > window:
        dq.popleft()


def is_trusted(ip):
    return ip in TRUSTED_IPS


class PortScanDetector:
    """Loud recon: one source touching many distinct ports in a short window."""
    def __init__(self):
        self.activity = defaultdict(deque)   # ip -> deque of (time, port)

    def check(self, src_ip, dst_port):
        if is_trusted(src_ip):
            return False
        now = time.time()
        dq = self.activity[src_ip]
        dq.append((now, dst_port))
        _prune(dq, PORTSCAN_WINDOW, now)

        ports = {p for _, p in dq}
        if len(ports) > PORTSCAN_PORT_THRESHOLD and _should_alert("PORT_SCAN", src_ip):
            _fast_scan_fired[src_ip] = now
            _fire("PORT_SCAN", src_ip,
                  f"{len(ports)} distinct ports in {PORTSCAN_WINDOW}s",
                  len(ports), PORTSCAN_PORT_THRESHOLD)
            return True
        return False

    def evict(self, now):
        for ip in [ip for ip, dq in self.activity.items()
                   if not dq or now - dq[-1][0] > IDLE_EVICTION_SECONDS]:
            del self.activity[ip]


class SlowScanDetector:
    """Stealth recon: distinct ports spread across a WIDE window so the fast
    detector never sees enough at once. Catches nmap-style low-and-slow scans."""
    def __init__(self):
        self.activity = defaultdict(deque)

    def check(self, src_ip, dst_port):
        if is_trusted(src_ip):
            return False
        now = time.time()
        dq = self.activity[src_ip]
        dq.append((now, dst_port))
        _prune(dq, SLOWSCAN_WINDOW, now)

        # If the loud detector already flagged this IP recently, this isn't a
        # stealth scan — skip so we don't double-report the same activity.
        if now - _fast_scan_fired.get(src_ip, 0) < SLOWSCAN_WINDOW:
            return False

        ports = {p for _, p in dq}
        if len(ports) > SLOWSCAN_PORT_THRESHOLD and _should_alert("SLOW_PORT_SCAN", src_ip):
            _fire("SLOW_PORT_SCAN", src_ip,
                  f"{len(ports)} ports over {SLOWSCAN_WINDOW}s (low-and-slow)",
                  len(ports), SLOWSCAN_PORT_THRESHOLD)
            return True
        return False

    def evict(self, now):
        for ip in [ip for ip, dq in self.activity.items()
                   if not dq or now - dq[-1][0] > IDLE_EVICTION_SECONDS]:
            del self.activity[ip]


class BruteForceDetector:
    """Repeated NEW connection attempts (SYN) to a watched login service."""
    def __init__(self):
        self.attempts = defaultdict(deque)   # (ip, port) -> deque of (time,)

    def check(self, src_ip, dst_port, tcp_flags):
        if is_trusted(src_ip):
            return False
        # Only fresh attempts count: SYN set, ACK not set (flags == "S")
        if dst_port not in BRUTEFORCE_PORTS or tcp_flags != "S":
            return False

        now = time.time()
        dq = self.attempts[(src_ip, dst_port)]
        dq.append((now,))
        _prune(dq, BRUTEFORCE_WINDOW, now)

        if len(dq) > BRUTEFORCE_ATTEMPT_THRESHOLD and _should_alert("BRUTE_FORCE", src_ip):
            _fire("BRUTE_FORCE", src_ip,
                  f"{len(dq)} SYN attempts to port {dst_port} in {BRUTEFORCE_WINDOW}s",
                  len(dq), BRUTEFORCE_ATTEMPT_THRESHOLD)
            return True
        return False

    def evict(self, now):
        for key in [k for k, dq in self.attempts.items()
                    if not dq or now - dq[-1][0] > IDLE_EVICTION_SECONDS]:
            del self.attempts[key]


class SpikeDetector:
    """Abnormal packet rate from one source — flood / exfil / DoS signature."""
    def __init__(self):
        self.packets = defaultdict(deque)

    def check(self, src_ip):
        if is_trusted(src_ip):
            return False
        now = time.time()
        dq = self.packets[src_ip]
        dq.append((now,))
        _prune(dq, SPIKE_WINDOW, now)

        if len(dq) > SPIKE_PACKET_THRESHOLD and _should_alert("TRAFFIC_SPIKE", src_ip):
            _fire("TRAFFIC_SPIKE", src_ip,
                  f"{len(dq)} packets in {SPIKE_WINDOW}s",
                  len(dq), SPIKE_PACKET_THRESHOLD)
            return True
        return False

    def evict(self, now):
        for ip in [ip for ip, dq in self.packets.items()
                   if not dq or now - dq[-1][0] > IDLE_EVICTION_SECONDS]:
            del self.packets[ip]