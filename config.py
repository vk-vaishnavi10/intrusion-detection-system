# config.py — central settings for SENTRY / IDS
# Everything tunable lives here so the detectors, the API, and the dashboard
# all read from one source of truth.

# --- Capture ---
# Interface to sniff on. "lo0" = loopback (best for the attack_test harness);
# "en0" = live Wi-Fi traffic. Find yours with: ifconfig
INTERFACE = "lo0"

# --- Database ---
DB_PATH = "alerts.db"

# ---------------------------------------------------------------------------
# TRUSTED SOURCES (allowlist)
# Traffic from these IPs is skipped entirely — it never reaches the detectors.
# This is what stops normal infrastructure (your gateway, DNS, update servers)
# from tripping the spike detector. Add your router / DNS here on a real LAN.
# ---------------------------------------------------------------------------
TRUSTED_IPS = {
    # "192.168.1.1",   # example: your gateway
    # "8.8.8.8",       # example: DNS
}

# ---------------------------------------------------------------------------
# DETECTION THRESHOLDS
# ---------------------------------------------------------------------------

# Port scan — same source hits many DISTINCT ports fast (loud reconnaissance)
PORTSCAN_PORT_THRESHOLD = 15
PORTSCAN_WINDOW = 10          # seconds

# Slow / stealth scan — a scan spread out to stay under the fast window.
# Wider window, so "low and slow" recon (nmap -T1) can't sail through unseen.
SLOWSCAN_PORT_THRESHOLD = 15
SLOWSCAN_WINDOW = 90          # seconds

# Brute force — repeated NEW connection attempts (SYN) to a login service
BRUTEFORCE_ATTEMPT_THRESHOLD = 10
BRUTEFORCE_WINDOW = 30
BRUTEFORCE_PORTS = {22, 21, 3389, 23}   # SSH, FTP, RDP, Telnet

# Traffic spike — abnormal packet rate from one source (flood / exfil / DoS)
SPIKE_PACKET_THRESHOLD = 200
SPIKE_WINDOW = 5

# ---------------------------------------------------------------------------
# ALERTING BEHAVIOUR
# ---------------------------------------------------------------------------
ALERT_COOLDOWN = 30           # seconds between repeat alerts for same (type, ip)

# State hygiene: any source IP idle for longer than this is dropped from the
# in-memory tracking dicts. Prevents unbounded memory growth on a live network.
IDLE_EVICTION_SECONDS = 300
EVICTION_SWEEP_INTERVAL = 60  # how often the cleanup thread runs

# ---------------------------------------------------------------------------
# DASHBOARD AUTH (HTTP Basic)
# A security tool shouldn't be the weak link — the dashboard requires a login.
# CHANGE THESE before using anywhere real.
# ---------------------------------------------------------------------------
DASHBOARD_USER = "admin"
DASHBOARD_PASSWORD = "sentry"

# --- Flask ---
FLASK_HOST = "127.0.0.1"
FLASK_PORT = 5000