# config.py — central settings for SENTRY / IDS
# Operational values (interface, DB path, auth, bind address) read from the
# environment so the container can be configured without editing code.
# Detection thresholds stay here as the tunable single source of truth.

import os


def _env_set(name):
    """Parse a comma-separated env var into a set of trimmed values."""
    raw = os.getenv(name, "")
    return {x.strip() for x in raw.split(",") if x.strip()}


# --- Capture ---
# In Docker on Linux with host networking, set IDS_INTERFACE to your host
# interface (find it with: ip link) — e.g. eth0, ens33, wlan0.
# Locally on macOS: "lo0" for the test harness, "en0" for live Wi-Fi.
INTERFACE = os.getenv("IDS_INTERFACE", "lo0")

# --- Database (mounted volume in Docker) ---
DB_PATH = os.getenv("DB_PATH", "alerts.db")

# ---------------------------------------------------------------------------
# TRUSTED SOURCES (allowlist) — skipped before reaching any detector.
# Set IDS_TRUSTED_IPS="192.168.1.1,8.8.8.8" to add gateway/DNS on a real LAN.
# ---------------------------------------------------------------------------
TRUSTED_IPS = _env_set("IDS_TRUSTED_IPS")

# ---------------------------------------------------------------------------
# DETECTION THRESHOLDS
# ---------------------------------------------------------------------------
PORTSCAN_PORT_THRESHOLD = 15
PORTSCAN_WINDOW = 10

SLOWSCAN_PORT_THRESHOLD = 15
SLOWSCAN_WINDOW = 90

BRUTEFORCE_ATTEMPT_THRESHOLD = 10
BRUTEFORCE_WINDOW = 30
BRUTEFORCE_PORTS = {22, 21, 3389, 23}

SPIKE_PACKET_THRESHOLD = 200
SPIKE_WINDOW = 5

# ---------------------------------------------------------------------------
# ALERTING BEHAVIOUR
# ---------------------------------------------------------------------------
ALERT_COOLDOWN = 30
IDLE_EVICTION_SECONDS = 300
EVICTION_SWEEP_INTERVAL = 60

# ---------------------------------------------------------------------------
# DASHBOARD AUTH (HTTP Basic) — override in production via env.
# ---------------------------------------------------------------------------
DASHBOARD_USER = os.getenv("DASHBOARD_USER", "admin")
DASHBOARD_PASSWORD = os.getenv("DASHBOARD_PASSWORD", "sentry")

# --- Flask ---
# Bind to 0.0.0.0 inside a container so the dashboard is reachable.
FLASK_HOST = os.getenv("FLASK_HOST", "127.0.0.1")
FLASK_PORT = int(os.getenv("FLASK_PORT", "5000"))