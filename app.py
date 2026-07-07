# app.py — main entry point
# Starts the sniffer in a daemon thread and serves the (auth-protected) dashboard.

import threading
from functools import wraps

from flask import Flask, render_template, jsonify, request, Response

import config
from database import init_db, get_alerts, get_stats
from sniffer import start_sniffing

app = Flask(__name__)


# --- HTTP Basic auth: the dashboard requires a login ---
def _check(auth):
    return (auth and auth.username == config.DASHBOARD_USER
            and auth.password == config.DASHBOARD_PASSWORD)


def require_auth(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.authorization
        if not _check(auth):
            return Response(
                "Authentication required.", 401,
                {"WWW-Authenticate": 'Basic realm="SENTRY / IDS"'},
            )
        return f(*args, **kwargs)
    return wrapper


@app.route("/")
@require_auth
def index():
    return render_template("index.html")


@app.route("/api/alerts")
@require_auth
def api_alerts():
    return jsonify(get_alerts(limit=100))


@app.route("/api/stats")
@require_auth
def api_stats():
    return jsonify(get_stats())


@app.route("/api/config")
@require_auth
def api_config():
    """Live thresholds so the dashboard explainers always match the code."""
    return jsonify({
        "portscan":  {"ports": config.PORTSCAN_PORT_THRESHOLD, "window": config.PORTSCAN_WINDOW},
        "slowscan":  {"ports": config.SLOWSCAN_PORT_THRESHOLD, "window": config.SLOWSCAN_WINDOW},
        "bruteforce": {"attempts": config.BRUTEFORCE_ATTEMPT_THRESHOLD,
                       "window": config.BRUTEFORCE_WINDOW,
                       "ports": sorted(config.BRUTEFORCE_PORTS)},
        "spike":     {"packets": config.SPIKE_PACKET_THRESHOLD, "window": config.SPIKE_WINDOW},
    })


def main():
    init_db()
    threading.Thread(target=start_sniffing, daemon=True).start()
    app.run(host=config.FLASK_HOST, port=config.FLASK_PORT,
            debug=False, use_reloader=False)


if __name__ == "__main__":
    main()