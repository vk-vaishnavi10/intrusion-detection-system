# database.py — SQLite alert storage
# Each alert now carries a severity and a MITRE ATT&CK technique, so the
# dashboard can triage by severity and map every detection to a framework.

import sqlite3
from datetime import datetime
from config import DB_PATH

# Columns the alerts table must have. Kept here so init_db can migrate an
# older database (from the basic version) instead of forcing a delete.
_COLUMNS = {
    "id": "INTEGER PRIMARY KEY AUTOINCREMENT",
    "timestamp": "TEXT NOT NULL",
    "alert_type": "TEXT NOT NULL",
    "source_ip": "TEXT NOT NULL",
    "details": "TEXT",
    "severity": "TEXT DEFAULT 'low'",
    "mitre_id": "TEXT DEFAULT ''",
    "mitre_name": "TEXT DEFAULT ''",
}


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            details TEXT,
            severity TEXT DEFAULT 'low',
            mitre_id TEXT DEFAULT '',
            mitre_name TEXT DEFAULT ''
        )
    """)

    # Migrate an older table that predates the new columns
    existing = {row[1] for row in conn.execute("PRAGMA table_info(alerts)")}
    for col, decl in _COLUMNS.items():
        if col not in existing:
            # strip the PK/NOT NULL parts — ALTER can only add simple columns
            simple = decl.replace("PRIMARY KEY AUTOINCREMENT", "").replace("NOT NULL", "").strip()
            conn.execute(f"ALTER TABLE alerts ADD COLUMN {col} {simple}")

    # Index on timestamp keeps the "recent alerts" query fast as the table grows
    conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_id ON alerts(id DESC)")
    conn.commit()
    conn.close()


def insert_alert(alert_type, source_ip, details="", severity="low",
                 mitre_id="", mitre_name=""):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        """INSERT INTO alerts
           (timestamp, alert_type, source_ip, details, severity, mitre_id, mitre_name)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
         alert_type, source_ip, details, severity, mitre_id, mitre_name),
    )
    conn.commit()
    conn.close()


def get_alerts(limit=100):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_stats():
    """Counts by alert type + by severity, for the dashboard summary."""
    conn = sqlite3.connect(DB_PATH)
    by_type = {r[0]: r[1] for r in conn.execute(
        "SELECT alert_type, COUNT(*) FROM alerts GROUP BY alert_type")}
    by_sev = {r[0]: r[1] for r in conn.execute(
        "SELECT severity, COUNT(*) FROM alerts GROUP BY severity")}
    conn.close()
    return {"by_type": by_type, "by_severity": by_sev}