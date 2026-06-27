"""
Database Layer
--------------
All SQLite access lives here.  Every public function is the sole point
of entry for its data; the rest of the app never touches sqlite3 directly.
"""

import sqlite3
from datetime import datetime, timedelta

from config import DATABASE


# ── Connection helper ─────────────────────────────────────────────────────────

def get_connection():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


# ── Schema initialisation ─────────────────────────────────────────────────────

def initialize_database():
    """Create tables if they don't exist and apply lightweight migrations."""
    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            module       TEXT    NOT NULL,
            threat_level TEXT    NOT NULL,
            message      TEXT    NOT NULL,
            is_resolved  INTEGER NOT NULL DEFAULT 0,
            timestamp    DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    _ensure_column(cursor, "alerts", "is_resolved", "INTEGER NOT NULL DEFAULT 0")

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            module    TEXT    NOT NULL,
            result    TEXT    NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS port_scans (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            target_ip       TEXT    NOT NULL,
            start_port      INTEGER NOT NULL,
            end_port        INTEGER NOT NULL,
            total_ports     INTEGER NOT NULL,
            open_port_count INTEGER NOT NULL DEFAULT 0,
            duration_seconds REAL   NOT NULL DEFAULT 0,
            created_at      DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS port_scan_results (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            port    INTEGER NOT NULL,
            service TEXT    NOT NULL,
            status  TEXT    NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES port_scans (id) ON DELETE CASCADE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS packet_captures (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip       TEXT    NOT NULL,
            destination_ip  TEXT    NOT NULL,
            protocol        TEXT    NOT NULL,
            packet_length   INTEGER NOT NULL,
            captured_at     DATETIME NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS log_files (
            id                INTEGER PRIMARY KEY AUTOINCREMENT,
            original_filename TEXT    NOT NULL,
            stored_filename   TEXT    NOT NULL,
            total_lines       INTEGER NOT NULL,
            findings_count    INTEGER NOT NULL,
            uploaded_at       DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS log_findings (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            log_file_id INTEGER NOT NULL,
            line_number INTEGER NOT NULL,
            category    TEXT    NOT NULL,
            severity    TEXT    NOT NULL,
            line_text   TEXT    NOT NULL,
            FOREIGN KEY (log_file_id) REFERENCES log_files (id) ON DELETE CASCADE
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS integrity_baselines (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path TEXT    NOT NULL UNIQUE,
            file_hash TEXT    NOT NULL,
            file_size INTEGER NOT NULL,
            last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS integrity_events (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            file_path  TEXT    NOT NULL,
            event_type TEXT    NOT NULL,
            old_hash   TEXT,
            new_hash   TEXT,
            detected_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threats (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name     TEXT    NOT NULL,
            severity      TEXT    NOT NULL,
            source_module TEXT    NOT NULL,
            description   TEXT    NOT NULL,
            evidence      TEXT    NOT NULL,
            created_at    DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            filename     TEXT    NOT NULL,
            report_type  TEXT    NOT NULL,
            generated_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()


def _ensure_column(cursor, table_name, column_name, column_definition):
    """Add a column if it doesn't already exist (safe migration helper)."""
    cursor.execute(f"PRAGMA table_info({table_name})")
    existing = {row["name"] for row in cursor.fetchall()}
    if column_name not in existing:
        cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_definition}")


# ── Port Scanner ──────────────────────────────────────────────────────────────

def save_port_scan(scan_result):
    with get_connection() as connection:
        cursor = connection.cursor()
        cursor.execute("""
            INSERT INTO port_scans (
                target_ip, start_port, end_port, total_ports,
                open_port_count, duration_seconds
            ) VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_result["target_ip"],
            scan_result["start_port"],
            scan_result["end_port"],
            scan_result["total_ports"],
            scan_result["open_port_count"],
            scan_result["duration_seconds"],
        ))
        scan_id = cursor.lastrowid
        cursor.executemany("""
            INSERT INTO port_scan_results (scan_id, port, service, status)
            VALUES (?, ?, ?, ?)
        """, [
            (scan_id, item["port"], item["service"], item["status"])
            for item in scan_result["open_ports"]
        ])
        _insert_history(
            connection, "Port Scanner",
            (f"Scanned {scan_result['target_ip']} ports "
             f"{scan_result['start_port']}-{scan_result['end_port']}; "
             f"{scan_result['open_port_count']} open ports found."),
        )
        return scan_id


def get_recent_port_scans(limit=10):
    return _fetch_all("""
        SELECT id, target_ip, start_port, end_port, total_ports,
               open_port_count, duration_seconds, created_at
        FROM port_scans
        ORDER BY created_at DESC, id DESC
        LIMIT ?
    """, (limit,))


def get_port_scan_results(scan_id):
    return _fetch_all("""
        SELECT port, service, status
        FROM port_scan_results
        WHERE scan_id = ?
        ORDER BY port ASC
    """, (scan_id,))


def get_all_port_scans(limit=200, offset=0, search="", sort="newest"):
    order = "DESC" if sort == "newest" else "ASC"
    if search:
        return _fetch_all(f"""
            SELECT id, target_ip, start_port, end_port, total_ports,
                   open_port_count, duration_seconds, created_at
            FROM port_scans
            WHERE target_ip LIKE ?
            ORDER BY created_at {order}, id {order}
            LIMIT ? OFFSET ?
        """, (f"%{search}%", limit, offset))
    return _fetch_all(f"""
        SELECT id, target_ip, start_port, end_port, total_ports,
               open_port_count, duration_seconds, created_at
        FROM port_scans
        ORDER BY created_at {order}, id {order}
        LIMIT ? OFFSET ?
    """, (limit, offset))


# ── Packet Sniffer ────────────────────────────────────────────────────────────

def save_packet_captures(packets):
    if not packets:
        return 0
    with get_connection() as connection:
        connection.executemany("""
            INSERT INTO packet_captures (
                source_ip, destination_ip, protocol, packet_length, captured_at
            ) VALUES (?, ?, ?, ?, ?)
        """, [
            (p["source_ip"], p["destination_ip"], p["protocol"],
             p["packet_length"], p["captured_at"])
            for p in packets
        ])
        _insert_history(connection, "Packet Sniffer", f"Captured {len(packets)} packets.")
    return len(packets)


def get_recent_packets(limit=50):
    return _fetch_all("""
        SELECT id, source_ip, destination_ip, protocol, packet_length, captured_at
        FROM packet_captures
        ORDER BY captured_at DESC, id DESC
        LIMIT ?
    """, (limit,))


def get_all_packets(limit=200, offset=0, search="", protocol="", sort="newest"):
    order = "DESC" if sort == "newest" else "ASC"
    filters, params = [], []
    if search:
        filters.append("(source_ip LIKE ? OR destination_ip LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if protocol:
        filters.append("protocol = ?")
        params.append(protocol)
    where = ("WHERE " + " AND ".join(filters)) if filters else ""
    params += [limit, offset]
    return _fetch_all(f"""
        SELECT id, source_ip, destination_ip, protocol, packet_length, captured_at
        FROM packet_captures {where}
        ORDER BY captured_at {order}, id {order}
        LIMIT ? OFFSET ?
    """, tuple(params))


def get_packet_protocols():
    return _fetch_all("SELECT DISTINCT protocol FROM packet_captures ORDER BY protocol")


# ── Log Analyzer ──────────────────────────────────────────────────────────────

def save_log_analysis(analysis_result):
    with get_connection() as connection:
        cursor = connection.cursor()
        cursor.execute("""
            INSERT INTO log_files (
                original_filename, stored_filename, total_lines, findings_count
            ) VALUES (?, ?, ?, ?)
        """, (
            analysis_result["original_filename"],
            analysis_result["stored_filename"],
            analysis_result["total_lines"],
            analysis_result["findings_count"],
        ))
        log_file_id = cursor.lastrowid
        cursor.executemany("""
            INSERT INTO log_findings (
                log_file_id, line_number, category, severity, line_text
            ) VALUES (?, ?, ?, ?, ?)
        """, [
            (log_file_id, f["line_number"], f["category"], f["severity"], f["line_text"])
            for f in analysis_result["findings"]
        ])
        _insert_history(
            connection, "Log Analyzer",
            f"Analysed {analysis_result['original_filename']}; "
            f"{analysis_result['findings_count']} findings.",
        )
    return log_file_id


def get_recent_log_files(limit=10):
    return _fetch_all("""
        SELECT id, original_filename, total_lines, findings_count, uploaded_at
        FROM log_files
        ORDER BY uploaded_at DESC, id DESC
        LIMIT ?
    """, (limit,))


def get_recent_log_findings(limit=50):
    return _fetch_all("""
        SELECT lf.original_filename, f.line_number, f.category,
               f.severity, f.line_text
        FROM log_findings f
        JOIN log_files lf ON lf.id = f.log_file_id
        ORDER BY f.id DESC
        LIMIT ?
    """, (limit,))


# ── Integrity Monitor ─────────────────────────────────────────────────────────

def get_integrity_baselines():
    rows = _fetch_all("""
        SELECT file_path, file_hash, file_size, last_seen
        FROM integrity_baselines
    """)
    return {row["file_path"]: dict(row) for row in rows}


def save_integrity_scan(scan_result):
    now = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    events = scan_result["events"]
    with get_connection() as connection:
        cursor = connection.cursor()
        for event in events:
            cursor.execute("""
                INSERT INTO integrity_events (
                    file_path, event_type, old_hash, new_hash
                ) VALUES (?, ?, ?, ?)
            """, (
                event["file_path"], event["event_type"],
                event.get("old_hash"), event.get("new_hash"),
            ))
        for file_path, metadata in scan_result["snapshot"].items():
            cursor.execute("""
                INSERT INTO integrity_baselines (
                    file_path, file_hash, file_size, last_seen
                ) VALUES (?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    file_hash = excluded.file_hash,
                    file_size = excluded.file_size,
                    last_seen = excluded.last_seen
            """, (file_path, metadata["file_hash"], metadata["file_size"], now))
        for deleted_path in scan_result["deleted_paths"]:
            cursor.execute(
                "DELETE FROM integrity_baselines WHERE file_path = ?",
                (deleted_path,),
            )
        _insert_history(
            connection, "Integrity Monitor",
            f"Scanned {scan_result['folder_path']}; {len(events)} integrity events.",
        )
    return len(events)


def get_recent_integrity_events(limit=50):
    return _fetch_all("""
        SELECT id, file_path, event_type, old_hash, new_hash, detected_at
        FROM integrity_events
        ORDER BY detected_at DESC, id DESC
        LIMIT ?
    """, (limit,))


def get_integrity_file_count():
    return _fetch_value("SELECT COUNT(*) FROM integrity_baselines")


# ── Threat Engine ─────────────────────────────────────────────────────────────

def get_existing_threat_fingerprints():
    """
    Return (rule_name, evidence) pairs created in the last 24 h.
    Used by save_threats() to prevent duplicate rows on repeated evaluations.
    """
    since = (datetime.utcnow() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    rows = _fetch_all("""
        SELECT rule_name, evidence FROM threats WHERE created_at >= ?
    """, (since,))
    return {(r["rule_name"], r["evidence"]) for r in rows}


def save_threats(threats):
    if not threats:
        return 0
    existing = get_existing_threat_fingerprints()
    new_threats = [
        t for t in threats
        if (t["rule_name"], t["evidence"]) not in existing
    ]
    if not new_threats:
        return 0
    with get_connection() as connection:
        connection.executemany("""
            INSERT INTO threats (
                rule_name, severity, source_module, description, evidence
            ) VALUES (?, ?, ?, ?, ?)
        """, [
            (t["rule_name"], t["severity"], t["source_module"],
             t["description"], t["evidence"])
            for t in new_threats
        ])
        _insert_history(
            connection, "Threat Engine",
            f"Evaluated rules; {len(new_threats)} new threats detected.",
        )
    return len(new_threats)


def get_recent_threats(limit=50):
    return _fetch_all("""
        SELECT id, rule_name, severity, source_module, description, evidence, created_at
        FROM threats
        ORDER BY created_at DESC, id DESC
        LIMIT ?
    """, (limit,))


def get_all_threats(limit=200, offset=0, search="", severity="", sort="newest"):
    order = "DESC" if sort == "newest" else "ASC"
    filters, params = [], []
    if search:
        filters.append("(rule_name LIKE ? OR description LIKE ? OR evidence LIKE ?)")
        params += [f"%{search}%"] * 3
    if severity:
        filters.append("LOWER(severity) = ?")
        params.append(severity.lower())
    where = ("WHERE " + " AND ".join(filters)) if filters else ""
    params += [limit, offset]
    return _fetch_all(f"""
        SELECT id, rule_name, severity, source_module, description, evidence, created_at
        FROM threats {where}
        ORDER BY created_at {order}, id {order}
        LIMIT ? OFFSET ?
    """, tuple(params))


# ── Alert Manager ─────────────────────────────────────────────────────────────

def save_alert(module, threat_level, message):
    with get_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO alerts (module, threat_level, message) VALUES (?, ?, ?)",
            (module, threat_level, message),
        )
        alert_id = cursor.lastrowid
        _insert_history(connection, "Alert Manager",
                        f"Created {threat_level} alert for {module}.")
    return alert_id


def resolve_alert(alert_id):
    with get_connection() as connection:
        connection.execute(
            "UPDATE alerts SET is_resolved = 1 WHERE id = ?", (alert_id,),
        )
        _insert_history(connection, "Alert Manager", f"Resolved alert #{alert_id}.")


def save_alerts_from_threats(threats):
    """
    Convert threat dicts into alerts, deduplicating within the last 24 h.
    """
    since = (datetime.utcnow() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    existing_msgs = {
        r["message"]
        for r in _fetch_all("""
            SELECT message FROM alerts WHERE timestamp >= ?
        """, (since,))
    }
    count = 0
    for threat in threats:
        msg = f"{threat['rule_name']}: {threat['description']}"
        if msg not in existing_msgs:
            save_alert(threat["source_module"], threat["severity"], msg)
            existing_msgs.add(msg)
            count += 1
    return count


def get_recent_alerts(limit=50, include_resolved=True):
    if include_resolved:
        return _fetch_all("""
            SELECT id, module, threat_level, message, is_resolved, timestamp
            FROM alerts
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
        """, (limit,))
    return _fetch_all("""
        SELECT id, module, threat_level, message, is_resolved, timestamp
        FROM alerts
        WHERE is_resolved = 0
        ORDER BY timestamp DESC, id DESC
        LIMIT ?
    """, (limit,))


def get_all_alerts(limit=200, offset=0, search="", threat_level="",
                   status="", sort="newest"):
    order = "DESC" if sort == "newest" else "ASC"
    filters, params = [], []
    if search:
        filters.append("(module LIKE ? OR message LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if threat_level:
        filters.append("LOWER(threat_level) = ?")
        params.append(threat_level.lower())
    if status == "open":
        filters.append("is_resolved = 0")
    elif status == "resolved":
        filters.append("is_resolved = 1")
    where = ("WHERE " + " AND ".join(filters)) if filters else ""
    params += [limit, offset]
    return _fetch_all(f"""
        SELECT id, module, threat_level, message, is_resolved, timestamp
        FROM alerts {where}
        ORDER BY timestamp {order}, id {order}
        LIMIT ? OFFSET ?
    """, tuple(params))


# ── Reports ───────────────────────────────────────────────────────────────────

def save_report(filename, report_type):
    with get_connection() as connection:
        cursor = connection.cursor()
        cursor.execute(
            "INSERT INTO reports (filename, report_type) VALUES (?, ?)",
            (filename, report_type),
        )
        report_id = cursor.lastrowid
        _insert_history(connection, "Report Generator",
                        f"Generated {report_type} report {filename}.")
    return report_id


def get_recent_reports(limit=20):
    return _fetch_all("""
        SELECT id, filename, report_type, generated_at
        FROM reports
        ORDER BY generated_at DESC, id DESC
        LIMIT ?
    """, (limit,))


# ── Scan History ──────────────────────────────────────────────────────────────

def get_scan_history(limit=100):
    return _fetch_all("""
        SELECT id, module, result, timestamp
        FROM scan_history
        ORDER BY timestamp DESC, id DESC
        LIMIT ?
    """, (limit,))


def get_all_history(limit=200, offset=0, search="", module="", sort="newest"):
    order = "DESC" if sort == "newest" else "ASC"
    filters, params = [], []
    if search:
        filters.append("(module LIKE ? OR result LIKE ?)")
        params += [f"%{search}%", f"%{search}%"]
    if module:
        filters.append("module = ?")
        params.append(module)
    where = ("WHERE " + " AND ".join(filters)) if filters else ""
    params += [limit, offset]
    return _fetch_all(f"""
        SELECT id, module, result, timestamp
        FROM scan_history {where}
        ORDER BY timestamp {order}, id {order}
        LIMIT ? OFFSET ?
    """, tuple(params))


def get_history_modules():
    return _fetch_all("SELECT DISTINCT module FROM scan_history ORDER BY module")


# ── Dashboard ─────────────────────────────────────────────────────────────────

def get_dashboard_stats():
    open_ports     = _fetch_value("SELECT COALESCE(SUM(open_port_count), 0) FROM port_scans")
    packets        = _fetch_value("SELECT COUNT(*) FROM packet_captures")
    alerts         = _fetch_value("SELECT COUNT(*) FROM alerts WHERE is_resolved = 0")
    monitored      = get_integrity_file_count()
    threats        = _fetch_value("SELECT COUNT(*) FROM threats")
    high_alerts    = _fetch_value("SELECT COUNT(*) FROM alerts WHERE is_resolved=0 AND LOWER(threat_level)='high'")
    medium_alerts  = _fetch_value("SELECT COUNT(*) FROM alerts WHERE is_resolved=0 AND LOWER(threat_level)='medium'")

    if high_alerts:
        threat_level = "High"
    elif medium_alerts or threats:
        threat_level = "Medium"
    else:
        threat_level = "Low"

    return {
        "system_status":   "Online",
        "threat_level":    threat_level,
        "open_ports":      open_ports,
        "captured_packets": packets,
        "alerts":          alerts,
        "monitored_files": monitored,
    }


def get_recent_activity(limit=8):
    return get_scan_history(limit)


def get_threat_context():
    since = (datetime.utcnow() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    return {
        "recent_port_scans": _fetch_all("""
            SELECT target_ip, start_port, end_port, total_ports, open_port_count, created_at
            FROM port_scans WHERE created_at >= ? ORDER BY created_at DESC
        """, (since,)),
        "recent_packets": _fetch_all("""
            SELECT protocol, COUNT(*) AS count FROM packet_captures
            WHERE captured_at >= ? GROUP BY protocol
        """, (since,)),
        "recent_log_findings": _fetch_all("""
            SELECT category, severity, COUNT(*) AS count
            FROM log_findings GROUP BY category, severity
        """),
        "recent_integrity_events": _fetch_all("""
            SELECT event_type, COUNT(*) AS count FROM integrity_events
            WHERE detected_at >= ? GROUP BY event_type
        """, (since,)),
    }


def get_report_context():
    return {
        "stats":             get_dashboard_stats(),
        "port_scans":        get_recent_port_scans(15),
        "packets":           get_recent_packets(15),
        "log_files":         get_recent_log_files(15),
        "integrity_events":  get_recent_integrity_events(15),
        "threats":           get_recent_threats(15),
        "alerts":            get_recent_alerts(15),
        "history":           get_scan_history(20),
    }


# ── Primitives ────────────────────────────────────────────────────────────────

def add_history(module, result):
    with get_connection() as connection:
        _insert_history(connection, module, result)


def _insert_history(connection, module, result):
    connection.execute(
        "INSERT INTO scan_history (module, result) VALUES (?, ?)",
        (module, result),
    )


def _fetch_all(query, parameters=()):
    with get_connection() as connection:
        cursor = connection.execute(query, parameters)
        return cursor.fetchall()


def _fetch_value(query, parameters=()):
    with get_connection() as connection:
        cursor = connection.execute(query, parameters)
        row = cursor.fetchone()
        return row[0] if row else 0
