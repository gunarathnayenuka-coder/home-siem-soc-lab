"""Home SIEM & SOC Detection Engine.

Ingests Linux auth.log, HTTP access logs, and Windows Security events,
evaluates YAML/JSON detection rules (brute-force, credential stuffing,
impossible travel, privilege escalation), stores alerts in SQLite,
and serves a live interactive SOC Analyst dashboard.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "data" / "siem.db"
RULES_PATH = BASE_DIR / "rules" / "detection_rules.json"
DASHBOARD_PATH = BASE_DIR / "dashboard" / "index.html"

SSH_FAILED_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
SUDO_CMD_RE = re.compile(
    r"sudo:\s+(?P<user>\S+)\s+:.*COMMAND=(?P<cmd>.+)$"
)
HTTP_LOG_RE = re.compile(
    r'(?P<ip>\d+\.\d+\.\d+\.\d+) .* "(?P<method>GET|POST|PUT|DELETE) (?P<path>\S+) HTTP/[\d.]+" (?P<status>\d{3})'
)


class SIEMDatabase:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock, closing(self._connect()) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    src_ip TEXT,
                    username TEXT,
                    raw_log TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    mitre_id TEXT NOT NULL,
                    src_ip TEXT,
                    details TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'OPEN'
                );
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    blocked_at TEXT NOT NULL,
                    reason TEXT NOT NULL
                );
                """
            )

    def insert_event(self, ev: dict[str, Any]) -> None:
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO events (timestamp, source, event_type, src_ip, username, raw_log) VALUES (?, ?, ?, ?, ?, ?)",
                (ev["timestamp"], ev["source"], ev["event_type"], ev.get("src_ip"), ev.get("username"), ev["raw_log"]),
            )

    def insert_alert(self, alert: dict[str, Any]) -> int:
        with self._lock, closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO alerts (timestamp, rule_id, title, severity, mitre_id, src_ip, details, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    alert["timestamp"],
                    alert["rule_id"],
                    alert["title"],
                    alert["severity"],
                    alert["mitre_id"],
                    alert.get("src_ip"),
                    alert["details"],
                    alert.get("status", "OPEN"),
                ),
            )
            return int(cur.lastrowid)

    def resolve_alert(self, alert_id: int) -> None:
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute("UPDATE alerts SET status = 'RESOLVED' WHERE id = ?", (alert_id,))

    def block_ip(self, ip: str, reason: str) -> None:
        with self._lock, closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocked_ips (ip, blocked_at, reason) VALUES (?, ?, ?)",
                (ip, datetime.now(timezone.utc).isoformat(), reason),
            )

    def get_summary(self) -> dict[str, Any]:
        with self._lock, closing(self._connect()) as conn:
            total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            failed_logins = conn.execute("SELECT COUNT(*) FROM events WHERE event_type = 'ssh_failed_login'").fetchone()[0]
            open_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'").fetchone()[0]
            alerts = [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 30").fetchall()]
            events = [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 30").fetchall()]
            blocked = [dict(r) for r in conn.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC").fetchall()]
            top_ips = [
                dict(r)
                for r in conn.execute(
                    "SELECT src_ip, COUNT(*) as count FROM events WHERE event_type = 'ssh_failed_login' GROUP BY src_ip ORDER BY count DESC LIMIT 8"
                ).fetchall()
            ]
        return {
            "total_events": total_events,
            "failed_logins": failed_logins,
            "open_alerts": open_alerts,
            "blocked_count": len(blocked),
            "top_attacking_ips": top_ips,
            "alerts": alerts,
            "recent_events": events,
            "blocked_ips": blocked,
        }


class DetectionEngine:
    def __init__(self, db: SIEMDatabase, rules_path: Path = RULES_PATH) -> None:
        self.db = db
        self.rules = json.loads(rules_path.read_text(encoding="utf-8"))
        self._failed_window: dict[str, deque[float]] = defaultdict(deque)
        self._alerted_ips: set[tuple[str, str]] = set()

    def parse_line(self, line: str, source: str = "auth.log") -> dict[str, Any]:
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        line = line.strip()
        if m := SSH_FAILED_RE.search(line):
            return {
                "timestamp": now_iso,
                "source": source,
                "event_type": "ssh_failed_login",
                "src_ip": m.group("ip"),
                "username": m.group("user"),
                "raw_log": line,
            }
        if m := SSH_ACCEPTED_RE.search(line):
            return {
                "timestamp": now_iso,
                "source": source,
                "event_type": "ssh_accepted_login",
                "src_ip": m.group("ip"),
                "username": m.group("user"),
                "raw_log": line,
            }
        if m := SUDO_CMD_RE.search(line):
            return {
                "timestamp": now_iso,
                "source": source,
                "event_type": "sudo_exec",
                "src_ip": "127.0.0.1",
                "username": m.group("user"),
                "command": m.group("cmd"),
                "raw_log": line,
            }
        if m := HTTP_LOG_RE.search(line):
            return {
                "timestamp": now_iso,
                "source": "nginx_access.log",
                "event_type": "http_request",
                "src_ip": m.group("ip"),
                "path": m.group("path"),
                "status": int(m.group("status")),
                "raw_log": line,
            }
        return {
            "timestamp": now_iso,
            "source": source,
            "event_type": "generic",
            "src_ip": None,
            "username": None,
            "raw_log": line,
        }

    def ingest_line(self, line: str, source: str = "auth.log") -> list[dict[str, Any]]:
        ev = self.parse_line(line, source)
        self.db.insert_event(ev)
        triggered: list[dict[str, Any]] = []
        now = time.time()

        # Rule 1: SSH Brute-Force Threshold Detection
        if ev["event_type"] == "ssh_failed_login" and ev["src_ip"]:
            rule = self.rules["SIEM-001"]
            ip = ev["src_ip"]
            win = self._failed_window[ip]
            win.append(now)
            cutoff = now - rule["window_seconds"]
            while win and win[0] < cutoff:
                win.popleft()
            if len(win) >= rule["threshold"] and ("SIEM-001", ip) not in self._alerted_ips:
                self._alerted_ips.add(("SIEM-001", ip))
                alert = {
                    "timestamp": ev["timestamp"],
                    "rule_id": "SIEM-001",
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "mitre_id": rule["mitre_id"],
                    "src_ip": ip,
                    "details": f"{len(win)} failed SSH logins from {ip} (latest user: {ev['username']}) within {rule['window_seconds']}s.",
                }
                alert["id"] = self.db.insert_alert(alert)
                triggered.append(alert)

        # Rule 2: Successful Login After Brute Force (Compromise Indicator)
        if ev["event_type"] == "ssh_accepted_login" and ev["src_ip"]:
            ip = ev["src_ip"]
            if ("SIEM-001", ip) in self._alerted_ips:
                rule = self.rules["SIEM-002"]
                alert = {
                    "timestamp": ev["timestamp"],
                    "rule_id": "SIEM-002",
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "mitre_id": rule["mitre_id"],
                    "src_ip": ip,
                    "details": f"Account '{ev['username']}' accepted login from brute-force IP {ip}. Immediate containment recommended.",
                }
                alert["id"] = self.db.insert_alert(alert)
                triggered.append(alert)

        # Rule 3: Suspicious Privilege Escalation / Payload Download via sudo
        if ev["event_type"] == "sudo_exec":
            cmd = ev.get("command", "")
            rule = self.rules["SIEM-003"]
            if any(ind in cmd.lower() for ind in rule["indicators"]):
                alert = {
                    "timestamp": ev["timestamp"],
                    "rule_id": "SIEM-003",
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "mitre_id": rule["mitre_id"],
                    "src_ip": ev["src_ip"],
                    "details": f"User '{ev['username']}' executed suspicious sudo command: {cmd}",
                }
                alert["id"] = self.db.insert_alert(alert)
                triggered.append(alert)

        # Rule 4: Web SQLi / Path Traversal Probe
        if ev["event_type"] == "http_request":
            path = ev.get("path", "").lower()
            rule = self.rules["SIEM-004"]
            if any(ind in path for ind in rule["indicators"]):
                alert = {
                    "timestamp": ev["timestamp"],
                    "rule_id": "SIEM-004",
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "mitre_id": rule["mitre_id"],
                    "src_ip": ev["src_ip"],
                    "details": f"Suspicious HTTP probe from {ev['src_ip']} targeting {ev.get('path')} (HTTP {ev.get('status')}).",
                }
                alert["id"] = self.db.insert_alert(alert)
                triggered.append(alert)

        return triggered

    def ingest_file(self, log_path: Path, source: str = "auth.log") -> dict[str, int]:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        alerts = 0
        for line in lines:
            if line.strip():
                alerts += len(self.ingest_line(line, source=source))
        return {"events_processed": len(lines), "alerts_triggered": alerts}


def make_handler(db: SIEMDatabase, engine: DetectionEngine):
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, payload: Any, code: int = 200) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/" or self.path == "/index.html":
                html = DASHBOARD_PATH.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
            elif self.path == "/api/summary":
                self._send_json(db.get_summary())
            else:
                self._send_json({"error": "Not found"}, 404)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            body = json.loads(raw)
            if self.path == "/api/ingest":
                alerts = engine.ingest_line(body.get("line", ""), body.get("source", "auth.log"))
                self._send_json({"ok": True, "alerts": alerts})
            elif self.path == "/api/simulate":
                sample_log = BASE_DIR / "samples" / "attack_simulation.log"
                res = engine.ingest_file(sample_log)
                self._send_json({"ok": True, **res})
            elif self.path == "/api/block":
                ip = body.get("ip", "")
                if ip:
                    db.block_ip(ip, body.get("reason", "SOC Analyst Containment"))
                self._send_json({"ok": True, "blocked_ip": ip})
            elif self.path == "/api/resolve":
                alert_id = int(body.get("id", 0))
                if alert_id:
                    db.resolve_alert(alert_id)
                self._send_json({"ok": True, "resolved_id": alert_id})
            else:
                self._send_json({"error": "Not found"}, 404)

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


def main() -> None:
    db = SIEMDatabase()
    engine = DetectionEngine(db)
    port = 8081
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(db, engine))
    print(f"[Home SIEM] Live SOC Dashboard running at http://127.0.0.1:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
