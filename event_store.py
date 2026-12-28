import sqlite3
import json
import os
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

class EventStore:
    """Thread-safe SQLite storage for deception events, behavioral analyses, AI decisions, and audit trails."""

    def __init__(self, db_path: str = "logs/soc_deception.db"):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._init_db()

    def _get_conn(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._get_conn() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS deception_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE,
                    timestamp TEXT,
                    source_ip TEXT,
                    asset_id TEXT,
                    event_type TEXT,
                    protocol TEXT,
                    severity TEXT,
                    initial_risk_score INTEGER,
                    metadata_json TEXT,
                    raw_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_events_source_ip ON deception_events(source_ip);
                CREATE INDEX IF NOT EXISTS idx_events_timestamp ON deception_events(timestamp);

                CREATE TABLE IF NOT EXISTS pipeline_cases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    case_id TEXT UNIQUE,
                    created_at TEXT,
                    source_ip TEXT,
                    event_id TEXT,
                    behavior TEXT,
                    behavioral_score INTEGER,
                    ai_decision_json TEXT,
                    policy_result_json TEXT,
                    response_result_json TEXT,
                    full_pipeline_json TEXT
                );

                CREATE TABLE IF NOT EXISTS audit_trail (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    actor TEXT,
                    action TEXT,
                    target TEXT,
                    status TEXT,
                    details_json TEXT
                );
            """)

    def store_event(self, deception_result: Dict[str, Any]) -> None:
        if deception_result.get("status") != "complete":
            self.log_audit(
                actor="module_1_deception",
                action="INGEST_ERROR",
                target="pipeline",
                status="error",
                details=deception_result
            )
            return

        ev = deception_result["event"]
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO deception_events
                (event_id, timestamp, source_ip, asset_id, event_type, protocol, severity, initial_risk_score, metadata_json, raw_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev.get("event_id"),
                    ev.get("timestamp"),
                    ev.get("source_ip"),
                    ev.get("asset_id"),
                    ev.get("event_type"),
                    ev.get("protocol"),
                    ev.get("severity"),
                    deception_result.get("initial_risk_score", 0),
                    json.dumps(ev.get("metadata", {})),
                    json.dumps(deception_result)
                )
            )

    def load_related_events(self, source_ip: str) -> List[Dict[str, Any]]:
        if not source_ip:
            return []
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM deception_events WHERE source_ip = ? ORDER BY timestamp ASC",
                (source_ip,)
            ).fetchall()
            events = []
            for r in rows:
                events.append({
                    "event_id": r["event_id"],
                    "timestamp": r["timestamp"],
                    "source_ip": r["source_ip"],
                    "asset_id": r["asset_id"],
                    "event_type": r["event_type"],
                    "protocol": r["protocol"],
                    "severity": r["severity"],
                    "initial_risk_score": r["initial_risk_score"],
                    "metadata": json.loads(r["metadata_json"] or "{}")
                })
            return events

    def get_all_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM deception_events ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [
                {
                    "event_id": r["event_id"],
                    "timestamp": r["timestamp"],
                    "source_ip": r["source_ip"],
                    "asset_id": r["asset_id"],
                    "event_type": r["event_type"],
                    "protocol": r["protocol"],
                    "severity": r["severity"],
                    "initial_risk_score": r["initial_risk_score"],
                    "metadata": json.loads(r["metadata_json"] or "{}")
                }
                for r in rows
            ]

    def store_case(self, case_record: Dict[str, Any]) -> None:
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO pipeline_cases
                (case_id, created_at, source_ip, event_id, behavior, behavioral_score, ai_decision_json, policy_result_json, response_result_json, full_pipeline_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_record["case_id"],
                    case_record["created_at"],
                    case_record["source_ip"],
                    case_record["event_id"],
                    case_record["behavior"],
                    case_record["behavioral_score"],
                    json.dumps(case_record.get("ai_decision", {})),
                    json.dumps(case_record.get("policy_validation", {})),
                    json.dumps(case_record.get("response_execution", {})),
                    json.dumps(case_record)
                )
            )

    def get_cases(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT full_pipeline_json FROM pipeline_cases ORDER BY created_at DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [json.loads(r["full_pipeline_json"]) for r in rows]

    def log_audit(self, actor: str, action: str, target: str, status: str, details: Dict[str, Any]) -> None:
        ts = datetime.now(timezone.utc).isoformat()
        with self._get_conn() as conn:
            conn.execute(
                """
                INSERT INTO audit_trail (timestamp, actor, action, target, status, details_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, actor, action, target, status, json.dumps(details))
            )

    def get_audit_trail(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_trail ORDER BY id DESC LIMIT ?",
                (limit,)
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "actor": r["actor"],
                    "action": r["action"],
                    "target": r["target"],
                    "status": r["status"],
                    "details": json.loads(r["details_json"] or "{}")
                }
                for r in rows
            ]
