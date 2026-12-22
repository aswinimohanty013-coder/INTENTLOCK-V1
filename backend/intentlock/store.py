"""SQLite-backed persistence for IntentLock policies, verification runs, and runtime trace events."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Optional

from .models import EnforcementMode, PolicyDocument, TraceEvent, VerificationRun

DB_PATH = Path(os.getenv("INTENTLOCK_DB_PATH", str(Path(__file__).resolve().parent.parent / "intentlock.db")))


class IntentLockStore:
    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._mode_cache: Optional[EnforcementMode] = None
        self._active_policy_cache: Optional[PolicyDocument] = None
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return self._conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._conn
            # High-speed SQLite settings: WAL concurrency, memory temp tables, 8 MB page cache
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA cache_size=-8000")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS policies (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    policy_id TEXT NOT NULL,
                    enforcement_mode TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    started_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS traces (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS workspace_runs (
                    run_id TEXT PRIMARY KEY,
                    project_name TEXT NOT NULL,
                    goal TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL,
                    issues_found INTEGER NOT NULL,
                    files_changed INTEGER NOT NULL,
                    before_score INTEGER NOT NULL,
                    after_score INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_runs_started_at ON runs(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_traces_timestamp ON traces(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_workspace_runs_created_at ON workspace_runs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_policies_active_updated ON policies(is_active, updated_at DESC);
                """
            )
            row = conn.execute("SELECT value FROM settings WHERE key = 'enforcement_mode'").fetchone()
            if not row:
                conn.execute(
                    "INSERT INTO settings (key, value) VALUES ('enforcement_mode', ?)",
                    (EnforcementMode.OFF.value,),
                )
            conn.commit()

    def get_mode(self) -> EnforcementMode:
        if self._mode_cache is not None:
            return self._mode_cache
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key = 'enforcement_mode'").fetchone()
            if not row:
                self._mode_cache = EnforcementMode.OFF
                return self._mode_cache
            try:
                self._mode_cache = EnforcementMode(row["value"])
            except ValueError:
                self._mode_cache = EnforcementMode.OFF
            return self._mode_cache

    def set_mode(self, mode: EnforcementMode) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES ('enforcement_mode', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (mode.value,),
            )
            self._conn.commit()
            self._mode_cache = mode

    def save_policy(self, policy: PolicyDocument, make_active: bool = True) -> None:
        with self._lock:
            if make_active:
                self._conn.execute("UPDATE policies SET is_active = 0")
            self._conn.execute(
                "INSERT INTO policies (id, name, payload, is_active, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET name = excluded.name, payload = excluded.payload, "
                "is_active = excluded.is_active, updated_at = excluded.updated_at",
                (policy.id, policy.name, policy.model_dump_json(), 1 if make_active else 0, policy.updated_at),
            )
            self._conn.commit()
            if make_active:
                self._active_policy_cache = policy.model_copy(deep=True)

    def get_active_policy_cached(self) -> Optional[PolicyDocument]:
        """Read-only hot-path accessor for middleware (avoids disk I/O and JSON parsing)."""
        if self._active_policy_cache is not None:
            return self._active_policy_cache
        with self._lock:
            row = self._conn.execute(
                "SELECT payload FROM policies WHERE is_active = 1 ORDER BY updated_at DESC LIMIT 1"
            ).fetchone()
            if not row:
                row = self._conn.execute("SELECT payload FROM policies ORDER BY updated_at DESC LIMIT 1").fetchone()
            if not row:
                return None
            self._active_policy_cache = PolicyDocument.model_validate_json(row["payload"])
            return self._active_policy_cache

    def get_active_policy(self) -> Optional[PolicyDocument]:
        cached = self.get_active_policy_cached()
        return cached.model_copy(deep=True) if cached is not None else None

    def get_policy(self, policy_id: str) -> Optional[PolicyDocument]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT payload FROM policies WHERE id = ?", (policy_id,)).fetchone()
            if not row:
                return None
            return PolicyDocument.model_validate_json(row["payload"])

    def list_policies(self) -> list[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, is_active, updated_at, payload FROM policies ORDER BY updated_at DESC LIMIT 25"
            ).fetchall()
            out = []
            for r in rows:
                data = json.loads(r["payload"])
                out.append(
                    {
                        "id": r["id"],
                        "name": r["name"],
                        "is_active": bool(r["is_active"]),
                        "updated_at": r["updated_at"],
                        "rule_count": len(data.get("rules", [])),
                        "enabled_count": sum(1 for rule in data.get("rules", []) if rule.get("enabled", True)),
                    }
                )
            return out

    def save_run(self, run: VerificationRun) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO runs (run_id, policy_id, enforcement_mode, score, payload, started_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (run.run_id, run.policy_id, run.enforcement_mode.value, run.score, run.model_dump_json(), run.started_at),
            )
            conn.execute(
                "DELETE FROM runs WHERE run_id NOT IN (SELECT run_id FROM runs ORDER BY started_at DESC LIMIT 50)"
            )
            conn.commit()

    def list_runs(self, limit: int = 20) -> list[VerificationRun]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [VerificationRun.model_validate_json(r["payload"]) for r in rows]

    def get_run(self, run_id: str) -> Optional[VerificationRun]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT payload FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if not row:
                return None
            return VerificationRun.model_validate_json(row["payload"])

    def add_trace(self, event: TraceEvent) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO traces (id, timestamp, payload) VALUES (?, ?, ?)",
                (event.id, event.timestamp, event.model_dump_json()),
            )
            conn.execute(
                "DELETE FROM traces WHERE id NOT IN (SELECT id FROM traces ORDER BY timestamp DESC LIMIT 200)"
            )
            conn.commit()

    def list_traces(self, limit: int = 80) -> list[TraceEvent]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT payload FROM traces ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
            return [TraceEvent.model_validate_json(r["payload"]) for r in rows]

    def clear_traces(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM traces")
            conn.commit()

    def save_workspace_run(self, result: dict) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO workspace_runs "
                "(run_id, project_name, goal, files_scanned, issues_found, files_changed, before_score, after_score, payload, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    result["run_id"],
                    result["project_name"],
                    result["goal"],
                    result["files_scanned"],
                    result["issues_found"],
                    result["files_changed"],
                    result["before_score"],
                    result["after_score"],
                    json.dumps(result),
                    result["created_at"],
                ),
            )
            conn.execute(
                "DELETE FROM workspace_runs WHERE run_id NOT IN "
                "(SELECT run_id FROM workspace_runs ORDER BY created_at DESC LIMIT 20)"
            )
            conn.commit()

    def list_workspace_runs(self, limit: int = 10) -> list[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT run_id, project_name, goal, files_scanned, issues_found, files_changed, before_score, after_score, created_at "
                "FROM workspace_runs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_workspace_run(self, run_id: str) -> Optional[dict]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT payload FROM workspace_runs WHERE run_id = ?", (run_id,)).fetchone()
            if not row:
                return None
            return json.loads(row["payload"])

    def delete_workspace_run(self, run_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM workspace_runs WHERE run_id = ?", (run_id,))
            conn.commit()

    def reset_demo(self) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM runs")
            self._conn.execute("DELETE FROM traces")
            self._conn.execute(
                "INSERT INTO settings (key, value) VALUES ('enforcement_mode', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (EnforcementMode.OFF.value,),
            )
            self._conn.commit()
            self._mode_cache = EnforcementMode.OFF
            self._active_policy_cache = None
