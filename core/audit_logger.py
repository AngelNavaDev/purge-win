"""Transactional SQLite audit logger for Purge.

Records every system modification, uninstallation, residue cleanup, storage
deletion, restore point creation, and safety block into `database/purge_audit.db`.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Final

logger = logging.getLogger(__name__)

_PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH: Final[Path] = _PROJECT_ROOT / "database" / "purge_audit.db"

VALID_STATUSES: Final[frozenset[str]] = frozenset(
    {"SUCCESS", "FAILED", "BLOCKED", "SKIPPED"}
)


class AuditLoggerError(RuntimeError):
    """Raised when the SQLite audit database cannot be initialized or queried."""


class AuditLogger:
    """Thread-safe, transactional SQLite logger for Purge operations."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        """Initialize the audit logger and ensure the SQLite schema exists.

        Args:
            db_path: Optional custom path to the SQLite database file.
                Defaults to `<project_root>/database/purge_audit.db`.
        """
        self._db_path: Path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        self._lock = threading.RLock()
        self._initialize_database()

    @property
    def db_path(self) -> Path:
        """Return the resolved path to the SQLite audit database."""
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        """Create a configured SQLite connection with row factory enabled."""
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=15.0,
            isolation_level="DEFERRED",
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _initialize_database(self) -> None:
        """Create the database directory and required tables if absent."""
        try:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock, self._connect() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS audit_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        action_type TEXT NOT NULL,
                        target TEXT NOT NULL,
                        details TEXT NOT NULL DEFAULT '{}',
                        bytes_freed INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL,
                        error_message TEXT
                    );

                    CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp
                        ON audit_logs (timestamp DESC);

                    CREATE INDEX IF NOT EXISTS idx_audit_logs_action_status
                        ON audit_logs (action_type, status);

                    CREATE TABLE IF NOT EXISTS scan_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        scan_type TEXT NOT NULL,
                        items_found INTEGER NOT NULL DEFAULT 0,
                        total_bytes INTEGER NOT NULL DEFAULT 0,
                        duration_ms INTEGER NOT NULL DEFAULT 0
                    );

                    CREATE INDEX IF NOT EXISTS idx_scan_history_timestamp
                        ON scan_history (timestamp DESC);

                    CREATE TABLE IF NOT EXISTS app_size_cache (
                        app_id TEXT PRIMARY KEY,
                        size_bytes INTEGER NOT NULL DEFAULT 0,
                        updated_at TEXT NOT NULL
                    );
                    """
                )
        except (OSError, sqlite3.Error) as exc:
            raise AuditLoggerError(
                f"Failed to initialize audit database at '{self._db_path}': {exc}"
            ) from exc

    def get_cached_app_sizes(self) -> dict[str, int]:
        """Return cached `{app_id: size_bytes}` from SQLite."""
        try:
            with self._lock, self._connect() as conn:
                rows = conn.execute(
                    "SELECT app_id, size_bytes FROM app_size_cache WHERE size_bytes > 0"
                ).fetchall()
                return {str(row["app_id"]): int(row["size_bytes"]) for row in rows}
        except sqlite3.Error as exc:
            logger.debug("Failed to read app_size_cache: %s", exc)
            return {}

    def upsert_app_sizes(self, sizes: dict[str, int]) -> None:
        """Persist resolved application disk sizes into SQLite cache."""
        if not sizes:
            return
        now_iso = self._utc_now_iso()
        rows = [
            (str(app_id), int(size_bytes), now_iso)
            for app_id, size_bytes in sizes.items()
            if app_id and int(size_bytes) > 0
        ]
        if not rows:
            return
        try:
            with self._lock, self._connect() as conn:
                conn.executemany(
                    """
                    INSERT INTO app_size_cache (app_id, size_bytes, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(app_id) DO UPDATE SET
                        size_bytes = excluded.size_bytes,
                        updated_at = excluded.updated_at
                    """,
                    rows,
                )
        except sqlite3.Error as exc:
            logger.debug("Failed to update app_size_cache: %s", exc)

    @staticmethod
    def _utc_now_iso() -> str:
        """Return current UTC timestamp in ISO-8601 format."""
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    @staticmethod
    def _serialize_details(details: dict[str, Any] | None) -> str:
        """Serialize details dictionary safely into JSON."""
        if not details:
            return "{}"
        try:
            return json.dumps(details, ensure_ascii=False, default=str)
        except (TypeError, ValueError) as exc:
            logger.warning("Could not serialize audit details cleanly: %s", exc)
            return json.dumps({"raw_error": str(exc)}, ensure_ascii=False)

    def log_action(
        self,
        action_type: str,
        target: str,
        status: str,
        bytes_freed: int = 0,
        details: dict[str, Any] | None = None,
        error_message: str | None = None,
    ) -> int:
        """Insert a transactional audit record for an executed or blocked action.

        Args:
            action_type: Category of action (e.g. `UNINSTALL`, `STORAGE_DELETE`,
                `RESIDUE_CLEANUP`, `RESTORE_POINT`, `SAFETY_BLOCK`).
            target: Application name, registry key, or file/directory path.
            status: Outcome status (`SUCCESS`, `FAILED`, `BLOCKED`, `SKIPPED`).
            bytes_freed: Number of bytes reclaimed by the operation.
            details: Optional structured metadata dictionary.
            error_message: Optional failure or block reason.

        Returns:
            The newly inserted row ID, or `-1` if logging failed.
        """
        normalized_action = (action_type or "UNKNOWN").strip().upper()
        normalized_status = (status or "FAILED").strip().upper()
        if normalized_status not in VALID_STATUSES:
            normalized_status = "FAILED"

        safe_target = str(target) if target else "<unspecified>"
        safe_bytes = max(0, int(bytes_freed))
        serialized_details = self._serialize_details(details)
        timestamp = self._utc_now_iso()

        try:
            with self._lock, self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO audit_logs (
                        timestamp, action_type, target, details,
                        bytes_freed, status, error_message
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        normalized_action,
                        safe_target,
                        serialized_details,
                        safe_bytes,
                        normalized_status,
                        error_message,
                    ),
                )
                return int(cursor.lastrowid or -1)
        except sqlite3.Error as exc:
            logger.error("Failed to write audit log entry: %s", exc)
            return -1

    def log_scan(
        self,
        scan_type: str,
        items_found: int,
        total_bytes: int = 0,
        duration_ms: int = 0,
    ) -> int:
        """Record summary metrics of a completed system or storage scan.

        Args:
            scan_type: Identifier such as `APPS`, `STORAGE_TEMP`, `STORAGE_HEAVY`,
                or `STORAGE_DUPLICATES`.
            items_found: Count of discovered items.
            total_bytes: Aggregate size in bytes of discovered items.
            duration_ms: Scan execution duration in milliseconds.

        Returns:
            The newly inserted row ID, or `-1` if logging failed.
        """
        normalized_type = (scan_type or "UNKNOWN").strip().upper()
        timestamp = self._utc_now_iso()

        try:
            with self._lock, self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO scan_history (
                        timestamp, scan_type, items_found, total_bytes, duration_ms
                    )
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        timestamp,
                        normalized_type,
                        max(0, int(items_found)),
                        max(0, int(total_bytes)),
                        max(0, int(duration_ms)),
                    ),
                )
                return int(cursor.lastrowid or -1)
        except sqlite3.Error as exc:
            logger.error("Failed to write scan history entry: %s", exc)
            return -1

    def get_recent_logs(
        self,
        limit: int = 100,
        offset: int = 0,
        action_type: str | None = None,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve recent audit log records with optional filtering.

        Args:
            limit: Maximum number of records to return (clamped to 1..1000).
            offset: Pagination offset (>= 0).
            action_type: Optional action type filter.
            status: Optional status filter.

        Returns:
            List of dictionaries representing audit log entries.
        """
        safe_limit = max(1, min(int(limit), 1000))
        safe_offset = max(0, int(offset))

        clauses: list[str] = []
        params: list[Any] = []

        if action_type:
            clauses.append("action_type = ?")
            params.append(action_type.strip().upper())

        if status:
            clauses.append("status = ?")
            params.append(status.strip().upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        query = f"""
            SELECT id, timestamp, action_type, target, details,
                   bytes_freed, status, error_message
            FROM audit_logs
            {where_sql}
            ORDER BY id DESC
            LIMIT ? OFFSET ?
        """
        params.extend([safe_limit, safe_offset])

        try:
            with self._lock, self._connect() as conn:
                rows = conn.execute(query, params).fetchall()
        except sqlite3.Error as exc:
            logger.error("Failed to fetch audit logs: %s", exc)
            return []

        results: list[dict[str, Any]] = []
        for row in rows:
            parsed_details: dict[str, Any]
            try:
                parsed_details = json.loads(row["details"]) if row["details"] else {}
            except (TypeError, json.JSONDecodeError):
                parsed_details = {"raw": row["details"]}

            results.append(
                {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "action_type": row["action_type"],
                    "target": row["target"],
                    "details": parsed_details,
                    "bytes_freed": row["bytes_freed"],
                    "status": row["status"],
                    "error_message": row["error_message"],
                }
            )
        return results

    def get_summary_stats(self) -> dict[str, Any]:
        """Return aggregate statistics for the dashboard and audit view."""
        default_stats: dict[str, Any] = {
            "total_actions": 0,
            "successful_actions": 0,
            "failed_actions": 0,
            "blocked_actions": 0,
            "total_bytes_freed": 0,
            "total_scans": 0,
            "last_restore_point": None,
        }
        try:
            with self._lock, self._connect() as conn:
                agg_row = conn.execute(
                    """
                    SELECT
                        COUNT(*) AS total_actions,
                        SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) AS successful_actions,
                        SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_actions,
                        SUM(CASE WHEN status = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked_actions,
                        COALESCE(SUM(CASE WHEN status = 'SUCCESS' THEN bytes_freed ELSE 0 END), 0) AS total_bytes_freed
                    FROM audit_logs
                    """
                ).fetchone()

                scan_row = conn.execute(
                    "SELECT COUNT(*) AS total_scans FROM scan_history"
                ).fetchone()

                restore_row = conn.execute(
                    """
                    SELECT timestamp, target
                    FROM audit_logs
                    WHERE action_type = 'RESTORE_POINT' AND status = 'SUCCESS'
                    ORDER BY id DESC
                    LIMIT 1
                    """
                ).fetchone()

            if agg_row is not None:
                default_stats["total_actions"] = int(agg_row["total_actions"] or 0)
                default_stats["successful_actions"] = int(
                    agg_row["successful_actions"] or 0
                )
                default_stats["failed_actions"] = int(agg_row["failed_actions"] or 0)
                default_stats["blocked_actions"] = int(agg_row["blocked_actions"] or 0)
                default_stats["total_bytes_freed"] = int(
                    agg_row["total_bytes_freed"] or 0
                )

            if scan_row is not None:
                default_stats["total_scans"] = int(scan_row["total_scans"] or 0)

            if restore_row is not None:
                default_stats["last_restore_point"] = {
                    "timestamp": restore_row["timestamp"],
                    "description": restore_row["target"],
                }

            return default_stats
        except sqlite3.Error as exc:
            logger.error("Failed to compute audit summary stats: %s", exc)
            return default_stats

    def clear_old_logs(self, days_to_keep: int = 90) -> int:
        """Delete audit and scan records older than `days_to_keep` days.

        Args:
            days_to_keep: Retention window in days (minimum 1).

        Returns:
            Number of deleted audit log rows.
        """
        retention_days = max(1, int(days_to_keep))
        cutoff = (
            datetime.now(timezone.utc) - timedelta(days=retention_days)
        ).isoformat(timespec="seconds")

        try:
            with self._lock, self._connect() as conn:
                cursor = conn.execute(
                    "DELETE FROM audit_logs WHERE timestamp < ?", (cutoff,)
                )
                conn.execute(
                    "DELETE FROM scan_history WHERE timestamp < ?", (cutoff,)
                )
                return int(cursor.rowcount or 0)
        except sqlite3.Error as exc:
            logger.error("Failed to prune old audit logs: %s", exc)
            return 0
