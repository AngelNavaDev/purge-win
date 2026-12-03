"""PyWebView JavaScript-to-Python API bridge for Purge.

Exposes a clean, JSON-serializable RPC surface to `ui/` while keeping all
Windows OS, registry, and filesystem logic isolated inside `core/`.
"""

from __future__ import annotations

import json
import logging
import platform
import threading
from typing import Any, Callable

from core.app_scanner import AppScanner
from core.audit_logger import AuditLogger
from core.batch_uninstaller import BatchUninstaller
from core.safety_manager import SafetyManager
from core.storage_scanner import StorageScanner

logger = logging.getLogger(__name__)


def _ok(data: Any = None) -> dict[str, Any]:
    """Build a uniform success response payload."""
    return {"ok": True, "data": data, "error": None}


def _err(message: str) -> dict[str, Any]:
    """Build a uniform error response payload."""
    return {"ok": False, "data": None, "error": message}


class PurgeAPI:
    """Main controller exposed to `window.pywebview.api`."""

    def __init__(self) -> None:
        """Initialize core services and internal caches."""
        self._window: Any = None
        self._audit_logger = AuditLogger()
        self._safety_manager = SafetyManager(audit_logger=self._audit_logger)
        self._app_scanner = AppScanner(
            safety_manager=self._safety_manager,
            audit_logger=self._audit_logger,
        )
        self._batch_uninstaller = BatchUninstaller(
            safety_manager=self._safety_manager,
            audit_logger=self._audit_logger,
        )
        self._storage_scanner = StorageScanner(
            safety_manager=self._safety_manager,
            audit_logger=self._audit_logger,
        )
        self._apps_cache: dict[str, dict[str, Any]] = {}
        self._temp_paths_cache: list[str] = []
        self._uninstall_lock = threading.Lock()
        self._uninstall_running = False

    def attach_window(self, window: Any) -> None:
        """Attach the active pywebview Window instance for JS event emission."""
        self._window = window

    def _emit_js_event(self, event_name: str, detail: dict[str, Any]) -> None:
        """Dispatch a CustomEvent into the WebView2 DOM safely."""
        if self._window is None:
            return
        try:
            payload = json.dumps(detail, ensure_ascii=False, default=str)
            script = (
                f"window.dispatchEvent(new CustomEvent({json.dumps(event_name)}, "
                f"{{ detail: {payload} }}));"
            )
            self._window.evaluate_js(script)
        except Exception as exc:
            logger.debug("Failed to emit JS event '%s': %s", event_name, exc)

    def _guarded(self, fn: Callable[[], Any]) -> dict[str, Any]:
        """Execute an API handler and return the uniform `{ok, data, error}` contract."""
        try:
            return _ok(fn())
        except Exception as exc:
            logger.exception("API bridge call failed: %s", exc)
            return _err(str(exc))

    def get_system_overview(self) -> dict[str, Any]:
        """Return drive health, UAC admin status, OS info, and audit summary stats."""

        def _run() -> dict[str, Any]:
            return {
                "is_admin": self._safety_manager.is_admin(),
                "os": {
                    "system": platform.system(),
                    "release": platform.release(),
                    "version": platform.version(),
                    "machine": platform.machine(),
                },
                "drives": self._storage_scanner.get_drive_overview(),
                "stats": self._audit_logger.get_summary_stats(),
            }

        return self._guarded(_run)

    def create_restore_point(
        self, description: str = "Purge Manual Restore Point"
    ) -> dict[str, Any]:
        """Trigger a Windows System Restore Point via SafetyManager."""

        def _run() -> dict[str, Any]:
            res = self._safety_manager.create_restore_point(description)
            return {
                "success": res.success,
                "description": res.description,
                "message": res.message,
            }

        return self._guarded(_run)

    def scan_installed_apps(self) -> dict[str, Any]:
        """Scan Registry, UWP, and Winget applications and cache them by ID."""

        def _run() -> list[dict[str, Any]]:
            apps = self._app_scanner.scan_installed_apps()
            self._apps_cache = {
                str(app["id"]): app for app in apps if app.get("id")
            }
            return apps

        return self._guarded(_run)

    def uninstall_batch(
        self,
        app_ids: list[str],
        create_restore_point: bool = False,
        clean_residues: bool = True,
        permanent_residue_delete: bool = False,
    ) -> dict[str, Any]:
        """Start asynchronous batch uninstallation in a background thread."""
        if not isinstance(app_ids, list) or not app_ids:
            return _err("No applications selected for uninstallation.")

        with self._uninstall_lock:
            if self._uninstall_running:
                return _err("A batch uninstallation queue is already running.")

            selected_apps: list[dict[str, Any]] = [
                self._apps_cache[app_id]
                for app_id in app_ids
                if app_id in self._apps_cache
            ]
            if not selected_apps:
                return _err(
                    "Selected applications not found in cache. Please rescan."
                )
            self._uninstall_running = True

        def _progress(current: int, total: int, app_name: str, status: str) -> None:
            self._emit_js_event(
                "purge:progress",
                {
                    "module": "uninstaller",
                    "current": current,
                    "total": total,
                    "target": app_name,
                    "status": status,
                },
            )

        def _worker() -> None:
            try:
                summary = self._batch_uninstaller.uninstall_batch(
                    apps=selected_apps,
                    create_restore_point=bool(create_restore_point),
                    clean_residues=bool(clean_residues),
                    permanent_residue_delete=bool(permanent_residue_delete),
                    progress_callback=_progress,
                )
                self._emit_js_event("purge:batch-complete", summary)
            except Exception as exc:
                logger.exception("Batch uninstall worker error: %s", exc)
                self._emit_js_event(
                    "purge:batch-complete",
                    {
                        "total": len(selected_apps),
                        "succeeded": 0,
                        "failed": len(selected_apps),
                        "blocked": 0,
                        "total_bytes_freed": 0,
                        "restore_point_created": False,
                        "restore_point_message": str(exc),
                        "results": [],
                        "error": str(exc),
                    },
                )
            finally:
                with self._uninstall_lock:
                    self._uninstall_running = False

        thread = threading.Thread(
            target=_worker, name="purge-batch-uninstall", daemon=True
        )
        thread.start()
        return _ok({"started": True, "total": len(selected_apps)})

    def scan_temp_files(self) -> dict[str, Any]:
        """Scan Windows temp, thumbnail cache, and browser caches."""

        def _run() -> dict[str, Any]:
            result = self._storage_scanner.scan_temp_and_cache()
            self._temp_paths_cache = [
                str(item["path"])
                for item in result.get("items", [])
                if item.get("path")
            ]
            return result

        return self._guarded(_run)

    def clean_temp_files(self, permanent: bool = False) -> dict[str, Any]:
        """Clean discovered temporary and cache files."""

        def _run() -> dict[str, Any]:
            targets = list(self._temp_paths_cache)
            if not targets:
                scan_res = self._storage_scanner.scan_temp_and_cache()
                targets = [
                    str(item["path"])
                    for item in scan_res.get("items", [])
                    if item.get("path")
                ]
            if not targets:
                return {
                    "total": 0,
                    "succeeded": 0,
                    "failed": 0,
                    "blocked": 0,
                    "total_bytes_freed": 0,
                    "mode": "permanent" if permanent else "recycle_bin",
                    "errors": [],
                }
            res = self._storage_scanner.clean_paths(
                targets, permanent=bool(permanent)
            )
            self._temp_paths_cache = []
            return res

        return self._guarded(_run)

    def scan_heavy_files(
        self, min_mb: int = 500, custom_path: str | None = None
    ) -> dict[str, Any]:
        """Scan user folders or a custom directory for heavy files."""

        def _run() -> dict[str, Any]:
            roots = [custom_path] if custom_path and custom_path.strip() else None
            return self._storage_scanner.scan_heavy_files(
                root_paths=roots,
                min_size_mb=int(min_mb),
            )

        return self._guarded(_run)

    def scan_duplicates(self, custom_path: str | None = None) -> dict[str, Any]:
        """Scan user folders or a custom directory for duplicate files."""

        def _run() -> dict[str, Any]:
            roots = [custom_path] if custom_path and custom_path.strip() else None

            def _progress(stage: str, current: int, total: int) -> None:
                self._emit_js_event(
                    "purge:progress",
                    {
                        "module": "duplicates",
                        "current": current,
                        "total": total,
                        "target": stage,
                        "status": "HASHING",
                    },
                )

            return self._storage_scanner.scan_duplicates(
                root_paths=roots,
                progress_callback=_progress,
            )

        return self._guarded(_run)

    def delete_files(
        self,
        paths: list[str],
        module: str = "storage",
        permanent: bool = False,
    ) -> dict[str, Any]:
        """Safely delete a list of file paths (Recycle Bin by default)."""
        if not isinstance(paths, list) or not paths:
            return _err("No file paths provided for deletion.")

        def _run() -> dict[str, Any]:
            res = self._storage_scanner.clean_paths(
                [str(p) for p in paths],
                permanent=bool(permanent),
            )
            res["module"] = module
            return res

        return self._guarded(_run)

    def get_audit_logs(
        self,
        limit: int = 100,
        action_type: str | None = None,
        status: str | None = None,
    ) -> dict[str, Any]:
        """Fetch recent audit logs and summary statistics from SQLite."""

        def _run() -> dict[str, Any]:
            return {
                "logs": self._audit_logger.get_recent_logs(
                    limit=int(limit),
                    action_type=action_type or None,
                    status=status or None,
                ),
                "stats": self._audit_logger.get_summary_stats(),
            }

        return self._guarded(_run)

    def browse_folder(self) -> dict[str, Any]:
        """Open a native Windows folder picker dialog via pywebview."""

        def _run() -> str | None:
            if self._window is None:
                return None
            import webview

            selected = self._window.create_file_dialog(webview.FOLDER_DIALOG)
            if selected and len(selected) > 0:
                return str(selected[0])
            return None

        return self._guarded(_run)
