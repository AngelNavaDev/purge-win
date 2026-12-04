"""PyWebView JavaScript-to-Python API bridge for Purge.

Exposes a clean, JSON-serializable RPC surface to `ui/` while keeping all
Windows OS, registry, and filesystem logic isolated inside `core/`.
"""

from __future__ import annotations

import json
import logging
import os
import platform
import subprocess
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
        self._apps_cache_include_system: bool | None = None
        self._apps_enrichment_gen = 0
        self._temp_paths_cache: list[str] = []
        self._temp_scan_cache: dict[str, Any] | None = None
        self._deep_caches_cache: dict[str, Any] | None = None
        self._uninstall_lock = threading.Lock()
        self._uninstall_running = False
        self._dism_lock = threading.Lock()
        self._dism_running = False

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
                "recycle_bin": self._storage_scanner.get_recycle_bin_size(),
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

    def scan_installed_apps(
        self,
        include_system: bool = True,
        force_refresh: bool = False,
    ) -> dict[str, Any]:
        """Two-phase scan: returns Registry apps in <200ms and enriches in background."""

        def _run() -> list[dict[str, Any]]:
            inc_sys = bool(include_system)
            if (
                not force_refresh
                and self._apps_cache
                and self._apps_cache_include_system == inc_sys
            ):
                return list(self._apps_cache.values())

            fast_apps = self._app_scanner.scan_registry_fast(include_system=inc_sys)
            fast_dicts = [app.to_dict() for app in fast_apps]
            self._apps_cache = {
                str(app["id"]): app for app in fast_dicts if app.get("id")
            }
            self._apps_cache_include_system = inc_sys
            self._apps_enrichment_gen += 1
            gen = self._apps_enrichment_gen

            def _enrich_worker() -> None:
                try:
                    enriched = self._app_scanner.enrich_apps_async(
                        fast_apps,
                        include_system=inc_sys,
                    )
                    enriched_dicts = [app.to_dict() for app in enriched]
                    if self._apps_enrichment_gen == gen:
                        self._apps_cache = {
                            str(app["id"]): app
                            for app in enriched_dicts
                            if app.get("id")
                        }
                        self._emit_js_event(
                            "purge:apps-enriched", {"apps": enriched_dicts}
                        )
                except Exception as exc:
                    logger.debug("Background app enrichment failed: %s", exc)

            threading.Thread(
                target=_enrich_worker, name="purge-apps-enrich", daemon=True
            ).start()
            return fast_dicts

        return self._guarded(_run)

    def uninstall_batch(
        self,
        app_ids: list[str],
        create_restore_point: bool = False,
        clean_residues: bool = True,
        permanent_residue_delete: bool = False,
        allow_critical: bool = False,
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
                    allow_critical=bool(allow_critical),
                )
                self._apps_cache.clear()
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

    def skip_current(self) -> dict[str, Any]:
        """Abort only the active uninstaller subprocess and continue the queue."""

        def _run() -> dict[str, Any]:
            with self._uninstall_lock:
                was_running = self._uninstall_running
            skipped = self._batch_uninstaller.skip_current()
            return {"skipped": skipped, "was_running": was_running}

        return self._guarded(_run)

    def cancel_batch(self) -> dict[str, Any]:
        """Cancel the active batch uninstallation queue and abort any hung installer."""

        def _run() -> dict[str, Any]:
            with self._uninstall_lock:
                was_running = self._uninstall_running
            cancelled = self._batch_uninstaller.cancel_batch()
            return {"cancelled": cancelled, "was_running": was_running}

        return self._guarded(_run)

    def force_purge_app(self, app_ids: list[str]) -> dict[str, Any]:
        """Force-purge failed apps by moving validated folders to Recycle Bin and cleaning Registry."""
        if not isinstance(app_ids, list) or not app_ids:
            return _err("No applications provided for forced purge.")

        def _run() -> dict[str, Any]:
            selected_apps = [
                self._apps_cache[app_id]
                for app_id in app_ids
                if app_id in self._apps_cache
            ]
            if not selected_apps:
                return {
                    "total": 0,
                    "succeeded": 0,
                    "failed": 0,
                    "blocked": 0,
                    "total_bytes_freed": 0,
                    "results": [],
                }
            res = self._batch_uninstaller.force_purge_app(selected_apps)
            self._apps_cache.clear()
            return res

        return self._guarded(_run)

    def scan_temp_files(self, force_refresh: bool = False) -> dict[str, Any]:
        """Scan Windows temp, thumbnail cache, and browser caches (cached in session)."""

        def _run() -> dict[str, Any]:
            if not force_refresh and self._temp_scan_cache is not None:
                return self._temp_scan_cache
            result = self._storage_scanner.scan_temp_and_cache()
            self._temp_scan_cache = result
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
            self._temp_scan_cache = None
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

    def start_bulk_delete(
        self,
        paths: list[str],
        permanent: bool = False,
        module: str = "storage",
    ) -> dict[str, Any]:
        """Start asynchronous parallel/chunked deletion and track progress."""
        if not isinstance(paths, list) or not paths:
            return _err("No file paths provided for deletion.")
        return self._guarded(
            lambda: self._storage_scanner.start_bulk_delete(
                [str(p) for p in paths],
                permanent=bool(permanent),
                module=str(module or "storage"),
            )
        )

    def get_delete_progress(self) -> dict[str, Any]:
        """Return real-time progress snapshot for active bulk deletion."""
        return self._guarded(self._storage_scanner.get_delete_progress)

    def scan_deep_caches(self, force_refresh: bool = False) -> dict[str, Any]:
        """Scan Windows Update, DirectX/NVIDIA shader, dev, and browser deep caches."""

        def _run() -> dict[str, Any]:
            if not force_refresh and self._deep_caches_cache is not None:
                return self._deep_caches_cache
            res = self._storage_scanner.scan_deep_caches()
            self._deep_caches_cache = res
            return res

        return self._guarded(_run)

    def clean_deep_caches(self, category_ids: list[str]) -> dict[str, Any]:
        """Clean selected deep cache categories by sending contents to Recycle Bin."""
        if not isinstance(category_ids, list) or not category_ids:
            return _err("No deep cache categories selected.")

        def _run() -> dict[str, Any]:
            res = self._storage_scanner.clean_deep_caches(category_ids)
            self._deep_caches_cache = None
            return res

        return self._guarded(_run)

    def scan_stale_dev_envs(
        self, days: int = 60, custom_path: str | None = None
    ) -> dict[str, Any]:
        """Scan for inactive project `node_modules`, `.venv`, and `venv` directories."""

        def _run() -> dict[str, Any]:
            roots = [custom_path] if custom_path and custom_path.strip() else None
            return self._storage_scanner.scan_stale_dev_envs(
                days=int(days), root_paths=roots
            )

        return self._guarded(_run)

    def clean_stale_envs(self, paths: list[str]) -> dict[str, Any]:
        """Delete regenerable dev environments in parallel without Recycle Bin overhead."""
        if not isinstance(paths, list) or not paths:
            return _err("No dev environment paths provided for cleanup.")
        return self._guarded(lambda: self._storage_scanner.clean_stale_envs([str(p) for p in paths]))

    def run_dism_cleanup(self) -> dict[str, Any]:
        """Start native DISM WinSxS component cleanup in a background thread."""
        with self._dism_lock:
            if self._dism_running:
                return _err("A WinSxS DISM cleanup is already running.")
            self._dism_running = True

        def _progress(stage: str, current: int, total: int) -> None:
            self._emit_js_event(
                "purge:progress",
                {
                    "module": "dism",
                    "current": current,
                    "total": total,
                    "target": stage,
                    "status": "DISM",
                },
            )

        def _worker() -> None:
            try:
                res = self._storage_scanner.run_dism_cleanup(
                    progress_callback=_progress
                )
                self._emit_js_event("purge:dism-complete", res)
            except Exception as exc:
                logger.exception("DISM worker error: %s", exc)
                self._emit_js_event(
                    "purge:dism-complete",
                    {"success": False, "return_code": -1, "message": str(exc), "output": ""},
                )
            finally:
                with self._dism_lock:
                    self._dism_running = False

        thread = threading.Thread(target=_worker, name="purge-dism-cleanup", daemon=True)
        thread.start()
        return _ok({"started": True})

    def get_recycle_bin_size(self) -> dict[str, Any]:
        """Return current Recycle Bin size in bytes and item count."""
        return self._guarded(self._storage_scanner.get_recycle_bin_size)

    def empty_recycle_bin(self) -> dict[str, Any]:
        """Permanently empty the Windows Recycle Bin."""
        return self._guarded(self._storage_scanner.empty_recycle_bin)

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

    def open_in_explorer(self, path: str) -> dict[str, Any]:
        """Open Windows Explorer highlighting the target file."""

        def _run() -> dict[str, Any]:
            target = os.path.normpath(os.path.expandvars(str(path or "").strip()))
            if not target:
                raise ValueError("Empty path.")
            if os.name == "nt":
                if os.path.exists(target):
                    subprocess.Popen(["explorer.exe", f"/select,{target}"], shell=False)
                else:
                    parent = os.path.dirname(target)
                    if os.path.isdir(parent):
                        subprocess.Popen(["explorer.exe", parent], shell=False)
            return {"opened": True, "path": target}

        return self._guarded(_run)
