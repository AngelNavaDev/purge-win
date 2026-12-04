"""Windows storage analyzer, temp/cache cleaner, heavy file & duplicate hunter.

Uses `os.scandir`, `ThreadPoolExecutor`, and two-phase size + BLAKE2b (64KB chunks)
hashing for high-speed scanning while delegating all deletions to SafetyManager.
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import os
import re
import shutil
import stat
import subprocess
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Final

import psutil

if TYPE_CHECKING:
    from core.audit_logger import AuditLogger
    from core.safety_manager import SafetyManager

logger = logging.getLogger(__name__)

_HASH_CHUNK_SIZE: Final[int] = 65536  # 64 KB
_EDGE_HASH_BYTES: Final[int] = 16384  # 16 KB head + 16 KB tail
_DEV_ENV_NAMES: Final[frozenset[str]] = frozenset({"node_modules", ".venv", "venv"})
_EXCLUDED_DIR_NAMES: Final[frozenset[str]] = frozenset(
    {
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "$recycle.bin",
        "system volume information",
        ".git",
        "node_modules",
        ".venv",
        "venv",
    }
)
StorageProgressCallback = Callable[[str, int, int], None]


class _SHQUERYRBINFO(ctypes.Structure):
    """Windows Shell SHQUERYRBINFO structure for SHQueryRecycleBinW."""

    _fields_ = [
        ("cbSize", ctypes.c_ulong),
        ("i64Size", ctypes.c_longlong),
        ("i64NumItems", ctypes.c_longlong),
    ]


@dataclass(slots=True)
class FileEntryInfo:
    """Normalized metadata for a scanned file."""

    path: str
    name: str
    size_bytes: int
    extension: str
    modified_at: str
    category: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-compatible dictionary."""
        return asdict(self)


class StorageScanner:
    """Scans drives, temp/cache locations, heavy files, and duplicate files."""

    def __init__(
        self,
        safety_manager: SafetyManager,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        """Initialize the storage scanner with safety and optional audit logger."""
        self._safety_manager = safety_manager
        self._audit_logger = audit_logger
        self._delete_lock = threading.Lock()
        self._delete_progress: dict[str, Any] = {
            "running": False,
            "processed": 0,
            "total": 0,
            "bytes_freed": 0,
            "current_file": "",
            "errors": 0,
        }

    def get_delete_progress(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of the active bulk deletion progress."""
        with self._delete_lock:
            return dict(self._delete_progress)

    @staticmethod
    def _iso_from_mtime(mtime: float) -> str:
        """Format a POSIX modification timestamp as UTC ISO-8601."""
        return datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(
            timespec="seconds"
        )

    @staticmethod
    def _default_user_roots() -> list[Path]:
        """Return existing default user directories (Downloads, Documents, Desktop, Videos)."""
        user_profile = Path(os.environ.get("USERPROFILE", str(Path.home())))
        candidates = ["Downloads", "Documents", "Desktop", "Videos"]
        roots: list[Path] = []
        for folder in candidates:
            target = user_profile / folder
            if target.is_dir():
                roots.append(target)
        return roots

    @staticmethod
    def _resolve_root_paths(root_paths: list[str] | None) -> list[Path]:
        """Validate and normalize user-supplied or default scan root directories."""
        if not root_paths:
            return StorageScanner._default_user_roots()

        resolved: list[Path] = []
        seen: set[str] = set()
        for raw in root_paths:
            expanded = os.path.expandvars(str(raw).strip())
            if not expanded:
                continue
            path_obj = Path(expanded)
            norm = os.path.normcase(os.path.abspath(str(path_obj)))
            if norm not in seen and path_obj.is_dir():
                seen.add(norm)
                resolved.append(path_obj)
        return resolved

    @staticmethod
    def get_drive_overview() -> list[dict[str, Any]]:
        """Return disk usage statistics for mounted local drives via psutil."""
        drives: list[dict[str, Any]] = []
        try:
            partitions = psutil.disk_partitions(all=False)
        except OSError as exc:
            logger.warning("Failed to list disk partitions: %s", exc)
            return drives

        for part in partitions:
            if "cdrom" in part.opts.lower() or not part.fstype:
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
                drives.append(
                    {
                        "device": part.device,
                        "mountpoint": part.mountpoint,
                        "fstype": part.fstype,
                        "total_bytes": int(usage.total),
                        "used_bytes": int(usage.used),
                        "free_bytes": int(usage.free),
                        "percent_used": float(usage.percent),
                    }
                )
            except (PermissionError, OSError):
                continue
        return drives

    @staticmethod
    def _excluded_system_roots() -> set[str]:
        """Return normalized Windows system directories to skip during general disk scans."""
        sys_drive = os.environ.get("SystemDrive", "C:")
        candidates = [
            os.environ.get("SystemRoot", r"C:\Windows"),
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("ProgramData", r"C:\ProgramData"),
            os.path.join(sys_drive + os.sep, "$Recycle.Bin"),
            os.path.join(sys_drive + os.sep, "System Volume Information"),
        ]
        roots: set[str] = set()
        for raw in candidates:
            if raw and raw.strip():
                norm = os.path.normcase(os.path.abspath(os.path.expandvars(raw.strip())))
                if len(norm) > 3:
                    norm = norm.rstrip("\\/")
                roots.add(norm)
        return roots

    @classmethod
    def _iter_files_scandir(
        cls,
        root: Path,
        exclude_system_dirs: bool = True,
        min_size_bytes: int = 0,
    ) -> list[tuple[str, str, int, float]]:
        """Iteratively walk `root` using `os.scandir` with immediate directory pruning."""
        results: list[tuple[str, str, int, float]] = []
        excluded_roots = cls._excluded_system_roots() if exclude_system_dirs else set()
        stack: list[str] = [str(root)]

        while stack:
            current = stack.pop()
            if exclude_system_dirs:
                norm_cur = os.path.normcase(os.path.abspath(current)).rstrip("\\/")
                if norm_cur in excluded_roots or norm_cur.endswith(r"\appdata\local\packages"):
                    continue
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                if exclude_system_dirs:
                                    name_low = entry.name.lower()
                                    if name_low in _EXCLUDED_DIR_NAMES:
                                        continue
                                    if name_low == "packages" and entry.path.lower().endswith(
                                        r"\appdata\local\packages"
                                    ):
                                        continue
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                st = entry.stat(follow_symlinks=False)
                                if min_size_bytes > 0 and st.st_size < min_size_bytes:
                                    continue
                                results.append(
                                    (
                                        entry.path,
                                        entry.name,
                                        int(st.st_size),
                                        float(st.st_mtime),
                                    )
                                )
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue
        return results

    def _collect_files_parallel(
        self,
        roots: list[Path],
        min_size_bytes: int = 0,
    ) -> list[tuple[str, str, int, float]]:
        """Scan multiple root directories concurrently using ThreadPoolExecutor."""
        if not roots:
            return []

        all_files: list[tuple[str, str, int, float]] = []
        seen_paths: set[str] = set()
        worker_count = min(8, max(1, len(roots)))

        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [
                executor.submit(self._iter_files_scandir, r, True, min_size_bytes)
                for r in roots
            ]
            for future in as_completed(futures):
                try:
                    for item in future.result():
                        norm = os.path.normcase(item[0])
                        if norm not in seen_paths:
                            seen_paths.add(norm)
                            all_files.append(item)
                except Exception as exc:
                    logger.debug("Directory scan worker error: %s", exc)

        return all_files

    def scan_temp_and_cache(self) -> dict[str, Any]:
        """Scan Windows temp folders, thumbnail cache, and safe browser caches."""
        start_time = time.perf_counter()
        local_app_data = os.environ.get("LOCALAPPDATA", "")
        user_temp = os.environ.get("TEMP") or os.environ.get("TMP") or ""
        win_temp = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp")

        category_targets: list[tuple[str, Path, str | None]] = []
        if user_temp:
            category_targets.append(("User Temp", Path(user_temp), None))
        if win_temp:
            category_targets.append(("Windows Temp", Path(win_temp), None))
        if local_app_data:
            explorer_dir = Path(local_app_data) / "Microsoft" / "Windows" / "Explorer"
            category_targets.append(("Thumbnail Cache", explorer_dir, "thumb_icon"))

            browser_caches = [
                ("Chrome Cache", Path(local_app_data) / "Google" / "Chrome" / "User Data" / "Default" / "Cache" / "Cache_Data"),
                ("Chrome Code Cache", Path(local_app_data) / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache"),
                ("Edge Cache", Path(local_app_data) / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache" / "Cache_Data"),
                ("Edge Code Cache", Path(local_app_data) / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache"),
                ("Brave Cache", Path(local_app_data) / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache" / "Cache_Data"),
                ("Brave Code Cache", Path(local_app_data) / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Code Cache"),
            ]
            for label, cache_path in browser_caches:
                category_targets.append((label, cache_path, None))

        def _scan_target(
            label: str, target_dir: Path, filter_mode: str | None
        ) -> tuple[str, list[FileEntryInfo]]:
            if not target_dir.is_dir():
                return label, []
            entries: list[FileEntryInfo] = []
            for path_str, name, size, mtime in self._iter_files_scandir(target_dir):
                if filter_mode == "thumb_icon":
                    lower_name = name.casefold()
                    if not (
                        lower_name.startswith("thumbcache_")
                        or lower_name.startswith("iconcache_")
                    ):
                        continue
                if self._safety_manager.is_path_protected(path_str).protected:
                    continue
                entries.append(
                    FileEntryInfo(
                        path=path_str,
                        name=name,
                        size_bytes=size,
                        extension=os.path.splitext(name)[1].casefold(),
                        modified_at=self._iso_from_mtime(mtime),
                        category=label,
                    )
                )
            return label, entries

        items: list[FileEntryInfo] = []
        category_totals: dict[str, dict[str, int]] = defaultdict(
            lambda: {"count": 0, "bytes": 0}
        )

        with ThreadPoolExecutor(max_workers=6) as executor:
            futures = [
                executor.submit(_scan_target, label, path_obj, mode)
                for label, path_obj, mode in category_targets
            ]
            for future in as_completed(futures):
                try:
                    label, found = future.result()
                    for entry in found:
                        items.append(entry)
                        category_totals[label]["count"] += 1
                        category_totals[label]["bytes"] += entry.size_bytes
                except Exception as exc:
                    logger.debug("Temp scan worker error: %s", exc)

        items.sort(key=lambda item: item.size_bytes, reverse=True)
        total_bytes = sum(item.size_bytes for item in items)
        duration_ms = int((time.perf_counter() - start_time) * 1000)

        if self._audit_logger:
            self._audit_logger.log_scan(
                scan_type="STORAGE_TEMP",
                items_found=len(items),
                total_bytes=total_bytes,
                duration_ms=duration_ms,
            )

        return {
            "total_bytes": total_bytes,
            "total_files": len(items),
            "duration_ms": duration_ms,
            "categories": [
                {"category": k, "count": v["count"], "bytes": v["bytes"]}
                for k, v in sorted(
                    category_totals.items(),
                    key=lambda kv: kv[1]["bytes"],
                    reverse=True,
                )
            ],
            "items": [item.to_dict() for item in items],
        }

    def scan_heavy_files(
        self,
        root_paths: list[str] | None = None,
        min_size_mb: int = 500,
    ) -> dict[str, Any]:
        """Find files larger than `min_size_mb` across user or custom directories."""
        start_time = time.perf_counter()
        threshold_bytes = max(1, int(min_size_mb)) * 1024 * 1024
        roots = self._resolve_root_paths(root_paths)
        raw_files = self._collect_files_parallel(roots, min_size_bytes=threshold_bytes)

        heavy_items: list[FileEntryInfo] = [
            FileEntryInfo(
                path=path_str,
                name=name,
                size_bytes=size,
                extension=os.path.splitext(name)[1].casefold(),
                modified_at=self._iso_from_mtime(mtime),
                category="Heavy File",
            )
            for path_str, name, size, mtime in raw_files
        ]

        heavy_items.sort(key=lambda item: item.size_bytes, reverse=True)
        total_bytes = sum(item.size_bytes for item in heavy_items)
        duration_ms = int((time.perf_counter() - start_time) * 1000)

        if self._audit_logger:
            self._audit_logger.log_scan(
                scan_type="STORAGE_HEAVY",
                items_found=len(heavy_items),
                total_bytes=total_bytes,
                duration_ms=duration_ms,
            )

        return {
            "roots_scanned": [str(r) for r in roots],
            "min_size_mb": int(min_size_mb),
            "total_files": len(heavy_items),
            "total_bytes": total_bytes,
            "duration_ms": duration_ms,
            "items": [item.to_dict() for item in heavy_items],
        }

    @staticmethod
    def _compute_blake2b_edges(file_path: str, file_size: int) -> str | None:
        """Compute fast BLAKE2b digest of first 16 KB + last 16 KB of a file."""
        try:
            hasher = hashlib.blake2b()
            with open(file_path, "rb") as handle:
                if file_size <= _EDGE_HASH_BYTES * 2:
                    hasher.update(handle.read())
                else:
                    hasher.update(handle.read(_EDGE_HASH_BYTES))
                    handle.seek(-_EDGE_HASH_BYTES, os.SEEK_END)
                    hasher.update(handle.read(_EDGE_HASH_BYTES))
            return hasher.hexdigest()
        except (PermissionError, OSError):
            return None

    @staticmethod
    def _compute_blake2b(file_path: str) -> str | None:
        """Compute BLAKE2b hex digest for a file in 64KB chunks."""
        hasher = hashlib.blake2b()
        try:
            with open(file_path, "rb") as handle:
                while chunk := handle.read(_HASH_CHUNK_SIZE):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except (PermissionError, OSError):
            return None

    def scan_duplicates(
        self,
        root_paths: list[str] | None = None,
        min_size_bytes: int = 1024 * 1024,
        progress_callback: StorageProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Detect duplicate files using size -> 16KB+16KB edge hash -> full BLAKE2b."""
        start_time = time.perf_counter()
        min_size = max(1, int(min_size_bytes))
        roots = self._resolve_root_paths(root_paths)
        raw_files = self._collect_files_parallel(roots, min_size_bytes=min_size)

        # Stage 1: Group by exact file size
        size_groups: dict[int, list[tuple[str, str, int, float]]] = defaultdict(list)
        for entry in raw_files:
            size_groups[entry[2]].append(entry)

        size_candidates: list[tuple[str, str, int, float]] = []
        for entries in size_groups.values():
            if len(entries) >= 2:
                size_candidates.extend(entries)

        # Stage 2: Fast partial edge hash (first 16 KB + last 16 KB)
        edge_groups: dict[tuple[int, str], list[tuple[str, str, int, float]]] = defaultdict(list)
        max_workers = min(8, os.cpu_count() or 4)
        if size_candidates:
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                edge_futures = {
                    executor.submit(self._compute_blake2b_edges, item[0], item[2]): item
                    for item in size_candidates
                }
                for future in as_completed(edge_futures):
                    item = edge_futures[future]
                    try:
                        edge_digest = future.result()
                    except Exception:
                        edge_digest = None
                    if edge_digest:
                        edge_groups[(item[2], edge_digest)].append(item)

        candidates: list[tuple[str, str, int, float]] = []
        for entries in edge_groups.values():
            if len(entries) >= 2:
                candidates.extend(entries)

        # Stage 3: Full BLAKE2b hash only for size + edge-hash colliding files
        hash_groups: dict[tuple[int, str], list[FileEntryInfo]] = defaultdict(list)
        total_to_hash = len(candidates)

        if total_to_hash > 0:
            completed = 0
            with ThreadPoolExecutor(max_workers=max_workers) as executor:
                future_map = {
                    executor.submit(self._compute_blake2b, item[0]): item
                    for item in candidates
                }
                for future in as_completed(future_map):
                    completed += 1
                    path_str, name, size, mtime = future_map[future]
                    if progress_callback and (
                        completed % 25 == 0 or completed == total_to_hash
                    ):
                        progress_callback(
                            "Hashing duplicates", completed, total_to_hash
                        )
                    try:
                        digest = future.result()
                    except Exception:
                        digest = None
                    if not digest:
                        continue
                    hash_groups[(size, digest)].append(
                        FileEntryInfo(
                            path=path_str,
                            name=name,
                            size_bytes=size,
                            extension=os.path.splitext(name)[1].casefold(),
                            modified_at=self._iso_from_mtime(mtime),
                            category="Duplicate",
                        )
                    )

        duplicate_groups: list[dict[str, Any]] = []
        total_wasted_bytes = 0
        total_duplicate_files = 0

        for (size_bytes, digest), files in hash_groups.items():
            if len(files) < 2:
                continue
            files.sort(key=lambda f: f.path.casefold())
            wasted = size_bytes * (len(files) - 1)
            total_wasted_bytes += wasted
            total_duplicate_files += len(files)
            duplicate_groups.append(
                {
                    "hash": digest,
                    "size_bytes": size_bytes,
                    "count": len(files),
                    "wasted_bytes": wasted,
                    "files": [f.to_dict() for f in files],
                }
            )

        duplicate_groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
        duration_ms = int((time.perf_counter() - start_time) * 1000)

        if self._audit_logger:
            self._audit_logger.log_scan(
                scan_type="STORAGE_DUPLICATES",
                items_found=len(duplicate_groups),
                total_bytes=total_wasted_bytes,
                duration_ms=duration_ms,
            )

        return {
            "roots_scanned": [str(r) for r in roots],
            "groups_found": len(duplicate_groups),
            "total_duplicate_files": total_duplicate_files,
            "total_wasted_bytes": total_wasted_bytes,
            "duration_ms": duration_ms,
            "groups": duplicate_groups,
        }

    @staticmethod
    def _handle_remove_readonly(func: Any, path: str, exc_info: Any) -> None:
        """Clear Read-Only attribute and retry deletion on PermissionError."""
        try:
            os.chmod(path, stat.S_IWRITE)
            func(path)
        except OSError:
            pass

    @classmethod
    def _fast_delete_target(cls, target: Path) -> tuple[bool, int, str | None]:
        """Delete a file or directory directly using os.unlink / shutil.rmtree."""
        try:
            if not target.exists() and not target.is_symlink():
                return False, 0, "Target does not exist."
            if target.is_symlink() or target.is_file():
                size = target.stat().st_size if not target.is_symlink() else 0
                try:
                    os.unlink(target)
                except PermissionError:
                    os.chmod(target, stat.S_IWRITE)
                    os.unlink(target)
                return True, size, None

            size = sum(
                s for _, _, s, _ in cls._iter_files_scandir(target, exclude_system_dirs=False)
            )
            shutil.rmtree(target, ignore_errors=True)
            return True, size, None
        except OSError as exc:
            return False, 0, str(exc)

    def _fast_delete_parallel(
        self, targets: list[Path], action_type: str
    ) -> dict[str, Any]:
        """Delete cache or regenerable directories in parallel with 12 workers."""
        if not targets:
            return {"total": 0, "succeeded": 0, "failed": 0, "total_bytes_freed": 0, "errors": []}

        succeeded = 0
        failed = 0
        total_freed = 0
        errors: list[str] = []

        with ThreadPoolExecutor(max_workers=12) as executor:
            future_map = {
                executor.submit(self._fast_delete_target, t): t for t in targets
            }
            for future in as_completed(future_map):
                target = future_map[future]
                try:
                    ok, freed, err = future.result()
                except Exception as exc:
                    ok, freed, err = False, 0, str(exc)

                if ok:
                    succeeded += 1
                    total_freed += freed
                else:
                    failed += 1
                    if err:
                        errors.append(f"{target}: {err}")

                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type=action_type,
                        target=str(target),
                        status="SUCCESS" if ok else "FAILED",
                        bytes_freed=freed,
                        details={"mode": "fast_parallel"},
                        error_message=err,
                    )

        return {
            "total": len(targets),
            "succeeded": succeeded,
            "failed": failed,
            "total_bytes_freed": total_freed,
            "errors": errors[:10],
        }

    def start_bulk_delete(
        self,
        paths: list[str],
        permanent: bool = False,
        module: str = "storage",
    ) -> dict[str, Any]:
        """Start asynchronous bulk deletion with atomic progress tracking."""
        with self._delete_lock:
            if self._delete_progress["running"]:
                return {"started": False, "error": "Ya hay una eliminación en curso."}

        valid_targets: list[Path] = []
        blocked_count = 0
        for raw in paths:
            safety = self._safety_manager.is_path_protected(raw)
            if safety.protected:
                blocked_count += 1
                continue
            p = Path(os.path.expandvars(str(raw).strip()))
            if p.exists() or p.is_symlink():
                valid_targets.append(p)

        total = len(valid_targets)
        with self._delete_lock:
            self._delete_progress = {
                "running": total > 0,
                "processed": 0,
                "total": total,
                "bytes_freed": 0,
                "current_file": str(valid_targets[0]) if valid_targets else "",
                "errors": blocked_count,
            }

        if total == 0:
            return {"started": True, "total": 0}

        use_fast_permanent = bool(permanent) or module in ("stale-dev", "stale_dev", "deep_caches")

        def _worker() -> None:
            processed_acc = 0
            freed_acc = 0
            err_acc = blocked_count
            last_file = ""

            try:
                if use_fast_permanent:
                    batch_processed = 0
                    batch_freed = 0
                    batch_errs = 0
                    with ThreadPoolExecutor(max_workers=12) as executor:
                        future_map = {
                            executor.submit(self._fast_delete_target, t): t
                            for t in valid_targets
                        }
                        for future in as_completed(future_map):
                            target = future_map[future]
                            last_file = str(target)
                            try:
                                ok, freed, _ = future.result()
                            except Exception:
                                ok, freed = False, 0

                            batch_processed += 1
                            if ok:
                                batch_freed += freed
                            else:
                                batch_errs += 1

                            # Update shared progress every 25 files to avoid lock contention
                            if batch_processed >= 25:
                                with self._delete_lock:
                                    self._delete_progress["processed"] += batch_processed
                                    self._delete_progress["bytes_freed"] += batch_freed
                                    self._delete_progress["errors"] += batch_errs
                                    self._delete_progress["current_file"] = last_file
                                processed_acc += batch_processed
                                freed_acc += batch_freed
                                err_acc += batch_errs
                                batch_processed = 0
                                batch_freed = 0
                                batch_errs = 0

                    if batch_processed > 0:
                        with self._delete_lock:
                            self._delete_progress["processed"] += batch_processed
                            self._delete_progress["bytes_freed"] += batch_freed
                            self._delete_progress["errors"] += batch_errs
                            self._delete_progress["current_file"] = last_file
                        processed_acc += batch_processed
                        freed_acc += batch_freed
                        err_acc += batch_errs
                else:
                    from send2trash import send2trash

                    chunk_size = 250
                    for idx in range(0, total, chunk_size):
                        chunk_paths = valid_targets[idx : idx + chunk_size]
                        chunk_strs = [str(p) for p in chunk_paths]
                        chunk_bytes = 0
                        for p in chunk_paths:
                            try:
                                chunk_bytes += (
                                    p.stat().st_size
                                    if p.is_file() and not p.is_symlink()
                                    else sum(
                                        s
                                        for _, _, s, _ in self._iter_files_scandir(
                                            p, exclude_system_dirs=False
                                        )
                                    )
                                )
                            except OSError:
                                pass

                        chunk_errs = 0
                        chunk_freed = 0
                        try:
                            send2trash(chunk_strs)
                            chunk_freed = chunk_bytes
                        except Exception:
                            for sp in chunk_strs:
                                res = self._safety_manager.safe_delete_path(
                                    sp, permanent=False, action_type="STORAGE_DELETE"
                                )
                                if res.success:
                                    chunk_freed += res.bytes_freed
                                else:
                                    chunk_errs += 1

                        processed_acc += len(chunk_paths)
                        freed_acc += chunk_freed
                        err_acc += chunk_errs
                        with self._delete_lock:
                            self._delete_progress["processed"] = processed_acc
                            self._delete_progress["bytes_freed"] = freed_acc
                            self._delete_progress["errors"] = err_acc
                            self._delete_progress["current_file"] = chunk_strs[-1]

                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="STORAGE_DELETE",
                        target=f"{processed_acc} elementos ({module})",
                        status="SUCCESS" if err_acc < total else "FAILED",
                        bytes_freed=freed_acc,
                        details={
                            "module": module,
                            "mode": "permanent_parallel" if use_fast_permanent else "recycle_bin_chunks",
                            "processed": processed_acc,
                            "errors": err_acc,
                        },
                    )
            finally:
                with self._delete_lock:
                    self._delete_progress["running"] = False
                    self._delete_progress["processed"] = total

        threading.Thread(
            target=_worker, name="purge-bulk-delete", daemon=True
        ).start()
        return {"started": True, "total": total}

    def clean_paths(
        self,
        paths: list[str],
        permanent: bool = False,
        progress_callback: StorageProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Safely delete selected files/folders (batch send2trash by default)."""
        total = len(paths)
        if not permanent and total > 0:
            valid_paths: list[str] = []
            valid_sizes: dict[str, int] = {}
            blocked = 0
            failed = 0
            errors: list[dict[str, str]] = []

            for target in paths:
                safety = self._safety_manager.is_path_protected(target)
                if safety.protected:
                    blocked += 1
                    errors.append({"path": target, "error": safety.reason})
                    continue
                p = Path(os.path.expandvars(target))
                if not p.exists() and not p.is_symlink():
                    failed += 1
                    errors.append({"path": target, "error": "Target path does not exist."})
                    continue
                try:
                    size = (
                        p.stat().st_size
                        if p.is_file() and not p.is_symlink()
                        else sum(s for _, _, s, _ in self._iter_files_scandir(p, exclude_system_dirs=False))
                    )
                except OSError:
                    size = 0
                valid_paths.append(str(p))
                valid_sizes[str(p)] = size

            succeeded = 0
            total_bytes_freed = 0
            if valid_paths:
                try:
                    from send2trash import send2trash

                    for idx in range(0, len(valid_paths), 250):
                        send2trash(valid_paths[idx : idx + 250])
                    succeeded = len(valid_paths)
                    total_bytes_freed = sum(valid_sizes.values())
                    if self._audit_logger:
                        self._audit_logger.log_action(
                            action_type="STORAGE_DELETE",
                            target=f"{succeeded} archivos a Papelera",
                            status="SUCCESS",
                            bytes_freed=total_bytes_freed,
                            details={"mode": "recycle_bin_batch", "count": succeeded},
                        )
                except Exception:
                    # Fallback per-item only if batch send2trash failed on a locked file
                    for vp in valid_paths:
                        res = self._safety_manager.safe_delete_path(
                            vp, permanent=False, action_type="STORAGE_DELETE"
                        )
                        if res.success:
                            succeeded += 1
                            total_bytes_freed += res.bytes_freed
                        else:
                            failed += 1
                            errors.append({"path": vp, "error": res.error_message or "Failed"})

            if progress_callback:
                progress_callback("Cleaning storage", total, total)
            return {
                "total": total,
                "succeeded": succeeded,
                "failed": failed,
                "blocked": blocked,
                "total_bytes_freed": total_bytes_freed,
                "mode": "recycle_bin",
                "errors": errors,
            }

        succeeded = 0
        failed = 0
        blocked = 0
        total_bytes_freed = 0
        errors = []

        for idx, target in enumerate(paths, start=1):
            res = self._safety_manager.safe_delete_path(
                target,
                permanent=permanent,
                action_type="STORAGE_DELETE",
            )
            if res.success:
                succeeded += 1
                total_bytes_freed += res.bytes_freed
            elif res.blocked:
                blocked += 1
                errors.append(
                    {"path": res.path, "error": res.error_message or "Blocked"}
                )
            else:
                failed += 1
                errors.append(
                    {"path": res.path, "error": res.error_message or "Failed"}
                )

            if progress_callback:
                progress_callback("Cleaning storage", idx, total)

        return {
            "total": total,
            "succeeded": succeeded,
            "failed": failed,
            "blocked": blocked,
            "total_bytes_freed": total_bytes_freed,
            "mode": "permanent" if permanent else "recycle_bin",
            "errors": errors,
        }

    # ------------------------------------------------------------------
    # v1.1 Deep Storage Modules: Deep Caches, Stale Dev Envs, DISM, Recycle Bin
    # ------------------------------------------------------------------

    @staticmethod
    def _deep_cache_definitions() -> list[dict[str, Any]]:
        """Return safe deep-cache categories and their target directories."""
        local_app = os.environ.get("LOCALAPPDATA", "")
        user_profile = os.environ.get("USERPROFILE", str(Path.home()))
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")

        defs: list[dict[str, Any]] = [
            {
                "id": "windows_update",
                "label": "Actualizaciones de Windows (SoftwareDistribution)",
                "paths": [Path(sys_root) / "SoftwareDistribution" / "Download"],
                "contents_only": True,
            }
        ]
        if local_app:
            la = Path(local_app)
            defs.append(
                {
                    "id": "dx_nvidia_shaders",
                    "label": "Caché de Shaders DirectX / NVIDIA",
                    "paths": [la / "D3DSCache", la / "NVIDIA" / "DXCache"],
                    "contents_only": True,
                }
            )
            defs.append(
                {
                    "id": "dev_caches",
                    "label": "Cachés de Desarrollo (pip, npm, Gradle)",
                    "paths": [
                        la / "pip" / "cache",
                        la / "npm-cache",
                        Path(user_profile) / ".gradle" / "caches",
                    ],
                    "contents_only": True,
                }
            )
            defs.append(
                {
                    "id": "browser_caches",
                    "label": "Cachés de Navegadores (Chrome, Edge, Brave)",
                    "paths": [
                        la / "Google" / "Chrome" / "User Data" / "Default" / "Cache",
                        la / "Google" / "Chrome" / "User Data" / "Default" / "Code Cache",
                        la / "Microsoft" / "Edge" / "User Data" / "Default" / "Cache",
                        la / "Microsoft" / "Edge" / "User Data" / "Default" / "Code Cache",
                        la / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Cache",
                        la / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "Code Cache",
                    ],
                    "contents_only": True,
                }
            )
        return defs

    def scan_deep_caches(self) -> dict[str, Any]:
        """Scan deep system, shader, developer, and browser cache directories."""
        start_time = time.perf_counter()
        defs = self._deep_cache_definitions()

        def _measure_category(cat: dict[str, Any]) -> dict[str, Any]:
            total_bytes = 0
            file_count = 0
            existing_paths: list[str] = []
            for path_obj in cat["paths"]:
                if not path_obj.is_dir():
                    continue
                existing_paths.append(str(path_obj))
                for _, _, size, _ in self._iter_files_scandir(
                    path_obj, exclude_system_dirs=False
                ):
                    total_bytes += size
                    file_count += 1
            return {
                "id": cat["id"],
                "label": cat["label"],
                "paths": existing_paths,
                "file_count": file_count,
                "bytes": total_bytes,
            }

        categories: list[dict[str, Any]] = []
        with ThreadPoolExecutor(max_workers=min(4, len(defs))) as executor:
            futures = [executor.submit(_measure_category, c) for c in defs]
            for future in as_completed(futures):
                try:
                    categories.append(future.result())
                except Exception as exc:
                    logger.debug("Deep cache scan error: %s", exc)

        categories.sort(key=lambda c: c["bytes"], reverse=True)
        total_bytes = sum(c["bytes"] for c in categories)
        duration_ms = int((time.perf_counter() - start_time) * 1000)

        if self._audit_logger:
            self._audit_logger.log_scan(
                scan_type="DEEP_CACHES",
                items_found=sum(c["file_count"] for c in categories),
                total_bytes=total_bytes,
                duration_ms=duration_ms,
            )

        return {
            "total_bytes": total_bytes,
            "duration_ms": duration_ms,
            "categories": categories,
        }

    def clean_deep_caches(self, category_ids: list[str]) -> dict[str, Any]:
        """Clean selected deep cache categories in parallel without COM Recycle Bin overhead."""
        selected = {str(cid).strip() for cid in category_ids if str(cid).strip()}
        defs = [d for d in self._deep_cache_definitions() if d["id"] in selected]
        if not defs:
            return {
                "total": 0,
                "succeeded": 0,
                "failed": 0,
                "total_bytes_freed": 0,
                "errors": [],
            }

        targets: list[Path] = []
        for cat in defs:
            for folder in cat["paths"]:
                if not folder.is_dir():
                    continue
                try:
                    with os.scandir(folder) as entries:
                        for entry in entries:
                            targets.append(Path(entry.path))
                except OSError:
                    continue

        return self._fast_delete_parallel(targets, action_type="DEEP_CACHE_CLEAN")

    def clean_stale_envs(self, paths: list[str]) -> dict[str, Any]:
        """Delete regenerable dev folders (`node_modules`, `.venv`, `venv`) in parallel."""
        valid_targets: list[Path] = []
        for raw in paths:
            p = Path(os.path.expandvars(str(raw).strip()))
            if p.name in _DEV_ENV_NAMES and p.is_dir():
                if not self._safety_manager.is_path_protected(p).protected:
                    valid_targets.append(p)
        return self._fast_delete_parallel(valid_targets, action_type="STORAGE_DELETE")

    def scan_stale_dev_envs(
        self,
        days: int = 60,
        root_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        """Detect heavy regenerable dev folders (`node_modules`, `.venv`, `venv`) in inactive projects."""
        start_time = time.perf_counter()
        days_threshold = max(1, int(days))
        now = time.time()

        if root_paths:
            roots = self._resolve_root_paths(root_paths)
        else:
            user_profile = Path(os.environ.get("USERPROFILE", str(Path.home())))
            candidates = [
                user_profile / "Desktop",
                user_profile / "Documents",
                Path(r"C:\proyectos"),
            ]
            roots = [p for p in candidates if p.is_dir()]

        stale_dirs: list[tuple[Path, int]] = []
        seen_dirs: set[str] = set()

        for root in roots:
            stack: list[Path] = [root]
            while stack:
                current = stack.pop()
                try:
                    with os.scandir(current) as entries:
                        for entry in entries:
                            try:
                                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                                    continue
                                if entry.name in _DEV_ENV_NAMES:
                                    env_path = Path(entry.path)
                                    norm = os.path.normcase(os.path.abspath(str(env_path)))
                                    if norm in seen_dirs:
                                        continue
                                    seen_dirs.add(norm)
                                    parent_stat = env_path.parent.stat()
                                    inactive_days = int((now - parent_stat.st_mtime) / 86400)
                                    if inactive_days >= days_threshold:
                                        stale_dirs.append((env_path, inactive_days))
                                    # Do not descend inside node_modules / .venv / venv
                                    continue
                                if entry.name.startswith(".") and entry.name not in {".venv"}:
                                    continue
                                stack.append(Path(entry.path))
                            except OSError:
                                continue
                except OSError:
                    continue

        items: list[dict[str, Any]] = []

        def _measure_env(env_path: Path, inactive_days: int) -> dict[str, Any]:
            size_bytes = sum(
                s
                for _, _, s, _ in self._iter_files_scandir(
                    env_path, exclude_system_dirs=False
                )
            )
            return {
                "path": str(env_path),
                "name": env_path.name,
                "project_path": str(env_path.parent),
                "project_name": env_path.parent.name,
                "inactive_days": inactive_days,
                "size_bytes": size_bytes,
            }

        if stale_dirs:
            with ThreadPoolExecutor(max_workers=min(8, len(stale_dirs))) as executor:
                futures = [
                    executor.submit(_measure_env, p, d) for p, d in stale_dirs
                ]
                for future in as_completed(futures):
                    try:
                        item = future.result()
                        if item["size_bytes"] > 0:
                            items.append(item)
                    except Exception as exc:
                        logger.debug("Stale dev env measure error: %s", exc)

        items.sort(key=lambda i: i["size_bytes"], reverse=True)
        total_bytes = sum(i["size_bytes"] for i in items)
        duration_ms = int((time.perf_counter() - start_time) * 1000)

        if self._audit_logger:
            self._audit_logger.log_scan(
                scan_type="STALE_DEV_ENVS",
                items_found=len(items),
                total_bytes=total_bytes,
                duration_ms=duration_ms,
            )

        return {
            "days_threshold": days_threshold,
            "total_bytes": total_bytes,
            "total_envs": len(items),
            "duration_ms": duration_ms,
            "items": items,
        }

    def run_dism_cleanup(
        self,
        progress_callback: StorageProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Run native Windows WinSxS component cleanup via `dism.exe`."""
        if os.name != "nt":
            return {
                "success": False,
                "return_code": -1,
                "message": "DISM cleanup is only supported on Windows.",
                "output": "",
            }

        cmd = ["dism.exe", "/Online", "/Cleanup-Image", "/StartComponentCleanup"]
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        output_lines: list[str] = []
        pct_re = re.compile(r"(\d+(?:\.\d+)?)%")

        try:
            proc = subprocess.Popen(
                cmd,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creation_flags,
            )
            last_pct = 0
            if progress_callback:
                progress_callback("Iniciando limpieza WinSxS (DISM)...", 5, 100)

            assert proc.stdout is not None
            for raw_line in proc.stdout:
                line = raw_line.strip()
                if not line:
                    continue
                output_lines.append(line)
                m = pct_re.search(line)
                if m:
                    last_pct = min(99, max(last_pct, int(float(m.group(1)))))
                if progress_callback:
                    progress_callback(line[:120], last_pct, 100)

            proc.wait(timeout=600)
            success = proc.returncode == 0
            if progress_callback:
                progress_callback(
                    "Limpieza WinSxS completada." if success else f"DISM finalizó con código {proc.returncode}.",
                    100 if success else last_pct,
                    100,
                )

            summary_msg = (
                "Limpieza nativa WinSxS completada correctamente."
                if success
                else f"DISM exited with code {proc.returncode}."
            )
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="DISM_CLEANUP",
                    target="WinSxS Component Store",
                    status="SUCCESS" if success else "FAILED",
                    details={"returncode": proc.returncode},
                    error_message=None if success else "\n".join(output_lines[-5:]),
                )
            return {
                "success": success,
                "return_code": proc.returncode,
                "message": summary_msg,
                "output": "\n".join(output_lines[-20:]),
            }
        except (subprocess.SubprocessError, OSError) as exc:
            msg = f"Failed to run DISM cleanup: {exc}"
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="DISM_CLEANUP",
                    target="WinSxS Component Store",
                    status="FAILED",
                    error_message=msg,
                )
            return {
                "success": False,
                "return_code": -1,
                "message": msg,
                "output": "\n".join(output_lines[-10:]),
            }

    @staticmethod
    def get_recycle_bin_size() -> dict[str, Any]:
        """Query the current total size and item count of the Windows Recycle Bin."""
        if os.name != "nt":
            return {"size_bytes": 0, "item_count": 0}

        info = _SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        try:
            hr = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
            if hr == 0:
                return {
                    "size_bytes": max(0, int(info.i64Size)),
                    "item_count": max(0, int(info.i64NumItems)),
                }
        except (AttributeError, OSError) as exc:
            logger.debug("SHQueryRecycleBinW failed: %s", exc)
        return {"size_bytes": 0, "item_count": 0}

    def empty_recycle_bin(self) -> dict[str, Any]:
        """Empty the Windows Recycle Bin permanently via SHEmptyRecycleBinW."""
        if os.name != "nt":
            return {
                "success": False,
                "bytes_freed": 0,
                "message": "Recycle Bin management is only supported on Windows.",
            }

        before = self.get_recycle_bin_size()
        prev_bytes = int(before.get("size_bytes", 0))
        prev_items = int(before.get("item_count", 0))

        # SHERB_NOCONFIRMATION (0x1) | SHERB_NOPROGRESSUI (0x2) | SHERB_NOSOUND (0x4)
        flags = 0x1 | 0x2 | 0x4
        try:
            hr = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, flags)
            # S_OK (0) or E_UNEXPECTED (-2147418113) when already empty
            if hr == 0 or prev_items == 0:
                if self._audit_logger and prev_bytes > 0:
                    self._audit_logger.log_action(
                        action_type="EMPTY_RECYCLE_BIN",
                        target="Windows Recycle Bin",
                        status="SUCCESS",
                        bytes_freed=prev_bytes,
                        details={"items_emptied": prev_items},
                    )
                return {
                    "success": True,
                    "bytes_freed": prev_bytes,
                    "items_emptied": prev_items,
                    "message": "Papelera de Reciclaje vaciada correctamente.",
                }
            msg = f"SHEmptyRecycleBinW returned HRESULT {hr}"
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="EMPTY_RECYCLE_BIN",
                    target="Windows Recycle Bin",
                    status="FAILED",
                    error_message=msg,
                )
            return {"success": False, "bytes_freed": 0, "message": msg}
        except (AttributeError, OSError) as exc:
            msg = f"No se pudo vaciar la Papelera: {exc}"
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="EMPTY_RECYCLE_BIN",
                    target="Windows Recycle Bin",
                    status="FAILED",
                    error_message=msg,
                )
            return {"success": False, "bytes_freed": 0, "message": msg}
