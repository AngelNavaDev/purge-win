"""Windows storage analyzer, temp/cache cleaner, heavy file & duplicate hunter.

Uses `os.scandir`, `ThreadPoolExecutor`, and two-phase size + BLAKE2b (64KB chunks)
hashing for high-speed scanning while delegating all deletions to SafetyManager.
"""

from __future__ import annotations

import hashlib
import logging
import os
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
StorageProgressCallback = Callable[[str, int, int], None]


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
    def _iter_files_scandir(root: Path) -> list[tuple[str, str, int, float]]:
        """Iteratively walk `root` using `os.scandir` without following symlinks."""
        results: list[tuple[str, str, int, float]] = []
        stack: list[Path] = [root]

        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False):
                                stat = entry.stat(follow_symlinks=False)
                                results.append(
                                    (
                                        entry.path,
                                        entry.name,
                                        int(stat.st_size),
                                        float(stat.st_mtime),
                                    )
                                )
                        except (PermissionError, OSError):
                            continue
            except (PermissionError, OSError):
                continue
        return results

    def _collect_files_parallel(
        self, roots: list[Path]
    ) -> list[tuple[str, str, int, float]]:
        """Scan multiple root directories concurrently using ThreadPoolExecutor."""
        if not roots:
            return []

        all_files: list[tuple[str, str, int, float]] = []
        seen_paths: set[str] = set()
        worker_count = min(8, max(1, len(roots)))

        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [executor.submit(self._iter_files_scandir, r) for r in roots]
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
        raw_files = self._collect_files_parallel(roots)

        heavy_items: list[FileEntryInfo] = []
        for path_str, name, size, mtime in raw_files:
            if size < threshold_bytes:
                continue
            heavy_items.append(
                FileEntryInfo(
                    path=path_str,
                    name=name,
                    size_bytes=size,
                    extension=os.path.splitext(name)[1].casefold(),
                    modified_at=self._iso_from_mtime(mtime),
                    category="Heavy File",
                )
            )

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
        min_size_bytes: int = 1024,
        progress_callback: StorageProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Detect duplicate files using two-phase size grouping + BLAKE2b hashing."""
        start_time = time.perf_counter()
        min_size = max(1, int(min_size_bytes))
        roots = self._resolve_root_paths(root_paths)
        raw_files = self._collect_files_parallel(roots)

        # Phase 1: Group by exact file size (st_size > 0)
        size_groups: dict[int, list[tuple[str, str, int, float]]] = defaultdict(list)
        for entry in raw_files:
            if entry[2] >= min_size:
                size_groups[entry[2]].append(entry)

        candidates: list[tuple[str, str, int, float]] = []
        for entries in size_groups.values():
            if len(entries) >= 2:
                candidates.extend(entries)

        # Phase 2: Hash only size-colliding files using ThreadPoolExecutor
        hash_groups: dict[tuple[int, str], list[FileEntryInfo]] = defaultdict(list)
        total_to_hash = len(candidates)

        if total_to_hash > 0:
            max_workers = min(8, os.cpu_count() or 4)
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

    def clean_paths(
        self,
        paths: list[str],
        permanent: bool = False,
        progress_callback: StorageProgressCallback | None = None,
    ) -> dict[str, Any]:
        """Safely delete selected files/folders (Recycle Bin by default)."""
        total = len(paths)
        succeeded = 0
        failed = 0
        blocked = 0
        total_bytes_freed = 0
        errors: list[dict[str, str]] = []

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
