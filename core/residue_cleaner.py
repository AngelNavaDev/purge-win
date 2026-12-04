"""Residue discovery, rescue size analysis, and forced purge helpers for Purge.

Handles strict path validation, iterative os.scandir size calculation,
running-process detection via psutil, and orphan Registry key cleanup.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from core.safety_manager import SafetyManager

if os.name == "nt":
    import winreg
else:
    winreg = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_UNINSTALL_SUBKEY: Final[str] = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
)

_GENERIC_PUBLISHERS: Final[frozenset[str]] = frozenset(
    {
        "microsoft",
        "microsoft corporation",
        "google",
        "google llc",
        "adobe",
        "adobe inc.",
        "mozilla",
        "oracle",
        "oracle corporation",
        "apple",
        "apple inc.",
        "intel",
        "intel corporation",
        "nvidia",
        "nvidia corporation",
        "amd",
        "advanced micro devices",
        "valve",
        "jetbrains",
    }
)


class ResidueCleaner:
    """Safely locates, measures, and cleans orphaned application directories."""

    def __init__(self, safety_manager: SafetyManager) -> None:
        """Initialize the cleaner with a SafetyManager guard."""
        self._safety_manager = safety_manager

    @staticmethod
    def _forbidden_exact_roots() -> tuple[set[str], str]:
        """Return exact protected roots and the Windows system root prefix."""
        env_roots = [
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
            os.environ.get("ProgramData", r"C:\ProgramData"),
            os.environ.get("CommonProgramFiles", ""),
            os.environ.get("CommonProgramFiles(x86)", ""),
            os.environ.get("USERPROFILE", ""),
            os.environ.get("APPDATA", ""),
            os.environ.get("LOCALAPPDATA", ""),
        ]
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            env_roots.append(os.path.join(local_app, "Programs"))
        sys_drive = os.environ.get("SystemDrive", "C:")
        env_roots.append(os.path.join(sys_drive + os.sep, "Users"))

        forbidden: set[str] = set()
        for raw in env_roots:
            if raw and raw.strip():
                norm = os.path.normcase(os.path.abspath(os.path.expandvars(raw.strip())))
                if len(norm) > 3:
                    norm = norm.rstrip("\\/")
                forbidden.add(norm)

        win_root = os.environ.get("SystemRoot", r"C:\Windows")
        win_norm = os.path.normcase(os.path.abspath(os.path.expandvars(win_root.strip())))
        if len(win_norm) > 3:
            win_norm = win_norm.rstrip("\\/")
        return forbidden, win_norm

    def validate_safe_app_folder(self, raw_path: str | Path) -> Path | None:
        """Validate that a folder exists and is safe for residue/purge operations."""
        cleaned = str(raw_path or "").strip().strip('"').strip("'")
        if not cleaned:
            return None

        try:
            expanded = os.path.expandvars(cleaned)
            abs_path = os.path.abspath(expanded)
            norm = os.path.normcase(abs_path)
            if len(norm) > 3:
                norm = norm.rstrip("\\/")
        except OSError:
            return None

        drive, tail = os.path.splitdrive(norm)
        if drive and tail in ("", "\\", "/"):
            return None

        forbidden_exact, win_norm = self._forbidden_exact_roots()
        if norm == win_norm or norm.startswith(win_norm + os.sep):
            return None
        if norm in forbidden_exact:
            return None

        candidate = Path(abs_path)
        try:
            if not candidate.is_dir():
                return None
        except OSError:
            return None

        if self._safety_manager.is_path_protected(candidate).protected:
            return None
        return candidate

    @staticmethod
    def residue_search_roots(include_program_files: bool = True) -> list[Path]:
        """Return common Windows directories where uninstalled apps leave folders."""
        env_vars = ["LOCALAPPDATA", "APPDATA", "PROGRAMDATA"]
        if include_program_files:
            env_vars.extend(["ProgramFiles", "ProgramFiles(x86)"])

        roots: list[Path] = []
        seen: set[str] = set()
        for var in env_vars:
            raw = os.environ.get(var, "").strip()
            if not raw:
                continue
            p = Path(raw)
            norm = str(p).casefold()
            if norm not in seen and p.is_dir():
                seen.add(norm)
                roots.append(p)
        return roots

    def find_residue_candidates(
        self,
        app: dict[str, Any],
        include_unmatched_install_location: bool = False,
    ) -> list[Path]:
        """Identify orphaned directories matching the application."""
        app_name = str(app.get("name") or "").strip()
        publisher = str(app.get("publisher") or "").strip()
        install_location = str(app.get("install_location") or "").strip()

        clean_app = re.sub(
            r"\s+\(?x64\)?|\s+\(?x86\)?|\s+\(?64-bit\)?|\s+\(?32-bit\)?|\s+v?\d+(\.\d+)+$",
            "",
            app_name,
            flags=re.IGNORECASE,
        ).strip()

        target_names: set[str] = set()
        if len(app_name) >= 3:
            target_names.add(app_name.casefold())
        if len(clean_app) >= 3:
            target_names.add(clean_app.casefold())

        pub_fold = publisher.casefold()
        allow_pub_match = len(pub_fold) >= 4 and pub_fold not in _GENERIC_PUBLISHERS

        candidates: list[Path] = []
        seen: set[str] = set()

        def _add_candidate(path_obj: Path) -> None:
            valid = self.validate_safe_app_folder(path_obj)
            if valid is None:
                return
            norm = os.path.normcase(os.path.abspath(str(valid)))
            if norm in seen:
                return
            # Avoid adding a child path if a parent directory is already queued
            for existing in seen:
                if norm.startswith(existing + os.sep):
                    return
            seen.add(norm)
            candidates.append(valid)

        if install_location:
            valid_loc = self.validate_safe_app_folder(install_location)
            if valid_loc is not None:
                if (
                    include_unmatched_install_location
                    or valid_loc.name.casefold() in target_names
                ):
                    _add_candidate(valid_loc)

        for root in self.residue_search_roots(include_program_files=True):
            try:
                with os.scandir(root) as entries:
                    for entry in entries:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        entry_fold = entry.name.casefold()
                        entry_path = Path(entry.path)

                        if entry_fold in target_names:
                            _add_candidate(entry_path)
                        elif allow_pub_match and entry_fold == pub_fold:
                            try:
                                with os.scandir(entry_path) as sub_entries:
                                    for sub in sub_entries:
                                        if (
                                            sub.is_dir(follow_symlinks=False)
                                            and sub.name.casefold() in target_names
                                        ):
                                            _add_candidate(Path(sub.path))
                            except OSError:
                                continue
            except OSError:
                continue

        return candidates

    @staticmethod
    def calc_dir_size_bytes(root_dir: Path) -> int:
        """Compute total byte size of a directory iteratively via os.scandir."""
        total = 0
        stack: list[Path | str] = [root_dir]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                            elif entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                        except OSError:
                            continue
            except OSError:
                continue
        return total

    def analyze_rescue_targets(self, app: dict[str, Any]) -> dict[str, Any]:
        """Calculate recoverable disk space for a failed uninstallation."""
        app_id = str(app.get("id") or "")
        app_name = str(app.get("name") or "Unknown Application")
        raw_loc = str(app.get("install_location") or "").strip()
        valid_loc = self.validate_safe_app_folder(raw_loc) if raw_loc else None

        targets = self.find_residue_candidates(
            app, include_unmatched_install_location=True
        )
        total_bytes = sum(self.calc_dir_size_bytes(p) for p in targets)

        return {
            "app_id": app_id,
            "app_name": app_name,
            "install_location": str(valid_loc) if valid_loc else "",
            "paths": [str(p) for p in targets],
            "recoverable_bytes": total_bytes,
            "eligible": len(targets) > 0 and total_bytes > 0,
        }

    @staticmethod
    def find_running_processes_in_dir(install_dir: Path | str) -> list[dict[str, Any]]:
        """Return any active processes whose executable resides inside `install_dir`."""
        raw = str(install_dir or "").strip()
        if not raw:
            return []
        try:
            import psutil
        except ImportError:
            return []

        norm_dir = os.path.normcase(os.path.abspath(raw)).rstrip("\\/")
        running: list[dict[str, Any]] = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                exe = proc.info.get("exe") or ""
                if not exe:
                    continue
                norm_exe = os.path.normcase(os.path.abspath(exe))
                if norm_exe == norm_dir or norm_exe.startswith(norm_dir + os.sep):
                    running.append(
                        {
                            "pid": proc.info.get("pid"),
                            "name": proc.info.get("name") or os.path.basename(exe),
                            "exe": exe,
                        }
                    )
            except (psutil.Error, OSError):
                continue
        return running

    @staticmethod
    def _delete_reg_key_recursive(root_key: Any, subkey: str) -> None:
        """Recursively delete a Registry subkey and any nested child keys."""
        if winreg is None:
            return
        with winreg.OpenKey(
            root_key, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE
        ) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                    ResidueCleaner._delete_reg_key_recursive(
                        root_key, rf"{subkey}\{child}"
                    )
                except OSError:
                    break
        winreg.DeleteKey(root_key, subkey)

    def delete_registry_uninstall_entry(self, app: dict[str, Any]) -> tuple[bool, str]:
        """Remove an orphaned Uninstall entry from the Windows Registry."""
        if os.name != "nt" or winreg is None:
            return False, "Registry cleanup is only supported on Windows."

        app_id = str(app.get("id") or "").strip()
        source = str(app.get("source") or "REGISTRY").upper()
        if source != "REGISTRY" or ":" not in app_id:
            return False, "Not a Registry uninstall entry."

        hive_label, subkey_name = app_id.split(":", 1)
        hive_map = {
            "HKLM64": (
                winreg.HKEY_LOCAL_MACHINE,
                winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY,
            ),
            "HKLM32": (
                winreg.HKEY_LOCAL_MACHINE,
                winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_32KEY,
            ),
            "HKCU": (
                winreg.HKEY_CURRENT_USER,
                winreg.KEY_READ | winreg.KEY_WRITE,
            ),
        }
        target = hive_map.get(hive_label)
        if target is None:
            return False, f"Unknown registry hive label: {hive_label}"

        hive, flags = target
        try:
            with winreg.OpenKey(hive, _UNINSTALL_SUBKEY, 0, flags) as parent_key:
                try:
                    winreg.DeleteKeyEx(parent_key, subkey_name)
                except OSError:
                    self._delete_reg_key_recursive(parent_key, subkey_name)
            return True, "Entrada huérfana eliminada del Registro."
        except FileNotFoundError:
            return True, "La entrada ya no existía en el Registro."
        except OSError as exc:
            return False, f"No se pudo eliminar clave del Registro: {exc}"
