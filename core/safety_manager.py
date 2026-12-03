"""Windows safety, UAC elevation, restore point, and whitelist manager.

Enforces fail-safe protection rules before any destructive operation is
performed by Purge. Uses `send2trash` by default for Recycle Bin deletion.
"""

from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from core.audit_logger import AuditLogger

logger = logging.getLogger(__name__)

_PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_WHITELIST_PATH: Final[Path] = _PROJECT_ROOT / "config" / "whitelist.json"

_EXACT_ONLY_USER_ROOTS: Final[frozenset[str]] = frozenset(
    {
        "%UserProfile%",
        "%AppData%",
        "%LocalAppData%",
        "%UserProfile%\\Documents",
        "%UserProfile%\\Desktop",
        "%UserProfile%\\Downloads",
    }
)


@dataclass(frozen=True, slots=True)
class SafetyCheckResult:
    """Result of evaluating a target application or path against safety rules."""

    protected: bool
    reason: str = ""
    rule_type: str = ""


@dataclass(frozen=True, slots=True)
class RestorePointResult:
    """Outcome of a Windows System Restore Point creation attempt."""

    success: bool
    description: str
    message: str


@dataclass(frozen=True, slots=True)
class DeletionResult:
    """Outcome of a safe or permanent file/directory deletion."""

    success: bool
    path: str
    bytes_freed: int = 0
    mode: str = "recycle_bin"
    blocked: bool = False
    error_message: str | None = None


@dataclass(slots=True)
class _WhitelistRules:
    """Compiled in-memory representation of `config/whitelist.json`."""

    exact_names: set[str] = field(default_factory=set)
    name_patterns: list[re.Pattern[str]] = field(default_factory=list)
    publishers: set[str] = field(default_factory=set)
    recursive_paths: list[str] = field(default_factory=list)
    exact_paths: list[str] = field(default_factory=list)
    system_extensions: set[str] = field(default_factory=set)


class SafetyManager:
    """Centralized safety guard for UAC, restore points, whitelisting, and deletion."""

    def __init__(
        self,
        whitelist_path: Path | str | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        """Initialize the safety manager and load protection rules.

        Args:
            whitelist_path: Optional path to `whitelist.json`.
            audit_logger: Optional `AuditLogger` instance for recording actions.
        """
        self._whitelist_path: Path = (
            Path(whitelist_path)
            if whitelist_path is not None
            else DEFAULT_WHITELIST_PATH
        )
        self._audit_logger = audit_logger
        self._rules = self._load_whitelist()

    @property
    def whitelist_path(self) -> Path:
        """Return the configured whitelist file path."""
        return self._whitelist_path

    def reload_whitelist(self) -> None:
        """Reload protection rules from `whitelist.json`."""
        self._rules = self._load_whitelist()

    @staticmethod
    def _normalize_path_str(raw_path: str) -> str:
        """Expand environment variables and normalize a Windows path for comparison."""
        expanded = os.path.expandvars(raw_path.strip())
        normalized = os.path.normcase(os.path.abspath(expanded))
        return normalized.rstrip("\\/") if len(normalized) > 3 else normalized

    def _load_whitelist(self) -> _WhitelistRules:
        """Load and compile rules from `whitelist.json` with safe fallbacks."""
        rules = _WhitelistRules()
        raw_data: dict[str, Any] = {}

        if self._whitelist_path.is_file():
            try:
                raw_text = self._whitelist_path.read_text(encoding="utf-8")
                loaded = json.loads(raw_text)
                if isinstance(loaded, dict):
                    raw_data = loaded
            except (OSError, json.JSONDecodeError) as exc:
                logger.error(
                    "Failed to load whitelist from '%s': %s. Using baseline defaults.",
                    self._whitelist_path,
                    exc,
                )
        else:
            logger.warning(
                "Whitelist file not found at '%s'. Using baseline defaults.",
                self._whitelist_path,
            )

        exact_names = raw_data.get(
            "protected_exact_names",
            [
                "Microsoft Edge WebView2 Runtime",
                "Microsoft Windows Desktop Runtime",
            ],
        )
        rules.exact_names = {
            str(name).strip().casefold() for name in exact_names if str(name).strip()
        }

        raw_patterns = raw_data.get(
            "protected_name_patterns",
            [
                r"^Microsoft Visual C\+\+",
                r"^Microsoft \.NET",
                r"^Windows Driver Package",
            ],
        )
        for pattern in raw_patterns:
            try:
                rules.name_patterns.append(re.compile(str(pattern), re.IGNORECASE))
            except re.error as exc:
                logger.warning("Invalid whitelist regex '%s': %s", pattern, exc)

        publishers = raw_data.get(
            "protected_publishers",
            ["Microsoft Windows", "Microsoft Windows Operating System"],
        )
        rules.publishers = {
            str(pub).strip().casefold() for pub in publishers if str(pub).strip()
        }

        raw_paths = raw_data.get(
            "protected_paths",
            [
                "%SystemRoot%",
                "%SystemDrive%\\Recovery",
                "%ProgramFiles%\\WindowsApps",
                "%UserProfile%",
                "%AppData%",
                "%LocalAppData%",
            ],
        )
        for raw_p in raw_paths:
            raw_str = str(raw_p).strip()
            if not raw_str:
                continue
            norm_p = self._normalize_path_str(raw_str)
            if raw_str in _EXACT_ONLY_USER_ROOTS:
                rules.exact_paths.append(norm_p)
            else:
                rules.recursive_paths.append(norm_p)

        extensions = raw_data.get(
            "protected_system_extensions",
            [".sys", ".drv", ".cat", ".inf", ".efi", ".mui"],
        )
        rules.system_extensions = {
            str(ext).strip().casefold() for ext in extensions if str(ext).strip()
        }

        return rules

    @staticmethod
    def is_admin() -> bool:
        """Return True if the current process has Windows Administrator privileges."""
        if os.name != "nt":
            return False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError) as exc:
            logger.warning("Unable to determine UAC admin status: %s", exc)
            return False

    @staticmethod
    def request_uac_elevation(
        executable: str | None = None,
        arguments: str | None = None,
    ) -> bool:
        """Launch an elevated instance of the application via Windows UAC prompt.

        Args:
            executable: Path to executable (defaults to `sys.executable`).
            arguments: Command-line arguments (defaults to current `sys.argv`).

        Returns:
            True if ShellExecuteW accepted the elevation request (> 32).
        """
        if os.name != "nt":
            return False

        target_exe = executable or sys.executable
        if arguments is None:
            args_list = [f'"{arg}"' if " " in arg else arg for arg in sys.argv]
            target_args = " ".join(args_list)
        else:
            target_args = arguments

        try:
            result = ctypes.windll.shell32.ShellExecuteW(
                None,
                "runas",
                target_exe,
                target_args,
                None,
                1,
            )
            return int(result) > 32
        except (AttributeError, OSError) as exc:
            logger.error("UAC elevation request failed: %s", exc)
            return False

    def create_restore_point(
        self,
        description: str = "Purge Pre-Cleanup Restore Point",
    ) -> RestorePointResult:
        """Create a Windows System Restore Point before batch operations.

        Requires Administrator privileges and Windows System Protection enabled.
        """
        clean_desc = re.sub(r"[^A-Za-z0-9 _\-.:]", "", description).strip()[:64]
        if not clean_desc:
            clean_desc = "Purge Restore Point"

        if os.name != "nt":
            return RestorePointResult(
                success=False,
                description=clean_desc,
                message="System Restore Points are only supported on Windows.",
            )

        if not self.is_admin():
            msg = "Administrator privileges (UAC) are required to create a System Restore Point."
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="RESTORE_POINT",
                    target=clean_desc,
                    status="FAILED",
                    error_message=msg,
                )
            return RestorePointResult(
                success=False,
                description=clean_desc,
                message=msg,
            )

        ps_command = (
            "Checkpoint-Computer "
            f"-Description '{clean_desc}' "
            "-RestorePointType 'MODIFY_SETTINGS' "
            "-ErrorAction Stop"
        )
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    ps_command,
                ],
                capture_output=True,
                text=True,
                timeout=90,
                creationflags=creation_flags,
            )
            if proc.returncode == 0:
                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="RESTORE_POINT",
                        target=clean_desc,
                        status="SUCCESS",
                        details={"method": "Checkpoint-Computer"},
                    )
                return RestorePointResult(
                    success=True,
                    description=clean_desc,
                    message="System Restore Point created successfully.",
                )

            stderr = (proc.stderr or proc.stdout or "").strip()
            msg = stderr or f"PowerShell exited with code {proc.returncode}."
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="RESTORE_POINT",
                    target=clean_desc,
                    status="FAILED",
                    error_message=msg,
                )
            return RestorePointResult(
                success=False,
                description=clean_desc,
                message=msg,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            msg = f"Failed to invoke Checkpoint-Computer: {exc}"
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="RESTORE_POINT",
                    target=clean_desc,
                    status="FAILED",
                    error_message=msg,
                )
            return RestorePointResult(
                success=False,
                description=clean_desc,
                message=msg,
            )

    def is_app_protected(
        self,
        name: str,
        publisher: str = "",
        install_location: str = "",
        is_system_component: bool = False,
    ) -> SafetyCheckResult:
        """Check whether an installed application is protected by safety rules."""
        if is_system_component:
            return SafetyCheckResult(
                protected=True,
                reason="Marked as Windows SystemComponent in registry.",
                rule_type="system_component",
            )

        clean_name = (name or "").strip()
        if not clean_name:
            return SafetyCheckResult(
                protected=True,
                reason="Unnamed application entry.",
                rule_type="invalid_name",
            )

        if clean_name.casefold() in self._rules.exact_names:
            return SafetyCheckResult(
                protected=True,
                reason=f"Protected runtime/system component: {clean_name}",
                rule_type="exact_name",
            )

        for pattern in self._rules.name_patterns:
            if pattern.search(clean_name):
                return SafetyCheckResult(
                    protected=True,
                    reason=f"Matches protected pattern '{pattern.pattern}'.",
                    rule_type="name_pattern",
                )

        clean_pub = (publisher or "").strip().casefold()
        if clean_pub and clean_pub in self._rules.publishers:
            return SafetyCheckResult(
                protected=True,
                reason=f"Protected OS publisher: {publisher}",
                rule_type="publisher",
            )

        if install_location:
            path_check = self.is_path_protected(install_location)
            if path_check.protected:
                return SafetyCheckResult(
                    protected=True,
                    reason=f"Install location is protected ({path_check.reason}).",
                    rule_type="install_location",
                )

        return SafetyCheckResult(protected=False)

    def is_whitelisted(
        self,
        name: str,
        publisher: str = "",
        install_location: str = "",
        is_system_component: bool = False,
    ) -> bool:
        """Return True if an application is protected by whitelist rules."""
        return self.is_app_protected(
            name=name,
            publisher=publisher,
            install_location=install_location,
            is_system_component=is_system_component,
        ).protected

    def is_path_protected(self, path: Path | str) -> SafetyCheckResult:
        """Check whether a filesystem path is protected from deletion."""
        raw_str = str(path).strip()
        if not raw_str:
            return SafetyCheckResult(
                protected=True,
                reason="Empty path is not allowed.",
                rule_type="invalid_path",
            )

        try:
            resolved = os.path.realpath(os.path.expandvars(raw_str))
            norm_target = os.path.normcase(os.path.abspath(resolved))
            if len(norm_target) > 3:
                norm_target = norm_target.rstrip("\\/")
        except OSError as exc:
            return SafetyCheckResult(
                protected=True,
                reason=f"Could not resolve path safely: {exc}",
                rule_type="resolution_error",
            )

        # Block drive roots such as C:\ or D:\
        drive, tail = os.path.splitdrive(norm_target)
        if drive and tail in ("", "\\", "/"):
            return SafetyCheckResult(
                protected=True,
                reason=f"Drive root '{norm_target}' is strictly protected.",
                rule_type="drive_root",
            )

        if norm_target in self._rules.exact_paths:
            return SafetyCheckResult(
                protected=True,
                reason=f"Protected user root directory: {norm_target}",
                rule_type="exact_path",
            )

        for protected_dir in self._rules.recursive_paths:
            if norm_target == protected_dir or norm_target.startswith(
                protected_dir + os.sep
            ):
                return SafetyCheckResult(
                    protected=True,
                    reason=f"Inside protected system path: {protected_dir}",
                    rule_type="recursive_path",
                )

        ext = os.path.splitext(norm_target)[1].casefold()
        if ext in self._rules.system_extensions:
            return SafetyCheckResult(
                protected=True,
                reason=f"Protected system binary/driver extension '{ext}'.",
                rule_type="system_extension",
            )

        return SafetyCheckResult(protected=False)

    @staticmethod
    def _measure_path_bytes(target: Path) -> int:
        """Compute total byte size of a file or directory safely."""
        try:
            if target.is_symlink() or target.is_file():
                return target.stat().st_size
            if target.is_dir():
                total = 0
                for root, _, files in os.walk(target, followlinks=False):
                    for file_name in files:
                        file_path = Path(root) / file_name
                        try:
                            if not file_path.is_symlink():
                                total += file_path.stat().st_size
                        except OSError:
                            continue
                return total
        except OSError:
            return 0
        return 0

    def safe_delete_path(
        self,
        path: Path | str,
        permanent: bool = False,
        action_type: str = "STORAGE_DELETE",
        details: dict[str, Any] | None = None,
    ) -> DeletionResult:
        """Delete a file or directory using Recycle Bin by default.

        Args:
            path: Target file or directory path.
            permanent: When False (default), sends target to the Windows
                Recycle Bin via `send2trash`. Only deletes permanently when
                explicitly set to True.
            action_type: Audit log action category.
            details: Optional metadata to store in the audit log.

        Returns:
            A `DeletionResult` describing the outcome and reclaimed bytes.
        """
        target_str = str(path)
        mode = "permanent" if permanent else "recycle_bin"

        safety = self.is_path_protected(target_str)
        if safety.protected:
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="SAFETY_BLOCK",
                    target=target_str,
                    status="BLOCKED",
                    details={"rule_type": safety.rule_type, **(details or {})},
                    error_message=safety.reason,
                )
            return DeletionResult(
                success=False,
                path=target_str,
                bytes_freed=0,
                mode=mode,
                blocked=True,
                error_message=safety.reason,
            )

        target_path = Path(os.path.expandvars(target_str))
        if not target_path.exists() and not target_path.is_symlink():
            return DeletionResult(
                success=False,
                path=target_str,
                bytes_freed=0,
                mode=mode,
                blocked=False,
                error_message="Target path does not exist.",
            )

        size_bytes = self._measure_path_bytes(target_path)

        try:
            if not permanent:
                try:
                    from send2trash import send2trash
                except ImportError as exc:
                    msg = (
                        "send2trash package is required for Recycle Bin deletion "
                        f"but is not installed: {exc}"
                    )
                    if self._audit_logger:
                        self._audit_logger.log_action(
                            action_type=action_type,
                            target=target_str,
                            status="FAILED",
                            details={"mode": mode, **(details or {})},
                            error_message=msg,
                        )
                    return DeletionResult(
                        success=False,
                        path=target_str,
                        bytes_freed=0,
                        mode=mode,
                        error_message=msg,
                    )

                send2trash(str(target_path))
            else:
                if target_path.is_dir() and not target_path.is_symlink():
                    shutil.rmtree(target_path)
                else:
                    target_path.unlink()

            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type=action_type,
                    target=target_str,
                    status="SUCCESS",
                    bytes_freed=size_bytes,
                    details={"mode": mode, **(details or {})},
                )

            return DeletionResult(
                success=True,
                path=target_str,
                bytes_freed=size_bytes,
                mode=mode,
            )
        except OSError as exc:
            msg = f"Deletion failed: {exc}"
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type=action_type,
                    target=target_str,
                    status="FAILED",
                    details={"mode": mode, **(details or {})},
                    error_message=msg,
                )
            return DeletionResult(
                success=False,
                path=target_str,
                bytes_freed=0,
                mode=mode,
                error_message=msg,
            )
