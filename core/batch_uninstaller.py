"""Silent batch uninstaller and post-uninstall residue hunter.

Processes a queue of selected applications, optionally creates a Windows
System Restore Point beforehand, executes silent uninstallers without
console windows, hunts orphaned AppData/ProgramData/Program Files folders,
and logs every step in AuditLogger.
"""

from __future__ import annotations

import logging
import os
import re
import shlex
import subprocess
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Final

from core.residue_cleaner import ResidueCleaner

if os.name == "nt":
    import winreg
else:
    winreg = None  # type: ignore[assignment]

if TYPE_CHECKING:
    from core.audit_logger import AuditLogger
    from core.safety_manager import SafetyManager

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[int, int, str, str], None]

_MSI_GUID_RE: Final[re.Pattern[str]] = re.compile(
    r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}"
)
_UNINSTALL_SUBKEY: Final[str] = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
)
_SILENT_FLAG_TOKENS: Final[frozenset[str]] = frozenset(
    {"/s", "/silent", "/verysilent", "/quiet", "/qn", "-s", "-silent", "--silent"}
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


@dataclass(slots=True)
class UninstallItemResult:
    """Result of uninstalling a single application and cleaning its residues."""

    app_id: str
    app_name: str
    status: str  # SUCCESS | FAILED | BLOCKED | SKIPPED | TIMEOUT
    command_used: str = ""
    return_code: int | None = None
    residues_removed: list[str] = field(default_factory=list)
    bytes_freed: int = 0
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        return asdict(self)


@dataclass(slots=True)
class BatchUninstallSummary:
    """Aggregate summary of a batch uninstallation run."""

    total: int
    succeeded: int
    failed: int
    blocked: int
    total_bytes_freed: int
    restore_point_created: bool
    restore_point_message: str
    skipped: int = 0
    timed_out: int = 0
    cancelled: bool = False
    recoverable_bytes_on_failed: int = 0
    force_purge_candidates: list[dict[str, Any]] = field(default_factory=list)
    results: list[UninstallItemResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to a JSON-serializable dictionary."""
        data = asdict(self)
        data["results"] = [item.to_dict() for item in self.results]
        return data


class BatchUninstaller:
    """Orchestrates silent application uninstallation and residue cleanup."""

    def __init__(
        self,
        safety_manager: SafetyManager,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        """Initialize the uninstaller with safety and audit dependencies."""
        self._safety_manager = safety_manager
        self._audit_logger = audit_logger
        self._residue_cleaner = ResidueCleaner(safety_manager)
        self._cancel_event = threading.Event()
        self._skip_event = threading.Event()
        self._proc_lock = threading.Lock()
        self._active_process: subprocess.Popen[str] | None = None

    def skip_current(self) -> bool:
        """Abort only the currently running uninstaller and continue the queue."""
        self._skip_event.set()
        with self._proc_lock:
            proc = self._active_process
        if proc is not None and proc.poll() is None:
            self._terminate_process_tree(proc)
            return True
        return False

    def cancel_batch(self) -> bool:
        """Signal the active batch queue to stop and terminate any running uninstaller."""
        self._cancel_event.set()
        with self._proc_lock:
            proc = self._active_process
        if proc is not None and proc.poll() is None:
            self._terminate_process_tree(proc)
            return True
        return True

    @staticmethod
    def _terminate_process_tree(proc: subprocess.Popen[str]) -> None:
        """Terminate an active subprocess and any child GUI installers safely."""
        if os.name == "nt":
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=10,
                    creationflags=creation_flags,
                )
            except (subprocess.SubprocessError, OSError):
                pass
        try:
            if proc.poll() is None:
                proc.kill()
        except OSError:
            pass

    @staticmethod
    def _force_msiexec_silent(raw_cmd: str) -> list[str]:
        """Build a clean `msiexec.exe` argument list with `/qn /norestart`."""
        guid_match = _MSI_GUID_RE.search(raw_cmd)
        if guid_match:
            guid = guid_match.group(0)
            return ["msiexec.exe", f"/X{guid}", "/qn", "/norestart"]

        try:
            tokens = shlex.split(raw_cmd.strip(), posix=False)
        except ValueError:
            tokens = raw_cmd.strip().split()

        args: list[str] = []
        for token in tokens[1:]:
            cleaned = token.strip('"').strip("'")
            if not cleaned:
                continue
            if cleaned.casefold() == "/i":
                args.append("/X")
                continue
            if re.match(
                r"^/(?:qn|qb[!\-\+]?|qr|qf|quiet|passive|norestart)$",
                cleaned,
                re.IGNORECASE,
            ):
                continue
            args.append(cleaned)
        return ["msiexec.exe", *args, "/qn", "/norestart"]

    @staticmethod
    def _normalize_exe_command(
        raw_cmd: str, add_silent_if_missing: bool = True
    ) -> list[str]:
        """Split binary path and arguments with shlex and return a clean list for Popen."""
        try:
            tokens = shlex.split(raw_cmd.strip(), posix=False)
        except ValueError:
            tokens = [raw_cmd.strip()]

        if not tokens:
            return []

        exe_token = tokens[0].strip('"').strip("'")
        args = [t.strip('"').strip("'") for t in tokens[1:] if t.strip('"').strip("'")]

        # Handle unquoted paths with spaces (e.g. C:\Program Files\App\uninst.exe /S)
        if os.path.splitext(exe_token)[1].casefold() != ".exe" and len(tokens) > 1:
            rebuilt = exe_token
            for idx in range(1, len(tokens)):
                cleaned_tok = tokens[idx].strip('"').strip("'")
                rebuilt = f"{rebuilt} {cleaned_tok}".strip()
                if rebuilt.casefold().endswith(".exe"):
                    exe_token = rebuilt
                    args = [
                        t.strip('"').strip("'")
                        for t in tokens[idx + 1 :]
                        if t.strip('"').strip("'")
                    ]
                    break

        if add_silent_if_missing:
            has_silent = any(arg.casefold() in _SILENT_FLAG_TOKENS for arg in args)
            if not has_silent:
                exe_lower = exe_token.casefold()
                if "unins0" in exe_lower:
                    args.extend(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
                else:
                    args.append("/S")

        return [exe_token, *args]

    @staticmethod
    def _cleanup_hung_msiexec() -> None:
        """Terminate any lingering user-initiated msiexec (/i or /x) before starting a new one."""
        if os.name != "nt":
            return
        try:
            import psutil
        except ImportError:
            return

        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                name = (proc.info.get("name") or "").casefold()
                if name != "msiexec.exe":
                    continue
                cmdline = " ".join(proc.info.get("cmdline") or []).casefold()
                # Never touch the Windows Installer service (-Embedding / /V)
                if " /x" in cmdline or " /i" in cmdline:
                    proc.kill()
                    proc.wait(timeout=3)
            except (psutil.Error, OSError):
                continue

    @staticmethod
    def _build_winget_command(package_id: str) -> list[str]:
        """Build a clean `winget uninstall` argument list without install-only flags."""
        return [
            "winget",
            "uninstall",
            "--id",
            package_id,
            "--exact",
            "--silent",
            "--disable-interactivity",
        ]

    @classmethod
    def _build_silent_command(cls, app: dict[str, Any]) -> list[str]:
        """Construct a clean `subprocess.Popen(..., shell=False)` argument list."""
        quiet_cmd = str(app.get("quiet_uninstall_string") or "").strip()
        uninstall_cmd = str(app.get("uninstall_string") or "").strip()
        winget_id = str(app.get("winget_id") or "").strip()
        source = str(app.get("source") or "REGISTRY").upper()

        if source == "UWP":
            pkg_id = str(app.get("id") or "").strip()
            if pkg_id:
                return [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"Remove-AppxPackage -Package '{pkg_id}'",
                ]

        if source == "WINGET" and not quiet_cmd and not uninstall_cmd:
            target_id = winget_id or str(app.get("id") or "").strip()
            if target_id:
                return cls._build_winget_command(target_id)

        raw_candidate = quiet_cmd or uninstall_cmd
        if "steam://uninstall/" in raw_candidate.casefold():
            uri_match = re.search(r"steam://uninstall/\S+", raw_candidate, re.IGNORECASE)
            steam_uri = (uri_match.group(0) if uri_match else raw_candidate).strip('"').strip("'")
            return ["cmd", "/c", "start", "", steam_uri]

        if quiet_cmd:
            lower_quiet = quiet_cmd.casefold()
            if "msiexec" in lower_quiet:
                return cls._force_msiexec_silent(quiet_cmd)
            if lower_quiet.startswith("winget "):
                target_id = winget_id or str(app.get("id") or "").strip()
                if target_id and not target_id.startswith(("HKLM", "HKCU")):
                    return cls._build_winget_command(target_id)
                id_match = re.search(r'--id\s+"?([^"\s]+)"?', quiet_cmd, re.IGNORECASE)
                if id_match:
                    return cls._build_winget_command(id_match.group(1))
            if lower_quiet.startswith("powershell"):
                try:
                    return [t.strip('"').strip("'") for t in shlex.split(quiet_cmd, posix=False)]
                except ValueError:
                    return ["powershell", "-NoProfile", "-NonInteractive", "-Command", quiet_cmd]
            return cls._normalize_exe_command(quiet_cmd, add_silent_if_missing=False)

        if uninstall_cmd:
            lower_cmd = uninstall_cmd.casefold()
            if "msiexec" in lower_cmd:
                return cls._force_msiexec_silent(uninstall_cmd)
            return cls._normalize_exe_command(uninstall_cmd, add_silent_if_missing=True)

        if winget_id:
            return cls._build_winget_command(winget_id)

        return []

    @staticmethod
    def _verify_app_removed(app: dict[str, Any]) -> bool:
        """Verify against the OS source of truth that the app is actually uninstalled."""
        if os.name != "nt":
            return True

        app_id = str(app.get("id") or "").strip()
        source = str(app.get("source") or "REGISTRY").upper()

        if source == "REGISTRY" and winreg is not None and ":" in app_id:
            hive_label, subkey_name = app_id.split(":", 1)
            hive_map = {
                "HKLM64": (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
                "HKLM32": (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
                "HKCU": (winreg.HKEY_CURRENT_USER, winreg.KEY_READ),
            }
            target = hive_map.get(hive_label)
            if target is not None:
                hive, flags = target
                try:
                    with winreg.OpenKey(
                        hive, rf"{_UNINSTALL_SUBKEY}\{subkey_name}", 0, flags
                    ) as key:
                        val, _ = winreg.QueryValueEx(key, "DisplayName")
                        if str(val or "").strip():
                            return False
                except OSError:
                    return True
            return True

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if source == "UWP" and app_id:
            ps_cmd = (
                f"if (Get-AppxPackage | Where-Object {{ $_.PackageFullName -eq '{app_id}' }}) "
                "{ exit 1 } else { exit 0 }"
            )
            try:
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                    capture_output=True,
                    timeout=15,
                    creationflags=creation_flags,
                )
                return res.returncode == 0
            except (subprocess.SubprocessError, OSError):
                return True

        if source == "WINGET" and app_id:
            try:
                res = subprocess.run(
                    [
                        "winget",
                        "list",
                        "--id",
                        app_id,
                        "--exact",
                        "--accept-source-agreements",
                        "--disable-interactivity",
                    ],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                    creationflags=creation_flags,
                )
                return app_id.casefold() not in (res.stdout or "").casefold()
            except (subprocess.SubprocessError, OSError):
                return True

        return True

    @staticmethod
    def _collect_child_processes(pid: int) -> list[Any]:
        """Collect live child processes of a running uninstaller via psutil."""
        try:
            import psutil

            parent = psutil.Process(pid)
            return parent.children(recursive=True)
        except Exception:
            return []

    def _find_residue_candidates(self, app: dict[str, Any]) -> list[Path]:
        """Identify orphaned directories matching the uninstalled application."""
        return self._residue_cleaner.find_residue_candidates(app)

    def _uninstall_single(
        self,
        app: dict[str, Any],
        clean_residues: bool,
        permanent_residue_delete: bool,
        timeout_seconds: float = 120.0,
        allow_critical: bool = False,
    ) -> UninstallItemResult:
        """Execute silent uninstallation and optional residue cleanup for one app."""
        app_id = str(app.get("id") or "")
        app_name = str(app.get("name") or "Unknown Application")
        publisher = str(app.get("publisher") or "")
        install_location = str(app.get("install_location") or "")
        est_size = int(app.get("estimated_size_bytes") or 0)

        # Fail-safe re-verification against whitelist unless user explicitly confirmed Danger Modal
        if not allow_critical:
            safety = self._safety_manager.is_app_protected(
                name=app_name,
                publisher=publisher,
                install_location=install_location,
                is_system_component=bool(app.get("is_protected", False)),
            )
            if safety.protected:
                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="SAFETY_BLOCK",
                        target=app_name,
                        status="BLOCKED",
                        details={"app_id": app_id, "rule_type": safety.rule_type},
                        error_message=safety.reason,
                    )
                return UninstallItemResult(
                    app_id=app_id,
                    app_name=app_name,
                    status="BLOCKED",
                    error_message=safety.reason,
                )

        cmd_list = self._build_silent_command(app)
        if not cmd_list:
            msg = "No valid uninstall command available for this application."
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="UNINSTALL",
                    target=app_name,
                    status="FAILED",
                    details={"app_id": app_id},
                    error_message=msg,
                )
            return UninstallItemResult(
                app_id=app_id,
                app_name=app_name,
                status="FAILED",
                error_message=msg,
            )

        cmd = subprocess.list2cmdline(cmd_list)

        if os.name != "nt":
            return UninstallItemResult(
                app_id=app_id,
                app_name=app_name,
                status="FAILED",
                command_used=cmd,
                error_message="Application uninstallation is only supported on Windows.",
            )

        if "msiexec" in cmd_list[0].casefold():
            self._cleanup_hung_msiexec()

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        returncode: int | None = None
        stdout_text = ""
        stderr_text = ""
        proc: subprocess.Popen[str] | None = None
        tracked_children: list[Any] = []
        try:
            proc = subprocess.Popen(
                cmd_list,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creation_flags,
            )
            with self._proc_lock:
                self._active_process = proc

            deadline = time.monotonic() + max(1.0, float(timeout_seconds))
            parent_exited = False
            while True:
                if self._cancel_event.is_set():
                    self._terminate_process_tree(proc)
                    try:
                        proc.wait(timeout=2)
                    except (subprocess.SubprocessError, OSError):
                        pass
                    msg = "Desinstalación abortada por cancelación de cola."
                    if self._audit_logger:
                        self._audit_logger.log_action(
                            action_type="UNINSTALL",
                            target=app_name,
                            status="SKIPPED",
                            details={"app_id": app_id, "command": cmd},
                            error_message=msg,
                        )
                    return UninstallItemResult(
                        app_id=app_id,
                        app_name=app_name,
                        status="SKIPPED",
                        command_used=cmd,
                        error_message=msg,
                    )

                if self._skip_event.is_set():
                    self._terminate_process_tree(proc)
                    self._skip_event.clear()
                    try:
                        proc.wait(timeout=2)
                    except (subprocess.SubprocessError, OSError):
                        pass
                    msg = "Aplicación omitida manualmente por el usuario."
                    if self._audit_logger:
                        self._audit_logger.log_action(
                            action_type="UNINSTALL",
                            target=app_name,
                            status="SKIPPED",
                            details={"app_id": app_id, "command": cmd},
                            error_message=msg,
                        )
                    return UninstallItemResult(
                        app_id=app_id,
                        app_name=app_name,
                        status="SKIPPED",
                        command_used=cmd,
                        error_message=msg,
                    )

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._terminate_process_tree(proc)
                    try:
                        proc.wait(timeout=2)
                    except (subprocess.SubprocessError, OSError):
                        pass
                    msg = f"{app_name} (requiere desinstalación manual)"
                    logger.error(
                        "[TIMEOUT] %s | cmd=%s | timeout=%.0fs",
                        app_name,
                        cmd,
                        timeout_seconds,
                    )
                    if self._audit_logger:
                        self._audit_logger.log_action(
                            action_type="UNINSTALL",
                            target=app_name,
                            status="FAILED",
                            details={
                                "app_id": app_id,
                                "command": cmd,
                                "timeout_seconds": timeout_seconds,
                            },
                            error_message=f"Timeout excedido: {msg}",
                        )
                    return UninstallItemResult(
                        app_id=app_id,
                        app_name=app_name,
                        status="TIMEOUT",
                        command_used=cmd,
                        error_message=msg,
                    )

                if not parent_exited:
                    for child in self._collect_child_processes(proc.pid):
                        if child.pid not in {c.pid for c in tracked_children}:
                            tracked_children.append(child)
                    try:
                        proc.wait(timeout=min(0.5, remaining))
                        returncode = proc.returncode
                        parent_exited = True
                        try:
                            stdout_text, stderr_text = proc.communicate(timeout=2)
                        except (subprocess.SubprocessError, OSError):
                            pass
                    except subprocess.TimeoutExpired:
                        continue
                else:
                    # Wait for any spawned child uninstaller processes to finish
                    alive_children = [c for c in tracked_children if c.is_running()]
                    if not alive_children:
                        break
                    time.sleep(min(0.5, remaining))

            # 0 = success, 3010 = success (reboot required)
            if returncode not in (0, 3010):
                stderr = (stderr_text or stdout_text or "").strip()
                msg = stderr or f"Uninstaller exited with code {returncode}."
                logger.error(
                    "[FAILED] %s | returncode=%s | cmd=%s | stderr=%s",
                    app_name,
                    returncode,
                    cmd,
                    stderr[:500],
                )
                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="UNINSTALL",
                        target=app_name,
                        status="FAILED",
                        details={
                            "app_id": app_id,
                            "command": cmd,
                            "returncode": returncode,
                            "stderr": stderr[:1000],
                        },
                        error_message=msg,
                    )
                return UninstallItemResult(
                    app_id=app_id,
                    app_name=app_name,
                    status="FAILED",
                    command_used=cmd,
                    return_code=returncode,
                    error_message=msg,
                )

            # Source-of-truth verification: confirm registry key / package is gone
            if not self._verify_app_removed(app):
                time.sleep(1.5)
            if not self._verify_app_removed(app):
                stderr = (stderr_text or stdout_text or "").strip()
                msg = "El instalador ignoró el modo silencioso o requiere cierre manual"
                logger.error(
                    "[FAILED-VERIFY] %s | returncode=%s | cmd=%s | stderr=%s",
                    app_name,
                    returncode,
                    cmd,
                    stderr[:500],
                )
                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="UNINSTALL",
                        target=app_name,
                        status="FAILED",
                        details={
                            "app_id": app_id,
                            "command": cmd,
                            "returncode": returncode,
                            "stderr": stderr[:1000],
                            "verification": "still_present_in_source",
                        },
                        error_message=msg,
                    )
                return UninstallItemResult(
                    app_id=app_id,
                    app_name=app_name,
                    status="FAILED",
                    command_used=cmd,
                    return_code=returncode,
                    error_message=msg,
                )
        except (subprocess.SubprocessError, OSError) as exc:
            msg = f"Failed to execute uninstaller: {exc}"
            logger.error("[FAILED-EXEC] %s | cmd=%s | error=%s", app_name, cmd, exc)
            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="UNINSTALL",
                    target=app_name,
                    status="FAILED",
                    details={"app_id": app_id, "command": cmd},
                    error_message=msg,
                )
            return UninstallItemResult(
                app_id=app_id,
                app_name=app_name,
                status="FAILED",
                command_used=cmd,
                error_message=msg,
            )
        finally:
            with self._proc_lock:
                if self._active_process is proc:
                    self._active_process = None

        residues_removed: list[str] = []
        residue_bytes_freed = 0

        if clean_residues:
            candidates = self._find_residue_candidates(app)
            for candidate in candidates:
                del_res = self._safety_manager.safe_delete_path(
                    candidate,
                    permanent=permanent_residue_delete,
                    action_type="RESIDUE_CLEANUP",
                    details={"parent_app": app_name},
                )
                if del_res.success:
                    residues_removed.append(del_res.path)
                    residue_bytes_freed += del_res.bytes_freed

        total_freed = max(est_size, residue_bytes_freed)
        if self._audit_logger:
            self._audit_logger.log_action(
                action_type="UNINSTALL",
                target=app_name,
                status="SUCCESS",
                bytes_freed=total_freed,
                details={
                    "app_id": app_id,
                    "command": cmd,
                    "returncode": returncode,
                    "residues_removed": residues_removed,
                },
            )

        return UninstallItemResult(
            app_id=app_id,
            app_name=app_name,
            status="SUCCESS",
            command_used=cmd,
            return_code=returncode,
            residues_removed=residues_removed,
            bytes_freed=total_freed,
        )

    def uninstall_batch(
        self,
        apps: list[dict[str, Any]],
        create_restore_point: bool = False,
        clean_residues: bool = True,
        permanent_residue_delete: bool = False,
        progress_callback: ProgressCallback | None = None,
        timeout_seconds: float = 120.0,
        allow_critical: bool = False,
    ) -> dict[str, Any]:
        """Uninstall a list of applications sequentially in a background executor.

        Sequential execution inside `ThreadPoolExecutor(max_workers=1)` prevents
        Windows Installer (MSI error 1618) mutex collisions while keeping the
        operation asynchronous and reporting real-time progress.
        """
        self._cancel_event.clear()
        self._skip_event.clear()
        total = len(apps)
        restore_created = False
        restore_msg = "Skipped by user."

        if create_restore_point and total > 0 and not self._cancel_event.is_set():
            if progress_callback:
                progress_callback(0, total, "System Restore Point", "CREATING_RESTORE_POINT")
            rp_result = self._safety_manager.create_restore_point(
                "Purge Batch Uninstall"
            )
            restore_created = rp_result.success
            restore_msg = rp_result.message

        results: list[UninstallItemResult] = []
        force_purge_candidates: list[dict[str, Any]] = []
        # Serialize installer execution to avoid Windows Installer 1618 lock
        with ThreadPoolExecutor(max_workers=1) as executor:
            for index, app in enumerate(apps, start=1):
                app_id = str(app.get("id") or "")
                app_name = str(app.get("name") or "Unknown Application")

                if self._cancel_event.is_set():
                    skipped_res = UninstallItemResult(
                        app_id=app_id,
                        app_name=app_name,
                        status="SKIPPED",
                        error_message="Cola cancelada por el usuario.",
                    )
                    results.append(skipped_res)
                    if progress_callback:
                        progress_callback(index, total, app_name, "SKIPPED")
                    continue

                self._skip_event.clear()
                if progress_callback:
                    progress_callback(index, total, app_name, "UNINSTALLING")

                future: Future[UninstallItemResult] = executor.submit(
                    self._uninstall_single,
                    app,
                    clean_residues,
                    permanent_residue_delete,
                    timeout_seconds,
                    allow_critical,
                )
                item_result = future.result()
                results.append(item_result)

                if item_result.status in ("FAILED", "TIMEOUT"):
                    rescue = self._residue_cleaner.analyze_rescue_targets(app)
                    if rescue["eligible"]:
                        force_purge_candidates.append(rescue)

                if progress_callback:
                    progress_callback(index, total, app_name, item_result.status)

        recoverable_bytes = sum(
            int(c.get("recoverable_bytes") or 0) for c in force_purge_candidates
        )
        summary = BatchUninstallSummary(
            total=total,
            succeeded=sum(1 for r in results if r.status == "SUCCESS"),
            failed=sum(1 for r in results if r.status == "FAILED"),
            blocked=sum(1 for r in results if r.status == "BLOCKED"),
            skipped=sum(1 for r in results if r.status == "SKIPPED"),
            timed_out=sum(1 for r in results if r.status == "TIMEOUT"),
            cancelled=self._cancel_event.is_set(),
            total_bytes_freed=sum(r.bytes_freed for r in results if r.status == "SUCCESS"),
            restore_point_created=restore_created,
            restore_point_message=restore_msg,
            recoverable_bytes_on_failed=recoverable_bytes,
            force_purge_candidates=force_purge_candidates,
            results=results,
        )
        return summary.to_dict()

    def force_purge_app(self, apps: list[dict[str, Any]]) -> dict[str, Any]:
        """Force-purge failed apps by trashing validated folders and cleaning Registry."""
        results: list[dict[str, Any]] = []
        total_freed = 0
        succeeded = 0
        failed = 0
        blocked = 0

        for app in apps:
            app_id = str(app.get("id") or "")
            app_name = str(app.get("name") or "Unknown Application")
            publisher = str(app.get("publisher") or "")
            install_location = str(app.get("install_location") or "")

            safety = self._safety_manager.is_app_protected(
                name=app_name,
                publisher=publisher,
                install_location=install_location,
                is_system_component=bool(app.get("is_protected", False)),
            )
            if safety.protected:
                blocked += 1
                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="SAFETY_BLOCK",
                        target=app_name,
                        status="BLOCKED",
                        details={"app_id": app_id, "rule_type": safety.rule_type},
                        error_message=safety.reason,
                    )
                results.append(
                    {
                        "app_id": app_id,
                        "app_name": app_name,
                        "status": "BLOCKED",
                        "bytes_freed": 0,
                        "paths_trashed": [],
                        "registry_cleaned": False,
                        "error_message": safety.reason,
                    }
                )
                continue

            rescue = self._residue_cleaner.analyze_rescue_targets(app)
            check_dirs = list(rescue.get("paths") or [])
            if rescue.get("install_location") and rescue["install_location"] not in check_dirs:
                check_dirs.insert(0, rescue["install_location"])

            running_procs: list[dict[str, Any]] = []
            for folder in check_dirs:
                running_procs.extend(
                    self._residue_cleaner.find_running_processes_in_dir(folder)
                )

            if running_procs:
                proc_names = sorted({str(p["name"]) for p in running_procs})
                msg = (
                    f"Cierra primero el programa en ejecución ({', '.join(proc_names)}) "
                    "antes de forzar la purga."
                )
                blocked += 1
                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="FORCE_PURGE",
                        target=app_name,
                        status="BLOCKED",
                        details={"app_id": app_id, "running_processes": proc_names},
                        error_message=msg,
                    )
                results.append(
                    {
                        "app_id": app_id,
                        "app_name": app_name,
                        "status": "BLOCKED",
                        "bytes_freed": 0,
                        "paths_trashed": [],
                        "registry_cleaned": False,
                        "running_processes": proc_names,
                        "error_message": msg,
                    }
                )
                continue

            trashed_paths: list[str] = []
            app_freed = 0
            delete_errors: list[str] = []

            for target_path in rescue.get("paths", []):
                del_res = self._safety_manager.safe_delete_path(
                    target_path,
                    permanent=False,
                    action_type="FORCE_PURGE",
                    details={"parent_app": app_name, "app_id": app_id},
                )
                if del_res.success:
                    trashed_paths.append(del_res.path)
                    app_freed += del_res.bytes_freed
                elif del_res.error_message:
                    delete_errors.append(del_res.error_message)

            reg_ok, reg_msg = self._residue_cleaner.delete_registry_uninstall_entry(app)
            total_freed += app_freed

            if trashed_paths or reg_ok:
                succeeded += 1
                status = "SUCCESS"
                err_msg = "; ".join(delete_errors) if delete_errors else None
            else:
                failed += 1
                status = "FAILED"
                err_msg = "; ".join(delete_errors) or reg_msg

            if self._audit_logger:
                self._audit_logger.log_action(
                    action_type="FORCE_PURGE",
                    target=app_name,
                    status=status,
                    bytes_freed=app_freed,
                    details={
                        "app_id": app_id,
                        "paths_trashed": trashed_paths,
                        "registry_cleaned": reg_ok,
                        "registry_message": reg_msg,
                    },
                    error_message=err_msg,
                )

            results.append(
                {
                    "app_id": app_id,
                    "app_name": app_name,
                    "status": status,
                    "bytes_freed": app_freed,
                    "paths_trashed": trashed_paths,
                    "registry_cleaned": reg_ok,
                    "error_message": err_msg,
                }
            )

        return {
            "total": len(apps),
            "succeeded": succeeded,
            "failed": failed,
            "blocked": blocked,
            "total_bytes_freed": total_freed,
            "results": results,
        }
