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
import subprocess
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Final

if TYPE_CHECKING:
    from core.audit_logger import AuditLogger
    from core.safety_manager import SafetyManager

logger = logging.getLogger(__name__)

ProgressCallback = Callable[[int, int, str, str], None]

_MSI_GUID_RE: Final[re.Pattern[str]] = re.compile(
    r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}"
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
    status: str  # SUCCESS | FAILED | BLOCKED | SKIPPED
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

    @staticmethod
    def _build_silent_command(app: dict[str, Any]) -> str:
        """Construct the safest silent uninstall command for an application."""
        quiet_cmd = str(app.get("quiet_uninstall_string") or "").strip()
        if quiet_cmd:
            return quiet_cmd

        uninstall_cmd = str(app.get("uninstall_string") or "").strip()
        winget_id = str(app.get("winget_id") or "").strip()
        source = str(app.get("source") or "REGISTRY").upper()

        if source == "UWP":
            pkg_id = str(app.get("id") or "").strip()
            if pkg_id:
                return (
                    'powershell -NoProfile -NonInteractive -Command "'
                    f"Remove-AppxPackage -Package '{pkg_id}'\""
                )

        if uninstall_cmd:
            lower_cmd = uninstall_cmd.casefold()

            # 1. Windows Installer (msiexec)
            if "msiexec" in lower_cmd:
                guid_match = _MSI_GUID_RE.search(uninstall_cmd)
                if guid_match:
                    guid = guid_match.group(0)
                    return f"msiexec.exe /x {guid} /qn /norestart"
                normalized = re.sub(
                    r"\s/[Ii]\s*", " /x ", uninstall_cmd, count=1
                )
                if "/qn" not in lower_cmd and "/quiet" not in lower_cmd:
                    normalized = f"{normalized} /qn /norestart"
                return normalized

            # 2. Inno Setup (unins000.exe)
            if "unins0" in lower_cmd:
                if "/verysilent" not in lower_cmd:
                    return f"{uninstall_cmd} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
                return uninstall_cmd

            # 3. NSIS or generic Setup/Uninstall executables
            if "uninst" in lower_cmd or "uninstall" in lower_cmd:
                if " /s" not in lower_cmd and " /silent" not in lower_cmd:
                    return f"{uninstall_cmd} /S"
                return uninstall_cmd

            # 4. Winget fallback if available for ambiguous EXE installers
            if winget_id:
                return (
                    f'winget uninstall --id "{winget_id}" --silent '
                    "--accept-source-agreements --disable-interactivity"
                )

            return f"{uninstall_cmd} /S"

        if winget_id or source == "WINGET":
            target_id = winget_id or str(app.get("id") or "").strip()
            if target_id:
                return (
                    f'winget uninstall --id "{target_id}" --silent '
                    "--accept-source-agreements --disable-interactivity"
                )

        return ""

    @staticmethod
    def _residue_search_roots() -> list[Path]:
        """Return common Windows directories where uninstalled apps leave folders."""
        env_vars = [
            "LOCALAPPDATA",
            "APPDATA",
            "PROGRAMDATA",
            "ProgramFiles",
            "ProgramFiles(x86)",
        ]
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

    def _find_residue_candidates(self, app: dict[str, Any]) -> list[Path]:
        """Identify orphaned directories matching the uninstalled application."""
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
        allow_pub_match = (
            len(pub_fold) >= 4 and pub_fold not in _GENERIC_PUBLISHERS
        )

        candidates: list[Path] = []
        seen: set[str] = set()

        def _add_candidate(path_obj: Path) -> None:
            try:
                norm = os.path.normcase(os.path.abspath(str(path_obj)))
            except OSError:
                return
            if norm in seen or not path_obj.is_dir():
                return
            if not self._safety_manager.is_path_protected(path_obj).protected:
                seen.add(norm)
                candidates.append(path_obj)

        # Check explicit install_location first if it still exists
        if install_location:
            loc_path = Path(os.path.expandvars(install_location))
            if loc_path.is_dir():
                # Ensure install_location is not a top-level root like C:\Program Files
                if loc_path.parent != loc_path and loc_path.name.casefold() in target_names:
                    _add_candidate(loc_path)

        for root in self._residue_search_roots():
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
                            # Look inside non-generic publisher folder for app subfolder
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

    def _uninstall_single(
        self,
        app: dict[str, Any],
        clean_residues: bool,
        permanent_residue_delete: bool,
    ) -> UninstallItemResult:
        """Execute silent uninstallation and optional residue cleanup for one app."""
        app_id = str(app.get("id") or "")
        app_name = str(app.get("name") or "Unknown Application")
        publisher = str(app.get("publisher") or "")
        install_location = str(app.get("install_location") or "")
        est_size = int(app.get("estimated_size_bytes") or 0)

        # Fail-safe re-verification against whitelist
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

        cmd = self._build_silent_command(app)
        if not cmd:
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

        if os.name != "nt":
            return UninstallItemResult(
                app_id=app_id,
                app_name=app_name,
                status="FAILED",
                command_used=cmd,
                error_message="Application uninstallation is only supported on Windows.",
            )

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                text=True,
                timeout=300,
                creationflags=creation_flags,
            )
            # 0 = success, 3010 = success (reboot required)
            if proc.returncode not in (0, 3010):
                stderr = (proc.stderr or proc.stdout or "").strip()
                msg = stderr or f"Uninstaller exited with code {proc.returncode}."
                if self._audit_logger:
                    self._audit_logger.log_action(
                        action_type="UNINSTALL",
                        target=app_name,
                        status="FAILED",
                        details={
                            "app_id": app_id,
                            "command": cmd,
                            "returncode": proc.returncode,
                        },
                        error_message=msg,
                    )
                return UninstallItemResult(
                    app_id=app_id,
                    app_name=app_name,
                    status="FAILED",
                    command_used=cmd,
                    return_code=proc.returncode,
                    error_message=msg,
                )
        except (subprocess.SubprocessError, OSError) as exc:
            msg = f"Failed to execute uninstaller: {exc}"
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
                    "returncode": proc.returncode,
                    "residues_removed": residues_removed,
                },
            )

        return UninstallItemResult(
            app_id=app_id,
            app_name=app_name,
            status="SUCCESS",
            command_used=cmd,
            return_code=proc.returncode,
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
    ) -> dict[str, Any]:
        """Uninstall a list of applications sequentially in a background executor.

        Sequential execution inside `ThreadPoolExecutor(max_workers=1)` prevents
        Windows Installer (MSI error 1618) mutex collisions while keeping the
        operation asynchronous and reporting real-time progress.
        """
        total = len(apps)
        restore_created = False
        restore_msg = "Skipped by user."

        if create_restore_point and total > 0:
            if progress_callback:
                progress_callback(0, total, "System Restore Point", "CREATING_RESTORE_POINT")
            rp_result = self._safety_manager.create_restore_point(
                "Purge Batch Uninstall"
            )
            restore_created = rp_result.success
            restore_msg = rp_result.message

        results: list[UninstallItemResult] = []
        # Serialize installer execution to avoid Windows Installer 1618 lock
        with ThreadPoolExecutor(max_workers=1) as executor:
            for index, app in enumerate(apps, start=1):
                app_name = str(app.get("name") or "Unknown Application")
                if progress_callback:
                    progress_callback(index, total, app_name, "UNINSTALLING")

                future: Future[UninstallItemResult] = executor.submit(
                    self._uninstall_single,
                    app,
                    clean_residues,
                    permanent_residue_delete,
                )
                item_result = future.result()
                results.append(item_result)

                if progress_callback:
                    progress_callback(index, total, app_name, item_result.status)

        summary = BatchUninstallSummary(
            total=total,
            succeeded=sum(1 for r in results if r.status == "SUCCESS"),
            failed=sum(1 for r in results if r.status == "FAILED"),
            blocked=sum(1 for r in results if r.status == "BLOCKED"),
            total_bytes_freed=sum(r.bytes_freed for r in results if r.status == "SUCCESS"),
            restore_point_created=restore_created,
            restore_point_message=restore_msg,
            results=results,
        )
        return summary.to_dict()
