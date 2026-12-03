"""Windows installed application scanner.

Discovers installed software across 32/64-bit Windows Registry hives,
UWP/Appx packages, and Winget, normalizing metadata and applying
SafetyManager whitelist protection.
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any, Final, Literal

if TYPE_CHECKING:
    from core.audit_logger import AuditLogger
    from core.safety_manager import SafetyManager

if os.name == "nt":
    import winreg
else:
    winreg = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

AppSource = Literal["REGISTRY", "UWP", "WINGET"]

_UNINSTALL_SUBKEY: Final[str] = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
)
_WINGET_ROW_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<name>.+?)\s{2,}(?P<id>[^\s]+)\s+(?P<version>[^\s]+)(?:\s+.*)?$"
)


@dataclass(slots=True)
class InstalledApp:
    """Normalized representation of an installed Windows application."""

    id: str
    name: str
    publisher: str
    version: str
    install_date: str
    estimated_size_bytes: int
    uninstall_string: str
    quiet_uninstall_string: str
    source: AppSource
    is_protected: bool
    install_location: str = ""
    protection_reason: str = ""
    winget_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize the application entry to a JSON-compatible dictionary."""
        return asdict(self)


class AppScanner:
    """Concurrent scanner for Registry, UWP/Appx, and Winget applications."""

    def __init__(
        self,
        safety_manager: SafetyManager,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        """Initialize the scanner with safety and optional audit dependencies."""
        self._safety_manager = safety_manager
        self._audit_logger = audit_logger

    @staticmethod
    def _read_reg_str(key: Any, value_name: str) -> str:
        """Read a string value from an open Registry key safely."""
        if winreg is None:
            return ""
        try:
            value, _ = winreg.QueryValueEx(key, value_name)
            return str(value).strip() if value is not None else ""
        except OSError:
            return ""

    @staticmethod
    def _read_reg_int(key: Any, value_name: str, default: int = 0) -> int:
        """Read an integer/DWORD value from an open Registry key safely."""
        if winreg is None:
            return default
        try:
            value, _ = winreg.QueryValueEx(key, value_name)
            return int(value)
        except (OSError, TypeError, ValueError):
            return default

    def _scan_registry_hive(
        self,
        hive: int,
        subkey_path: str,
        access_flags: int,
        hive_label: str,
    ) -> list[InstalledApp]:
        """Enumerate installed programs in a single Windows Registry Uninstall hive."""
        if winreg is None:
            return []

        apps: list[InstalledApp] = []
        try:
            root_key = winreg.OpenKey(hive, subkey_path, 0, access_flags)
        except OSError as exc:
            logger.debug("Skipping registry hive %s: %s", hive_label, exc)
            return apps

        try:
            subkey_count, _, _ = winreg.QueryInfoKey(root_key)
            for idx in range(subkey_count):
                try:
                    subkey_name = winreg.EnumKey(root_key, idx)
                    with winreg.OpenKey(
                        root_key, subkey_name, 0, access_flags
                    ) as app_key:
                        display_name = self._read_reg_str(app_key, "DisplayName")
                        if not display_name:
                            continue

                        release_type = self._read_reg_str(app_key, "ReleaseType")
                        parent_key = self._read_reg_str(app_key, "ParentKeyName")
                        # Skip Windows updates/hotfixes and child sub-entries
                        if release_type in {"Update", "Hotfix", "Security Update"}:
                            continue
                        if parent_key:
                            continue

                        uninstall_str = self._read_reg_str(app_key, "UninstallString")
                        quiet_uninstall_str = self._read_reg_str(
                            app_key, "QuietUninstallString"
                        )
                        if not uninstall_str and not quiet_uninstall_str:
                            continue

                        publisher = self._read_reg_str(app_key, "Publisher")
                        version = self._read_reg_str(app_key, "DisplayVersion")
                        install_date = self._read_reg_str(app_key, "InstallDate")
                        install_location = self._read_reg_str(
                            app_key, "InstallLocation"
                        )
                        est_kb = self._read_reg_int(app_key, "EstimatedSize", 0)
                        sys_component = (
                            self._read_reg_int(app_key, "SystemComponent", 0) == 1
                        )

                        safety = self._safety_manager.is_app_protected(
                            name=display_name,
                            publisher=publisher,
                            install_location=install_location,
                            is_system_component=sys_component,
                        )
                        is_protected = self._safety_manager.is_whitelisted(
                            name=display_name,
                            publisher=publisher,
                            install_location=install_location,
                            is_system_component=sys_component,
                        )

                        apps.append(
                            InstalledApp(
                                id=f"{hive_label}:{subkey_name}",
                                name=display_name,
                                publisher=publisher,
                                version=version,
                                install_date=install_date,
                                estimated_size_bytes=max(0, est_kb) * 1024,
                                uninstall_string=uninstall_str,
                                quiet_uninstall_string=quiet_uninstall_str,
                                install_location=install_location,
                                source="REGISTRY",
                                is_protected=is_protected,
                                protection_reason=safety.reason,
                            )
                        )
                except OSError:
                    continue
        finally:
            winreg.CloseKey(root_key)

        return apps

    def _scan_uwp_packages(self) -> list[InstalledApp]:
        """Query installed UWP/Appx packages silently via PowerShell."""
        if os.name != "nt":
            return []

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        ps_script = (
            "Get-AppxPackage | "
            "Where-Object { -not $_.IsFramework } | "
            "Select-Object Name, PackageFullName, Publisher, Version, "
            "InstallLocation, NonRemovable | ConvertTo-Json -Compress"
        )

        try:
            proc = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    ps_script,
                ],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=creation_flags,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                return []

            raw_json = json.loads(proc.stdout)
            entries = raw_json if isinstance(raw_json, list) else [raw_json]
        except (subprocess.SubprocessError, OSError, json.JSONDecodeError) as exc:
            logger.debug("UWP Appx scan skipped or failed: %s", exc)
            return []

        apps: list[InstalledApp] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            pkg_full_name = str(entry.get("PackageFullName") or "").strip()
            name = str(entry.get("Name") or "").strip()
            if not name or not pkg_full_name:
                continue

            publisher = str(entry.get("Publisher") or "").strip()
            version = str(entry.get("Version") or "").strip()
            install_location = str(entry.get("InstallLocation") or "").strip()
            non_removable = bool(entry.get("NonRemovable", False))

            safety = self._safety_manager.is_app_protected(
                name=name,
                publisher=publisher,
                install_location=install_location,
                is_system_component=non_removable,
            )

            apps.append(
                InstalledApp(
                    id=pkg_full_name,
                    name=name,
                    publisher=publisher,
                    version=version,
                    install_date="",
                    estimated_size_bytes=0,
                    uninstall_string=f"powershell Remove-AppxPackage -Package {pkg_full_name}",
                    quiet_uninstall_string=f"powershell -NoProfile -NonInteractive -Command \"Remove-AppxPackage -Package '{pkg_full_name}'\"",
                    install_location=install_location,
                    source="UWP",
                    is_protected=safety.protected,
                    protection_reason=(
                        "Windows NonRemovable Appx package."
                        if non_removable and not safety.reason
                        else safety.reason
                    ),
                )
            )
        return apps

    def _scan_winget_packages(self) -> list[InstalledApp]:
        """Query installed packages via `winget list` without a console window."""
        if os.name != "nt":
            return []

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                ["winget", "list", "--disable-interactivity", "--accept-source-agreements"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=35,
                creationflags=creation_flags,
            )
            if proc.returncode != 0 or not proc.stdout:
                return []
        except (FileNotFoundError, subprocess.SubprocessError, OSError) as exc:
            logger.debug("Winget scan unavailable: %s", exc)
            return []

        apps: list[InstalledApp] = []
        lines = proc.stdout.splitlines()
        parsing_rows = False

        for raw_line in lines:
            line = raw_line.rstrip()
            if not line:
                continue
            if set(line.strip()) <= {"-"} and len(line.strip()) >= 10:
                parsing_rows = True
                continue
            if not parsing_rows:
                continue

            match = _WINGET_ROW_RE.match(line)
            if not match:
                continue

            name = match.group("name").strip()
            pkg_id = match.group("id").strip()
            version = match.group("version").strip()

            if not name or not pkg_id or pkg_id.startswith("ARP\\"):
                # ARP\ entries are already read directly from Registry with richer metadata
                continue

            safety = self._safety_manager.is_app_protected(name=name)
            quiet_cmd = (
                f'winget uninstall --id "{pkg_id}" --silent '
                "--accept-source-agreements --disable-interactivity"
            )

            apps.append(
                InstalledApp(
                    id=pkg_id,
                    name=name,
                    publisher="",
                    version=version,
                    install_date="",
                    estimated_size_bytes=0,
                    uninstall_string=quiet_cmd,
                    quiet_uninstall_string=quiet_cmd,
                    source="WINGET",
                    is_protected=safety.protected,
                    protection_reason=safety.reason,
                    winget_id=pkg_id,
                )
            )
        return apps

    @staticmethod
    def _normalize_app_key(name: str) -> str:
        """Create a normalized deduplication key from an application name."""
        cleaned = re.sub(r"\s+\(?x64\)?|\s+\(?x86\)?|\s+\(?64-bit\)?|\s+\(?32-bit\)?", "", name, flags=re.IGNORECASE)
        return re.sub(r"[^a-z0-9]+", "", cleaned.casefold())

    def _deduplicate_apps(self, raw_apps: list[InstalledApp]) -> list[InstalledApp]:
        """Deduplicate entries across Registry and Winget, preferring quiet uninstallers."""
        by_key: dict[str, InstalledApp] = {}

        for app in raw_apps:
            key = self._normalize_app_key(app.name)
            if not key:
                key = app.id.casefold()

            existing = by_key.get(key)
            if existing is None:
                by_key[key] = app
                continue

            # Preserve winget_id if either record has it
            if app.winget_id and not existing.winget_id:
                existing.winget_id = app.winget_id

            existing_has_quiet = bool(existing.quiet_uninstall_string.strip())
            candidate_has_quiet = bool(app.quiet_uninstall_string.strip())

            # Prefer REGISTRY when both have quiet strings (richer metadata like size/publisher),
            # otherwise prioritize whichever entry has a quiet_uninstall_string.
            should_replace = False
            if candidate_has_quiet and not existing_has_quiet:
                should_replace = True
            elif candidate_has_quiet == existing_has_quiet:
                if app.source == "REGISTRY" and existing.source != "REGISTRY":
                    should_replace = True
                elif (
                    app.estimated_size_bytes > existing.estimated_size_bytes
                    and app.source == existing.source
                ):
                    should_replace = True

            if should_replace:
                if existing.winget_id and not app.winget_id:
                    app.winget_id = existing.winget_id
                if existing.estimated_size_bytes > app.estimated_size_bytes:
                    app.estimated_size_bytes = existing.estimated_size_bytes
                if existing.publisher and not app.publisher:
                    app.publisher = existing.publisher
                by_key[key] = app

        result = list(by_key.values())
        result.sort(key=lambda item: (item.is_protected, item.name.casefold()))
        return result

    def scan_installed_apps(
        self,
        include_uwp: bool = True,
        include_winget: bool = True,
    ) -> list[dict[str, Any]]:
        """Scan all configured Windows sources concurrently and return normalized apps."""
        start_time = time.perf_counter()
        tasks: list[tuple[str, Any]] = []

        if winreg is not None:
            tasks.extend(
                [
                    (
                        "HKLM_64",
                        lambda: self._scan_registry_hive(
                            winreg.HKEY_LOCAL_MACHINE,
                            _UNINSTALL_SUBKEY,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                            "HKLM64",
                        ),
                    ),
                    (
                        "HKLM_32",
                        lambda: self._scan_registry_hive(
                            winreg.HKEY_LOCAL_MACHINE,
                            _UNINSTALL_SUBKEY,
                            winreg.KEY_READ | winreg.KEY_WOW64_32KEY,
                            "HKLM32",
                        ),
                    ),
                    (
                        "HKCU",
                        lambda: self._scan_registry_hive(
                            winreg.HKEY_CURRENT_USER,
                            _UNINSTALL_SUBKEY,
                            winreg.KEY_READ,
                            "HKCU",
                        ),
                    ),
                ]
            )

        if include_uwp:
            tasks.append(("UWP", self._scan_uwp_packages))
        if include_winget:
            tasks.append(("WINGET", self._scan_winget_packages))

        collected: list[InstalledApp] = []
        with ThreadPoolExecutor(max_workers=min(5, max(1, len(tasks)))) as executor:
            future_map = {executor.submit(fn): label for label, fn in tasks}
            for future in as_completed(future_map):
                label = future_map[future]
                try:
                    collected.extend(future.result())
                except Exception as exc:
                    logger.warning("App scan worker '%s' failed: %s", label, exc)

        deduped = self._deduplicate_apps(collected)
        duration_ms = int((time.perf_counter() - start_time) * 1000)
        total_bytes = sum(app.estimated_size_bytes for app in deduped)

        if self._audit_logger:
            self._audit_logger.log_scan(
                scan_type="APPS",
                items_found=len(deduped),
                total_bytes=total_bytes,
                duration_ms=duration_ms,
            )

        return [app.to_dict() for app in deduped]
