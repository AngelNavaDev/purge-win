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
from pathlib import Path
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
DEFAULT_CATEGORIES_PATH: Final[Path] = (
    Path(__file__).resolve().parent.parent / "config" / "categories.json"
)
_WINGET_ROW_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?P<name>.+?)\s{2,}(?P<id>[^\s]+)\s+(?P<version>[^\s]+)(?:\s+.*)?$"
)
_SILENT_FLAG_RE: Final[re.Pattern[str]] = re.compile(
    r"(?:^|\s)[/-](?:s|silent|verysilent|qn|quiet)\b", re.IGNORECASE
)
_WINGET_FRAMEWORK_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?:MSIX\\)?Microsoft\.(?:VCLibs|UI\.Xaml|NET\.Native|WindowsAppRuntime|Services\.Store\.Engagement)",
    re.IGNORECASE,
)
_EXE_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r'^"([^"]+)"|^([^\s]+\.exe)\b', re.IGNORECASE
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
    requires_interaction: bool = False
    category: str = "General / Otros"
    is_critical: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize the application entry to a JSON-compatible dictionary."""
        return asdict(self)


class AppScanner:
    """Concurrent scanner for Registry, UWP/Appx, and Winget applications."""

    def __init__(
        self,
        safety_manager: SafetyManager,
        audit_logger: AuditLogger | None = None,
        categories_path: Path | str | None = None,
    ) -> None:
        """Initialize the scanner with safety, optional audit, and category rules."""
        self._safety_manager = safety_manager
        self._audit_logger = audit_logger
        self._categories_path = (
            Path(categories_path)
            if categories_path is not None
            else DEFAULT_CATEGORIES_PATH
        )
        self._default_category, self._critical_category, self._category_rules = (
            self._load_categories()
        )

    def _load_categories(
        self,
    ) -> tuple[str, str, list[dict[str, Any]]]:
        """Load category classification rules from `config/categories.json`."""
        default_cat = "General / Otros"
        critical_cat = "Sistema y Runtimes Críticos"
        rules: list[dict[str, Any]] = []

        if self._categories_path.is_file():
            try:
                raw = json.loads(self._categories_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    default_cat = str(raw.get("default_category") or default_cat)
                    critical_cat = str(raw.get("critical_category") or critical_cat)
                    for entry in raw.get("categories", []):
                        if isinstance(entry, dict) and entry.get("name"):
                            rules.append(
                                {
                                    "name": str(entry["name"]),
                                    "keywords": [
                                        str(k).casefold()
                                        for k in entry.get("keywords", [])
                                        if str(k).strip()
                                    ],
                                    "publishers": [
                                        str(p).casefold()
                                        for p in entry.get("publishers", [])
                                        if str(p).strip()
                                    ],
                                    "path_keywords": [
                                        str(pk).casefold()
                                        for pk in entry.get("path_keywords", [])
                                        if str(pk).strip()
                                    ],
                                }
                            )
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Failed to load categories.json: %s", exc)
        return default_cat, critical_cat, rules

    def _classify_app(
        self,
        name: str,
        publisher: str,
        install_location: str,
        is_protected: bool,
        is_system_component: bool = False,
    ) -> tuple[str, bool]:
        """Return `(category, is_critical)` for an installed application."""
        if is_protected or is_system_component:
            return self._critical_category, True

        n_fold = (name or "").casefold()
        p_fold = (publisher or "").casefold()
        loc_fold = (install_location or "").casefold()

        for rule in self._category_rules:
            matched = (
                any(kw in n_fold for kw in rule["keywords"])
                or any(pub in p_fold for pub in rule["publishers"])
                or (loc_fold and any(pk in loc_fold for pk in rule["path_keywords"]))
            )
            if matched:
                cat_name = rule["name"]
                return cat_name, (cat_name == self._critical_category)

        return self._default_category, False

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

    @staticmethod
    def _requires_interaction(
        uninstall_string: str,
        quiet_uninstall_string: str,
        source: AppSource,
    ) -> bool:
        """Return True if the app lacks a quiet uninstaller or known silent flags."""
        if quiet_uninstall_string.strip() or source in ("UWP", "WINGET"):
            return False
        cmd = uninstall_string.strip()
        if not cmd:
            return False
        lower_cmd = cmd.casefold()
        if "msiexec" in lower_cmd or "unins0" in lower_cmd:
            return False
        if _SILENT_FLAG_RE.search(lower_cmd):
            return False
        return True

    @staticmethod
    def _forbidden_dir_roots() -> tuple[set[str], str]:
        """Return exact forbidden root directories and the Windows root prefix."""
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

    @classmethod
    def _validate_app_dir(cls, raw_path: str) -> Path | None:
        """Validate that a directory exists and is not a drive root or system/shared root."""
        cleaned = (raw_path or "").strip().strip('"')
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

        forbidden_exact, win_norm = cls._forbidden_dir_roots()
        if norm == win_norm or norm.startswith(win_norm + os.sep):
            return None
        if norm in forbidden_exact:
            return None

        candidate = Path(abs_path)
        try:
            if candidate.is_dir():
                return candidate
        except OSError:
            return None
        return None

    @classmethod
    def _extract_dir_from_command(cls, raw_cmd: str) -> Path | None:
        """Extract and validate a parent directory from DisplayIcon or UninstallString."""
        text = (raw_cmd or "").strip()
        if not text:
            return None
        # Strip trailing icon index like ",0" or ",-101"
        text = re.sub(r",\s*-?\d+$", "", text).strip()

        exe_str = ""
        match = _EXE_PATH_RE.match(text)
        if match:
            exe_str = (match.group(1) or match.group(2) or "").strip()
        else:
            stripped = text.strip('"')
            if os.path.splitext(stripped)[1]:
                exe_str = stripped

        if not exe_str:
            return None
        parent = os.path.dirname(os.path.expandvars(exe_str))
        return cls._validate_app_dir(parent)

    @classmethod
    def _resolve_app_dir(
        cls,
        name: str,
        install_location: str,
        display_icon: str = "",
        uninstall_string: str = "",
    ) -> Path | None:
        """Resolve a safe, verifiable installation directory for size calculation."""
        for candidate in (
            cls._validate_app_dir(install_location),
            cls._extract_dir_from_command(display_icon),
            cls._extract_dir_from_command(uninstall_string),
        ):
            if candidate is not None:
                return candidate

        # Fallback for Winget/UWP entries lacking InstallLocation
        clean_name = re.sub(r'[<>:"/\\|?*]', "", name).strip()
        if len(clean_name) >= 3:
            for env_var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
                base = os.environ.get(env_var, "").strip()
                if not base:
                    continue
                if env_var == "LOCALAPPDATA":
                    base = os.path.join(base, "Programs")
                guess = cls._validate_app_dir(os.path.join(base, clean_name))
                if guess is not None:
                    return guess
        return None

    @staticmethod
    def _calc_dir_size_bytes(root_dir: Path, max_depth: int = 4) -> int:
        """Calculate directory size iteratively via os.scandir with depth and cache exclusions."""
        excluded_dirs = {"node_modules", ".git", "cache", "temp", "logs", "__pycache__"}
        total = 0
        stack: list[tuple[Path | str, int]] = [(root_dir, 0)]
        while stack:
            current, depth = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                            elif entry.is_dir(follow_symlinks=False) and depth < max_depth:
                                if entry.name.casefold() in excluded_dirs:
                                    continue
                                stack.append((entry.path, depth + 1))
                        except OSError:
                            continue
            except OSError:
                continue
        return total

    def _scan_registry_hive(
        self,
        hive: int,
        subkey_path: str,
        access_flags: int,
        hive_label: str,
        include_system: bool = False,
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
                        if not include_system and sys_component:
                            continue

                        display_icon = self._read_reg_str(app_key, "DisplayIcon")
                        resolved_dir = self._resolve_app_dir(
                            name=display_name,
                            install_location=install_location,
                            display_icon=display_icon,
                            uninstall_string=uninstall_str,
                        )
                        effective_location = (
                            str(resolved_dir) if resolved_dir is not None else install_location
                        )

                        safety = self._safety_manager.is_app_protected(
                            name=display_name,
                            publisher=publisher,
                            install_location=effective_location,
                            is_system_component=sys_component,
                        )
                        is_protected = self._safety_manager.is_whitelisted(
                            name=display_name,
                            publisher=publisher,
                            install_location=effective_location,
                            is_system_component=sys_component,
                        )
                        requires_interaction = self._requires_interaction(
                            uninstall_str, quiet_uninstall_str, "REGISTRY"
                        )
                        category, is_critical = self._classify_app(
                            name=display_name,
                            publisher=publisher,
                            install_location=effective_location,
                            is_protected=is_protected,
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
                                install_location=effective_location,
                                source="REGISTRY",
                                is_protected=is_protected,
                                protection_reason=safety.reason,
                                requires_interaction=requires_interaction,
                                category=category,
                                is_critical=is_critical,
                            )
                        )
                except OSError:
                    continue
        finally:
            winreg.CloseKey(root_key)

        return apps

    def _scan_uwp_packages(self, include_system: bool = False) -> list[InstalledApp]:
        """Query installed UWP/Appx packages silently via PowerShell."""
        if os.name != "nt":
            return []

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        framework_filter = "" if include_system else "Where-Object { -not $_.IsFramework } | "
        ps_script = (
            "Get-AppxPackage | "
            f"{framework_filter}"
            "Select-Object Name, PackageFullName, Publisher, Version, "
            "InstallLocation, NonRemovable, IsFramework | ConvertTo-Json -Compress"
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
            is_framework = bool(entry.get("IsFramework", False))
            if not include_system and is_framework:
                continue

            safety = self._safety_manager.is_app_protected(
                name=name,
                publisher=publisher,
                install_location=install_location,
                is_system_component=non_removable or is_framework,
            )
            category, is_critical = self._classify_app(
                name=name,
                publisher=publisher,
                install_location=install_location,
                is_protected=safety.protected,
                is_system_component=non_removable or is_framework,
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
                        "Windows NonRemovable/Framework Appx package."
                        if (non_removable or is_framework) and not safety.reason
                        else safety.reason
                    ),
                    requires_interaction=False,
                    category=category,
                    is_critical=is_critical,
                )
            )
        return apps

    def _scan_winget_packages(self, include_system: bool = False) -> list[InstalledApp]:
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

            is_framework = bool(
                _WINGET_FRAMEWORK_RE.match(pkg_id) or _WINGET_FRAMEWORK_RE.match(name)
            )
            if not include_system and is_framework:
                continue

            resolved_dir = self._resolve_app_dir(name=name, install_location="")
            effective_location = str(resolved_dir) if resolved_dir is not None else ""

            safety = self._safety_manager.is_app_protected(
                name=name,
                install_location=effective_location,
                is_system_component=is_framework,
            )
            quiet_cmd = (
                f'winget uninstall --id "{pkg_id}" --exact --silent '
                "--disable-interactivity"
            )
            category, is_critical = self._classify_app(
                name=name,
                publisher="",
                install_location=effective_location,
                is_protected=safety.protected,
                is_system_component=is_framework,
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
                    install_location=effective_location,
                    source="WINGET",
                    is_protected=safety.protected,
                    protection_reason=safety.reason,
                    winget_id=pkg_id,
                    requires_interaction=False,
                    category=category,
                    is_critical=is_critical,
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

            # Preserve winget_id and install_location if either record has it
            if app.winget_id and not existing.winget_id:
                existing.winget_id = app.winget_id
                existing.requires_interaction = False
            if app.install_location and not existing.install_location:
                existing.install_location = app.install_location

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
                    app.requires_interaction = False
                if existing.estimated_size_bytes > app.estimated_size_bytes:
                    app.estimated_size_bytes = existing.estimated_size_bytes
                if existing.publisher and not app.publisher:
                    app.publisher = existing.publisher
                if existing.install_location and not app.install_location:
                    app.install_location = existing.install_location
                by_key[key] = app

        result = list(by_key.values())
        result.sort(key=lambda item: (item.is_protected, item.name.casefold()))
        return result

    def _populate_missing_sizes(self, apps: list[InstalledApp]) -> None:
        """Compute real disk sizes concurrently for apps missing EstimatedSize."""
        targets: list[tuple[InstalledApp, Path]] = []
        for app in apps:
            if app.estimated_size_bytes > 0 or not app.install_location:
                continue
            valid_dir = self._validate_app_dir(app.install_location)
            if valid_dir is not None:
                targets.append((app, valid_dir))

        if not targets:
            return

        with ThreadPoolExecutor(max_workers=min(8, len(targets))) as executor:
            future_map = {
                executor.submit(self._calc_dir_size_bytes, folder): app
                for app, folder in targets
            }
            for future in as_completed(future_map):
                app = future_map[future]
                try:
                    size_bytes = future.result()
                    if size_bytes > 0:
                        app.estimated_size_bytes = size_bytes
                except Exception as exc:
                    logger.debug("Size scan failed for '%s': %s", app.name, exc)

    def scan_registry_fast(self, include_system: bool = True) -> list[InstalledApp]:
        """Phase 1 (<200ms): Scan Registry hives only without disk-size walks or Winget."""
        if winreg is None:
            return []

        tasks = [
            (
                "HKLM_64",
                lambda: self._scan_registry_hive(
                    winreg.HKEY_LOCAL_MACHINE,
                    _UNINSTALL_SUBKEY,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                    "HKLM64",
                    include_system=include_system,
                ),
            ),
            (
                "HKLM_32",
                lambda: self._scan_registry_hive(
                    winreg.HKEY_LOCAL_MACHINE,
                    _UNINSTALL_SUBKEY,
                    winreg.KEY_READ | winreg.KEY_WOW64_32KEY,
                    "HKLM32",
                    include_system=include_system,
                ),
            ),
            (
                "HKCU",
                lambda: self._scan_registry_hive(
                    winreg.HKEY_CURRENT_USER,
                    _UNINSTALL_SUBKEY,
                    winreg.KEY_READ,
                    "HKCU",
                    include_system=include_system,
                ),
            ),
        ]
        collected: list[InstalledApp] = []
        with ThreadPoolExecutor(max_workers=3) as executor:
            future_map = {executor.submit(fn): label for label, fn in tasks}
            for future in as_completed(future_map):
                label = future_map[future]
                try:
                    collected.extend(future.result())
                except Exception as exc:
                    logger.warning("Fast registry scan '%s' failed: %s", label, exc)
        deduped = self._deduplicate_apps(collected)
        if self._audit_logger:
            cached_sizes = self._audit_logger.get_cached_app_sizes()
            if cached_sizes:
                for app in deduped:
                    if app.estimated_size_bytes <= 0 and app.id in cached_sizes:
                        app.estimated_size_bytes = cached_sizes[app.id]
        return deduped

    def enrich_apps_async(
        self,
        base_apps: list[InstalledApp],
        include_uwp: bool = True,
        include_winget: bool = True,
        include_system: bool = True,
    ) -> list[InstalledApp]:
        """Phase 2: Concurrently resolve missing disk sizes, UWP, and Winget packages."""
        start_time = time.perf_counter()
        extra_apps: list[InstalledApp] = []

        with ThreadPoolExecutor(max_workers=3) as executor:
            futures: list[Any] = [
                executor.submit(self._populate_missing_sizes, base_apps)
            ]
            if include_uwp:
                futures.append(
                    executor.submit(self._scan_uwp_packages, include_system)
                )
            if include_winget:
                futures.append(
                    executor.submit(self._scan_winget_packages, include_system)
                )

            for future in as_completed(futures):
                try:
                    res = future.result()
                    if isinstance(res, list):
                        extra_apps.extend(res)
                except Exception as exc:
                    logger.warning("Background app enrichment worker failed: %s", exc)

        merged = self._deduplicate_apps([*base_apps, *extra_apps])
        self._populate_missing_sizes(merged)
        duration_ms = int((time.perf_counter() - start_time) * 1000)
        if self._audit_logger:
            self._audit_logger.upsert_app_sizes(
                {
                    app.id: app.estimated_size_bytes
                    for app in merged
                    if app.id and app.estimated_size_bytes > 0
                }
            )
            self._audit_logger.log_scan(
                scan_type="APPS",
                items_found=len(merged),
                total_bytes=sum(app.estimated_size_bytes for app in merged),
                duration_ms=duration_ms,
            )
        return merged

    def scan_installed_apps(
        self,
        include_uwp: bool = True,
        include_winget: bool = True,
        include_system: bool = True,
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
                            include_system=include_system,
                        ),
                    ),
                    (
                        "HKLM_32",
                        lambda: self._scan_registry_hive(
                            winreg.HKEY_LOCAL_MACHINE,
                            _UNINSTALL_SUBKEY,
                            winreg.KEY_READ | winreg.KEY_WOW64_32KEY,
                            "HKLM32",
                            include_system=include_system,
                        ),
                    ),
                    (
                        "HKCU",
                        lambda: self._scan_registry_hive(
                            winreg.HKEY_CURRENT_USER,
                            _UNINSTALL_SUBKEY,
                            winreg.KEY_READ,
                            "HKCU",
                            include_system=include_system,
                        ),
                    ),
                ]
            )

        if include_uwp:
            tasks.append(("UWP", lambda: self._scan_uwp_packages(include_system=include_system)))
        if include_winget:
            tasks.append(("WINGET", lambda: self._scan_winget_packages(include_system=include_system)))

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
        self._populate_missing_sizes(deduped)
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
