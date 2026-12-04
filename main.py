"""Purge — System & Storage Manager entry point.

Verifies Windows Administrator (UAC) privileges at startup, requests elevation
when required, and launches the native Edge WebView2 desktop window.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
import threading
import time
from pathlib import Path

from core.api_bridge import PurgeAPI
from core.safety_manager import SafetyManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("purge.main")

_APP_ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
_UI_ENTRY = _APP_ROOT / "ui" / "index.html"
_ICON_PATH = _APP_ROOT / "assets" / "purge.ico"
_APP_USER_MODEL_ID = "LegacyTechSolutions.Purge.v1.1"
_WINDOW_TITLE = "Purge — System & Storage Manager"


def apply_win32_icon(window_title: str, ico_path: str) -> None:
    """Apply big (32x32) and small (16x16) Win32 icons to the WebView2 window."""
    if os.name != "nt" or not ico_path or not os.path.isfile(ico_path):
        return

    user32 = ctypes.windll.user32
    hwnd = 0
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        hwnd = user32.FindWindowW(None, window_title)
        if hwnd:
            break
        time.sleep(0.05)

    if not hwnd:
        logger.debug("apply_win32_icon: window '%s' not found within 3s.", window_title)
        return

    image_icon = 1
    lr_loadfromfile = 0x00000010
    wm_seticon = 0x0080
    icon_big = 1
    icon_small = 0
    gclp_hicon = -14
    gclp_hiconsm = -34

    hicon_big = user32.LoadImageW(None, ico_path, image_icon, 32, 32, lr_loadfromfile)
    hicon_small = user32.LoadImageW(None, ico_path, image_icon, 16, 16, lr_loadfromfile)

    if hicon_big:
        user32.SendMessageW(hwnd, wm_seticon, icon_big, hicon_big)
        set_class_ptr = getattr(user32, "SetClassLongPtrW", user32.SetClassLongW)
        set_class_ptr(hwnd, gclp_hicon, hicon_big)
    if hicon_small:
        user32.SendMessageW(hwnd, wm_seticon, icon_small, hicon_small)
        set_class_ptr = getattr(user32, "SetClassLongPtrW", user32.SetClassLongW)
        set_class_ptr(hwnd, gclp_hiconsm, hicon_small)


def _ensure_uac_elevation() -> None:
    """Elevate to Windows Administrator via UAC unless `--no-elevate` is passed."""
    if "--no-elevate" in sys.argv or os.name != "nt":
        return

    if SafetyManager.is_admin():
        return

    logger.info("Requesting UAC Administrator elevation...")
    params = " ".join(f'"{arg}"' if " " in arg else arg for arg in sys.argv)
    try:
        result = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            sys.executable,
            params,
            str(_APP_ROOT),
            1,
        )
        if int(result) > 32:
            sys.exit(0)
        logger.warning("UAC elevation was declined or failed (code=%s).", result)
    except (AttributeError, OSError) as exc:
        logger.warning("Unable to request UAC elevation: %s", exc)


def main() -> None:
    """Bootstrap PurgeAPI and launch the pywebview desktop window."""
    _ensure_uac_elevation()

    if os.name == "nt":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                _APP_USER_MODEL_ID
            )
        except (AttributeError, OSError) as exc:
            logger.debug("Could not set AppUserModelID: %s", exc)

    if not _UI_ENTRY.is_file():
        raise FileNotFoundError(f"UI entry file not found: {_UI_ENTRY}")

    import webview

    icon_str = str(_ICON_PATH) if _ICON_PATH.is_file() else None
    api = PurgeAPI()
    window = webview.create_window(
        title=_WINDOW_TITLE,
        url=_UI_ENTRY.as_uri(),
        js_api=api,
        width=1200,
        height=760,
        min_size=(960, 640),
        background_color="#0B0D12",
    )
    if os.name == "nt" and icon_str:
        window.events.shown += lambda: threading.Thread(
            target=apply_win32_icon,
            args=(_WINDOW_TITLE, icon_str),
            daemon=True,
        ).start()
    api.attach_window(window)
    webview.start(debug=False, icon=icon_str)


if __name__ == "__main__":
    main()
