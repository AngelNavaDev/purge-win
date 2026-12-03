"""Purge — System & Storage Manager entry point.

Verifies Windows Administrator (UAC) privileges at startup, requests elevation
when required, and launches the native Edge WebView2 desktop window.
"""

from __future__ import annotations

import ctypes
import logging
import os
import sys
from pathlib import Path

from core.api_bridge import PurgeAPI
from core.safety_manager import SafetyManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("purge.main")

_APP_ROOT = Path(__file__).resolve().parent
_UI_ENTRY = _APP_ROOT / "ui" / "index.html"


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

    if not _UI_ENTRY.is_file():
        raise FileNotFoundError(f"UI entry file not found: {_UI_ENTRY}")

    import webview

    api = PurgeAPI()
    window = webview.create_window(
        title="Purge — System & Storage Manager",
        url=_UI_ENTRY.as_uri(),
        js_api=api,
        width=1200,
        height=760,
        min_size=(960, 640),
        background_color="#0B0D12",
    )
    api.attach_window(window)
    webview.start(debug=False)


if __name__ == "__main__":
    main()
