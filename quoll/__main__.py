"""
Start Quoll:  python -m quoll

The engine runs on a background thread. The window (pywebview) needs the main
thread. --no-window serves the interface for a normal browser instead.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import socket
import sys
import threading
from pathlib import Path

import uvicorn

from . import __version__
from .engine import Engine
from .server import create_app

ICON = Path(__file__).resolve().parent / "web" / "icon.png"


def _default_ui_host() -> str:
    return os.environ.get("QUOLL_UI_HOST", "").strip() or ("0.0.0.0" if os.environ.get("PORT", "").strip() else "127.0.0.1")


def _default_ui_port() -> int:
    for name in ("QUOLL_UI_PORT", "PORT"):
        value = os.environ.get(name, "").strip()
        if value:
            try:
                return int(value)
            except ValueError:
                pass
    return 8001


def parse_args():
    p = argparse.ArgumentParser(prog="quoll", description="Quoll Proxy")
    p.add_argument("--host", default="127.0.0.1", help="address the proxy listens on (loopback only)")
    p.add_argument("--proxy-port", type=int, default=int(os.environ.get("QUOLL_PROXY_PORT", "8081") or 8081))
    p.add_argument("--ui-host", default=_default_ui_host(), help="address the interface listens on")
    p.add_argument("--ui-port", type=int, default=_default_ui_port(), help="port for the interface (0: any free one)")
    p.add_argument("--data-dir", default=os.environ.get("QUOLL_DATA_DIR", "").strip() or "~/.quoll-proxy",
                   help="certificates, settings, saved traffic and runs, browser profile")
    p.add_argument("--no-window", action="store_true", help="print the address instead of opening a window")
    p.add_argument("--add-launcher", action="store_true", help="add Quoll to the app menu (Linux)")
    p.add_argument("--version", action="version", version=__version__)
    return p.parse_args()


class Backend(threading.Thread):
    """Proxy, browser control and API, all on one event loop."""

    def __init__(self, args):
        super().__init__(daemon=True)
        self.args = args
        self.ready = threading.Event()
        self.error: Exception | None = None
        self.server: uvicorn.Server | None = None
        self.url = ""

    def run(self):
        try:
            asyncio.run(self._main())
        except Exception as exc:
            self.error = exc
        finally:
            self.ready.set()

    async def _main(self):
        a = self.args
        if a.host.strip("[]").lower() not in ("127.0.0.1", "localhost", "::1") and \
                os.environ.get("QUOLL_ALLOW_PUBLIC_PROXY", "").strip().lower() not in ("1", "true", "yes"):
            raise RuntimeError("The proxy listener must stay on loopback (127.0.0.1). "
                               "Only set QUOLL_ALLOW_PUBLIC_PROXY=1 if you really mean to expose it.")
        ui_host = a.ui_host.strip()
        if ui_host.lower() not in ("127.0.0.1", "localhost", "::1") and not os.environ.get("QUOLL_UI_TOKEN", "").strip():
            print("WARNING: the interface is bound to a public address without QUOLL_UI_TOKEN. "
                  "Anyone who can reach it controls the proxy, cookies and API keys. Set QUOLL_UI_TOKEN.",
                  flush=True)
        family = socket.AF_INET6 if ":" in ui_host else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0 if os.name == "nt" else 1)
        sock.bind((ui_host, a.ui_port))
        port = sock.getsockname()[1]
        engine = Engine(a.host, a.proxy_port, a.data_dir)
        # The key can come from the environment instead of being typed in.
        if os.environ.get("QUOLL_BASE_URL"):
            engine.provider.base_url = os.environ["QUOLL_BASE_URL"]
        if os.environ.get("QUOLL_MODEL"):
            engine.provider.model = os.environ["QUOLL_MODEL"]
        if os.environ.get("QUOLL_API_KEY"):
            engine.provider.api_key = os.environ["QUOLL_API_KEY"]
        try:
            await engine.start(port)
        except OSError as exc:
            raise RuntimeError(f"Port {a.proxy_port} is in use (is Burp or another Quoll running?). "
                               "Start with --proxy-port 8082.") from exc
        app = create_app(engine, ui_host, port)
        self.server = uvicorn.Server(uvicorn.Config(
            app, log_level="warning", timeout_graceful_shutdown=2, ws_max_size=1_000_000,
            proxy_headers=True))
        self.server.install_signal_handlers = lambda: None
        shown = "127.0.0.1" if ui_host in ("0.0.0.0", "::") else ui_host
        self.url = f"http://{shown}:{port}/"
        asyncio.get_running_loop().call_later(0.4, self.ready.set)
        try:
            await self.server.serve(sockets=[sock])
        finally:
            await engine.stop()

    def close(self):
        if self.server:
            self.server.should_exit = True
        self.join(timeout=12)


def fix_qt_downloads():
    """pywebview saves downloads with setPath(), which Qt 6 removed. Without this
    the whole app aborts when the certificate is downloaded."""
    from qtpy.QtWidgets import QFileDialog
    from webview.platforms import qt

    def on_download_requested(self, download):
        # An exception that leaves a Qt callback kills the process, so catch them here.
        try:
            folder = Path.home() / "Downloads"
            start = (folder if folder.is_dir() else Path.home()) / download.suggestedFileName()
            path, _ = QFileDialog.getSaveFileName(self, "Save file", str(start))
            if not path:
                download.cancel()
                return
            download.setDownloadDirectory(os.path.dirname(path))
            download.setDownloadFileName(os.path.basename(path))
            download.accept()
        except Exception as exc:
            print(f"Couldn't save the download ({exc}).")

    qt.BrowserView.on_download_requested = on_download_requested


def name_the_app():
    """Tell the Linux desktop which app this is. Otherwise the window is called __main__.py."""
    from qtpy.QtCore import QCoreApplication
    from qtpy.QtGui import QGuiApplication
    os.environ["RESOURCE_NAME"] = "quoll"          # X11
    QCoreApplication.setApplicationName("Quoll")
    QGuiApplication.setDesktopFileName("quoll")    # Wayland: the launcher's file name


def add_launcher() -> Path:
    """Put Quoll in the Linux app menu, for this user only."""
    start = Path(__file__).resolve().parent.parent / "start.sh"
    command = str(start).replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$").replace("%", "%%")
    folder = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "applications"
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / "quoll.desktop"
    file.write_text("[Desktop Entry]\nType=Application\nName=Quoll\nComment=Web security proxy you share with an AI\n"
                    f'Exec="{command}"\nIcon={ICON}\nTerminal=false\nCategories=Development;Security;\n'
                    "StartupWMClass=Quoll\n", "utf-8")
    return file


def main():
    args = parse_args()
    if args.add_launcher:
        if not sys.platform.startswith("linux"):
            sys.exit("--add-launcher is for Linux only.")
        print(f"Quoll is in your app menu now. To undo this, delete {add_launcher()}")
        return
    backend = Backend(args)
    backend.start()
    backend.ready.wait(30)
    if backend.error or not backend.url:
        sys.exit(f"Quoll couldn't start. {backend.error or ''}")
    print(f"Proxy on {args.host}:{args.proxy_port}   Interface at {backend.url}")

    window = not args.no_window
    if window:
        try:
            import webview
            webview.settings["ALLOW_DOWNLOADS"] = True   # for the certificate
            if sys.platform.startswith("linux"):
                fix_qt_downloads()
                name_the_app()
            webview.create_window("Quoll", backend.url, width=1440, height=900,
                                  min_size=(1040, 680), background_color="#231A1C")
            webview.start(gui="qt" if sys.platform.startswith("linux") else None, icon=str(ICON))
        except Exception as exc:
            print(f"Couldn't open the window ({exc}). Open the address above in a browser instead.")
            window = False
    if not window:
        try:
            while backend.is_alive():
                backend.join(0.5)
        except KeyboardInterrupt:
            pass
    backend.close()


if __name__ == "__main__":
    main()
