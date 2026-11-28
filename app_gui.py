# -*- coding: utf-8 -*-
"""
Windows 应用级 VPN 智能分流管理器 - 现代 WebView 桌面宿主与本地 API 服务
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from network_engine import (
    MODE_CN_DIRECT,
    ProcessAwareSplitEngine,
    _extract_exe_from_lnk,
    get_user_desktop_dirs,
    is_autostart_enabled,
    scan_user_applications,
    set_autostart,
)
from icon_extractor import get_app_icon_uri
from tray_icon import SystemTrayGuardian, enable_high_dpi
from ui_page import HTML_TEMPLATE

UI_HOST = "127.0.0.1"
UI_PORT = 18905


def _find_app_browser() -> Optional[str]:
    """查找本地 Edge 或 Chrome，用于以独立桌面应用窗口（--app 模式）呈现 UI。"""
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ]
    for p in candidates:
        if p and os.path.exists(p):
            return p
    for exe in ("msedge.exe", "chrome.exe"):
        found = shutil.which(exe)
        if found:
            return found
    return None


def launch_desktop_window(url: str = f"http://{UI_HOST}:{UI_PORT}") -> None:
    """以无地址栏原生桌面窗口形式打开控制界面。"""
    browser = _find_app_browser()
    if browser:
        user_data_dir = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "data", "ui_profile"
        )
        os.makedirs(user_data_dir, exist_ok=True)
        subprocess.Popen(
            [
                browser,
                f"--app={url}",
                "--window-size=1080,760",
                f"--user-data-dir={user_data_dir}",
            ],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    else:
        webbrowser.open(url)


def _is_ui_server_alive() -> bool:
    try:
        with socket.create_connection((UI_HOST, UI_PORT), timeout=0.6):
            return True
    except OSError:
        return False


def _pick_exe_dialog() -> Optional[tuple[str, str]]:
    """在独立弹窗中直接点选桌面的软件快捷方式 (.lnk) 或程序 (.exe)。"""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    desktop_dirs = get_user_desktop_dirs()
    desktop_dir = desktop_dirs[0] if desktop_dirs else os.path.join(os.path.expanduser("~"), "Desktop")
    path = filedialog.askopenfilename(
        title="直接选择桌面快捷方式 (.lnk) 或软件程序 (.exe)",
        initialdir=desktop_dir if os.path.isdir(desktop_dir) else None,
        filetypes=[
            ("桌面软件快捷方式或程序 (*.lnk;*.exe)", "*.lnk *.exe"),
            ("可执行程序 (*.exe)", "*.exe"),
            ("所有文件 (*.*)", "*.*"),
        ],
    )
    root.destroy()
    if not path:
        return None
    if path.lower().endswith(".lnk"):
        parsed = _extract_exe_from_lnk(path)
        if parsed:
            exe_name, icon_src = parsed
            get_app_icon_uri(exe_name, full_path=icon_src)
            return exe_name, os.path.splitext(os.path.basename(path))[0]
        return None
    exe_name = os.path.basename(path).lower()
    get_app_icon_uri(exe_name, full_path=path)
    return exe_name, exe_name


def _export_config_dialog(rules: dict) -> Optional[str]:
    """弹出系统“另存为”文件夹选择框，将当前软件分流配置保存到用户指定位置。"""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    save_path = filedialog.asksaveasfilename(
        title="选择保存当前分流配置的文件夹与文件名",
        defaultextension=".json",
        initialfile="我的VPN应用分流配置.json",
        filetypes=[("分流配置文件 (*.json)", "*.json"), ("所有文件 (*.*)", "*.*")],
    )
    root.destroy()
    if not save_path:
        return None
    payload = {
        "app_rules": rules,
        "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    with open(save_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    return save_path


def _import_config_dialog() -> tuple[Optional[dict], Optional[str], Optional[str]]:
    """弹出系统文件选择框，一键读取并解析用户保存的配置文件。"""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    open_path = filedialog.askopenfilename(
        title="选择要导入的分流配置文件 (.json)",
        filetypes=[("分流配置文件 (*.json)", "*.json"), ("所有文件 (*.*)", "*.*")],
    )
    root.destroy()
    if not open_path:
        return None, None, None
    try:
        with open(open_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict) and isinstance(raw.get("app_rules"), dict):
            return raw["app_rules"], open_path, None
        if isinstance(raw, dict):
            return raw, open_path, None
        return None, open_path, "配置文件格式不正确"
    except Exception as exc:
        return None, open_path, str(exc)


class AppServerController:
    """管理分流引擎与本地控制 HTTP 服务。"""

    def __init__(self, auto_start_engine: bool = True, enable_tray: bool = True) -> None:
        self.engine = ProcessAwareSplitEngine()
        self.httpd: Optional[ThreadingHTTPServer] = None
        self._shutdown_event = threading.Event()
        self.tray: Optional[SystemTrayGuardian] = None

        if auto_start_engine:
            try:
                self.engine.start(enable_system_proxy=True)
            except Exception:
                pass

        if enable_tray:
            icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app_icon.ico")
            self.tray = SystemTrayGuardian(
                icon_path=icon_path,
                on_open_ui=lambda: launch_desktop_window(),
                on_toggle_engine=self.toggle_engine_state,
                on_exit=self.shutdown,
                is_engine_running=lambda: self.engine.is_running,
                on_system_shutdown=self.engine.emergency_restore_proxy,
            )
            self.tray.start()

    def toggle_engine_state(self) -> bool:
        if self.engine.is_running:
            self.engine.stop()
        else:
            self.engine.start(enable_system_proxy=True)
        return self.engine.is_running

    def build_state_payload(self, force_refresh: bool = False) -> dict:
        rules = self.engine.get_all_rules()
        raw_apps = scan_user_applications(extra_rules=rules, force_refresh=force_refresh)
        apps = []
        for a in raw_apps:
            exe = str(a["exe"])
            apps.append(
                {
                    "exe": exe,
                    "letter": a.get("letter", "#"),
                    "icon": a.get("icon", ""),
                    "display": a["display"],
                    "subtitle": a["subtitle"],
                    "category": a["category"],
                    "is_core": bool(a["is_core"]),
                    "is_running": bool(a["is_running"]),
                    "running": a["running"],
                    "mode": self.engine.get_app_mode(exe),
                }
            )

        topo = self.engine.topology
        vpn_str = (
            f"{topo.vpn_tun.name} ({topo.vpn_tun.ip})"
            if topo.vpn_tun
            else "未检测到（已启用直连保护）"
        )
        phys_str = (
            f"{topo.physical.ip} | 接口#{topo.physical.if_index}"
            if topo.physical
            else "未识别"
        )

        with self.engine._stats_lock:
            stats = dict(self.engine.stats)

        return {
            "running": self.engine.is_running,
            "vpn_online": self.engine.vpn_online,
            "autostart": is_autostart_enabled(),
            "topology": {"vpn_str": vpn_str, "phys_str": phys_str},
            "stats": stats,
            "logs": self.engine.get_recent_logs(),
            "apps": apps,
        }

    def start_server(self) -> None:
        controller = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _send_json(self, data: dict, status: int = 200) -> None:
                body = json.dumps(data, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def _read_json(self) -> dict:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return {}
                raw = self.rfile.read(length).decode("utf-8", errors="ignore")
                try:
                    return json.loads(raw)
                except Exception:
                    return {}

            def do_GET(self) -> None:
                if self.path == "/" or self.path.startswith("/?"):
                    import importlib
                    import ui_page
                    importlib.reload(ui_page)
                    body = ui_page.HTML_TEMPLATE.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/favicon.ico":
                    icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app_icon.ico")
                    if os.path.exists(icon_path):
                        with open(icon_path, "rb") as f:
                            data = f.read()
                        self.send_response(200)
                        self.send_header("Content-Type", "image/x-icon")
                        self.send_header("Content-Length", str(len(data)))
                        self.end_headers()
                        self.wfile.write(data)
                    else:
                        self.send_response(404)
                        self.end_headers()
                elif self.path == "/api/state" or self.path.startswith("/api/state?"):
                    parsed = urllib.parse.urlsplit(self.path)
                    qs = urllib.parse.parse_qs(parsed.query)
                    force_refresh = qs.get("refresh", ["0"])[0] in ("1", "true", "yes")
                    self._send_json(controller.build_state_payload(force_refresh=force_refresh))
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self) -> None:
                if self.path == "/api/set_mode":
                    body = self._read_json()
                    exe = str(body.get("exe", "")).strip().lower()
                    mode = str(body.get("mode", "")).strip()
                    if exe and mode:
                        controller.engine.set_app_mode(exe, mode)
                    self._send_json({"ok": True})
                elif self.path == "/api/toggle_engine":
                    if controller.engine.is_running:
                        controller.engine.stop()
                    else:
                        controller.engine.start(enable_system_proxy=True)
                    self._send_json({"ok": True, "running": controller.engine.is_running})
                elif self.path == "/api/apply_preset":
                    controller.engine.apply_recommended_preset()
                    self._send_json({"ok": True})
                elif self.path == "/api/export_config":
                    try:
                        saved_path = _export_config_dialog(controller.engine.get_all_rules())
                        if saved_path:
                            self._send_json({"ok": True, "path": saved_path})
                        else:
                            self._send_json({"ok": False, "cancelled": True})
                    except Exception as exc:
                        self._send_json({"ok": False, "error": str(exc)})
                elif self.path == "/api/import_config":
                    rules_dict, file_path, err = _import_config_dialog()
                    if err:
                        self._send_json({"ok": False, "error": err})
                    elif rules_dict is None:
                        self._send_json({"ok": False, "cancelled": True})
                    else:
                        cnt = controller.engine.replace_all_rules(rules_dict)
                        self._send_json({"ok": True, "path": file_path, "count": cnt})
                elif self.path == "/api/set_autostart":
                    body = self._read_json()
                    enabled = bool(body.get("enabled", False))
                    ok = set_autostart(enabled, os.path.abspath(__file__))
                    self._send_json({"ok": ok, "autostart": is_autostart_enabled()})
                elif self.path == "/api/test_ip":
                    res = controller.engine.test_dual_channel_ips()
                    self._send_json(res)
                elif self.path == "/api/pick_exe":
                    picked = _pick_exe_dialog()
                    if picked:
                        exe, label = picked
                        controller.engine.set_app_mode(exe, MODE_CN_DIRECT)
                        self._send_json({"exe": exe, "label": label})
                    else:
                        self._send_json({"exe": None})
                elif self.path == "/api/shutdown":
                    self._send_json({"ok": True})
                    threading.Thread(target=controller.shutdown, daemon=True).start()
                else:
                    self.send_response(404)
                    self.end_headers()

        self.httpd = ThreadingHTTPServer((UI_HOST, UI_PORT), Handler)
        self.httpd.daemon_threads = True
        self.httpd.serve_forever()

    def shutdown(self) -> None:
        time.sleep(0.25)
        if self.tray:
            self.tray.stop()
        self.engine.stop()
        if self.httpd:
            self.httpd.shutdown()
        self._shutdown_event.set()
        os._exit(0)


def main() -> None:
    enable_high_dpi()
    is_bg = "--background" in sys.argv
    if _is_ui_server_alive():
        if not is_bg:
            launch_desktop_window()
        return

    controller = AppServerController(auto_start_engine=True, enable_tray=True)

    def _on_term_signal(_signum: int, _frame: object) -> None:
        controller.engine.emergency_restore_proxy()
        if controller.tray:
            controller.tray.stop()
        os._exit(0)

    for _sig_name in ("SIGTERM", "SIGINT", "SIGBREAK"):
        _sig = getattr(signal, _sig_name, None)
        if _sig is not None:
            try:
                signal.signal(_sig, _on_term_signal)
            except Exception:
                pass

    if not is_bg:
        threading.Timer(0.35, launch_desktop_window).start()

    try:
        controller.start_server()
    except KeyboardInterrupt:
        if controller.tray:
            controller.tray.stop()
        controller.engine.stop()


if __name__ == "__main__":
    main()
