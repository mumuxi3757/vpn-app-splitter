# -*- coding: utf-8 -*-
"""
Windows 原生右下角系统托盘图标与高分屏 DPI 感知守护模块。
使用纯 ctypes 调用 Win32 API（零第三方依赖），实现关闭主窗口后自动隐藏到右下角托盘继续保持分流。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import threading
from typing import Callable, Optional

_user32 = ctypes.WinDLL("user32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

WM_DESTROY = 0x0002
WM_QUERYENDSESSION = 0x0011
WM_ENDSESSION = 0x0016
WM_COMMAND = 0x0111
WM_USER = 0x0400
WM_TRAYICON = WM_USER + 20
WM_LBUTTONUP = 0x0202
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205

NIM_ADD = 0x00000000
NIM_MODIFY = 0x00000001
NIM_DELETE = 0x00000002

NIF_MESSAGE = 0x00000001
NIF_ICON = 0x00000002
NIF_TIP = 0x00000004

IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
IDI_APPLICATION = 32512

MF_STRING = 0x00000000
MF_SEPARATOR = 0x00000800
TPM_LEFTALIGN = 0x0000
TPM_BOTTOMALIGN = 0x0020
TPM_RIGHTBUTTON = 0x0002

ID_MENU_OPEN = 1001
ID_MENU_TOGGLE = 1002
ID_MENU_EXIT = 1003

WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.UINT),
        ("style", wt.UINT),
        ("lpfnWndProc", WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
        ("hIconSm", wt.HICON),
    ]


class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("hWnd", wt.HWND),
        ("uID", wt.UINT),
        ("uFlags", wt.UINT),
        ("uCallbackMessage", wt.UINT),
        ("hIcon", wt.HICON),
        ("szTip", wt.WCHAR * 128),
        ("dwState", wt.DWORD),
        ("dwStateMask", wt.DWORD),
        ("szInfo", wt.WCHAR * 256),
        ("uVersion", wt.UINT),
        ("szInfoTitle", wt.WCHAR * 64),
        ("dwInfoFlags", wt.DWORD),
        ("guidItem", ctypes.c_byte * 16),
        ("hBalloonIcon", wt.HICON),
    ]


_user32.DefWindowProcW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
_user32.DefWindowProcW.restype = ctypes.c_ssize_t
_user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
_user32.RegisterClassExW.restype = wt.ATOM
_user32.CreateWindowExW.argtypes = [
    wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD,
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wt.HWND, wt.HMENU, wt.HINSTANCE, wt.LPVOID,
]
_user32.CreateWindowExW.restype = wt.HWND
_user32.LoadImageW.argtypes = [wt.HINSTANCE, wt.LPCWSTR, wt.UINT, ctypes.c_int, ctypes.c_int, wt.UINT]
_user32.LoadImageW.restype = wt.HANDLE
_user32.LoadIconW.argtypes = [wt.HINSTANCE, wt.LPCWSTR]
_user32.LoadIconW.restype = wt.HICON
_user32.CreatePopupMenu.restype = wt.HMENU
_user32.AppendMenuW.argtypes = [wt.HMENU, wt.UINT, ctypes.c_size_t, wt.LPCWSTR]
_user32.AppendMenuW.restype = wt.BOOL
_user32.TrackPopupMenu.argtypes = [wt.HMENU, wt.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wt.HWND, wt.LPVOID]
_user32.TrackPopupMenu.restype = wt.BOOL
_user32.DestroyMenu.argtypes = [wt.HMENU]
_user32.GetCursorPos.argtypes = [ctypes.POINTER(wt.POINT)]
_user32.SetForegroundWindow.argtypes = [wt.HWND]
_user32.PostMessageW.argtypes = [wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM]
_user32.PostQuitMessage.argtypes = [ctypes.c_int]
_user32.GetMessageW.argtypes = [ctypes.POINTER(wt.MSG), wt.HWND, wt.UINT, wt.UINT]
_user32.TranslateMessage.argtypes = [ctypes.POINTER(wt.MSG)]
_user32.DispatchMessageW.argtypes = [ctypes.POINTER(wt.MSG)]
_shell32.Shell_NotifyIconW.argtypes = [wt.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
_shell32.Shell_NotifyIconW.restype = wt.BOOL
_kernel32.GetModuleHandleW.argtypes = [wt.LPCWSTR]
_kernel32.GetModuleHandleW.restype = wt.HINSTANCE
_kernel32.SetProcessShutdownParameters.argtypes = [wt.DWORD, wt.DWORD]
_kernel32.SetProcessShutdownParameters.restype = wt.BOOL


def enable_high_dpi() -> None:
    """启用 Windows 高分屏 Per-Monitor DPI 感知，防止字体和菜单模糊。"""
    try:
        shcore = ctypes.WinDLL("shcore", use_last_error=True)
        shcore.SetProcessDpiAwareness(2)  # PROCESS_PER_MONITOR_DPI_AWARE
    except Exception:
        try:
            _user32.SetProcessDPIAware()
        except Exception:
            pass


class SystemTrayGuardian:
    """Windows 右下角系统托盘图标控制器（后台常驻守护）。"""

    def __init__(
        self,
        icon_path: str,
        on_open_ui: Callable[[], None],
        on_toggle_engine: Callable[[], bool],
        on_exit: Callable[[], None],
        is_engine_running: Callable[[], bool],
        on_system_shutdown: Optional[Callable[[], None]] = None,
    ) -> None:
        self._icon_path = icon_path
        self._on_open_ui = on_open_ui
        self._on_toggle_engine = on_toggle_engine
        self._on_exit = on_exit
        self._is_engine_running = is_engine_running
        self._on_system_shutdown = on_system_shutdown
        self._hwnd: Optional[int] = None
        self._thread: Optional[threading.Thread] = None
        self._wnd_proc_ref = None
        self._nid: Optional[NOTIFYICONDATAW] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="TrayGuardianThread")
        self._thread.start()

    def stop(self) -> None:
        if self._hwnd:
            try:
                if self._nid:
                    _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
                _user32.PostMessageW(self._hwnd, WM_DESTROY, 0, 0)
            except Exception:
                pass

    def _show_context_menu(self, hwnd: int) -> None:
        menu = _user32.CreatePopupMenu()
        if not menu:
            return
        try:
            running = self._is_engine_running()
            toggle_text = "⏸ 暂停应用分流" if running else "▶ 开启应用分流"
            _user32.AppendMenuW(menu, MF_STRING, ID_MENU_OPEN, "🖥 打开分流设置主界面")
            _user32.AppendMenuW(menu, MF_STRING, ID_MENU_TOGGLE, toggle_text)
            _user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
            _user32.AppendMenuW(menu, MF_STRING, ID_MENU_EXIT, "❌ 彻底退出并还原网络")

            pt = wt.POINT()
            _user32.GetCursorPos(ctypes.byref(pt))
            _user32.SetForegroundWindow(hwnd)
            _user32.TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                hwnd,
                None,
            )
        finally:
            _user32.DestroyMenu(menu)

    def _run_loop(self) -> None:
        try:
            # 提高关机消息接收优先级，确保在进程被强杀前同步还原系统代理
            _kernel32.SetProcessShutdownParameters(0x03FF, 0)
        except Exception:
            pass
        hinst = _kernel32.GetModuleHandleW(None)
        class_name = "VPNAppSplitterTrayClass"

        def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == WM_TRAYICON:
                ev = lparam & 0xFFFF
                if ev in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    threading.Thread(target=self._on_open_ui, daemon=True).start()
                    return 0
                if ev == WM_RBUTTONUP:
                    self._show_context_menu(hwnd)
                    return 0
            elif msg == WM_COMMAND:
                cmd = wparam & 0xFFFF
                if cmd == ID_MENU_OPEN:
                    threading.Thread(target=self._on_open_ui, daemon=True).start()
                elif cmd == ID_MENU_TOGGLE:
                    threading.Thread(target=self._on_toggle_engine, daemon=True).start()
                elif cmd == ID_MENU_EXIT:
                    self.stop()
                    threading.Thread(target=self._on_exit, daemon=True).start()
                return 0
            elif msg == WM_QUERYENDSESSION:
                if self._on_system_shutdown:
                    try:
                        self._on_system_shutdown()
                    except Exception:
                        pass
                return 1
            elif msg == WM_ENDSESSION:
                if wparam != 0:
                    if self._on_system_shutdown:
                        try:
                            self._on_system_shutdown()
                        except Exception:
                            pass
                    try:
                        if self._nid:
                            _shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(self._nid))
                    except Exception:
                        pass
                return 0
            elif msg == WM_DESTROY:
                _user32.PostQuitMessage(0)
                return 0
            return _user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wnd_proc_ref = WNDPROC(_wnd_proc)
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.lpfnWndProc = self._wnd_proc_ref
        wc.hInstance = hinst
        wc.lpszClassName = class_name
        _user32.RegisterClassExW(ctypes.byref(wc))

        hwnd = _user32.CreateWindowExW(
            0, class_name, "VPNAppSplitterTray", 0,
            0, 0, 0, 0, None, None, hinst, None,
        )
        self._hwnd = hwnd
        if not hwnd:
            return

        hicon = None
        if self._icon_path and os.path.exists(self._icon_path):
            hicon = _user32.LoadImageW(None, self._icon_path, IMAGE_ICON, 32, 32, LR_LOADFROMFILE)
        if not hicon:
            hicon = _user32.LoadIconW(None, ctypes.cast(IDI_APPLICATION, wt.LPCWSTR))

        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = hicon
        nid.szTip = "应用级 VPN 智能分流器 (后台分流守护中)"
        self._nid = nid
        _shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid))

        msg = wt.MSG()
        while _user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            _user32.TranslateMessage(ctypes.byref(msg))
            _user32.DispatchMessageW(ctypes.byref(msg))
