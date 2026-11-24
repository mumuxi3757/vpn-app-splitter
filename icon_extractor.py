# -*- coding: utf-8 -*-
"""
Windows 应用程序真实图标提取与品牌矢量图标兜底模块。
优先从真实 .exe 可执行文件提取 48x48 高清透明 PNG 图标（并缓存至本地），
若本地未找到该 .exe 文件，则使用内置精美彩色 SVG 品牌图标兜底。
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import io
import os
import threading
import urllib.parse
import winreg
from typing import Dict, Optional

try:
    from PIL import Image
except ImportError:
    Image = None  # 未安装 Pillow 时自动优雅降级为矢量图标

_user32 = ctypes.WinDLL("user32", use_last_error=True)
_gdi32 = ctypes.WinDLL("gdi32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32", use_last_error=True)


class SHFILEINFOW(ctypes.Structure):
    _fields_ = [
        ("hIcon", ctypes.c_void_p),
        ("iIcon", ctypes.c_int),
        ("dwAttributes", wt.DWORD),
        ("szDisplayName", wt.WCHAR * 260),
        ("szTypeName", wt.WCHAR * 80),
    ]


_shell32.SHGetFileInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.POINTER(SHFILEINFOW), wt.UINT, wt.UINT]
_shell32.SHGetFileInfoW.restype = ctypes.c_size_t


class BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD),
        ("biWidth", wt.LONG),
        ("biHeight", wt.LONG),
        ("biPlanes", wt.WORD),
        ("biBitCount", wt.WORD),
        ("biCompression", wt.DWORD),
        ("biSizeImage", wt.DWORD),
        ("biXPelsPerMeter", wt.LONG),
        ("biYPelsPerMeter", wt.LONG),
        ("biClrUsed", wt.DWORD),
        ("biClrImportant", wt.DWORD),
    ]


_gdi32.CreateCompatibleDC.argtypes = [ctypes.c_void_p]
_gdi32.CreateCompatibleDC.restype = ctypes.c_void_p
_gdi32.CreateDIBSection.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    wt.UINT,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_void_p,
    wt.DWORD,
]
_gdi32.CreateDIBSection.restype = ctypes.c_void_p
_gdi32.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_gdi32.SelectObject.restype = ctypes.c_void_p
_gdi32.DeleteObject.argtypes = [ctypes.c_void_p]
_gdi32.DeleteObject.restype = wt.BOOL
_gdi32.DeleteDC.argtypes = [ctypes.c_void_p]
_gdi32.DeleteDC.restype = wt.BOOL

_user32.PrivateExtractIconsW.argtypes = [
    wt.LPCWSTR,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wt.UINT),
    wt.UINT,
    wt.UINT,
]
_user32.PrivateExtractIconsW.restype = wt.UINT
_user32.DrawIconEx.argtypes = [
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_int,
    wt.UINT,
    ctypes.c_void_p,
    wt.UINT,
]
_user32.DrawIconEx.restype = wt.BOOL
_user32.DestroyIcon.argtypes = [ctypes.c_void_p]
_user32.DestroyIcon.restype = wt.BOOL

_CACHE_LOCK = threading.Lock()
_ICON_URI_CACHE: Dict[str, str] = {}
_ICON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "icons")

# 常见安装路径探测表
COMMON_EXE_LOCATIONS: Dict[str, list[str]] = {
    "chrome.exe": [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
    ],
    "msedge.exe": [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ],
    "firefox.exe": [
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
    ],
    "antigravity.exe": [
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe"),
    ],
    "obsidian.exe": [
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\Obsidian\Obsidian.exe"),
    ],
    "baidunetdisk.exe": [
        os.path.expandvars(r"%APPDATA%\BaiduYunGuanjia\baidunetdisk.exe"),
        r"C:\Program Files (x86)\Baidu\BaiduNetdisk\baidunetdisk.exe",
        r"D:\BaiduNetdisk\baidunetdisk.exe",
    ],
    "douyin.exe": [
        os.path.expandvars(r"%LOCALAPPDATA%\Programs\douyin\douyin.exe"),
        r"C:\Program Files (x86)\ByteDance\douyin\douyin.exe",
    ],
    "wechat.exe": [
        r"C:\Program Files (x86)\Tencent\WeChat\WeChat.exe",
        r"C:\Program Files\Tencent\WeChat\WeChat.exe",
        r"C:\Program Files\Tencent\Weixin\Weixin.exe",
        r"D:\WeChat\WeChat.exe",
    ],
    "qq.exe": [
        r"C:\Program Files\Tencent\QQNT\QQ.exe",
        r"C:\Program Files (x86)\Tencent\QQ\Bin\QQ.exe",
    ],
    "wps.exe": [
        os.path.expandvars(r"%LOCALAPPDATA%\Kingsoft\WPS Office\ksolaunch.exe"),
    ],
    "steam.exe": [
        r"C:\Program Files (x86)\Steam\steam.exe",
        r"D:\Steam\steam.exe",
    ],
    "thunder.exe": [
        r"C:\Program Files (x86)\Thunder Network\Thunder\Program\Thunder.exe",
    ],
}


def _query_app_paths_reg(exe_name: str) -> Optional[str]:
    """从 Windows 注册表 App Paths 查询软件安装路径。"""
    subpaths = [
        rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}",
        rf"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}",
    ]
    for root_hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for sub in subpaths:
            try:
                with winreg.OpenKey(root_hive, sub, 0, winreg.KEY_READ) as key:
                    val, _ = winreg.QueryValueEx(key, "")
                    p = str(val).strip().strip('"')
                    if p and os.path.exists(p):
                        return p
            except OSError:
                continue
    return None


def locate_exe_full_path(exe_name: str, known_path: Optional[str] = None) -> Optional[str]:
    """尽力定位指定 .exe 在系统中的完整路径。"""
    if known_path and os.path.exists(known_path):
        return known_path

    lower = exe_name.lower().strip()
    reg_path = _query_app_paths_reg(lower)
    if reg_path:
        return reg_path

    for cand in COMMON_EXE_LOCATIONS.get(lower, []):
        if cand and os.path.exists(cand):
            return cand
    return None


def _hicon_to_png_data_uri(hicon_val: int, size: int = 48) -> Optional[str]:
    """将 Win32 HICON 句柄渲染为透明 PNG Data URI。"""
    if Image is None:
        return None
    hdc = None
    hbmp = None
    old = None
    try:
        hdc = _gdi32.CreateCompatibleDC(None)
        if not hdc:
            return None
        bmi = BITMAPINFOHEADER(
            ctypes.sizeof(BITMAPINFOHEADER),
            size,
            -size,
            1,
            32,
            0,
            size * size * 4,
            0,
            0,
            0,
            0,
        )
        bits = ctypes.c_void_p()
        hbmp = _gdi32.CreateDIBSection(hdc, ctypes.byref(bmi), 0, ctypes.byref(bits), None, 0)
        if not hbmp or not bits.value:
            return None

        old = _gdi32.SelectObject(hdc, hbmp)
        _user32.DrawIconEx(hdc, 0, 0, ctypes.c_void_p(hicon_val), size, size, 0, None, 3)

        raw = ctypes.string_at(bits.value, size * size * 4)
        img = Image.frombytes("RGBA", (size, size), raw, "raw", "BGRA")
        if img.getbbox() is None:
            return None

        buf = io.BytesIO()
        img.save(buf, format="PNG")
        b64 = base64.b64encode(buf.getvalue()).decode("ascii")
        return f"data:image/png;base64,{b64}"
    except Exception:
        return None
    finally:
        if hdc and old:
            try:
                _gdi32.SelectObject(hdc, old)
            except Exception:
                pass
        if hbmp:
            try:
                _gdi32.DeleteObject(hbmp)
            except Exception:
                pass
        if hdc:
            try:
                _gdi32.DeleteDC(hdc)
            except Exception:
                pass


def extract_shell_icon_data_uri(file_path: str, size: int = 48) -> Optional[str]:
    """通过 SHGetFileInfoW 从 .lnk 快捷方式或 .exe 文件提取与桌面完全一致的系统图标。"""
    if not file_path or not os.path.exists(file_path):
        return None
    info = SHFILEINFOW()
    try:
        res = _shell32.SHGetFileInfoW(
            file_path, 0, ctypes.byref(info), ctypes.sizeof(info), 0x000000100 | 0x000000000
        )
        if res and info.hIcon:
            try:
                return _hicon_to_png_data_uri(info.hIcon, size=size)
            finally:
                try:
                    _user32.DestroyIcon(ctypes.c_void_p(info.hIcon))
                except Exception:
                    pass
    except Exception:
        pass
    return None


def extract_exe_icon_data_uri(exe_path: str, size: int = 48) -> Optional[str]:
    """从 .exe 中提取高清透明 PNG 图标并转为 data:image/png;base64,...。"""
    if not exe_path or not os.path.exists(exe_path):
        return None

    hicon = ctypes.c_void_p()
    uid = wt.UINT()
    try:
        cnt = _user32.PrivateExtractIconsW(
            exe_path, 0, size, size, ctypes.byref(hicon), ctypes.byref(uid), 1, 0
        )
        if cnt > 0 and hicon.value:
            return _hicon_to_png_data_uri(hicon.value, size=size)
    except Exception:
        pass
    finally:
        if hicon.value:
            try:
                _user32.DestroyIcon(hicon)
            except Exception:
                pass
    return extract_shell_icon_data_uri(exe_path, size=size)


def _svg_to_data_uri(svg: str) -> str:
    return "data:image/svg+xml;utf8," + urllib.parse.quote(svg.strip())


# 常见软件高颜值品牌彩色 SVG 矢量图标（当系统未找到对应本地 .exe 时使用）
BUILTIN_BRAND_SVGS: Dict[str, str] = {
    "bilibili.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#FB7299"/><path d="M16 11l4 5h8l4-5" stroke="#fff" stroke-width="2.8" stroke-linecap="round" fill="none"/><rect x="10" y="16" width="28" height="20" rx="5" fill="#fff"/><circle cx="19" cy="25" r="2.3" fill="#FB7299"/><circle cx="29" cy="25" r="2.3" fill="#FB7299"/><path d="M21 30q3 2 6 0" stroke="#FB7299" stroke-width="2" stroke-linecap="round" fill="none"/></svg>',
    "chrome.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><circle cx="24" cy="24" r="20" fill="#fff"/><path d="M24 4a20 20 0 0 1 17.3 10H24z" fill="#EA4335"/><path d="M6.7 14A20 20 0 0 0 24 44l8.6-15-8.6-5-7.3-10z" fill="#34A853"/><path d="M41.3 14H24l8.6 15L24 44A20 20 0 0 0 41.3 14z" fill="#FBBC05"/><circle cx="24" cy="24" r="8" fill="#4285F4" stroke="#fff" stroke-width="2.5"/></svg>',
    "msedge.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#0ea5e9"/><stop offset="1" stop-color="#10b981"/></linearGradient></defs><rect width="48" height="48" rx="12" fill="#0f172a"/><path d="M38 28c0 7.7-6.3 14-14 14-8.8 0-15-7.1-15-15.2 0-8.6 6.9-15.8 15.8-15.8 6.8 0 12.2 4.1 13.5 9.8-2.4-2.1-5.8-3.3-9.5-3.3-6.6 0-11.2 4.3-11.2 9.5 0 4.4 3.4 7.7 7.8 7.7 4 0 6.8-1.9 8.2-4.6z" fill="url(#g)"/></svg>',
    "firefox.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><defs><linearGradient id="f" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff9400"/><stop offset="1" stop-color="#ff2965"/></linearGradient></defs><circle cx="24" cy="24" r="20" fill="#312e81"/><path d="M37 15c2 4 2 11-2 17-5 7-15 9-22 4-6-4-8-13-4-20 2 4 5 5 8 4-2-4 0-9 4-12 2 4 6 6 10 6 2 0 4 .5 6 1z" fill="url(#f)"/></svg>',
    "douyin.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#111116"/><path d="M27 11v17.5a6.5 6.5 0 1 1-5-6.3v4.4a2.5 2.5 0 1 0 1.5 2.3V11h3.5a7.5 7.5 0 0 0 7.5 7.5V22a11 11 0 0 1-7.5-3" fill="#25F4EE" transform="translate(-1.2,-0.8)"/><path d="M27 11v17.5a6.5 6.5 0 1 1-5-6.3v4.4a2.5 2.5 0 1 0 1.5 2.3V11h3.5a7.5 7.5 0 0 0 7.5 7.5V22a11 11 0 0 1-7.5-3" fill="#FE2C55" transform="translate(1.2,0.8)"/><path d="M27 11v17.5a6.5 6.5 0 1 1-5-6.3v4.4a2.5 2.5 0 1 0 1.5 2.3V11h3.5a7.5 7.5 0 0 0 7.5 7.5V22a11 11 0 0 1-7.5-3" fill="#fff"/></svg>',
    "doubao.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><defs><linearGradient id="db" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#38bdf8"/><stop offset="1" stop-color="#6366f1"/></linearGradient></defs><rect width="48" height="48" rx="12" fill="url(#db)"/><circle cx="24" cy="24" r="11" fill="#fff"/><circle cx="20" cy="23" r="2.2" fill="#1e293b"/><circle cx="28" cy="23" r="2.2" fill="#1e293b"/><path d="M20 28q4 3 8 0" stroke="#1e293b" stroke-width="2.2" stroke-linecap="round" fill="none"/></svg>',
    "wechat.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#07C160"/><ellipse cx="20" cy="21" rx="10" ry="8.5" fill="#fff"/><ellipse cx="30" cy="28" rx="8.5" ry="7" fill="#dcfce7"/><circle cx="16.5" cy="19.5" r="1.4" fill="#07C160"/><circle cx="23" cy="19.5" r="1.4" fill="#07C160"/><circle cx="27.5" cy="27" r="1.2" fill="#07C160"/><circle cx="32.5" cy="27" r="1.2" fill="#07C160"/></svg>',
    "qq.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#12B7F5"/><ellipse cx="24" cy="27" rx="10" ry="11" fill="#fff"/><circle cx="24" cy="17" r="8" fill="#1e293b"/><ellipse cx="21" cy="16" rx="1.7" ry="2.2" fill="#fff"/><ellipse cx="27" cy="16" rx="1.7" ry="2.2" fill="#fff"/><path d="M19 20q5 2.8 10 0" stroke="#f59e0b" stroke-width="2.6" stroke-linecap="round" fill="none"/><path d="M16 23h16v3H16z" fill="#ef4444"/></svg>',
    "wps.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#E13C39"/><path d="M11 16l6 17 7-11 7 11 6-17" stroke="#fff" stroke-width="4" stroke-linecap="round" stroke-linejoin="round" fill="none"/></svg>',
    "baidunetdisk.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#06A7FF"/><circle cx="18" cy="27" r="7" fill="none" stroke="#fff" stroke-width="3.6"/><circle cx="30" cy="27" r="7" fill="none" stroke="#fff" stroke-width="3.6"/><circle cx="24" cy="18" r="6" fill="none" stroke="#fff" stroke-width="3.6"/></svg>',
    "aliyunpan.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#446DFF"/><path d="M15 31a7 7 0 0 1 1-13.9 8.5 8.5 0 0 1 16.4 1.5A6.5 6.5 0 0 1 33 31z" fill="#fff"/></svg>',
    "thunder.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#0085FF"/><path d="M27 10L15 26h8l-3 12 13-16h-8z" fill="#fff"/></svg>',
    "jianyingpro.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#18181b"/><path d="M13 18h14l7-4v20l-7-4H13z" fill="#facc15"/><path d="M16 14l16 20M32 14L16 34" stroke="#18181b" stroke-width="2.5" stroke-linecap="round"/></svg>',
    "steam.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#1b2838"/><circle cx="30" cy="18" r="7" fill="none" stroke="#66c0f4" stroke-width="3.5"/><circle cx="17" cy="30" r="5" fill="none" stroke="#fff" stroke-width="3.5"/><path d="M25 22l-5 5" stroke="#fff" stroke-width="4" stroke-linecap="round"/></svg>',
    "obs64.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#1f2937"/><circle cx="24" cy="24" r="14" fill="none" stroke="#e2e8f0" stroke-width="3.2"/><circle cx="24" cy="18" r="4" fill="#fff"/><circle cx="19" cy="27" r="4" fill="#fff"/><circle cx="29" cy="27" r="4" fill="#fff"/></svg>',
    "obsidian.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#2e1065"/><polygon points="24,8 37,20 31,40 16,38 11,22" fill="#a855f7"/><polygon points="24,8 37,20 24,26" fill="#c084fc"/></svg>',
    "antigravity.exe": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="12" fill="#0f172a"/><circle cx="24" cy="24" r="14" fill="none" stroke="#00e5be" stroke-width="3"/><path d="M24 12l8 22-8-5-8 5z" fill="#38bdf8"/></svg>',
}


def get_builtin_svg_data_uri(exe_name: str, letter: str = "A") -> str:
    """获取内置品牌 SVG Data URI；未知软件则生成简洁彩色圆角图标。"""
    lower = exe_name.lower().strip()
    svg = BUILTIN_BRAND_SVGS.get(lower)
    if not svg:
        palette = ("#3b82f6", "#0ea5e9", "#10b981", "#8b5cf6", "#f59e0b", "#ec4899")
        color = palette[sum(ord(c) for c in lower) % len(palette)]
        ch = (letter or "A")[:1].upper()
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">'
            f'<rect width="48" height="48" rx="12" fill="{color}"/>'
            f'<text x="24" y="31" text-anchor="middle" font-family="Segoe UI,Arial" font-size="22" font-weight="bold" fill="#fff">{ch}</text>'
            f"</svg>"
        )
    return _svg_to_data_uri(svg)


def get_app_icon_uri(exe_name: str, full_path: Optional[str] = None, letter: str = "A") -> str:
    """
    获取应用的高清图标 Data URI：
    1. 查内存缓存
    2. 查本地 data/icons/<exe>.png 缓存
    3. 定位 .exe 提取原生高清图标并写缓存
    4. 使用精美内置品牌 SVG 兜底
    """
    lower = exe_name.lower().strip()
    with _CACHE_LOCK:
        if lower in _ICON_URI_CACHE:
            return _ICON_URI_CACHE[lower]

    os.makedirs(_ICON_DIR, exist_ok=True)
    cache_png = os.path.join(_ICON_DIR, f"{lower}.png")
    if os.path.exists(cache_png):
        try:
            with open(cache_png, "rb") as f:
                b64 = base64.b64encode(f.read()).decode("ascii")
            uri = f"data:image/png;base64,{b64}"
            with _CACHE_LOCK:
                _ICON_URI_CACHE[lower] = uri
            return uri
        except OSError:
            pass

    uri: Optional[str] = None
    if full_path and full_path.lower().endswith(".lnk") and os.path.exists(full_path):
        uri = extract_shell_icon_data_uri(full_path, size=48)
    if not uri:
        target_path = locate_exe_full_path(lower, known_path=full_path)
        if target_path:
            uri = extract_exe_icon_data_uri(target_path, size=48)

    if uri and uri.startswith("data:image/png;base64,"):
        try:
            raw_png = base64.b64decode(uri.split(",", 1)[1])
            with open(cache_png, "wb") as f:
                f.write(raw_png)
        except OSError:
            pass
        with _CACHE_LOCK:
            _ICON_URI_CACHE[lower] = uri
        return uri

    fallback_uri = get_builtin_svg_data_uri(lower, letter=letter)
    with _CACHE_LOCK:
        _ICON_URI_CACHE[lower] = fallback_uri
    return fallback_uri
