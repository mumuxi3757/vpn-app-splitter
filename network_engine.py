# -*- coding: utf-8 -*-
"""
Windows 网络拓扑自动识别、端口-进程反查、物理网卡直连绑定（IP_UNICAST_IF）与异步分流网关引擎。
"""

from __future__ import annotations

import asyncio
import atexit
import ctypes
import ctypes.wintypes as wt
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import threading
import time
import urllib.request
import winreg
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from cn_geoip import (
    CNGeoIP,
    IP_UNICAST_IF,
    PhysicalDnsResolver,
    extract_sni_or_host,
    is_cn_domain,
    is_fake_ip,
    is_foreign_domain,
    is_private_or_local_ip,
)
from icon_extractor import get_app_icon_uri

# 模式常量
MODE_GLOBAL = "GLOBAL"        # 全局加速（默认走 VPN）
MODE_CN_DIRECT = "CN_DIRECT"  # 仅加速国外（智能分流）
MODE_DIRECT = "DIRECT"        # 完全直连（不走 VPN）

MODE_LABELS = {
    MODE_GLOBAL: "全局加速 (默认)",
    MODE_CN_DIRECT: "仅加速国外",
    MODE_DIRECT: "完全直连",
}

# 系统常见底层服务进程（默认不在应用列表置顶干扰用户视线）
SYSTEM_PROCESS_BLACKLIST = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "winlogon.exe",
    "dwm.exe",
    "memory compression",
    "spoolsv.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "conhost.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "wudfhost.exe",
    "audiodg.exe",
    "dasHost.exe".lower(),
    "securityhealthservice.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "smartscreen.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "backgroundtaskhost.exe",
    "wmiprvse.exe",
    "unsecapp.exe",
    "aggregatorhost.exe",
    "vmmem",
    "vmmemwsl",
    "wslservice.exe",
    "powershell.exe",
    "cmd.exe",
    "python.exe",
    "pythonw.exe",
}

# 常见软件友好中文别名
FRIENDLY_APP_NAMES: Dict[str, str] = {
    "chrome.exe": "Google Chrome 浏览器",
    "msedge.exe": "Microsoft Edge 浏览器",
    "firefox.exe": "Firefox 火狐浏览器",
    "360se.exe": "360安全浏览器",
    "360chrome.exe": "360极速浏览器",
    "qqbrowser.exe": "QQ浏览器",
    "quark.exe": "夸克浏览器",
    "brave.exe": "Brave 浏览器",
    "opera.exe": "Opera 浏览器",
    "douyin.exe": "抖音客户端",
    "wechat.exe": "微信 (WeChat)",
    "weixin.exe": "微信 (新版)",
    "qq.exe": "QQ 客户端",
    "tim.exe": "TIM 办公版",
    "dingtalk.exe": "钉钉",
    "feishu.exe": "飞书",
    "baidunetdisk.exe": "百度网盘",
    "baidunetdiskhost.exe": "百度网盘传输进程",
    "thunder.exe": "迅雷下载",
    "aliyunpan.exe": "阿里云盘",
    "quarkclouddrive.exe": "夸克网盘",
    "bilibili.exe": "哔哩哔哩客户端",
    "steam.exe": "Steam 游戏平台",
    "steamwebhelper.exe": "Steam 内置浏览器",
    "epicgameslauncher.exe": "Epic 游戏平台",
    "antigravity.exe": "Google Antigravity",
    "language_server_windows_x64.exe": "Antigravity 语言服务",
    "code.exe": "VS Code 编辑器",
    "obsidian.exe": "Obsidian 笔记",
    "jianyingpro.exe": "剪映专业版",
    "obs64.exe": "OBS 推流/录屏",
    "cloudmusic.exe": "网易云音乐",
    "qqmusic.exe": "QQ音乐",
    "wps.exe": "WPS Office",
    "codex.exe": "Codex (OpenAI)",
    "chatgpt.exe": "ChatGPT 桌面版",
    "ultraviewer_desktop.exe": "UltraViewer 远程控制",
    "idman.exe": "IDM 下载器 (Internet Download Manager)",
    "neatdm.exe": "Neat Download Manager",
    "pixpin.exe": "PixPin 截图贴图",
    "wxwork.exe": "企业微信",
    "everything.exe": "Everything 文件搜索",
    "potplayermini64.exe": "PotPlayer 播放器",
    "mpc-hc64.exe": "Media Player Classic (K-Lite Codec)",
    "quicklook.exe": "QuickLook 空格预览",
    "powertoys.exe": "Microsoft PowerToys",
    "quark.exe": "夸克客户端",
    "ego.exe": "Ego 浏览器",
    "doubao.exe": "豆包客户端",
    "workbuddy.exe": "WorkBuddy",
}

# 精选常用桌面软件白名单（保证主流浏览器与高频办公社交软件始终可用）
PINNED_APP_NAMES = {
    "aliyunpan.exe",
    "antigravity.exe",
    "baidunetdisk.exe",
    "bilibili.exe",
    "chrome.exe",
    "douyin.exe",
    "firefox.exe",
    "jianyingpro.exe",
    "msedge.exe",
    "obs64.exe",
    "obsidian.exe",
    "qq.exe",
    "steam.exe",
    "thunder.exe",
    "wechat.exe",
    "wps.exe",
}

# 子进程自动跟随主程序分流规则（无需在界面中单独显示子进程）
SUBPROCESS_PARENT_MAP: Dict[str, str] = {
    "weixin.exe": "wechat.exe",
    "wechatappex.exe": "wechat.exe",
    "wechatplayer.exe": "wechat.exe",
    "ksolaunch.exe": "wps.exe",
    "wpscloudsvr.exe": "wps.exe",
    "wpscenter.exe": "wps.exe",
    "wpp.exe": "wps.exe",
    "et.exe": "wps.exe",
    "baidunetdiskhost.exe": "baidunetdisk.exe",
    "msedgewebview2.exe": "msedge.exe",
    "msedge_proxy.exe": "msedge.exe",
    "steamwebhelper.exe": "steam.exe",
    "language_server_windows_x64.exe": "antigravity.exe",
    "douyin_service.exe": "douyin.exe",
    "douyin_guard.exe": "douyin.exe",
    "douyin_tray.exe": "douyin.exe",
    "douyin_launcher.exe": "douyin.exe",
    "ego_proxy.exe": "ego.exe",
    "chatgpt-desktop.exe": "chatgpt.exe",
    "ultraviewer_service.exe": "ultraviewer_desktop.exe",
    "哔哩哔哩.exe": "bilibili.exe",
}

# 禁止进入桌面软件列表的杂乱系统/驱动/输入法/安装卸载进程
JUNK_EXE_PATTERNS = (
    "chsime",
    "desktopmgr",
    "unins",
    "uninstall",
    "updater",
    "update",
    "crashpad",
    "python",
    "conhost",
    "svchost",
    "rundll32",
    "dllhost",
    "explorer",
    "shellexperience",
    "runtimebroker",
    "taskmgr",
)

BROWSER_APPS = {"chrome.exe", "msedge.exe", "firefox.exe", "360se.exe", "360chrome.exe", "qqbrowser.exe", "quark.exe", "brave.exe", "opera.exe"}
MEDIA_SOCIAL_APPS = {"douyin.exe", "wechat.exe", "weixin.exe", "qq.exe", "tim.exe", "bilibili.exe", "jianyingpro.exe", "obs64.exe", "cloudmusic.exe", "qqmusic.exe", "dingtalk.exe", "feishu.exe"}
DOWNLOAD_APPS = {"baidunetdisk.exe", "baidunetdiskhost.exe", "thunder.exe", "aliyunpan.exe", "quarkclouddrive.exe", "steam.exe", "epicgameslauncher.exe"}
DEV_AI_APPS = {"antigravity.exe", "language_server_windows_x64.exe", "code.exe", "obsidian.exe"}


def _get_app_category(exe_lower: str) -> str:
    if exe_lower in BROWSER_APPS:
        return "浏览器"
    if exe_lower in MEDIA_SOCIAL_APPS:
        return "影音社交"
    if exe_lower in DOWNLOAD_APPS:
        return "下载/游戏"
    if exe_lower in DEV_AI_APPS:
        return "AI/开发"
    return "系统/其他"


@dataclass
class NetworkInterfaceInfo:
    """网卡路由信息"""
    name: str
    ip: str
    gateway: str
    if_index: Optional[int]
    metric: int
    is_virtual_tun: bool = False


@dataclass
class NetworkTopology:
    """当前系统网络拓扑（VPN 通道 + 本地物理通道）"""
    physical: Optional[NetworkInterfaceInfo] = None
    vpn_tun: Optional[NetworkInterfaceInfo] = None
    vpn_local_proxy: Optional[str] = None
    raw_interfaces: List[NetworkInterfaceInfo] = field(default_factory=list)


def _is_tun_interface(name: str, ip_str: str) -> bool:
    """判断是否为 VPN 虚拟网卡（sing-tun / wintun / clash 等），同时保护常见物理网卡硬件不被误判。"""
    lower_name = name.lower()
    tun_keywords = ("tun", "tap", "sing", "wintun", "clash", "v2ray", "xray", "wireguard", "vpn", "utun", "mihomo", "meta")
    if any(k in lower_name for k in tun_keywords):
        return True
    hw_keywords = ("intel", "realtek", "broadcom", "qualcomm", "mediatek", "killer", "marvell", "wi-fi", "wlan", "wireless", "ethernet", "gbe", "pcie", "ax2")
    if any(k in lower_name for k in hw_keywords):
        return False
    if ip_str.startswith("172.19.") or ip_str.startswith("172.18.") or ip_str.startswith("198.18."):
        return True
    return False


def _read_existing_reg_proxy() -> Optional[str]:
    """读取注册表中可能存在过的 VPN 本地代理端口（不依赖其当前开启状态）。"""
    try:
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "ProxyServer")
            val = str(val).strip()
            if val and "18900" not in val:
                return val
    except OSError:
        pass
    return None


def detect_network_topology() -> NetworkTopology:
    """解析 `route print -4` 与 `ipconfig`，自动识别物理网卡（如 192.168.x.x）与 VPN 虚拟网卡（如 172.19.0.1）。"""
    topology = NetworkTopology()
    topology.vpn_local_proxy = _read_existing_reg_proxy()

    # 1. 运行 route print -4 获取接口索引与默认路由
    if_list: Dict[int, str] = {}
    ip_to_if_index: Dict[str, int] = {}
    default_routes: List[Tuple[str, str, int]] = []  # (gateway, interface_ip, metric)

    try:
        out = subprocess.check_output(
            ["route", "print", "-4"],
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).decode("mbcs", errors="ignore")

        section = ""
        for raw_line in out.splitlines():
            line = raw_line.strip()
            if line.startswith("Interface List") or line.startswith("接口列表"):
                section = "IF"
                continue
            if line.startswith("Active Routes:") or line.startswith("活动路由:"):
                section = "ROUTES"
                continue
            if line.startswith("Persistent Routes:") or line.startswith("永久路由:"):
                section = "PERSIST"
                continue

            if section == "IF" or re.match(r"^\d+\.{3,}", line):
                m = re.match(r"^(\d+)\.{3,}(.*)$", line)
                if m:
                    idx = int(m.group(1))
                    desc = m.group(2).strip()
                    # 去掉前面的 MAC 地址部分
                    desc_clean = re.sub(r"^[0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2}){5}\s*\.+", "", desc).strip()
                    if_list[idx] = desc_clean or desc
                    continue

            if section != "PERSIST":
                parts = line.split()
                if len(parts) >= 5 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
                    gw, iface_ip, metric_str = parts[2], parts[3], parts[4]
                    try:
                        metric = int(metric_str)
                    except ValueError:
                        metric = 999
                    default_routes.append((gw, iface_ip, metric))
    except Exception:
        pass

    # 2. 运行 ipconfig 获取每个 IPv4 地址对应的适配器描述/名称
    ip_to_adapter_name: Dict[str, str] = {}
    try:
        ip_out = subprocess.check_output(
            ["ipconfig", "/all"],
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).decode("mbcs", errors="ignore")
        current_adapter = ""
        current_desc = ""
        for raw_line in ip_out.splitlines():
            if raw_line and not raw_line.startswith(" ") and (":" in raw_line or "：" in raw_line):
                current_adapter = raw_line.rstrip(":：").strip()
                current_desc = ""
                continue
            stripped = raw_line.strip()
            if (stripped.startswith("Description") or stripped.startswith("描述")) and ":" in stripped:
                current_desc = stripped.split(":", 1)[1].strip()
            elif ("IPv4 Address" in stripped or "IPv4 地址" in stripped) and ":" in stripped:
                ip_part = stripped.split(":", 1)[1].strip()
                ip_clean = re.sub(r"\(.*?\)", "", ip_part).strip()
                name_label = current_desc or current_adapter
                if ip_clean:
                    ip_to_adapter_name[ip_clean] = name_label
    except Exception:
        pass

    # 匹配 InterfaceIndex
    for ip_str, adapter_desc in ip_to_adapter_name.items():
        for idx, desc in if_list.items():
            if adapter_desc.lower() in desc.lower() or desc.lower() in adapter_desc.lower():
                ip_to_if_index[ip_str] = idx
                break
            # 对 sing-tun / utun 兜底匹配
            if ("sing" in desc.lower() or "tun" in desc.lower()) and _is_tun_interface(adapter_desc, ip_str):
                ip_to_if_index[ip_str] = idx

    # 3. 组装候选接口信息
    for gw, iface_ip, metric in default_routes:
        name = ip_to_adapter_name.get(iface_ip, "未知网卡")
        if_idx = ip_to_if_index.get(iface_ip)
        is_tun = _is_tun_interface(name, iface_ip)
        info = NetworkInterfaceInfo(
            name=name,
            ip=iface_ip,
            gateway=gw,
            if_index=if_idx,
            metric=metric,
            is_virtual_tun=is_tun,
        )
        topology.raw_interfaces.append(info)
        if is_tun:
            if topology.vpn_tun is None or metric < topology.vpn_tun.metric:
                topology.vpn_tun = info
        else:
            if topology.physical is None or metric < topology.physical.metric:
                topology.physical = info

    # 如果 route print 未抓到默认路由（极端情况），用 UDP 探测一个外网地址获取本地出站 IP
    if topology.physical is None:
        for ip_str, adapter_desc in ip_to_adapter_name.items():
            if not _is_tun_interface(adapter_desc, ip_str) and not ip_str.startswith("127.") and not ip_str.startswith("169.254."):
                topology.physical = NetworkInterfaceInfo(
                    name=adapter_desc,
                    ip=ip_str,
                    gateway="",
                    if_index=ip_to_if_index.get(ip_str),
                    metric=30,
                    is_virtual_tun=False,
                )
                break

    return topology


# ---------------- Windows 进程与端口映射 (ctypes) ----------------

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wt.DWORD),
        ("dwLocalAddr", wt.DWORD),
        ("dwLocalPort", wt.DWORD),
        ("dwRemoteAddr", wt.DWORD),
        ("dwRemotePort", wt.DWORD),
        ("dwOwningPid", wt.DWORD),
    ]


class MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest", wt.DWORD),
        ("dwForwardMask", wt.DWORD),
        ("dwForwardPolicy", wt.DWORD),
        ("dwForwardNextHop", wt.DWORD),
        ("dwForwardIfIndex", wt.DWORD),
        ("dwForwardType", wt.DWORD),
        ("dwForwardProto", wt.DWORD),
        ("dwForwardAge", wt.DWORD),
        ("dwForwardNextHopAS", wt.DWORD),
        ("dwForwardMetric1", wt.DWORD),
        ("dwForwardMetric2", wt.DWORD),
        ("dwForwardMetric3", wt.DWORD),
        ("dwForwardMetric4", wt.DWORD),
        ("dwForwardMetric5", wt.DWORD),
    ]


_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

_kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
_kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
_kernel32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32FirstW.restype = wt.BOOL
_kernel32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
_kernel32.Process32NextW.restype = wt.BOOL
_kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
_kernel32.OpenProcess.restype = wt.HANDLE
_kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
_kernel32.QueryFullProcessImageNameW.restype = wt.BOOL
_kernel32.CloseHandle.argtypes = [wt.HANDLE]
_kernel32.CloseHandle.restype = wt.BOOL

_iphlpapi.GetExtendedTcpTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wt.DWORD),
    wt.BOOL,
    wt.ULONG,
    wt.DWORD,
    wt.ULONG,
]
_iphlpapi.GetExtendedTcpTable.restype = wt.DWORD

_iphlpapi.GetIpForwardTable.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(wt.DWORD),
    wt.BOOL,
]
_iphlpapi.GetIpForwardTable.restype = wt.DWORD


def _get_default_routes_signature() -> Optional[Tuple[Tuple[int, int, int], ...]]:
    """
    通过 Win32 GetIpForwardTable 直接读取内核默认路由（0.0.0.0/0）轻量签名，
    耗时 <0.5ms 且不创建任何子进程，用于低开销监听 VPN 开关变化。
    """
    try:
        size = wt.DWORD(0)
        res = _iphlpapi.GetIpForwardTable(None, ctypes.byref(size), False)
        if res not in (0, 122) or size.value <= 0:
            return None
        buf = (ctypes.c_byte * size.value)()
        res = _iphlpapi.GetIpForwardTable(ctypes.byref(buf), ctypes.byref(size), False)
        if res != 0:
            return None
        num_entries = ctypes.cast(buf, ctypes.POINTER(wt.DWORD)).contents.value
        row_size = ctypes.sizeof(MIB_IPFORWARDROW)
        base_addr = ctypes.addressof(buf) + ctypes.sizeof(wt.DWORD)
        if base_addr + num_entries * row_size > ctypes.addressof(buf) + size.value:
            return None

        defaults: List[Tuple[int, int, int]] = []
        for i in range(num_entries):
            row = MIB_IPFORWARDROW.from_address(base_addr + i * row_size)
            if row.dwForwardDest == 0 and row.dwForwardMask == 0:
                defaults.append(
                    (
                        int(row.dwForwardIfIndex),
                        int(row.dwForwardNextHop),
                        int(row.dwForwardMetric1),
                    )
                )
        defaults.sort()
        return tuple(defaults)
    except Exception:
        return None


def get_running_processes() -> Dict[int, str]:
    """使用 CreateToolhelp32Snapshot 获取当前所有 {pid: exe_name}。"""
    result: Dict[int, str] = {}
    snap = _kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
    if snap == wt.HANDLE(-1).value or not snap:
        return result
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if _kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                result[int(entry.th32ProcessID)] = str(entry.szExeFile)
                if not _kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        _kernel32.CloseHandle(snap)
    return result


def get_exe_full_path_by_pid(pid: int) -> Optional[str]:
    """根据 PID 快速查询进程完整磁盘路径。"""
    if pid <= 4:
        return None
    handle = _kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if handle:
        try:
            buf = ctypes.create_unicode_buffer(512)
            size = wt.DWORD(512)
            if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                return buf.value
        finally:
            _kernel32.CloseHandle(handle)
    return None


def get_exe_name_by_pid(pid: int) -> Optional[str]:
    """根据 PID 快速查询进程可执行文件名。"""
    full = get_exe_full_path_by_pid(pid)
    return os.path.basename(full) if full else None


class PortProcessMapper:
    """通过 GetExtendedTcpTable 在亚毫秒级反查连接本地网关的源端口所属进程。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pid_cache: Dict[int, Tuple[float, str]] = {}

    def get_process_by_client_port(self, client_port: int) -> Tuple[Optional[int], str]:
        """传入客户端连入本地代理时的源端口，返回 (pid, exe_name_lower)。"""
        target_port = int(client_port)
        # 1. 获取 IPv4 TCP 连接表 (AF_INET=2, TCP_TABLE_OWNER_PID_ALL=5)
        size = wt.DWORD(0)
        res = _iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, 2, 5, 0)
        if res != 122 or size.value <= 0:  # ERROR_INSUFFICIENT_BUFFER = 122
            # 有的系统返回 0 表示无表项
            if res != 0:
                return None, "unknown"

        buf = (ctypes.c_byte * size.value)()
        res = _iphlpapi.GetExtendedTcpTable(ctypes.byref(buf), ctypes.byref(size), False, 2, 5, 0)
        if res != 0:
            return None, "unknown"

        num_entries = ctypes.cast(buf, ctypes.POINTER(wt.DWORD)).contents.value
        row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
        base_addr = ctypes.addressof(buf) + ctypes.sizeof(wt.DWORD)

        matched_pid: Optional[int] = None
        for i in range(num_entries):
            row = MIB_TCPROW_OWNER_PID.from_address(base_addr + i * row_size)
            local_port = socket.ntohs(row.dwLocalPort & 0xFFFF)
            if local_port == target_port:
                # 优先匹配连向 127.0.0.1 的记录
                local_ip = socket.inet_ntoa(struct.pack("<I", row.dwLocalAddr))
                remote_ip = socket.inet_ntoa(struct.pack("<I", row.dwRemoteAddr))
                if local_ip == "127.0.0.1" or remote_ip == "127.0.0.1":
                    matched_pid = int(row.dwOwningPid)
                    break
                matched_pid = int(row.dwOwningPid)

        if matched_pid is None:
            return None, "unknown"

        now = time.time()
        with self._lock:
            cached = self._pid_cache.get(matched_pid)
            if cached and cached[0] > now:
                return matched_pid, cached[1]

        exe_name = get_exe_name_by_pid(matched_pid)
        if not exe_name:
            procs = get_running_processes()
            exe_name = procs.get(matched_pid, f"pid_{matched_pid}")

        exe_lower = exe_name.lower()
        with self._lock:
            self._pid_cache[matched_pid] = (now + 15.0, exe_lower)
        return matched_pid, exe_lower


def _extract_exe_from_lnk(lnk_path: str) -> Optional[Tuple[str, str]]:
    """从 Windows .lnk 快捷方式文件中解析 (exe_lower, lnk_path)。"""
    try:
        with open(lnk_path, "rb") as f:
            raw = f.read(65536)
    except OSError:
        return None

    try:
        s0 = raw.decode("utf-16-le", errors="ignore")
        s1 = raw[1:].decode("utf-16-le", errors="ignore") if len(raw) > 1 else ""
        s2 = raw.decode("mbcs", errors="ignore")
        combined = s0 + "\n" + s1 + "\n" + s2
    except Exception:
        return None

    # 跳过文本文档等非软件快捷方式
    if ".txt\x00" in combined.lower() or combined.lower().endswith(".txt"):
        return None

    # 1. 优先提取带反斜杠的纯英文/数字程序名（避免前面 2 字节长度信息拼成乱码汉字）
    candidates = re.findall(r"\\([A-Za-z0-9_\-\.\s\(\)]+?\.exe)", combined, flags=re.IGNORECASE)
    if not candidates:
        candidates = re.findall(r"\\([A-Za-z0-9_\-\.\s\(\)\u4e00-\u9fa5]+?\.exe)", combined, flags=re.IGNORECASE)
    if not candidates:
        candidates = re.findall(r"([A-Za-z0-9_\-\.]+?\.exe)", combined, flags=re.IGNORECASE)

    for cand in candidates:
        base = os.path.basename(cand.replace("/", "\\")).strip().lower()
        if not base.endswith(".exe") or len(base) < 5:
            continue
        if any(pat in base for pat in JUNK_EXE_PATTERNS):
            continue
        mapped = SUBPROCESS_PARENT_MAP.get(base, base)
        return mapped, lnk_path

    # 2. 兼容 WindowsApps / Microsoft Store 应用快捷方式（如 Codex、ChatGPT）
    m = re.search(r"WindowsApps\\([A-Za-z0-9\._\-]+?)_", combined, flags=re.IGNORECASE)
    if m:
        pkg = m.group(1).split(".")[-1].lower()
        if pkg:
            exe_guess = SUBPROCESS_PARENT_MAP.get(pkg + ".exe", pkg + ".exe")
            return exe_guess, lnk_path
    return None


_IGNORED_START_MENU_DIRS = {
    "accessories",
    "administrative tools",
    "system tools",
    "accessibility",
    "windows powershell",
    "git",
    "node.js",
    "startup",
    "启动",
    "microsoft office 工具",
    "搜狗输入法",
}

_IGNORED_LNK_KEYWORDS = (
    "help",
    "license",
    "faq",
    "readme",
    "manual",
    "tutorial",
    "documentation",
    "uninstall",
    "卸载",
    "帮助",
    "官网",
    "网站",
    "皮肤",
    "配置工具",
    "修复",
    "反馈",
    "分流器",
    "应用级vpn",
)


def get_user_desktop_dirs() -> List[str]:
    """跨电脑兼容获取当前用户真实桌面目录（支持自定义桌面路径及 OneDrive 桌面）。"""
    dirs: List[str] = []
    try:
        shell_folders = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, shell_folders, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, "Desktop")
            expanded = os.path.expandvars(str(val).strip())
            if expanded and os.path.isdir(expanded):
                dirs.append(expanded)
    except OSError:
        pass
    for fallback in (
        os.path.join(os.path.expanduser("~"), "Desktop"),
        os.path.join(os.path.expanduser("~"), "OneDrive", "Desktop"),
    ):
        if fallback and os.path.isdir(fallback) and fallback not in dirs:
            dirs.append(fallback)
    return dirs


_DESKTOP_APPS_LOCK = threading.Lock()
_DESKTOP_APPS_CACHE: Optional[Dict[str, Tuple[str, str]]] = None
_DESKTOP_APPS_CACHE_TS: float = 0.0
_DESKTOP_APPS_CACHE_TTL: float = 60.0


def discover_desktop_apps(force_refresh: bool = False) -> Dict[str, Tuple[str, str]]:
    """扫描桌面、任务栏和开始菜单中的真实软件快捷方式（默认带 60 秒缓存，避免轮询高 CPU），返回 {exe_lower: (显示名, lnk_path)}。"""
    global _DESKTOP_APPS_CACHE, _DESKTOP_APPS_CACHE_TS
    now = time.time()
    if not force_refresh:
        with _DESKTOP_APPS_LOCK:
            if _DESKTOP_APPS_CACHE is not None and (now - _DESKTOP_APPS_CACHE_TS) < _DESKTOP_APPS_CACHE_TTL:
                return dict(_DESKTOP_APPS_CACHE)

    found: Dict[str, Tuple[str, str]] = {}
    desktop_and_pinned = get_user_desktop_dirs() + [
        r"C:\Users\Public\Desktop",
        os.path.expandvars(r"%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"),
    ]
    start_menu_dirs = [
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs",
        os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs"),
    ]

    def _collect_lnk(lnk_file_path: str, entry_name: str) -> None:
        lower_title = entry_name.lower()
        if any(kw in lower_title for kw in _IGNORED_LNK_KEYWORDS):
            return
        parsed = _extract_exe_from_lnk(lnk_file_path)
        if parsed:
            exe_name, icon_src_path = parsed
            if exe_name not in SYSTEM_PROCESS_BLACKLIST:
                clean_title = os.path.splitext(entry_name)[0].replace(" - 快捷方式", "").strip()
                found.setdefault(exe_name, (clean_title, icon_src_path))

    # 1. 桌面与任务栏
    for folder in desktop_and_pinned:
        if not folder or not os.path.isdir(folder):
            continue
        try:
            for entry in os.scandir(folder):
                if entry.is_file() and entry.name.lower().endswith(".lnk"):
                    _collect_lnk(entry.path, entry.name)
        except OSError:
            continue

    # 2. 开始菜单常用程序（涵盖未放在桌面的已安装软件）
    for sm_dir in start_menu_dirs:
        if not sm_dir or not os.path.isdir(sm_dir):
            continue
        for root, dirs, files in os.walk(sm_dir):
            dirs[:] = [
                d for d in dirs
                if d.lower() not in _IGNORED_START_MENU_DIRS and not d.lower().startswith("python")
            ]
            for fname in files:
                if fname.lower().endswith(".lnk"):
                    _collect_lnk(os.path.join(root, fname), fname)

    with _DESKTOP_APPS_LOCK:
        _DESKTOP_APPS_CACHE = dict(found)
        _DESKTOP_APPS_CACHE_TS = time.time()
    return found


def scan_user_applications(
    extra_rules: Optional[Dict[str, str]] = None,
    force_refresh: bool = False,
) -> List[Dict[str, object]]:
    """
    扫描用户桌面真实软件 + 精选日常软件 + 已设规则软件，
    提取真实高清软件图标，并默认按 A -> Z 字母顺序排列。
    """
    procs = get_running_processes()
    running_exes = set()
    known_paths: Dict[str, str] = {}

    for pid, exe_name in procs.items():
        lower = exe_name.lower().strip()
        if not lower:
            continue
        running_exes.add(lower)
        mapped = SUBPROCESS_PARENT_MAP.get(lower, lower)
        if mapped != lower:
            running_exes.add(mapped)
        # 为需要展示的软件解析运行中的真实路径（仅限未缓存路径）
        if mapped not in known_paths and not any(pat in lower for pat in JUNK_EXE_PATTERNS):
            full = get_exe_full_path_by_pid(pid)
            if full:
                known_paths[mapped] = full

    desktop_apps = discover_desktop_apps(force_refresh=force_refresh)
    selected_exes: Dict[str, str] = {}

    # 1. 桌面与任务栏扫描出的真实软件
    for exe_lower, (lnk_title, full_path) in desktop_apps.items():
        selected_exes[exe_lower] = FRIENDLY_APP_NAMES.get(exe_lower, lnk_title)
        if full_path and (exe_lower not in known_paths or full_path.lower().endswith(".lnk")):
            known_paths[exe_lower] = full_path

    # 2. 精选常用软件（保证常用浏览器、微信、QQ、WPS、抖音、Antigravity 等始终可用）
    for pinned_app in PINNED_APP_NAMES:
        selected_exes.setdefault(pinned_app, FRIENDLY_APP_NAMES.get(pinned_app, pinned_app))

    # 3. 用户手动添加或已配置分流规则的软件
    if extra_rules:
        for app_name in extra_rules:
            lower = app_name.lower().strip()
            if lower and lower.endswith(".exe") and lower not in SYSTEM_PROCESS_BLACKLIST:
                selected_exes.setdefault(lower, FRIENDLY_APP_NAMES.get(lower, lower))

    items: List[Dict[str, object]] = []
    for app_lower, friendly_label in selected_exes.items():
        if any(pat in app_lower for pat in JUNK_EXE_PATTERNS) and (not extra_rules or app_lower not in extra_rules):
            continue
        is_running = app_lower in running_exes
        letter = app_lower[0].upper() if app_lower and app_lower[0].isalpha() else "#"
        icon_uri = get_app_icon_uri(app_lower, full_path=known_paths.get(app_lower), letter=letter)
        items.append(
            {
                "exe": app_lower,
                "letter": letter,
                "icon": icon_uri,
                "display": friendly_label or app_lower,
                "subtitle": app_lower,
                "friendly": friendly_label,
                "category": _get_app_category(app_lower),
                "is_core": True,
                "is_running": is_running,
                "running": "运行中" if is_running else "未启动",
            }
        )

    # 严格按英文程序名 A -> Z 升序排列
    items.sort(key=lambda x: str(x["exe"]).lower())
    return items


# ---------------- Windows 系统代理钩子与恢复 ----------------

_INTERNET_SETTINGS_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_wininet = ctypes.WinDLL("wininet", use_last_error=True)


_BYPASS_LIST = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;192.168.*;<local>"


def _is_dead_local_proxy(proxy_server: str) -> bool:
    """
    判断代理配置字符串（如 '127.0.0.1:19999' 或 'http=127.0.0.1:19999;...'）
    是否指向当前本机无人监听的失效死代理，防止还原或残留后导致电脑断网。
    """
    s = (proxy_server or "").strip()
    if not s:
        return False
    # 提取类似 127.0.0.1:PORT / localhost:PORT / [::1]:PORT
    matches = re.findall(r"(?:127\.0\.0\.1|localhost|\[::1\])\s*:\s*(\d+)", s, flags=re.IGNORECASE)
    if not matches:
        # 也兼容裸端口写法或不含 host 的非法格式
        return False

    # 如果除了本地回环之外还显式包含非回环外网代理地址，则不轻易视为本地死代理
    segments = [seg.strip() for seg in re.split(r"[;\s]+", s) if seg.strip()]
    for seg in segments:
        hp = seg.split("=", 1)[-1].strip()
        if hp and not re.match(r"^(?:127\.0\.0\.1|localhost|\[::1\])\s*:\s*\d+$", hp, flags=re.IGNORECASE):
            return False

    saw_refused_or_timeout = False
    for port_s in matches:
        try:
            port = int(port_s)
        except ValueError:
            continue
        if port <= 0 or port > 65535:
            continue
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                # 只要有一个本地端口存活监听中，就不是死代理
                return False
        except (ConnectionRefusedError, TimeoutError):
            saw_refused_or_timeout = True
        except PermissionError:
            # 沙盒或权限受限场景无法探测时，宁可不误删
            return False
        except OSError:
            saw_refused_or_timeout = True
    return saw_refused_or_timeout


class SystemProxyHook:
    """安全接管、防篡改守护并还原 Windows 系统代理，避免各种异常退出或重连导致断网。"""

    def __init__(self, backup_file: str) -> None:
        self._backup_file = backup_file
        self._active = False
        self._lock = threading.Lock()
        self._listen_host = "127.0.0.1"
        self._listen_port = 18900
        atexit.register(self.restore_if_active)

    def _notify_system(self) -> None:
        try:
            _wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
            _wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
        except Exception:
            pass

    def enable(self, listen_host: str = "127.0.0.1", listen_port: int = 18900) -> None:
        with self._lock:
            self._listen_host = listen_host
            self._listen_port = listen_port
            prev_enable = 0
            prev_server = ""
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_PATH, 0, winreg.KEY_READ) as key:
                    try:
                        prev_enable = int(winreg.QueryValueEx(key, "ProxyEnable")[0])
                    except OSError:
                        prev_enable = 0
                    try:
                        prev_server = str(winreg.QueryValueEx(key, "ProxyServer")[0])
                    except OSError:
                        prev_server = ""
            except OSError:
                pass

            if f":{listen_port}" not in prev_server:
                # 若原有备份来源已是无用的关闭/死代理状态，记为安全 0 状态，避免后续还原出死代理
                if prev_enable == 1 and _is_dead_local_proxy(prev_server):
                    prev_enable = 0
                    prev_server = ""
                os.makedirs(os.path.dirname(self._backup_file), exist_ok=True)
                with open(self._backup_file, "w", encoding="utf-8") as f:
                    json.dump({"ProxyEnable": prev_enable, "ProxyServer": prev_server}, f, ensure_ascii=False)

            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, f"{listen_host}:{listen_port}")
                winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, _BYPASS_LIST)

            self._active = True
            self._notify_system()

    def ensure_enabled(self, listen_host: str = "127.0.0.1", listen_port: int = 18900) -> bool:
        """
        防篡改守护：检查系统代理是否被商业 VPN 重连静默清零（ProxyEnable=0）。
        若被重置或指向失效本地死代理，则立即重新拉起指向分流网关；若指向其他存活代理则尊重用户。
        返回 True 表示本次检测到被重置并已自动恢复。
        """
        with self._lock:
            self._listen_host = listen_host
            self._listen_port = listen_port
            target = f"{listen_host}:{listen_port}"
            enabled = 0
            server = ""
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_PATH, 0, winreg.KEY_READ) as key:
                    try:
                        enabled = int(winreg.QueryValueEx(key, "ProxyEnable")[0])
                    except OSError:
                        enabled = 0
                    try:
                        server = str(winreg.QueryValueEx(key, "ProxyServer")[0]).strip()
                    except OSError:
                        server = ""
            except OSError:
                return False

            if enabled == 1 and server == target:
                self._active = True
                return False

            # 如果用户开启了另一个正在监听存活中的第三方代理，不强抢
            if enabled == 1 and server and f":{listen_port}" not in server and not _is_dead_local_proxy(server):
                return False

            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, target)
                    winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, _BYPASS_LIST)
                self._active = True
                self._notify_system()
                return True
            except OSError:
                return False

    def disable(self) -> None:
        with self._lock:
            prev_enable = 0
            prev_server = ""
            if os.path.exists(self._backup_file):
                try:
                    with open(self._backup_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    prev_enable = int(data.get("ProxyEnable", 0))
                    prev_server = str(data.get("ProxyServer", "")).strip()
                except Exception:
                    pass

            # 安全防断网校验：如果备份里的代理就是自己或是一个无人监听的死代理（如历史 19999），强制关闭代理开关
            if f":{self._listen_port}" in prev_server or _is_dead_local_proxy(prev_server):
                prev_enable = 0
                prev_server = ""

            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE) as key:
                    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, prev_enable)
                    winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, prev_server)
            except OSError:
                pass

            self._active = False
            self._notify_system()

    def restore_if_active(self) -> None:
        if self._active:
            self.disable()

    def cleanup_stale_proxy(self, listen_port: int = 18900) -> None:
        """启动自愈：如果上次异常关机/断电导致系统代理指向本机网关或失效死代理且无人监听，立即自动还原防止断网。"""
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_PATH, 0, winreg.KEY_READ) as key:
                enabled = int(winreg.QueryValueEx(key, "ProxyEnable")[0])
                server = str(winreg.QueryValueEx(key, "ProxyServer")[0]).strip()
            if enabled != 1:
                return

            if f":{listen_port}" in server:
                try:
                    with socket.create_connection(("127.0.0.1", listen_port), timeout=0.3):
                        # 已有实例正在监听运行中，绝不干扰
                        return
                except ConnectionRefusedError:
                    self._listen_port = listen_port
                    self.disable()
                    return
                except OSError:
                    return

            if _is_dead_local_proxy(server):
                self._listen_port = listen_port
                with self._lock:
                    try:
                        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INTERNET_SETTINGS_PATH, 0, winreg.KEY_SET_VALUE) as key:
                            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, "")
                        self._notify_system()
                    except OSError:
                        pass
        except OSError:
            pass


_RUN_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
_AUTOSTART_NAME = "VPNAppSplitter"


def is_autostart_enabled() -> bool:
    """检查是否已开启 Windows 开机自动启动。"""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, _AUTOSTART_NAME)
            return bool(str(val).strip())
    except OSError:
        return False


def set_autostart(enabled: bool, script_path: Optional[str] = None) -> bool:
    """配置或取消 Windows 开机自启（静默后台启动并自动开启分流）。"""
    try:
        if enabled:
            target_script = script_path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "app_gui.py")
            python_exe = os.path.join(os.path.dirname(os.sys.executable), "pythonw.exe")
            if not os.path.exists(python_exe):
                python_exe = os.sys.executable
            cmd = f'"{python_exe}" "{target_script}" --background'
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, _AUTOSTART_NAME, 0, winreg.REG_SZ, cmd)
        else:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
                try:
                    winreg.DeleteValue(key, _AUTOSTART_NAME)
                except FileNotFoundError:
                    pass
        return True
    except OSError:
        return False


# ---------------- 物理网卡直连与异步进程感知分流网关 ----------------

def _set_tcp_nodelay(sock_or_writer: object) -> None:
    """尽量开启 TCP_NODELAY 降低小包握手与交互延迟。"""
    try:
        sock = (
            sock_or_writer.get_extra_info("socket")
            if hasattr(sock_or_writer, "get_extra_info")
            else sock_or_writer
        )
        if sock is not None:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except Exception:
        pass


def create_physical_bound_socket(
    physical_ip: Optional[str],
    physical_if_index: Optional[int],
    nonblocking: bool = False,
) -> socket.socket:
    """创建强制绑定物理网卡（IP_UNICAST_IF）的 TCP Socket，完全绕过 sing-tun 默认路由。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    _set_tcp_nodelay(sock)
    if nonblocking:
        sock.setblocking(False)
    if physical_if_index:
        sock.setsockopt(
            socket.IPPROTO_IP,
            IP_UNICAST_IF,
            struct.pack("!I", int(physical_if_index)),
        )
    if physical_ip:
        sock.bind((physical_ip, 0))
    return sock


class ProcessAwareSplitEngine:
    """
    本地进程感知智能分流网关。
    支持 HTTP / HTTPS CONNECT / SOCKS5 协议；依据源进程名与目标域名/IP 自动分流至 VPN 或物理网卡直连。
    """

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 18900,
        data_dir: Optional[str] = None,
        log_callback: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.data_dir = data_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
        os.makedirs(self.data_dir, exist_ok=True)
        self._rules_file = os.path.join(self.data_dir, "app_rules.json")
        self._backup_file = os.path.join(self.data_dir, "proxy_backup.json")

        self.geoip = CNGeoIP(data_dir=self.data_dir)
        self.dns_resolver = PhysicalDnsResolver()
        self.mapper = PortProcessMapper()
        self.proxy_hook = SystemProxyHook(backup_file=self._backup_file)
        self.topology = detect_network_topology()

        self._log_cb = log_callback
        self._rules_lock = threading.RLock()
        self._app_rules: Dict[str, str] = self._load_rules()
        self._logs_lock = threading.Lock()
        self.recent_logs: List[Dict[str, str]] = []

        self.proxy_hook.cleanup_stale_proxy(self.listen_port)

        self._running = False
        self._proxy_guard_enabled = False
        self._thread: Optional[threading.Thread] = None
        self._monitor_thread: Optional[threading.Thread] = None
        self._monitor_stop = threading.Event()
        self._last_route_sig: Optional[Tuple[Tuple[int, int, int], ...]] = None
        self._last_full_topo_ts: float = 0.0
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._stats_lock = threading.Lock()
        self.stats = {"global_vpn": 0, "cn_direct": 0, "direct": 0}

    @property
    def vpn_online(self) -> bool:
        """当前用户的原 VPN 虚拟网卡是否处于连接在线状态。"""
        return self.topology.vpn_tun is not None

    def _emit_log(self, msg: str, kind: str = "info") -> None:
        ts = time.strftime("%H:%M:%S")
        entry = {"time": ts, "msg": msg, "kind": kind}
        with self._logs_lock:
            self.recent_logs.append(entry)
            if len(self.recent_logs) > 80:
                self.recent_logs = self.recent_logs[-80:]
        if self._log_cb:
            try:
                self._log_cb(msg)
            except Exception:
                pass

    def get_recent_logs(self) -> List[Dict[str, str]]:
        with self._logs_lock:
            return list(self.recent_logs)

    def apply_recommended_preset(self) -> None:
        """一键推荐配置：浏览器设为【仅加速国外】，国内高频软件设为【完全直连】，其余保持【全局加速】。"""
        with self._rules_lock:
            for app in ("chrome.exe", "msedge.exe", "firefox.exe", "360chrome.exe", "qqbrowser.exe", "brave.exe"):
                self._app_rules[app] = MODE_CN_DIRECT
            for app in (
                "douyin.exe",
                "wechat.exe",
                "weixin.exe",
                "qq.exe",
                "baidunetdisk.exe",
                "baidunetdiskhost.exe",
                "thunder.exe",
                "bilibili.exe",
                "jianyingpro.exe",
                "aliyunpan.exe",
                "quarkclouddrive.exe",
            ):
                self._app_rules[app] = MODE_DIRECT
            for app in ("antigravity.exe", "language_server_windows_x64.exe"):
                self._app_rules.pop(app, None)
            self._save_rules()
        self._emit_log("✨ 已应用一键推荐配置：浏览器仅加速国外，国内软件完全直连，Antigravity 保持全局加速。", "info")

    def _load_rules(self) -> Dict[str, str]:
        if os.path.exists(self._rules_file):
            try:
                with open(self._rules_file, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                if isinstance(raw, dict):
                    return {str(k).lower(): str(v) for k, v in raw.items() if v in MODE_LABELS}
            except Exception:
                pass
        return {}

    def _save_rules(self) -> None:
        try:
            with open(self._rules_file, "w", encoding="utf-8") as f:
                json.dump(self._app_rules, f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def get_all_rules(self) -> Dict[str, str]:
        with self._rules_lock:
            return dict(self._app_rules)

    def replace_all_rules(self, new_rules: Dict[str, str]) -> int:
        """整体替换并持久化保存分流规则（用于导入配置文件），返回生效的规则条数。"""
        cleaned: Dict[str, str] = {}
        for k, v in new_rules.items():
            key = str(k).lower().strip()
            mode = str(v).strip()
            if key and mode in MODE_LABELS and mode != MODE_GLOBAL:
                cleaned[key] = mode
        with self._rules_lock:
            self._app_rules = cleaned
            self._save_rules()
        self._emit_log(f"📂 已成功导入 {len(cleaned)} 条自定义软件分流配置。", "info")
        return len(cleaned)

    def get_app_mode(self, exe_name: str) -> str:
        key = exe_name.lower().strip()
        with self._rules_lock:
            if key in self._app_rules:
                return self._app_rules[key]
            parent = SUBPROCESS_PARENT_MAP.get(key)
            if parent and parent in self._app_rules:
                return self._app_rules[parent]
        return MODE_GLOBAL

    def set_app_mode(self, exe_name: str, mode: str) -> None:
        key = exe_name.lower().strip()
        if mode not in MODE_LABELS:
            return
        with self._rules_lock:
            if mode == MODE_GLOBAL:
                self._app_rules.pop(key, None)
            else:
                self._app_rules[key] = mode
            self._save_rules()
        self._emit_log(f"⚙️ 规则更新: [{key}] -> {MODE_LABELS[mode]}")

    def refresh_topology(self) -> NetworkTopology:
        self.topology = detect_network_topology()
        return self.topology

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self, enable_system_proxy: bool = True) -> None:
        if self._running:
            return
        self.refresh_topology()
        self._last_route_sig = _get_default_routes_signature()
        self._last_full_topo_ts = time.time()
        self._running = True
        self._proxy_guard_enabled = bool(enable_system_proxy)
        ready_event = threading.Event()
        err_holder: List[Exception] = []

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                server = loop.run_until_complete(
                    asyncio.start_server(self._handle_client, self.listen_host, self.listen_port)
                )
                self._server = server
                ready_event.set()
                loop.run_forever()
            except Exception as exc:
                err_holder.append(exc)
                ready_event.set()
            finally:
                try:
                    if self._server:
                        self._server.close()
                        loop.run_until_complete(self._server.wait_closed())
                    pending = asyncio.all_tasks(loop)
                    for t in pending:
                        t.cancel()
                    if pending:
                        loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                except Exception:
                    pass
                loop.close()

        self._thread = threading.Thread(target=_runner, daemon=True, name="SplitGatewayThread")
        self._thread.start()
        ready_event.wait(timeout=3.0)
        if err_holder:
            self._running = False
            raise err_holder[0]

        if enable_system_proxy:
            self.proxy_hook.enable(self.listen_host, self.listen_port)

        self._monitor_stop.clear()
        self._monitor_thread = threading.Thread(target=self._monitor_topology_loop, daemon=True, name="TopologyMonitor")
        self._monitor_thread.start()

        self._emit_log(
            f"✅ 智能分流网关已启动 ({self.listen_host}:{self.listen_port}) | "
            f"物理网卡: {self.topology.physical.ip if self.topology.physical else '未识别'} "
            f"(接口#{self.topology.physical.if_index if self.topology.physical else '-'})"
        )

    def _monitor_topology_loop(self) -> None:
        """
        每 2 秒超轻量监测：
        1) 用零子进程 Win32 GetIpForwardTable 检查默认路由变化（仅变化或每 60 秒兜底才重跑完整拓扑解析）；
        2) 若 VPN 重连顺手关掉了系统代理开关，立即自动重新拉起分流接管；
        3) VPN 关闭后自动切换本地宽带直连保护。
        """
        last_vpn_state = self.vpn_online
        while not self._monitor_stop.wait(2.0):
            try:
                now = time.time()
                sig = _get_default_routes_signature()
                need_full_topo = (
                    sig is None
                    or sig != self._last_route_sig
                    or (now - self._last_full_topo_ts) >= 60.0
                )
                if need_full_topo:
                    old_phys = self.topology.physical
                    topo = detect_network_topology()
                    self.topology = topo
                    self._last_route_sig = sig
                    self._last_full_topo_ts = now

                    new_phys = topo.physical
                    old_key = (old_phys.ip, old_phys.if_index) if old_phys else (None, None)
                    new_key = (new_phys.ip, new_phys.if_index) if new_phys else (None, None)
                    if old_key != new_key:
                        self.dns_resolver.clear_cache()

                    cur_vpn_state = topo.vpn_tun is not None
                    if cur_vpn_state != last_vpn_state:
                        last_vpn_state = cur_vpn_state
                        if cur_vpn_state:
                            self._emit_log(
                                f"🚀 检测到 VPN 已开启 ({topo.vpn_tun.ip})，已自动恢复按应用分流加速。",
                                "vpn",
                            )
                        else:
                            self._emit_log(
                                "🟠 检测到 VPN 已关闭，已自动切换为本地宽带直连（所有软件均可正常上网）。",
                                "warn",
                            )

                if self._running and self._proxy_guard_enabled:
                    if self.proxy_hook.ensure_enabled(self.listen_host, self.listen_port):
                        self._emit_log(
                            "🔄 检测到系统代理被重置（常见于 VPN 重连），已自动恢复分流接管。",
                            "info",
                        )
            except Exception:
                pass

    def emergency_restore_proxy(self) -> None:
        """供 Windows 关机/注销/系统终止信号同步瞬间调用，立刻关闭代理守护并还原系统网络。"""
        self._proxy_guard_enabled = False
        self._running = False
        self._monitor_stop.set()
        self.proxy_hook.disable()

    def stop(self) -> None:
        self._proxy_guard_enabled = False
        self._monitor_stop.set()
        if not self._running:
            self.proxy_hook.restore_if_active()
            return
        self._running = False
        self.proxy_hook.disable()
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread:
            self._thread.join(timeout=2.0)
        self._emit_log("⏹️ 智能分流网关已停止，系统网络设置已安全还原。", "info")

    def classify_cn_or_foreign(self, target_host: str) -> Tuple[bool, str]:
        """
        判定在【仅加速国外】模式下，目标主机是否应该走国内物理直连。
        返回: (should_direct_cn, reason_text)
        """
        host = target_host.strip().lower().rstrip(".")
        if not host:
            return False, "空主机"

        if is_private_or_local_ip(host):
            return True, "局域网直连"

        if is_cn_domain(host):
            return True, "国内域名"

        if is_foreign_domain(host):
            return False, "国外域名"

        # 若本身是 IPv4
        try:
            ipaddress.IPv4Address(host)
            if is_fake_ip(host):
                return False, "FakeIP走代理"
            if self.geoip.is_cn_ip(host):
                return True, f"大陆IP({host})"
            return False, f"国外IP({host})"
        except ValueError:
            pass

        # 未知域名：通过物理网卡 DoH 直接查询国内权威 DNS 拿到真实 IP 后查 GeoIP CN
        phys = self.topology.physical
        real_ip = self.dns_resolver.resolve(
            host,
            physical_ip=phys.ip if phys else None,
            physical_if_index=phys.if_index if phys else None,
            allow_system_fallback=not self.vpn_online,
        )
        if real_ip:
            if self.geoip.is_cn_ip(real_ip):
                return True, f"大陆IP({real_ip})"
            return False, f"国外IP({real_ip})"

        # 物理 DNS 解析失败（多半是国内无法直接解析的国外站点） -> 走 VPN
        return False, "海外解析走代理"

    async def _open_direct_physical_connection(
        self, target_host: str, target_port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """强制通过物理网卡（IP_UNICAST_IF）连接目标服务器，绕过 sing-tun。"""
        loop = asyncio.get_running_loop()
        phys = self.topology.physical

        # 1. 处理 IP 字面量（IPv6 不强绑 IPv4 物理接口）或通过物理网卡 DoH 解析真实 IPv4 列表
        target_ips: List[str] = []
        try:
            ip_obj = ipaddress.ip_address(target_host.strip("[]"))
            if ip_obj.version == 6:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(str(ip_obj), target_port, limit=262144),
                    timeout=8.0,
                )
                _set_tcp_nodelay(writer)
                return reader, writer
            target_ips = [str(ip_obj)]
        except ValueError:
            resolved_ips = await loop.run_in_executor(
                None,
                self.dns_resolver.resolve_all,
                target_host,
                phys.ip if phys else None,
                phys.if_index if phys else None,
                ("223.5.5.5", "119.29.29.29"),
                2.0,
                not self.vpn_online,
            )
            if not resolved_ips:
                raise OSError(f"物理网卡 DoH/DNS 无法解析域名: {target_host}")
            target_ips = resolved_ips[:2]

        # 2. 创建绑定物理网卡接口索引的非阻塞 Socket，最多顺次尝试前 2 个真实 IP
        last_exc: Optional[Exception] = None
        for target_ip in target_ips:
            sock = create_physical_bound_socket(
                physical_ip=phys.ip if phys else None,
                physical_if_index=phys.if_index if phys else None,
                nonblocking=True,
            )
            try:
                await asyncio.wait_for(loop.sock_connect(sock, (target_ip, target_port)), timeout=8.0)
                reader = asyncio.StreamReader(limit=262144, loop=loop)
                protocol = asyncio.StreamReaderProtocol(reader, loop=loop)
                transport, _ = await loop.create_connection(lambda: protocol, sock=sock)
                writer = asyncio.StreamWriter(transport, protocol, reader, loop)
                _set_tcp_nodelay(writer)
                return reader, writer
            except Exception as exc:
                last_exc = exc
                try:
                    sock.close()
                except OSError:
                    pass
        raise last_exc if last_exc is not None else OSError(f"物理网卡连接失败: {target_host}")

    async def _open_vpn_connection(
        self, target_host: str, target_port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """走默认路由（即 sing-tun 虚拟网卡 172.19.0.1），保障与 VPN 全局加速完全一致。"""
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port, limit=262144),
            timeout=12.0,
        )
        _set_tcp_nodelay(writer)
        return reader, writer

    async def _decide_and_connect(
        self, exe_name: str, target_host: str, target_port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter, str, str]:
        """核心分流决策并建立出站连接。返回 (reader, writer, route_tag, log_kind)。"""
        # 若用户的原 VPN 已关闭，所有流量安全直连本地宽带，保证不断网
        if not self.vpn_online:
            reader, writer = await self._open_vpn_connection(target_host, target_port)
            with self._stats_lock:
                self.stats["direct"] += 1
            return reader, writer, "🟢 VPN已关闭 -> 自动本地宽带直连", "direct"

        mode = self.get_app_mode(exe_name)

        if mode == MODE_DIRECT:
            reader, writer = await self._open_direct_physical_connection(target_host, target_port)
            with self._stats_lock:
                self.stats["direct"] += 1
            return reader, writer, "🏠 完全直连 (物理网卡)", "direct"

        if mode == MODE_CN_DIRECT:
            is_cn, reason = await asyncio.get_running_loop().run_in_executor(
                None, self.classify_cn_or_foreign, target_host
            )
            if is_cn:
                reader, writer = await self._open_direct_physical_connection(target_host, target_port)
                with self._stats_lock:
                    self.stats["cn_direct"] += 1
                return reader, writer, f"🌍 仅加速国外 -> 🏠 国内直连 [{reason}]", "cn"
            else:
                reader, writer = await self._open_vpn_connection(target_host, target_port)
                with self._stats_lock:
                    self.stats["global_vpn"] += 1
                return reader, writer, f"🌍 仅加速国外 -> 🚀 国外走VPN [{reason}]", "vpn"

        # 默认 MODE_GLOBAL
        reader, writer = await self._open_vpn_connection(target_host, target_port)
        with self._stats_lock:
            self.stats["global_vpn"] += 1
        return reader, writer, "🚀 全局加速 (VPN)", "vpn"

    async def _relay(
        self,
        src_reader: asyncio.StreamReader,
        dst_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            while True:
                data = await src_reader.read(262144)
                if not data:
                    break
                dst_writer.write(data)
                await dst_writer.drain()
        except (asyncio.CancelledError, ConnectionError, OSError):
            pass
        finally:
            try:
                if dst_writer.can_write_eof():
                    dst_writer.write_eof()
            except Exception:
                pass
            try:
                dst_writer.close()
            except Exception:
                pass

    async def _handle_client(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        remote_writer: Optional[asyncio.StreamWriter] = None
        try:
            _set_tcp_nodelay(client_writer)
            peer = client_writer.get_extra_info("peername")
            client_port = peer[1] if peer else 0
            _, exe_name = self.mapper.get_process_by_client_port(client_port)

            first_data = await asyncio.wait_for(client_reader.read(4096), timeout=10.0)
            if not first_data:
                return

            # 分支 A：SOCKS5 协议 (0x05)
            if first_data[0] == 0x05:
                await self._handle_socks5(first_data, client_reader, client_writer, exe_name)
                return

            # 分支 B：HTTP / HTTPS CONNECT
            header_end = first_data.find(b"\r\n\r\n")
            head_bytes = first_data[:header_end] if header_end != -1 else first_data
            head_text = head_bytes.decode("latin-1", errors="ignore")
            lines = head_text.split("\r\n")
            if not lines:
                return

            req_parts = lines[0].split()
            if len(req_parts) < 2:
                return
            method, target = req_parts[0].upper(), req_parts[1]

            if method == "CONNECT":
                if ":" in target:
                    host, port_s = target.rsplit(":", 1)
                    port = int(port_s)
                else:
                    host, port = target, 443

                remote_reader, remote_writer, route_tag, log_kind = await self._decide_and_connect(exe_name, host, port)
                self._emit_log(f"[{exe_name}] {host}:{port} -> {route_tag}", log_kind)

                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()

                # 如果首包里附带了额外数据（极少情况），透传
                if header_end != -1 and len(first_data) > header_end + 4:
                    remote_writer.write(first_data[header_end + 4 :])
                    await remote_writer.drain()

                await asyncio.gather(
                    self._relay(client_reader, remote_writer),
                    self._relay(remote_reader, client_writer),
                    return_exceptions=True,
                )
            else:
                # 普通明文 HTTP 代理请求
                host = ""
                port = 80
                if target.lower().startswith("http://"):
                    rest = target[7:]
                    host_port, _, path = rest.partition("/")
                    path = "/" + path
                    if ":" in host_port:
                        host, port_s = host_port.rsplit(":", 1)
                        port = int(port_s)
                    else:
                        host = host_port
                else:
                    path = target
                    for ln in lines[1:]:
                        if ln.lower().startswith("host:"):
                            hp = ln.split(":", 1)[1].strip()
                            if ":" in hp:
                                host, port_s = hp.rsplit(":", 1)
                                port = int(port_s)
                            else:
                                host = hp
                            break

                if not host:
                    return

                remote_reader, remote_writer, route_tag, log_kind = await self._decide_and_connect(exe_name, host, port)
                self._emit_log(f"[{exe_name}] {host}:{port} -> {route_tag}", log_kind)

                # 重写请求行去除绝对 URL 与 Proxy-Connection 头
                new_lines = [f"{method} {path} {req_parts[2] if len(req_parts) > 2 else 'HTTP/1.1'}"]
                for ln in lines[1:]:
                    if ln.lower().startswith("proxy-connection:"):
                        continue
                    new_lines.append(ln)
                rebuilt_head = ("\r\n".join(new_lines) + "\r\n\r\n").encode("latin-1", errors="ignore")
                tail = first_data[header_end + 4 :] if header_end != -1 else b""
                remote_writer.write(rebuilt_head + tail)
                await remote_writer.drain()

                await asyncio.gather(
                    self._relay(client_reader, remote_writer),
                    self._relay(remote_reader, client_writer),
                    return_exceptions=True,
                )
        except Exception:
            pass
        finally:
            try:
                client_writer.close()
            except Exception:
                pass
            if remote_writer:
                try:
                    remote_writer.close()
                except Exception:
                    pass

    async def _handle_socks5(
        self,
        first_data: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        exe_name: str,
    ) -> None:
        """处理标准 SOCKS5 无认证握手并执行按进程分流。"""
        remote_writer: Optional[asyncio.StreamWriter] = None
        try:
            # 回复支持 NO AUTH (0x00)
            client_writer.write(b"\x05\x00")
            await client_writer.drain()

            req = await asyncio.wait_for(client_reader.read(512), timeout=10.0)
            if len(req) < 7 or req[0] != 0x05 or req[1] != 0x01:
                client_writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_writer.drain()
                return

            atyp = req[3]
            if atyp == 0x01:  # IPv4
                host = socket.inet_ntoa(req[4:8])
                port = struct.unpack("!H", req[8:10])[0]
            elif atyp == 0x03:  # Domain
                dlen = req[4]
                host = req[5 : 5 + dlen].decode("utf-8", errors="ignore")
                port = struct.unpack("!H", req[5 + dlen : 7 + dlen])[0]
            elif atyp == 0x04:  # IPv6
                host = socket.inet_ntop(socket.AF_INET6, req[4:20])
                port = struct.unpack("!H", req[20:22])[0]
            else:
                return

            remote_reader, remote_writer, route_tag, log_kind = await self._decide_and_connect(exe_name, host, port)
            self._emit_log(f"[{exe_name}] {host}:{port} -> {route_tag}", log_kind)

            client_writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await client_writer.drain()

            await asyncio.gather(
                self._relay(client_reader, remote_writer),
                self._relay(remote_reader, client_writer),
                return_exceptions=True,
            )
        except Exception:
            pass
        finally:
            if remote_writer:
                try:
                    remote_writer.close()
                except Exception:
                    pass

    def test_dual_channel_ips(self) -> Dict[str, str]:
        """
        并发实测【物理网卡直连出口 IP】与【VPN 通道出口 IP】，验证分流是否真正生效。
        """
        phys = self.topology.physical
        results = {"physical_ip": "检测失败", "vpn_ip": "检测失败"}

        def _fetch_physical() -> None:
            test_targets = [
                ("myip.ipip.net", 80, "/"),
                ("cip.cc", 80, "/"),
            ]
            for host, port, path in test_targets:
                sock: Optional[socket.socket] = None
                try:
                    real_ip = self.dns_resolver.resolve(
                        host,
                        physical_ip=phys.ip if phys else None,
                        physical_if_index=phys.if_index if phys else None,
                    )
                    if not real_ip:
                        continue
                    sock = create_physical_bound_socket(
                        physical_ip=phys.ip if phys else None,
                        physical_if_index=phys.if_index if phys else None,
                        nonblocking=False,
                    )
                    sock.settimeout(5.0)
                    sock.connect((real_ip, port))
                    req = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: curl/8.0\r\nConnection: close\r\n\r\n"
                    sock.sendall(req.encode("ascii"))
                    chunks = []
                    while True:
                        buf = sock.recv(4096)
                        if not buf:
                            break
                        chunks.append(buf)
                    raw = b"".join(chunks).decode("utf-8", errors="ignore")
                    body = raw.split("\r\n\r\n", 1)[-1].strip()
                    first_line = " | ".join(ln.strip() for ln in body.splitlines()[:2] if ln.strip())
                    if first_line:
                        results["physical_ip"] = first_line
                        return
                except Exception:
                    continue
                finally:
                    if sock:
                        try:
                            sock.close()
                        except OSError:
                            pass

        def _fetch_vpn() -> None:
            urls = [
                "http://ip-api.com/line/?fields=query,country,city&lang=zh-CN",
                "http://api.ip.sb/ip",
            ]
            for url in urls:
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.0"})
                    with urllib.request.urlopen(req, timeout=6) as resp:
                        text = resp.read().decode("utf-8", errors="ignore").strip()
                    if text:
                        results["vpn_ip"] = " | ".join(ln.strip() for ln in text.splitlines() if ln.strip())
                        return
                except Exception:
                    continue

        t1 = threading.Thread(target=_fetch_physical, daemon=True)
        t2 = threading.Thread(target=_fetch_vpn, daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=6.5)
        t2.join(timeout=6.5)
        return results
