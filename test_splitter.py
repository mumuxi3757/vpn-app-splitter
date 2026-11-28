# -*- coding: utf-8 -*-
"""应用级 VPN 智能分流器通用自动化单元测试（无任何本机硬件/路径硬编码）"""

import ipaddress
import os
import sys
import tempfile
import time
import winreg

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cn_geoip import CNGeoIP, PhysicalDnsResolver, extract_sni_or_host, is_cn_domain, is_foreign_domain
from network_engine import (
    MODE_CN_DIRECT,
    MODE_DIRECT,
    MODE_GLOBAL,
    ProcessAwareSplitEngine,
    SystemProxyHook,
    _get_default_routes_signature,
    _is_dead_local_proxy,
    detect_network_topology,
    discover_desktop_apps,
    scan_user_applications,
)
from tray_icon import SystemTrayGuardian, enable_high_dpi
from icon_extractor import extract_exe_icon_data_uri
from app_gui import AppServerController


def test_topology() -> None:
    topo = detect_network_topology()
    print("[TEST] Topology physical:", topo.physical)
    print("[TEST] Topology vpn_tun:", topo.vpn_tun)
    assert topo.physical is not None, "应该识别到物理网卡"
    ipaddress.IPv4Address(topo.physical.ip)
    assert topo.physical.if_index is not None, "应当识别出物理网卡接口索引"


def test_geoip_and_domains() -> None:
    geo = CNGeoIP()
    assert geo.range_count > 100
    assert geo.is_cn_ip("223.5.5.5") is True
    assert geo.is_cn_ip("8.8.8.8") is False
    assert is_cn_domain("creator.douyin.com") is True
    assert is_cn_domain("member.bilibili.com") is True
    assert is_foreign_domain("www.youtube.com") is True
    assert is_foreign_domain("www.tiktok.com") is True
    http_pkt = b"GET / HTTP/1.1\r\nHost: creator.douyin.com:443\r\n\r\n"
    assert extract_sni_or_host(http_pkt) == "creator.douyin.com"


def test_desktop_apps_and_az_sort() -> None:
    apps = scan_user_applications()
    exes = [str(a["exe"]) for a in apps]
    print(f"[TEST] Clean desktop/core apps count={len(exes)}: {exes}")
    assert len(exes) >= 15
    # 1. 严格 A -> Z 升序排列
    assert exes == sorted(exes), "应用列表必须严格按 A-Z 字母顺序排列"
    # 2. 不得包含 ChsIME / DesktopMgr 等系统杂乱进程
    for bad in ("chsime.exe", "desktopmgr64.exe", "svchost.exe", "conhost.exe"):
        assert bad not in exes, f"列表中不应该出现杂乱进程: {bad}"
    # 3. 应当包含常见通用办公/社交/浏览器软件
    for must_have in ("chrome.exe", "msedge.exe", "qq.exe", "wechat.exe", "wps.exe"):
        assert must_have in exes, f"应当包含常用软件: {must_have}"


def test_subprocess_inheritance_and_controller() -> None:
    engine = ProcessAwareSplitEngine(listen_port=18909)
    old_rules = engine.get_all_rules()
    try:
        engine.set_app_mode("wps.exe", MODE_DIRECT)
        engine.set_app_mode("wechat.exe", MODE_DIRECT)
        engine.set_app_mode("chrome.exe", MODE_CN_DIRECT)

        # 子进程自动继承主程序规则
        assert engine.get_app_mode("ksolaunch.exe") == MODE_DIRECT
        assert engine.get_app_mode("wpscloudsvr.exe") == MODE_DIRECT
        assert engine.get_app_mode("weixin.exe") == MODE_DIRECT
        assert engine.get_app_mode("wechatappex.exe") == MODE_DIRECT
        assert engine.get_app_mode("antigravity.exe") == MODE_GLOBAL

        # 验证配置替换导出与导入
        cnt = engine.replace_all_rules({"qq.exe": MODE_DIRECT, "msedge.exe": MODE_CN_DIRECT})
        assert cnt == 2
        assert engine.get_app_mode("qq.exe") == MODE_DIRECT
        assert engine.get_app_mode("msedge.exe") == MODE_CN_DIRECT

        # 抖音防护进程与托盘进程跟随主程序规则
        engine.set_app_mode("douyin.exe", MODE_DIRECT)
        assert engine.get_app_mode("douyin_guard.exe") == MODE_DIRECT
        assert engine.get_app_mode("douyin_tray.exe") == MODE_DIRECT
    finally:
        with engine._rules_lock:
            engine._app_rules = old_rules
            engine._save_rules()

    enable_high_dpi()
    assert SystemTrayGuardian is not None

    ctrl = AppServerController(auto_start_engine=False, enable_tray=False)
    ctrl.engine.listen_port = 18909
    payload = ctrl.build_state_payload()
    assert payload["apps"][0]["letter"] <= payload["apps"][-1]["letter"]
    # 验证每个软件均有有效图标 Data URI
    png_count = 0
    svg_count = 0
    for app in payload["apps"]:
        icon = str(app.get("icon", ""))
        assert icon.startswith("data:image/"), f"{app['exe']} 缺少有效图标"
        if icon.startswith("data:image/png;base64,"):
            png_count += 1
        elif icon.startswith("data:image/svg+xml"):
            svg_count += 1
    # 单独验证真实 .exe 提取（使用当前 Python 解释器可执行文件，跨机通用）
    if os.path.exists(sys.executable):
        uri = extract_exe_icon_data_uri(sys.executable)
        assert uri is None or uri.startswith("data:image/png;base64,")
    print(f"[TEST] Controller ready, apps={len(payload['apps'])}, png_icons={png_count}, svg_icons={svg_count}")


def test_doh_dns_cache_routes_and_dead_proxy_guard() -> None:
    """验证物理网卡 DoH 解析大陆真实 IP、桌面扫描缓存、轻量路由表签名与死代理防断网还原。"""
    topo = detect_network_topology()
    phys = topo.physical
    assert phys is not None
    geo = CNGeoIP()
    dns = PhysicalDnsResolver()

    # 1. 物理网卡 DoH 解析抖音与 B 站创作端，必须拿到真实中国大陆 IP 且耗时低于 1.5s
    for domain in ("www.douyin.com", "member.bilibili.com"):
        t0 = time.perf_counter()
        ip = dns.resolve(domain, phys.ip, phys.if_index, allow_system_fallback=False)
        dt_ms = (time.perf_counter() - t0) * 1000
        print(f"[TEST] DoH {domain} -> {ip} ({dt_ms:.1f}ms, cn={geo.is_cn_ip(ip) if ip else False})")
        assert ip is not None and geo.is_cn_ip(ip), f"{domain} 应当通过 DoH 解析出大陆真实 IP，实际得到 {ip}"
        assert dt_ms < 1500.0, f"{domain} DoH 解析耗时过高: {dt_ms:.1f}ms"

    # 二次命中缓存应接近 0ms
    t0 = time.perf_counter()
    ip_cached = dns.resolve("www.douyin.com", phys.ip, phys.if_index, allow_system_fallback=False)
    assert ip_cached is not None and (time.perf_counter() - t0) * 1000 < 5.0

    # 2. 桌面软件扫描缓存命中耗时 <5ms
    discover_desktop_apps(force_refresh=True)
    t0 = time.perf_counter()
    discover_desktop_apps(force_refresh=False)
    dt_scan = (time.perf_counter() - t0) * 1000
    print(f"[TEST] Cached discover_desktop_apps: {dt_scan:.2f}ms")
    assert dt_scan < 5.0

    # 3. 轻量路由签名耗时 <20ms
    t0 = time.perf_counter()
    sig = _get_default_routes_signature()
    dt_sig = (time.perf_counter() - t0) * 1000
    print(f"[TEST] Default routes signature: {sig} ({dt_sig:.2f}ms)")
    assert sig is not None and len(sig) >= 1 and dt_sig < 20.0

    # 4. 死代理识别与安全还原防断网验证（还原后立即恢复原注册表状态，不影响线上环境）
    assert _is_dead_local_proxy("127.0.0.1:19999") is True
    reg_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

    def _read_proxy_reg() -> tuple[int, str]:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_READ) as k:
            try:
                en = int(winreg.QueryValueEx(k, "ProxyEnable")[0])
            except FileNotFoundError:
                en = 0
            try:
                srv = str(winreg.QueryValueEx(k, "ProxyServer")[0])
            except FileNotFoundError:
                srv = ""
            return en, srv

    orig_en, orig_srv = _read_proxy_reg()
    with tempfile.TemporaryDirectory() as tmp:
        backup_file = os.path.join(tmp, "proxy_backup.json")
        with open(backup_file, "w", encoding="utf-8") as f:
            f.write('{"ProxyEnable": 1, "ProxyServer": "127.0.0.1:19999"}')
        hook = SystemProxyHook(backup_file=backup_file)
        try:
            hook.disable()
            cur_en, cur_srv = _read_proxy_reg()
            assert cur_en == 0 and cur_srv == "", f"还原死代理时必须关闭开关，实际: en={cur_en}, srv={cur_srv}"
        finally:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, orig_en)
                if orig_srv:
                    winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, orig_srv)
                else:
                    try:
                        winreg.DeleteValue(k, "ProxyServer")
                    except FileNotFoundError:
                        pass
            hook._notify_system()


if __name__ == "__main__":
    test_topology()
    test_geoip_and_domains()
    test_desktop_apps_and_az_sort()
    test_subprocess_inheritance_and_controller()
    test_doh_dns_cache_routes_and_dead_proxy_guard()
    print("ALL TESTS PASSED!")
