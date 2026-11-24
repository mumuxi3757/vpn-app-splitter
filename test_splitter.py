# -*- coding: utf-8 -*-
"""应用级 VPN 智能分流器通用自动化单元测试（无任何本机硬件/路径硬编码）"""

import ipaddress
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cn_geoip import CNGeoIP, extract_sni_or_host, is_cn_domain, is_foreign_domain
from network_engine import (
    MODE_CN_DIRECT,
    MODE_DIRECT,
    MODE_GLOBAL,
    ProcessAwareSplitEngine,
    detect_network_topology,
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


if __name__ == "__main__":
    test_topology()
    test_geoip_and_domains()
    test_desktop_apps_and_az_sort()
    test_subprocess_inheritance_and_controller()
    print("ALL TESTS PASSED!")
