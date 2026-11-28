# -*- coding: utf-8 -*-
"""
中国大陆域名库、GeoIP CN 网段二分查找、物理网卡专属 UDP DNS 解析与 TLS SNI 嗅探模块。
用于在 VPN 全局代理（sing-tun）环境下精准识别国内外流量并通过物理网卡解析真实大陆 IP。
"""

from __future__ import annotations

import bisect
import http.client
import ipaddress
import json
import os
import queue
import random
import socket
import ssl
import struct
import threading
import time
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

# Windows Socket 选项：指定单播数据包强制使用的出站接口索引（绕过默认路由 Metric）
IP_UNICAST_IF = 31

# 常见的中国大陆后缀
CN_SUFFIXES = (
    ".cn",
    ".com.cn",
    ".net.cn",
    ".org.cn",
    ".gov.cn",
    ".edu.cn",
    ".ac.cn",
)

# 常见国内视频创作平台、社交、网盘、电商、开发与 IP 检测域名
CN_DOMAINS = {
    "bilibili.com",
    "hdslb.com",
    "biliapi.net",
    "biliapi.com",
    "bilivideo.com",
    "bilivideo.cn",
    "acgvideo.com",
    "douyin.com",
    "iesdouyin.com",
    "douyincdn.com",
    "douyinpic.com",
    "douyinvod.com",
    "snssdk.com",
    "bytedance.com",
    "byteimg.com",
    "bytetos.com",
    "toutiao.com",
    "ixigua.com",
    "pstatp.com",
    "amemv.com",
    "zjcdn.com",
    "xiaohongshu.com",
    "xhscdn.com",
    "xhscdn.net",
    "kuaishou.com",
    "kwai.com",
    "yximgs.com",
    "gifshow.com",
    "acfun.cn",
    "aixifan.com",
    "qq.com",
    "weixin.qq.com",
    "wechat.com",
    "myqcloud.com",
    "gtimg.cn",
    "gtimg.com",
    "qpic.cn",
    "qlogo.cn",
    "tencent.com",
    "tencent-cloud.net",
    "baidu.com",
    "bdstatic.com",
    "baidupcs.com",
    "bcebos.com",
    "bdimg.com",
    "163.com",
    "126.com",
    "126.net",
    "127.net",
    "netease.com",
    "taobao.com",
    "tmall.com",
    "tbcdn.cn",
    "alicdn.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipay.com",
    "alibaba.com",
    "dingtalk.com",
    "jd.com",
    "360buyimg.com",
    "jdcdn.com",
    "weibo.com",
    "weibo.cn",
    "sinaimg.cn",
    "sina.com.cn",
    "zhihu.com",
    "zhimg.com",
    "csdn.net",
    "gitee.com",
    "oschina.net",
    "youku.com",
    "ykimg.com",
    "iqiyi.com",
    "qiyi.com",
    "mgtv.com",
    "hunantv.com",
    "sohu.com",
    "sogou.com",
    "meituan.com",
    "dianping.com",
    "ctrip.com",
    "12306.cn",
    "xiaomi.com",
    "mi.com",
    "huawei.com",
    "vmall.com",
    "huya.com",
    "douyu.com",
    "360.cn",
    "ip138.com",
    "cip.cc",
    "ip.cn",
    "myip.ipip.net",
    "ipip.net",
    "bytecdn.cn",
    "bytefcdn.com",
    "bytegecko.com",
    "bytegoofy.com",
    "bytelb.net",
    "bytetcc.com",
    "bytedns1.com",
    "douyinstatic.com",
    "douyinliving.com",
    "douyinact.com",
    "toutiaovod.com",
    "toutiaocdn.com",
    "toutiaoapi.com",
    "toutiaoimg.com",
    "zijieapi.com",
    "volces.com",
    "volccdn.com",
    "volcengine.com",
    "bilivideo.net",
    "biliapi.cn",
    "xiaohongshu.net",
    "kwaicdn.com",
    "kuaishouzt.com",
    "weiyun.com",
    "qcloud.com",
    "qcloudcdn.com",
    "cdnhwc1.com",
    "cdnhwc2.com",
    "kunluncan.com",
    "alikunlun.com",
    "jdcloud.com",
    "baidubce.com",
    "bdydns.com",
    "alidns.com",
}

# 常见国外视频、AI、社媒与开发平台域名
FOREIGN_DOMAINS = {
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "ggpht.com",
    "youtube.com",
    "youtu.be",
    "ytimg.com",
    "googlevideo.com",
    "youtube-nocookie.com",
    "tiktok.com",
    "tiktokv.com",
    "tiktokcdn.com",
    "musical.ly",
    "byteoversea.com",
    "ibs.tiktokv.com",
    "github.com",
    "githubusercontent.com",
    "githubassets.com",
    "openai.com",
    "chatgpt.com",
    "anthropic.com",
    "claude.ai",
    "x.com",
    "twitter.com",
    "twimg.com",
    "facebook.com",
    "fbcdn.net",
    "instagram.com",
    "cdninstagram.com",
    "reddit.com",
    "discord.com",
    "discordapp.com",
    "telegram.org",
    "t.me",
    "netflix.com",
    "twitch.tv",
    "wikipedia.org",
    "cloudflare.com",
    "amazonaws.com",
    "azure.com",
    "live.com",
    "office.com",
}

# 内置中国大陆 IPv4 核心网段（涵盖三大运营商、教育网、阿里云/腾讯云/字节跳动/百度等主流 BGP 段，作为离线兜底）
BUILTIN_CN_CIDRS = [
    "1.0.1.0/24",
    "1.0.2.0/23",
    "1.0.8.0/21",
    "1.0.32.0/19",
    "1.1.0.0/24",
    "1.1.2.0/23",
    "1.1.4.0/22",
    "1.1.8.0/21",
    "1.2.0.0/23",
    "1.2.2.0/24",
    "1.2.4.0/24",
    "1.2.8.0/21",
    "1.4.1.0/24",
    "1.4.4.0/22",
    "1.4.8.0/21",
    "1.4.16.0/20",
    "1.4.32.0/19",
    "1.4.64.0/18",
    "1.8.0.0/16",
    "1.12.0.0/14",
    "1.24.0.0/13",
    "1.45.0.0/16",
    "1.48.0.0/15",
    "1.50.0.0/15",
    "1.56.0.0/13",
    "1.68.0.0/14",
    "1.80.0.0/13",
    "1.92.0.0/14",
    "1.116.0.0/14",
    "1.180.0.0/14",
    "1.184.0.0/15",
    "1.188.0.0/14",
    "1.192.0.0/13",
    "14.0.0.0/15",
    "14.16.0.0/12",
    "14.104.0.0/13",
    "14.112.0.0/12",
    "14.128.0.0/13",
    "14.144.0.0/12",
    "14.196.0.0/14",
    "14.204.0.0/14",
    "14.208.0.0/12",
    "27.0.128.0/17",
    "27.8.0.0/13",
    "27.16.0.0/12",
    "27.36.0.0/14",
    "27.40.0.0/13",
    "27.50.128.0/17",
    "27.54.192.0/18",
    "27.98.224.0/19",
    "27.112.0.0/16",
    "27.128.0.0/14",
    "27.144.0.0/12",
    "27.176.0.0/12",
    "27.192.0.0/11",
    "36.0.0.0/12",
    "36.16.0.0/12",
    "36.32.0.0/12",
    "36.48.0.0/14",
    "36.56.0.0/13",
    "36.96.0.0/11",
    "36.128.0.0/10",
    "36.192.0.0/11",
    "39.64.0.0/11",
    "39.96.0.0/12",
    "39.128.0.0/10",
    "42.0.0.0/14",
    "42.4.0.0/14",
    "42.48.0.0/13",
    "42.56.0.0/14",
    "42.62.0.0/15",
    "42.80.0.0/12",
    "42.96.0.0/12",
    "42.120.0.0/13",
    "42.128.0.0/11",
    "42.176.0.0/12",
    "42.192.0.0/12",
    "42.224.0.0/12",
    "43.224.0.0/13",
    "47.92.0.0/14",
    "47.96.0.0/11",
    "49.4.0.0/14",
    "49.64.0.0/11",
    "49.112.0.0/12",
    "49.208.0.0/12",
    "58.16.0.0/13",
    "58.24.0.0/13",
    "58.32.0.0/11",
    "58.82.0.0/15",
    "58.87.64.0/18",
    "58.100.0.0/14",
    "58.128.0.0/13",
    "58.144.0.0/14",
    "58.192.0.0/11",
    "58.240.0.0/12",
    "59.32.0.0/11",
    "59.64.0.0/11",
    "59.108.0.0/14",
    "59.172.0.0/14",
    "60.0.0.0/11",
    "60.160.0.0/11",
    "60.192.0.0/12",
    "60.208.0.0/12",
    "61.48.0.0/13",
    "61.128.0.0/10",
    "61.232.0.0/13",
    "61.240.0.0/12",
    "101.0.0.0/14",
    "101.4.0.0/14",
    "101.16.0.0/12",
    "101.32.0.0/12",
    "101.64.0.0/10",
    "101.128.0.0/12",
    "101.192.0.0/11",
    "101.224.0.0/11",
    "106.0.0.0/10",
    "106.64.0.0/10",
    "110.0.0.0/10",
    "110.64.0.0/10",
    "110.152.0.0/13",
    "110.166.0.0/15",
    "110.172.0.0/14",
    "110.176.0.0/12",
    "110.192.0.0/11",
    "111.0.0.0/10",
    "111.64.0.0/11",
    "111.112.0.0/12",
    "111.128.0.0/11",
    "111.160.0.0/11",
    "111.192.0.0/10",
    "112.0.0.0/10",
    "112.64.0.0/11",
    "112.96.0.0/11",
    "112.128.0.0/10",
    "112.192.0.0/11",
    "112.224.0.0/11",
    "113.0.0.0/10",
    "113.64.0.0/10",
    "113.128.0.0/10",
    "113.192.0.0/10",
    "114.16.0.0/12",
    "114.32.0.0/11",
    "114.64.0.0/10",
    "114.128.0.0/11",
    "114.192.0.0/10",
    "115.0.0.0/10",
    "115.64.0.0/10",
    "115.128.0.0/10",
    "115.192.0.0/10",
    "116.0.0.0/10",
    "116.64.0.0/10",
    "116.128.0.0/10",
    "116.192.0.0/10",
    "117.0.0.0/9",
    "117.128.0.0/10",
    "118.16.0.0/12",
    "118.32.0.0/11",
    "118.64.0.0/10",
    "118.128.0.0/10",
    "118.192.0.0/10",
    "119.0.0.0/10",
    "119.64.0.0/10",
    "119.128.0.0/10",
    "119.192.0.0/11",
    "119.224.0.0/11",
    "120.0.0.0/9",
    "120.128.0.0/10",
    "120.192.0.0/10",
    "121.0.0.0/10",
    "121.64.0.0/10",
    "121.128.0.0/10",
    "121.192.0.0/10",
    "122.0.0.0/9",
    "122.128.0.0/10",
    "122.192.0.0/10",
    "123.0.0.0/9",
    "123.128.0.0/10",
    "123.192.0.0/10",
    "124.0.0.0/9",
    "124.128.0.0/10",
    "124.192.0.0/10",
    "125.0.0.0/9",
    "125.128.0.0/10",
    "125.192.0.0/10",
    "139.0.0.0/12",
    "139.128.0.0/10",
    "139.192.0.0/10",
    "140.206.0.0/15",
    "140.240.0.0/12",
    "144.0.0.0/12",
    "144.48.0.0/12",
    "144.123.0.0/16",
    "150.138.0.0/16",
    "153.0.0.0/12",
    "157.0.0.0/12",
    "163.125.0.0/16",
    "163.177.0.0/16",
    "171.8.0.0/13",
    "171.16.0.0/12",
    "171.32.0.0/11",
    "171.80.0.0/12",
    "171.96.0.0/11",
    "171.192.0.0/11",
    "175.0.0.0/10",
    "175.64.0.0/11",
    "175.144.0.0/12",
    "175.160.0.0/11",
    "180.76.0.0/16",
    "180.96.0.0/11",
    "180.128.0.0/10",
    "180.192.0.0/11",
    "182.0.0.0/10",
    "182.64.0.0/10",
    "182.128.0.0/10",
    "182.192.0.0/10",
    "183.0.0.0/10",
    "183.64.0.0/10",
    "183.128.0.0/10",
    "183.192.0.0/10",
    "202.96.0.0/12",
    "202.112.0.0/12",
    "203.80.0.0/12",
    "210.0.0.0/12",
    "210.32.0.0/12",
    "210.48.0.0/12",
    "210.64.0.0/11",
    "211.64.0.0/11",
    "211.96.0.0/11",
    "211.128.0.0/10",
    "218.0.0.0/9",
    "218.128.0.0/10",
    "218.192.0.0/10",
    "219.128.0.0/10",
    "219.192.0.0/10",
    "220.112.0.0/12",
    "220.160.0.0/11",
    "220.192.0.0/10",
    "221.0.0.0/11",
    "221.128.0.0/10",
    "221.192.0.0/10",
    "222.0.0.0/9",
    "222.128.0.0/10",
    "222.192.0.0/10",
    "223.0.0.0/11",
    "223.64.0.0/10",
    "223.128.0.0/10",
    "223.192.0.0/10",
    "223.252.0.0/14",
]


def _match_domain_set(host: str, domain_set: set[str]) -> bool:
    """判断主机名是否精确匹配或为集合内域名的子域名。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if h in domain_set:
        return True
    parts = h.split(".")
    for i in range(1, len(parts)):
        parent = ".".join(parts[i:])
        if parent in domain_set:
            return True
    return False


def is_cn_domain(host: str) -> bool:
    """判断域名是否属于中国大陆常用域名。"""
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if h.endswith(CN_SUFFIXES):
        return True
    return _match_domain_set(h, CN_DOMAINS)


def is_foreign_domain(host: str) -> bool:
    """判断域名是否属于明确已知的国外域名。"""
    return _match_domain_set(host, FOREIGN_DOMAINS)


def is_private_or_local_ip(ip_str: str) -> bool:
    """判断 IP 是否为局域网、回环或保留地址（直接走直连）。"""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        # 198.18.0.0/15 通常是 sing-box / clash FakeIP 网段，不能当作真实直连 IP
        if ip_obj.version == 4:
            if ip_obj in ipaddress.IPv4Network("198.18.0.0/15"):
                return False
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        return False


def is_fake_ip(ip_str: str) -> bool:
    """判断是否为常见的虚拟代理 FakeIP（198.18.0.0/15）。"""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.version == 4 and ip_obj in ipaddress.IPv4Network("198.18.0.0/15")
    except ValueError:
        return False


class CNGeoIP:
    """中国大陆 IPv4 网段快速查询器，支持合并本地缓存 CIDR 与二分查找。"""

    def __init__(self, data_dir: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self._starts: List[int] = []
        self._ends: List[int] = []
        self._cidr_count = 0
        self._data_dir = data_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
        self._cache_file = os.path.join(self._data_dir, "cn_cidr.txt")
        self._load_cidrs()

    def _compile_intervals(self, cidrs: List[str]) -> None:
        intervals: List[Tuple[int, int]] = []
        for line in cidrs:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                net = ipaddress.IPv4Network(line, strict=False)
                intervals.append((int(net.network_address), int(net.broadcast_address)))
            except ValueError:
                continue

        if not intervals:
            return

        intervals.sort()
        merged: List[Tuple[int, int]] = [intervals[0]]
        for s, e in intervals[1:]:
            prev_s, prev_e = merged[-1]
            if s <= prev_e + 1:
                merged[-1] = (prev_s, max(prev_e, e))
            else:
                merged.append((s, e))

        with self._lock:
            self._starts = [item[0] for item in merged]
            self._ends = [item[1] for item in merged]
            self._cidr_count = len(cidrs)

    def _load_cidrs(self) -> None:
        cidrs = list(BUILTIN_CN_CIDRS)
        if os.path.exists(self._cache_file):
            try:
                with open(self._cache_file, "r", encoding="utf-8") as f:
                    extra = [line.strip() for line in f if line.strip() and not line.startswith("#")]
                if len(extra) > 50:
                    cidrs = extra
            except OSError:
                pass
        self._compile_intervals(cidrs)

    @property
    def range_count(self) -> int:
        with self._lock:
            return len(self._starts)

    def is_cn_ip(self, ip_str: str) -> bool:
        """O(log N) 二分查找 IPv4 是否属于中国大陆地址段。"""
        try:
            ip_obj = ipaddress.IPv4Address(ip_str.strip())
        except ValueError:
            return False

        ip_int = int(ip_obj)
        with self._lock:
            idx = bisect.bisect_right(self._starts, ip_int) - 1
            if idx >= 0 and self._starts[idx] <= ip_int <= self._ends[idx]:
                return True
        return False

    def try_update_online_cidrs(self, physical_ip: Optional[str] = None) -> Tuple[bool, str]:
        """尝试从国内镜像拉取完整大陆 CIDR 列表（失败不影响内置规则库）。"""
        urls = [
            "https://ispip.clang.cn/all_cn.txt",
            "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt",
        ]
        for url in urls:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=5) as resp:
                    text = resp.read().decode("utf-8", errors="ignore")
                lines = [ln.strip() for ln in text.splitlines() if "/" in ln and not ln.startswith("#")]
                if len(lines) > 1000:
                    os.makedirs(self._data_dir, exist_ok=True)
                    with open(self._cache_file, "w", encoding="utf-8") as f:
                        f.write("\n".join(lines))
                    self._compile_intervals(lines)
                    return True, f"已更新完整大陆 IP 库（{len(lines)} 条网段）"
            except Exception:
                continue
        return False, "使用内置中国大陆核心 IP 库"


def _build_dns_query(domain: str, tx_id: int) -> bytes:
    """构造标准 UDP DNS A 记录查询报文。"""
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in domain.strip(".").split("."):
        encoded = label.encode("idna")
        qname.append(len(encoded))
        qname.extend(encoded)
    qname.append(0)
    question = bytes(qname) + struct.pack("!HH", 1, 1)  # QTYPE=A(1), QCLASS=IN(1)
    return header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    """跳过 DNS 报文中的压缩或非压缩域名字段，返回新偏移量。"""
    length = len(packet)
    while offset < length:
        b = packet[offset]
        if b == 0:
            return offset + 1
        if (b & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + b
    return offset


def _parse_dns_a_response(packet: bytes, expected_tx_id: int) -> List[str]:
    """从 DNS 响应报文中提取所有 A 记录 IPv4 地址。"""
    if len(packet) < 12:
        return []
    tx_id, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if tx_id != expected_tx_id or ancount == 0:
        return []

    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4  # QTYPE + QCLASS

    ips: List[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            break
        if rtype == 1 and rclass == 1 and rdlength == 4:
            ips.append(socket.inet_ntoa(packet[offset : offset + 4]))
        offset += rdlength
    return ips


class _PhysicalHTTPSConnection(http.client.HTTPSConnection):
    """强制通过指定物理网卡（IP_UNICAST_IF）建立到 DoH 服务器的 TLS 连接。"""

    def __init__(
        self,
        doh_ip: str,
        sni_host: str,
        physical_ip: Optional[str],
        physical_if_index: Optional[int],
        timeout: float = 2.0,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(host=doh_ip, port=443, timeout=timeout, context=context)
        self._sni_host = sni_host
        self._physical_ip = physical_ip
        self._physical_if_index = physical_if_index

    def connect(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self._physical_if_index:
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    IP_UNICAST_IF,
                    struct.pack("!I", int(self._physical_if_index)),
                )
            if self._physical_ip:
                sock.bind((self._physical_ip, 0))
            sock.connect((self.host, self.port))
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
            self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise


class PhysicalDnsResolver:
    """
    通过物理网卡（IP_UNICAST_IF）走国内 DoH（443 端口 Keep-Alive 连接池）解析真实 IPv4，
    彻底避开商业 VPN 对 53 端口的封锁与 FakeIP 污染。
    """

    DEFAULT_DOH_SERVERS: Tuple[Tuple[str, str], ...] = (
        ("223.5.5.5", "dns.alidns.com"),
        ("223.6.6.6", "dns.alidns.com"),
        ("1.12.12.12", "doh.pub"),
    )

    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl = ttl_seconds
        self._cache: Dict[str, Tuple[float, List[str]]] = {}
        self._inflight: Dict[str, threading.Event] = {}
        self._lock = threading.Lock()
        self._pool_lock = threading.Lock()
        self._pools: Dict[Tuple[str, Optional[str], Optional[int]], queue.LifoQueue] = {}
        self._last_phys_key: Optional[Tuple[Optional[str], Optional[int]]] = None
        self._ssl_ctx = ssl.create_default_context()

    def _close_all_pools(self) -> None:
        with self._pool_lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for q in pools:
            while True:
                try:
                    conn = q.get_nowait()
                    conn.close()
                except queue.Empty:
                    break
                except Exception:
                    pass

    def clear_cache(self) -> None:
        with self._lock:
            self._cache.clear()
        self._close_all_pools()

    def _ensure_phys_fresh(self, physical_ip: Optional[str], physical_if_index: Optional[int]) -> None:
        phys_key = (physical_ip, physical_if_index)
        changed = False
        with self._lock:
            if self._last_phys_key is not None and self._last_phys_key != phys_key:
                changed = True
                self._cache.clear()
            self._last_phys_key = phys_key
        if changed:
            self._close_all_pools()

    def _get_pool(self, doh_ip: str, physical_ip: Optional[str], physical_if_index: Optional[int]) -> queue.LifoQueue:
        key = (doh_ip, physical_ip, physical_if_index)
        with self._pool_lock:
            q = self._pools.get(key)
            if q is None:
                q = queue.LifoQueue(maxsize=4)
                self._pools[key] = q
            return q

    def _query_doh_once(
        self,
        domain: str,
        doh_ip: str,
        sni_host: str,
        physical_ip: Optional[str],
        physical_if_index: Optional[int],
        timeout: float,
    ) -> Tuple[List[str], int]:
        """使用物理网卡 Keep-Alive 连接池发起一次 DoH JSON 查询。"""
        pool = self._get_pool(doh_ip, physical_ip, physical_if_index)
        path = f"/resolve?name={urllib.parse.quote(domain)}&type=1"
        headers = {
            "Host": sni_host,
            "Accept": "application/dns-json",
            "Connection": "keep-alive",
        }

        for attempt in range(2):
            conn: Optional[_PhysicalHTTPSConnection] = None
            reused = False
            try:
                try:
                    conn = pool.get_nowait()
                    reused = True
                except queue.Empty:
                    conn = _PhysicalHTTPSConnection(
                        doh_ip=doh_ip,
                        sni_host=sni_host,
                        physical_ip=physical_ip,
                        physical_if_index=physical_if_index,
                        timeout=timeout,
                        context=self._ssl_ctx,
                    )

                conn.timeout = timeout
                if conn.sock is not None:
                    conn.sock.settimeout(timeout)
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                body = resp.read()

                conn_hdr = (resp.getheader("Connection") or "").lower()
                if resp.status == 200 and "close" not in conn_hdr:
                    try:
                        pool.put_nowait(conn)
                        conn = None
                    except queue.Full:
                        pass

                if resp.status != 200 or not body:
                    return [], self._ttl

                payload = json.loads(body.decode("utf-8", errors="ignore"))
                ips: List[str] = []
                min_ttl = self._ttl
                for ans in payload.get("Answer") or []:
                    if int(ans.get("type", 0)) != 1:
                        continue
                    ip_str = str(ans.get("data", "")).strip()
                    try:
                        ipaddress.IPv4Address(ip_str)
                    except ValueError:
                        continue
                    if not is_fake_ip(ip_str) and ip_str not in ips:
                        ips.append(ip_str)
                        ans_ttl = int(ans.get("TTL", self._ttl) or self._ttl)
                        min_ttl = min(min_ttl, max(60, min(600, ans_ttl)))
                return ips, min_ttl
            except Exception:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
                # 若复用的旧连接被服务端关闭，自动新建连接重试一次
                if reused and attempt == 0:
                    continue
                return [], self._ttl
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return [], self._ttl

    def _query_udp_dns(
        self,
        domain: str,
        physical_ip: Optional[str],
        physical_if_index: Optional[int],
        dns_servers: Tuple[str, ...],
        timeout: float = 0.6,
    ) -> List[str]:
        """UDP 53 短超时兜底查询（适用于未封锁 53 端口的网络环境）。"""
        for dns_ip in dns_servers:
            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(timeout)
                if physical_if_index:
                    sock.setsockopt(
                        socket.IPPROTO_IP,
                        IP_UNICAST_IF,
                        struct.pack("!I", int(physical_if_index)),
                    )
                if physical_ip:
                    sock.bind((physical_ip, 0))

                tx_id = random.randint(1, 65535)
                query = _build_dns_query(domain, tx_id)
                sock.sendto(query, (dns_ip, 53))
                resp, _ = sock.recvfrom(2048)
                ips = [ip for ip in _parse_dns_a_response(resp, tx_id) if not is_fake_ip(ip)]
                if ips:
                    return ips
            except OSError:
                continue
            finally:
                if sock:
                    try:
                        sock.close()
                    except OSError:
                        pass
        return []

    def resolve_all(
        self,
        domain: str,
        physical_ip: Optional[str],
        physical_if_index: Optional[int],
        dns_servers: Tuple[str, ...] = ("223.5.5.5", "119.29.29.29"),
        timeout: float = 2.0,
        allow_system_fallback: bool = False,
    ) -> List[str]:
        """解析域名对应的真实 IPv4 列表（物理网卡 DoH 优先 + Singleflight 去重）。"""
        host = domain.strip().lower().rstrip(".")
        if not host:
            return []
        try:
            ipaddress.IPv4Address(host)
            return [host]
        except ValueError:
            pass

        self._ensure_phys_fresh(physical_ip, physical_if_index)

        while True:
            now = time.time()
            wait_ev: Optional[threading.Event] = None
            is_owner = False
            with self._lock:
                cached = self._cache.get(host)
                if cached and cached[0] > now:
                    return list(cached[1])
                existing_ev = self._inflight.get(host)
                if existing_ev is not None:
                    wait_ev = existing_ev
                else:
                    wait_ev = threading.Event()
                    self._inflight[host] = wait_ev
                    is_owner = True

            if not is_owner:
                wait_ev.wait(timeout=4.0)
                with self._lock:
                    cached = self._cache.get(host)
                    if cached and cached[0] > time.time():
                        return list(cached[1])
                # 等待超时或无缓存则下一轮重试
                continue

            ips: List[str] = []
            ttl = self._ttl
            try:
                # 1. 优先通过物理网卡请求国内 DoH（443 端口不被 VPN 封锁）
                for doh_ip, sni_host in self.DEFAULT_DOH_SERVERS:
                    ips, ttl = self._query_doh_once(
                        host,
                        doh_ip,
                        sni_host,
                        physical_ip,
                        physical_if_index,
                        timeout=timeout,
                    )
                    if ips:
                        break

                # 2. DoH 均不可用时做一次短超时 UDP 53 兜底
                if not ips:
                    ips = self._query_udp_dns(
                        host,
                        physical_ip,
                        physical_if_index,
                        dns_servers=dns_servers,
                        timeout=0.6,
                    )
                    ttl = 120

                # 3. 仅在 VPN 已关闭时才允许回退系统默认 DNS（严禁 VPN 开启时误拿海外节点 IP 直连）
                if not ips and allow_system_fallback:
                    try:
                        infos = socket.getaddrinfo(host, None, socket.AF_INET)
                        for info in infos:
                            ip_str = info[4][0]
                            if not is_fake_ip(ip_str) and ip_str not in ips:
                                ips.append(ip_str)
                        ttl = 60
                    except OSError:
                        pass

                if ips:
                    with self._lock:
                        self._cache[host] = (time.time() + ttl, list(ips))
                return ips
            finally:
                with self._lock:
                    self._inflight.pop(host, None)
                    wait_ev.set()

    def resolve(
        self,
        domain: str,
        physical_ip: Optional[str],
        physical_if_index: Optional[int],
        dns_servers: Tuple[str, ...] = ("223.5.5.5", "119.29.29.29"),
        timeout: float = 2.0,
        allow_system_fallback: bool = False,
    ) -> Optional[str]:
        """解析域名对应的单个首选真实 IPv4；若输入本就是 IP 则直接返回。"""
        ips = self.resolve_all(
            domain=domain,
            physical_ip=physical_ip,
            physical_if_index=physical_if_index,
            dns_servers=dns_servers,
            timeout=timeout,
            allow_system_fallback=allow_system_fallback,
        )
        return ips[0] if ips else None


def extract_sni_or_host(data: bytes) -> Optional[str]:
    """从首包数据中提取 HTTP Host 或 TLS ClientHello SNI 域名。"""
    if not data or len(data) < 6:
        return None

    # 1. HTTP 明文 Host 提取
    http_prefixes = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
    if data.startswith(http_prefixes):
        try:
            text = data[:2048].decode("latin-1", errors="ignore")
            for line in text.split("\r\n"):
                if line.lower().startswith("host:"):
                    host_val = line.split(":", 1)[1].strip()
                    if ":" in host_val:
                        host_val = host_val.split(":", 1)[0].strip()
                    return host_val or None
        except Exception:
            return None

    # 2. TLS Handshake (0x16) -> ClientHello (0x01) SNI 严格边界解析
    if data[0] == 0x16 and len(data) > 43 and data[5] == 0x01:
        try:
            pos = 5 + 4 + 2 + 32  # Record(5) + HandshakeHdr(4) + Version(2) + Random(32)
            if pos >= len(data):
                return None
            session_id_len = data[pos]
            pos += 1 + session_id_len
            if pos + 2 > len(data):
                return None
            cipher_suites_len = struct.unpack("!H", data[pos : pos + 2])[0]
            pos += 2 + cipher_suites_len
            if pos + 1 > len(data):
                return None
            comp_methods_len = data[pos]
            pos += 1 + comp_methods_len
            if pos + 2 > len(data):
                return None
            extensions_len = struct.unpack("!H", data[pos : pos + 2])[0]
            pos += 2
            end_ext = min(len(data), pos + extensions_len)
            while pos + 4 <= end_ext:
                ext_type, ext_len = struct.unpack("!HH", data[pos : pos + 4])
                pos += 4
                if ext_type == 0x0000 and pos + ext_len <= end_ext and ext_len >= 5:
                    # Server Name Indication list
                    list_len = struct.unpack("!H", data[pos : pos + 2])[0]
                    cur = pos + 2
                    list_end = min(pos + ext_len, cur + list_len)
                    while cur + 3 <= list_end:
                        name_type = data[cur]
                        name_len = struct.unpack("!H", data[cur + 1 : cur + 3])[0]
                        cur += 3
                        if name_type == 0x00 and cur + name_len <= list_end:
                            return data[cur : cur + name_len].decode("utf-8", errors="ignore").lower()
                        cur += name_len
                pos += ext_len
        except Exception:
            return None
    return None
