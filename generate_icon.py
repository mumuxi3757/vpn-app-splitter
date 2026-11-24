# -*- coding: utf-8 -*-
"""
使用 Pillow 1024x1024 四倍超采样抗锯齿绘制现代科技感应用图标（app_icon.ico）。
设计主题：深邃星空圆角底座 + 霓虹流光边框 + 地球科技环 + Y型双通道智能分流闪电箭头。
"""

import math
import os
from PIL import Image, ImageDraw, ImageFilter


def _lerp_color(c1: tuple[int, int, int, int], c2: tuple[int, int, int, int], t: float) -> tuple[int, int, int, int]:
    return tuple(int(c1[i] + (c2[i] - c1[i]) * t) for i in range(4))


def _draw_rounded_rect_mask(size: int, margin: int, radius: int) -> Image.Image:
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle([margin, margin, size - margin, size - margin], radius=radius, fill=255)
    return mask


def _draw_arrow_head(draw: ImageDraw.ImageDraw, tip: tuple[float, float], angle_deg: float, size: float, fill: tuple[int, int, int, int]) -> None:
    rad = math.radians(angle_deg)
    back_angle1 = rad + math.radians(146)
    back_angle2 = rad - math.radians(146)
    p1 = (tip[0] + size * math.cos(back_angle1), tip[1] + size * math.sin(back_angle1))
    p2 = (tip[0] + size * math.cos(back_angle2), tip[1] + size * math.sin(back_angle2))
    # 微凹燕尾设计，更有现代科技感
    notch = (tip[0] - size * 0.45 * math.cos(rad), tip[1] - size * 0.45 * math.sin(rad))
    draw.polygon([tip, p1, notch, p2], fill=fill)


def build_icon(out_dir: str) -> list[str]:
    S = 1024
    margin = 64
    radius = 220

    # 1. 背景渐变底板（深邃星空蓝 -> 靛蓝紫）
    grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    px = grad.load()
    c_top = (11, 18, 36, 255)      # #0b1224
    c_mid = (19, 32, 66, 255)      # #132042
    c_bot = (30, 27, 75, 255)      # #1e1b4b
    for y in range(S):
        t = y / (S - 1)
        if t < 0.55:
            row_c = _lerp_color(c_top, c_mid, t / 0.55)
        else:
            row_c = _lerp_color(c_mid, c_bot, (t - 0.55) / 0.45)
        for x in range(S):
            px[x, y] = row_c

    mask = _draw_rounded_rect_mask(S, margin, radius)
    base = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    base.paste(grad, (0, 0), mask)

    # 2. 内部角落霓虹光晕（青绿 + 亮蓝）
    glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([480, 80, 980, 580], fill=(0, 245, 212, 48))
    gd.ellipse([450, 480, 960, 980], fill=(56, 189, 248, 42))
    gd.ellipse([90, 280, 520, 740], fill=(99, 102, 241, 35))
    glow = glow.filter(ImageFilter.GaussianBlur(90))
    glow_masked = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    glow_masked.paste(glow, (0, 0), mask)
    base = Image.alpha_composite(base, glow_masked)

    # 3. 科技感经纬轨道圆环（细微透亮）
    ring_layer = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    rd = ImageDraw.Draw(ring_layer)
    cx, cy = S // 2, S // 2
    rd.ellipse([cx - 300, cy - 300, cx + 300, cy + 300], outline=(148, 163, 184, 34), width=5)
    rd.ellipse([cx - 210, cy - 210, cx + 210, cy + 210], outline=(0, 245, 212, 28), width=4)
    rd.ellipse([cx - 300, cy - 115, cx + 300, cy + 115], outline=(148, 163, 184, 26), width=4)
    rd.ellipse([cx - 115, cy - 300, cx + 115, cy + 300], outline=(148, 163, 184, 26), width=4)
    base = Image.alpha_composite(base, ring_layer)

    # 4. 霓虹外框描边（青蓝流光渐变边框）
    border_grad = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    bpx = border_grad.load()
    bc1 = (0, 245, 212, 220)   # #00f5d4
    bc2 = (59, 130, 246, 220)  # #3b82f6
    for y in range(S):
        ty = y / (S - 1)
        for x in range(S):
            tx = x / (S - 1)
            t = 0.5 * tx + 0.5 * ty
            bpx[x, y] = _lerp_color(bc1, bc2, t)

    border_mask = Image.new("L", (S, S), 0)
    bmd = ImageDraw.Draw(border_mask)
    bmd.rounded_rectangle([margin, margin, S - margin, S - margin], radius=radius, outline=255, width=18)
    border_img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    border_img.paste(border_grad, (0, 0), border_mask)
    base = Image.alpha_composite(base, border_img)

    # 5. 核心图形：Y 型智能双通道分流流线（发光层 + 实心高光层）
    # 关键控制点
    p_start = (205, 512)
    p_hub = (455, 512)

    # 上分支（VPN 高速通道，青绿色）
    up_pts = [(455, 512), (550, 405), (650, 325), (755, 325)]
    up_tip = (812, 325)

    # 下分支（本地直连通道，亮天蓝/琥珀金）
    dn_pts = [(455, 512), (550, 619), (650, 699), (755, 699)]
    dn_tip = (812, 699)

    # 发光底影层
    neon_glow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ngd = ImageDraw.Draw(neon_glow)
    ngd.line([p_start, p_hub], fill=(226, 232, 240, 140), width=56, joint="curve")
    ngd.line(up_pts, fill=(0, 245, 212, 180), width=56, joint="curve")
    _draw_arrow_head(ngd, up_tip, 0, 128, (0, 245, 212, 180))
    ngd.line(dn_pts, fill=(56, 189, 248, 175), width=56, joint="curve")
    _draw_arrow_head(ngd, dn_tip, 0, 128, (56, 189, 248, 175))
    neon_glow = neon_glow.filter(ImageFilter.GaussianBlur(28))
    base = Image.alpha_composite(base, neon_glow)

    # 清晰主图形层
    fg = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    fgd = ImageDraw.Draw(fg)

    # 入口主干（亮银白）
    fgd.line([p_start, p_hub], fill=(241, 245, 249, 255), width=42, joint="curve")
    fgd.ellipse([p_start[0] - 21, p_start[1] - 21, p_start[0] + 21, p_start[1] + 21], fill=(241, 245, 249, 255))

    # 上路 VPN 闪电青箭头
    fgd.line(up_pts, fill=(0, 245, 212, 255), width=42, joint="curve")
    for pt in up_pts[1:]:
        fgd.ellipse([pt[0] - 21, pt[1] - 21, pt[0] + 21, pt[1] + 21], fill=(0, 245, 212, 255))
    _draw_arrow_head(fgd, up_tip, 0, 114, (0, 245, 212, 255))

    # 下路本地直连亮蓝箭头
    fgd.line(dn_pts, fill=(56, 189, 248, 255), width=42, joint="curve")
    for pt in dn_pts[1:]:
        fgd.ellipse([pt[0] - 21, pt[1] - 21, pt[0] + 21, pt[1] + 21], fill=(56, 189, 248, 255))
    _draw_arrow_head(fgd, dn_tip, 0, 114, (56, 189, 248, 255))

    # 中央智能分流枢纽节点（外环 + 内发光核）
    hx, hy = p_hub
    fgd.ellipse([hx - 64, hy - 64, hx + 64, hy + 64], fill=(15, 23, 42, 255), outline=(248, 250, 252, 255), width=16)
    fgd.ellipse([hx - 28, hy - 28, hx + 28, hy + 28], fill=(0, 245, 212, 255))

    # 右上角微型信号点缀（星芒）
    sx, sy = 278, 290
    fgd.polygon([(sx, sy - 34), (sx + 10, sy - 10), (sx + 34, sy), (sx + 10, sy + 10), (sx, sy + 34), (sx - 10, sy + 10), (sx - 34, sy), (sx - 10, sy - 10)], fill=(255, 255, 255, 210))

    base = Image.alpha_composite(base, fg)

    # 6. 缩放至 256x256 并导出多分辨率 ICO
    icon_256 = base.resize((256, 256), Image.Resampling.LANCZOS)
    sizes = [(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)]

    out_paths = [
        os.path.join(out_dir, "app_icon.ico"),
        os.path.join(out_dir, "app_icon_v2.ico"),
    ]
    for path in out_paths:
        icon_256.save(path, format="ICO", sizes=sizes)
    return out_paths


if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.abspath(__file__))
    files = build_icon(base_dir)
    for f in files:
        print("Generated icon:", f, os.path.getsize(f), "bytes")
