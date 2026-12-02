"""按安卓原图标（橙色底 + 白云 + 闪电）生成 iOS / macOS 图标。

运行：python tools/make_icons.py
产出：
  ios/CFYouxuan/Assets.xcassets/AppIcon.appiconset/icon-1024.png   （iOS，不透明正方形）
  mac/AppIcon.icns                                                 （macOS，圆角方 + 透明边）
"""

import os
import struct
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCALE = 4          # 超采样倍数，先大后缩，边缘平滑
S = 1024
UNIT = S / 108.0   # 安卓图标是 108x108 视口

ORANGE = (245, 130, 32, 255)
ORANGE_DARK = (231, 108, 16, 255)
WHITE = (255, 255, 255, 255)


def bezier(p0, p1, p2, p3, steps=64):
    pts = []
    for i in range(1, steps + 1):
        t = i / steps
        u = 1 - t
        x = u**3 * p0[0] + 3 * u**2 * t * p1[0] + 3 * u * t**2 * p2[0] + t**3 * p3[0]
        y = u**3 * p0[1] + 3 * u**2 * t * p1[1] + 3 * u * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))
    return pts


def cloud_points():
    """安卓 vector 里的云朵路径，按 108 视口采样后放大。"""
    pts = [(28, 70)]
    pts += bezier((28, 70), (14, 70), (13, 48), (28, 45))
    pts += bezier((28, 45), (31, 21), (68, 17), (77, 43))
    pts += bezier((77, 43), (99, 41), (102, 70), (81, 70))
    return [(x * UNIT * SCALE, y * UNIT * SCALE) for x, y in pts]


BOLT = [(59, 38), (42, 57), (54, 57), (48, 75), (70, 49), (57, 49), (59, 38)]


def draw_art(size_px, rounded):
    canvas = Image.new("RGBA", (size_px, size_px), (0, 0, 0, 0))
    draw = ImageDraw.Draw(canvas)

    if rounded:
        # macOS 风格圆角方，四周留一点透明边
        pad = int(size_px * 0.06)
        box = (pad, pad, size_px - pad, size_px - pad)
        radius = int((size_px - 2 * pad) * 0.2237)
        # 竖向渐变替代纯色，观感更接近系统图标
        grad = Image.new("RGBA", canvas.size, (0, 0, 0, 0))
        gdraw = ImageDraw.Draw(grad)
        for y in range(canvas.size[1]):
            t = y / max(1, canvas.size[1] - 1)
            color = tuple(
                int(ORANGE[i] + (ORANGE_DARK[i] - ORANGE[i]) * t) for i in range(4)
            )
            gdraw.line([(0, y), (canvas.size[0], y)], fill=color)
        mask = Image.new("L", canvas.size, 0)
        ImageDraw.Draw(mask).rounded_rectangle(box, radius=radius, fill=255)
        canvas.paste(grad, (0, 0), mask)
        draw = ImageDraw.Draw(canvas)
    else:
        draw.rectangle((0, 0, size_px, size_px), fill=ORANGE)

    # 云朵（放大到对应尺寸并居中，保持与原图标一致的构图）
    k = size_px / (S * SCALE)
    draw.polygon(cloud_points(), fill=WHITE)
    draw.polygon([(x * UNIT * SCALE * k, y * UNIT * SCALE * k) for x, y in BOLT], fill=ORANGE)
    return canvas


def build_ios():
    big = draw_art(S * SCALE, rounded=False)
    out_dir = os.path.join(ROOT, "ios", "CFYouxuan", "Assets.xcassets", "AppIcon.appiconset")
    os.makedirs(out_dir, exist_ok=True)
    img = big.resize((S, S), Image.LANCZOS).convert("RGB")
    img.save(os.path.join(out_dir, "icon-1024.png"), "PNG")

    contents = """{
  "images" : [
    {
      "filename" : "icon-1024.png",
      "idiom" : "universal",
      "platform" : "ios",
      "size" : "1024x1024"
    }
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
"""
    with open(os.path.join(out_dir, "Contents.json"), "w", encoding="utf-8") as f:
        f.write(contents)

    # 资源目录根节点
    root_dir = os.path.join(ROOT, "ios", "CFYouxuan", "Assets.xcassets")
    with open(os.path.join(root_dir, "Contents.json"), "w", encoding="utf-8") as f:
        f.write('{ "info" : { "author" : "xcode", "version" : 1 } }\n')


def build_mac():
    big = draw_art(S * SCALE, rounded=True)
    entries = []
    for code, size in (("icp4", 16), ("icp5", 32), ("icp6", 64),
                       ("ic07", 128), ("ic08", 256), ("ic09", 512), ("ic10", 1024)):
        img = big.resize((size, size), Image.LANCZOS)
        tmp = os.path.join(ROOT, "mac", f"_{code}.png")
        img.save(tmp, "PNG")
        with open(tmp, "rb") as f:
            data = f.read()
        os.remove(tmp)
        entries.append((code, data))

    body = b""
    for code, data in entries:
        body += code.encode("ascii") + struct.pack(">I", len(data) + 8) + data
    header = b"icns" + struct.pack(">I", len(body) + 8)
    with open(os.path.join(ROOT, "mac", "AppIcon.icns"), "wb") as f:
        f.write(header + body)


if __name__ == "__main__":
    build_ios()
    build_mac()
    print("图标已生成")
