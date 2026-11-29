"""Renders web/icon-192.png and web/icon-512.png from the same shapes as web/icon.svg.
Standard library only (no image libraries). Run: python3 tools/make_icons.py"""

import math
import os
import struct
import zlib

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "web")


def hexrgb(h):
    return tuple(int(h[i:i + 2], 16) for i in (1, 3, 5))


def mix(a, b, t):
    return tuple(a[i] + (b[i] - a[i]) * t for i in range(3))


def in_rrect(x, y, x0, y0, x1, y1, r):
    if x < x0 or x > x1 or y < y0 or y > y1:
        return False
    cx = min(max(x, x0 + r), x1 - r)
    cy = min(max(y, y0 + r), y1 - r)
    return (x - cx) ** 2 + (y - cy) ** 2 <= r * r


def seg_dist(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - ax - t * dx, py - ay - t * dy)


def color_at(x, y):
    """Colour of the icon at (x, y) in a 512x512 space, or None outside the background."""
    if not in_rrect(x, y, 0, 0, 512, 512, 112):
        return None
    c = mix(hexrgb("#1b2433"), hexrgb("#0d1117"), (x + y) / 1024)
    # shackle: two legs and a half circle, stroke 36
    d = min(seg_dist(x, y, 176, 188, 176, 232), seg_dist(x, y, 336, 188, 336, 232))
    if y <= 188:
        d = min(d, abs(math.hypot(x - 256, y - 188) - 80))
    if d <= 18:
        c = hexrgb("#8fb8ff")
    if in_rrect(x, y, 120, 224, 392, 424, 44):
        c = mix(hexrgb("#ffc35c"), hexrgb("#f7931a"), (y - 224) / 200)
        keyhole = math.hypot(x - 256, y - 316) <= 30 or (241 <= x <= 271 and 330 <= y <= 372) or math.hypot(x - 256, y - 372) <= 15
        if keyhole:
            c = hexrgb("#0d1117")
    return c


def render(size, ss=3):
    bg = hexrgb("#0d1117")
    rows = []
    scale = 512 / size
    for py in range(size):
        row = bytearray([0])
        for px in range(size):
            acc = [0.0, 0.0, 0.0]
            for sy in range(ss):
                for sx in range(ss):
                    col = color_at((px + (sx + 0.5) / ss) * scale, (py + (sy + 0.5) / ss) * scale) or bg
                    acc[0] += col[0]; acc[1] += col[1]; acc[2] += col[2]
            n = ss * ss
            row += bytes(int(round(v / n)) for v in acc)
        rows.append(bytes(row))
    raw = b"".join(rows)

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


if __name__ == "__main__":
    for s in (192, 512):
        with open(os.path.join(ROOT, f"icon-{s}.png"), "wb") as f:
            f.write(render(s))
        print("wrote", f"web/icon-{s}.png")
