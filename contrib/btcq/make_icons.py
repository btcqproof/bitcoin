#!/usr/bin/env python3
# Copyright (c) 2026 The BTCQ developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Make the BTCQ Core icons from contrib/btcq/btcq-logo.svg.

Needs rsvg-convert (librsvg2-bin) and Pillow. Run from the repository root:
    python3 contrib/btcq/make_icons.py
Writes the app icon (PNG, ICO, ICNS), the test network ICOs (hue-shifted, as
the GUI does for test networks) and the Linux pixmaps.
"""
import colorsys
import io
import shutil
import subprocess
from pathlib import Path

from PIL import Image

SVG = Path("contrib/btcq/btcq-logo.svg")
ICONS = Path("src/qt/res/icons")
PIXMAPS = Path("share/pixmaps")


def render(size):
    png = subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), str(SVG)],
                         check=True, capture_output=True).stdout
    return Image.open(io.BytesIO(png)).convert("RGBA")


def hue_shift(img, degrees, saturation_reduction):
    """Same idea as NetworkStyle in src/qt/networkstyle.cpp."""
    out = img.copy()
    px = out.load()
    for y in range(out.height):
        for x in range(out.width):
            r, g, b, a = px[x, y]
            if a == 0:
                continue
            h, l, s = colorsys.rgb_to_hls(r / 255, g / 255, b / 255)
            h = (h + degrees / 360) % 1
            s = max(0.0, s - saturation_reduction / 255)
            r2, g2, b2 = colorsys.hls_to_rgb(h, l, s)
            px[x, y] = (round(r2 * 255), round(g2 * 255), round(b2 * 255), a)
    return out


def main():
    big = render(1024)
    big.save(ICONS / "bitcoin.png")
    shutil.copy(SVG, Path("src/qt/res/src/bitcoin.svg"))
    ico_sizes = [(16, 16), (32, 32), (48, 48), (256, 256)]
    big.save(ICONS / "bitcoin.ico", sizes=ico_sizes)
    big.save(ICONS / "bitcoin.icns")
    hue_shift(render(256), 70, 30).save(ICONS / "bitcoin_testnet.ico", sizes=ico_sizes)
    hue_shift(render(256), 35, 15).save(ICONS / "bitcoin_signet.ico", sizes=ico_sizes)
    big.save(PIXMAPS / "bitcoin.ico", sizes=ico_sizes)
    for size in (16, 32, 64, 128, 256):
        img = render(size)
        img.save(PIXMAPS / f"bitcoin{size}.png")
        # XPM with a transparent background, through ImageMagick
        subprocess.run(["convert", str(PIXMAPS / f"bitcoin{size}.png"), str(PIXMAPS / f"bitcoin{size}.xpm")], check=True)


if __name__ == "__main__":
    main()
