"""Vibrant dominant color and palette extraction for JellyHA poster artwork."""
from __future__ import annotations

import colorsys
import io
from typing import Any

_HUE_BUCKETS = 12
_MIN_HUE_DISTANCE_DEG = 35.0


def _hue_distance_deg(h1: float, h2: float) -> float:
    """Return circular hue distance in degrees (0..180) for hues in 0..1."""
    diff = abs(h1 - h2) * 360.0
    return min(diff, 360.0 - diff)


def _format_hex(rgb: list[int]) -> str:
    """Format an [r, g, b] list as #rrggbb."""
    return f"#{rgb[0]:02x}{rgb[1]:02x}{rgb[2]:02x}"


def extract_poster_palette(image_bytes: bytes) -> dict[str, Any] | None:
    """Extract dominant vibrant RGB, hex, and up to 3 accent RGBs from poster bytes.

    Designed to run in Home Assistant's executor thread on a small thumbnail (~64px).
    Returns None if Pillow is unavailable or the image cannot be decoded.
    """
    if not image_bytes:
        return None

    try:
        from PIL import Image
    except ImportError:
        return None

    try:
        with Image.open(io.BytesIO(image_bytes)) as img:
            rgb_img = img.convert("RGB")
            resampling = getattr(Image, "Resampling", Image).BILINEAR
            small = rgb_img.resize((32, 32), resampling)
            get_pixels = getattr(small, "get_flattened_data", small.getdata)
            pixels = list(get_pixels())
    except Exception:
        return None

    if not pixels:
        return None

    # Accumulate vibrant pixels into 12 hue buckets weighted by vibrancy
    buckets: list[dict[str, float]] = [
        {"r": 0.0, "g": 0.0, "b": 0.0, "w": 0.0, "count": 0.0}
        for _ in range(_HUE_BUCKETS)
    ]
    total_r = total_g = total_b = 0.0

    for r, g, b in pixels:
        total_r += r
        total_g += g
        total_b += b

        max_c = max(r, g, b)
        min_c = min(r, g, b)
        # Skip near-black, near-white, and desaturated grey pixels
        if max_c < 35 or min_c > 235:
            continue

        h, s, v = colorsys.rgb_to_hsv(r / 255.0, g / 255.0, b / 255.0)
        if s < 0.18 or v < 0.18:
            continue

        # Favor rich, bright hues suited for ambient RGB lighting
        weight = (s * s) * (0.4 + 0.6 * v)
        idx = int(h * _HUE_BUCKETS) % _HUE_BUCKETS
        bucket = buckets[idx]
        bucket["r"] += r * weight
        bucket["g"] += g * weight
        bucket["b"] += b * weight
        bucket["w"] += weight
        bucket["count"] += 1.0

    # Rank non-empty hue buckets by total vibrancy weight
    candidates: list[tuple[float, float, list[int]]] = []
    for bucket in buckets:
        w = bucket["w"]
        if w <= 0.0:
            continue
        avg_r = max(0, min(255, round(bucket["r"] / w)))
        avg_g = max(0, min(255, round(bucket["g"] / w)))
        avg_b = max(0, min(255, round(bucket["b"] / w)))
        h, _, _ = colorsys.rgb_to_hsv(avg_r / 255.0, avg_g / 255.0, avg_b / 255.0)
        candidates.append((w, h, [avg_r, avg_g, avg_b]))

    candidates.sort(key=lambda item: item[0], reverse=True)

    palette: list[list[int]] = []
    chosen_hues: list[float] = []
    for _, hue, rgb in candidates:
        if all(_hue_distance_deg(hue, prev) >= _MIN_HUE_DISTANCE_DEG for prev in chosen_hues):
            palette.append(rgb)
            chosen_hues.append(hue)
            if len(palette) >= 3:
                break

    if not palette:
        # Monochrome / black-and-white fallback: average color
        n = len(pixels)
        fallback = [
            max(0, min(255, round(total_r / n))),
            max(0, min(255, round(total_g / n))),
            max(0, min(255, round(total_b / n))),
        ]
        palette = [fallback]

    dominant = palette[0]
    return {
        "rgb": dominant,
        "hex": _format_hex(dominant),
        "palette": palette,
    }
