"""Tests for Poster Palette ambient lighting extraction and media_player attributes."""
import io
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.color_extractor import extract_poster_palette
from custom_components.jellyha.coordinator import JellyHASessionCoordinator
from custom_components.jellyha.media_player import JellyHAUserMediaPlayer

try:
    from PIL import Image

    HAS_PIL = True
except ImportError:
    HAS_PIL = False


def _make_png_bytes(width: int, height: int, fill_fn) -> bytes:
    img = Image.new("RGB", (width, height))
    pixels = img.load()
    for y in range(height):
        for x in range(width):
            pixels[x, y] = fill_fn(x, y)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestPosterPaletteExtractor(unittest.TestCase):
    """Verify vibrant dominant color and multi-accent extraction."""

    def test_empty_or_invalid_bytes_returns_none(self):
        self.assertIsNone(extract_poster_palette(b""))
        self.assertIsNone(extract_poster_palette(b"not-an-image"))

    @unittest.skipUnless(HAS_PIL, "Pillow not installed in test environment")
    def test_extracts_vibrant_dominant_ignoring_dark_borders(self):
        # 60% near-black borders, 40% vivid orange-gold center
        raw = _make_png_bytes(
            32,
            32,
            lambda x, y: (240, 140, 20) if 8 <= x < 24 and 8 <= y < 24 else (10, 10, 12),
        )
        result = extract_poster_palette(raw)
        self.assertIsNotNone(result)
        r, g, b = result["rgb"]
        self.assertGreater(r, 200)
        self.assertGreater(g, 110)
        self.assertLess(b, 60)
        self.assertRegex(result["hex"], r"^#[0-9a-f]{6}$")
        self.assertGreaterEqual(len(result["palette"]), 1)

    @unittest.skipUnless(HAS_PIL, "Pillow not installed in test environment")
    def test_extracts_distinct_multi_color_palette(self):
        # Left half vivid cyan, right half vivid magenta
        raw = _make_png_bytes(
            32,
            32,
            lambda x, y: (0, 210, 230) if x < 18 else (230, 30, 180),
        )
        result = extract_poster_palette(raw)
        self.assertIsNotNone(result)
        self.assertGreaterEqual(len(result["palette"]), 2)

    @unittest.skipUnless(HAS_PIL, "Pillow not installed in test environment")
    def test_monochrome_image_falls_back_cleanly(self):
        raw = _make_png_bytes(16, 16, lambda x, y: (128, 128, 128))
        result = extract_poster_palette(raw)
        self.assertIsNotNone(result)
        self.assertEqual(result["rgb"], [128, 128, 128])
        self.assertEqual(result["hex"], "#808080")


class TestSessionPaletteEnrichment(unittest.IsolatedAsyncioTestCase):
    """Verify JellyHASessionCoordinator caches and exposes poster palette on media_player."""

    async def test_session_palette_fetch_and_media_player_attributes(self):
        hass = MagicMock()

        async def _run_in_executor(fn, *args):
            return fn(*args)

        hass.async_add_executor_job = AsyncMock(side_effect=_run_in_executor)
        entry = MagicMock()
        entry.entry_id = "entry_palette"
        entry.data = {"external_url": ""}
        entry.options = {}

        api = MagicMock()
        api.get_image_bytes = AsyncMock(return_value=b"fake_img_bytes")

        coord = JellyHASessionCoordinator(hass, entry, api, ws_client=None)
        coord.async_set_updated_data = MagicMock()
        session = {
            "Id": "sess_1",
            "UserId": "user_1",
            "DeviceId": "dev_1",
            "DeviceName": "Living Room TV",
            "Client": "Android TV",
            "NowPlayingItem": {
                "Id": "0123456789abcdef0123456789abcdef",
                "Name": "Dune",
                "Type": "Movie",
                "ImageTags": {"Primary": "tag1"},
            },
            "PlayState": {"IsPaused": False, "PositionTicks": 0},
        }
        coord.data = [session]

        fake_palette = {
            "rgb": [235, 165, 50],
            "hex": "#eba532",
            "palette": [[235, 165, 50], [40, 120, 210]],
        }
        with patch(
            "custom_components.jellyha.color_extractor.extract_poster_palette",
            return_value=fake_palette,
        ):
            await coord._async_fetch_poster_palette(
                "0123456789abcdef0123456789abcdef", "tag1"
            )

        self.assertEqual(session["jellyha_poster_rgb"], [235, 165, 50])
        self.assertEqual(session["jellyha_poster_hex"], "#eba532")
        self.assertEqual(session["jellyha_poster_palette"], [[235, 165, 50], [40, 120, 210]])
        coord.async_set_updated_data.assert_called_once()

        # Verify media_player exposes the attributes
        player = JellyHAUserMediaPlayer(coord, entry, "user_1", "Alice", "JellyHA")
        attrs = player.extra_state_attributes
        self.assertEqual(attrs["poster_dominant_rgb"], [235, 165, 50])
        self.assertEqual(attrs["poster_dominant_hex"], "#eba532")
        self.assertEqual(attrs["poster_palette_rgb"], [[235, 165, 50], [40, 120, 210]])


if __name__ == "__main__":
    unittest.main()
