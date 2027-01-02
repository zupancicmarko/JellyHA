"""Google Nest Hub / Home Hub / Hub Max must use legacy 720p / L4.1 video while preserving FLAC."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.media_strategy import (
    LEGACY_SMART_DISPLAY_MODELS,
    MediaStrategy,
    async_resolve_cast_playback,
    cast_model_from_registry,
)

HEVC_1080 = {
    "video_codec": "hevc",
    "video_height": 1080,
    "bit_depth": 8,
    "audio_codec": "aac",
    "audio_channels": 2,
    "container": "mkv",
}
H264_1080 = dict(HEVC_1080, video_codec="h264", container="mp4")
FLAC_AUDIO = {
    "video_codec": "unknown",
    "video_height": 0,
    "bit_depth": 8,
    "audio_codec": "flac",
    "audio_channels": 2,
    "container": "flac",
}
ITEM = "71bc8b3e598d0e79e42a7057d43cfdf9"


class TestNestHubLegacyProfile(unittest.TestCase):
    def _info(self, media, model, item_type="Video"):
        return MediaStrategy.get_playback_info(
            "http://jellyfin:8096", "k", ITEM, media, model, item_type=item_type
        )

    def test_smart_displays_transcode_to_720p_level_41(self):
        for model in LEGACY_SMART_DISPLAY_MODELS:
            with self.subTest(model=model):
                url = self._info(HEVC_1080, model)["media_url"]
                self.assertIn("/master.m3u8", url)
                self.assertIn("Height=720", url)
                self.assertIn("h264-level=41", url)
                self.assertNotIn("h264-level=42", url)

    def test_smart_displays_do_not_direct_play_1080p(self):
        for model in LEGACY_SMART_DISPLAY_MODELS:
            with self.subTest(model=model):
                url = self._info(H264_1080, model)["media_url"]
                self.assertNotIn("Static=true", url)
                self.assertIn("Height=720", url)

    def test_smart_displays_preserve_native_flac_direct_play(self):
        for model in LEGACY_SMART_DISPLAY_MODELS:
            with self.subTest(model=model):
                res = self._info(FLAC_AUDIO, model, item_type="Audio")
                self.assertEqual(res["content_type"], "audio/flac")
                self.assertIn("/Audio/" + ITEM + "/stream?static=true", res["media_url"])

    def test_legacy_chromecast_still_transcodes_flac_with_play_session_id(self):
        res = self._info(FLAC_AUDIO, "Chromecast", item_type="Audio")
        self.assertEqual(res["content_type"], "application/vnd.apple.mpegurl")
        self.assertIn("/Audio/" + ITEM + "/master.m3u8", res["media_url"])
        self.assertIn("PlaySessionId=", res["media_url"])

    def test_other_modern_devices_unchanged(self):
        url = self._info(HEVC_1080, "Chromecast Ultra")["media_url"]
        self.assertIn("MaxHeight=1080", url)
        self.assertIn("h264-level=42", url)

    def test_video_hls_uses_media_source_id(self):
        for model in ("Google Nest Hub", "Chromecast Ultra"):
            with self.subTest(model=model):
                res = MediaStrategy.get_playback_info(
                    "http://jellyfin:8096",
                    "k",
                    ITEM,
                    HEVC_1080,
                    model,
                    media_source_id="ms_custom_999",
                )
                self.assertIn("MediaSourceId=ms_custom_999", res["media_url"])


def _registries(model):
    """Patch the entity and device registries so the Cast entity has the given model."""
    ent_reg = MagicMock()
    ent_reg.async_get.return_value = SimpleNamespace(device_id="dev1")
    dev_reg = MagicMock()
    dev_reg.async_get.return_value = SimpleNamespace(model=model)
    return (
        patch("homeassistant.helpers.entity_registry.async_get", return_value=ent_reg),
        patch("homeassistant.helpers.device_registry.async_get", return_value=dev_reg),
    )


HEVC_ITEM = {
    "Id": ITEM,
    "Type": "Episode",
    "Container": "mkv",
    "MediaStreams": [
        {"Type": "Video", "Codec": "hevc", "Height": 1080, "BitDepth": 8},
        {"Type": "Audio", "Codec": "aac", "Channels": 2},
    ],
}


class TestCastModelFromRegistry(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.hass = MagicMock()
        self.hass.data = {}

        async def run_executor(fn, *args):
            return fn(*args)

        self.hass.async_add_executor_job = AsyncMock(side_effect=run_executor)
        self.api = MagicMock()
        self.api._server_url = "http://jellyfin:8096"
        self.api._api_key = "k"

    def test_reads_model_from_device_registry(self):
        ent_patch, dev_patch = _registries("Google Nest Hub")
        with ent_patch, dev_patch:
            self.assertEqual(
                cast_model_from_registry(self.hass, "media_player.bedroom_display"),
                "Google Nest Hub",
            )
        self.assertIsNone(cast_model_from_registry(self.hass, None))

    async def _resolve(self, registry_model, discovered):
        ent_patch, dev_patch = _registries(registry_model)
        with ent_patch, dev_patch, patch.object(
            MediaStrategy, "discover_chromecast_model", return_value=(discovered, False)
        ) as discover:
            res = await async_resolve_cast_playback(
                self.hass, "entry", self.api, HEVC_ITEM, ITEM, "media_player.bedroom_display"
            )
        return res, discover

    async def test_nest_hub_from_registry_skips_mdns_discovery(self):
        res, discover = await self._resolve("Google Nest Hub", "Unknown")
        discover.assert_not_called()
        self.assertIn("Height=720", res["media_url"])

    async def test_nest_hub_max_from_registry_skips_mdns_discovery(self):
        res, discover = await self._resolve("Google Nest Hub Max", "Unknown")
        discover.assert_not_called()
        self.assertIn("Height=720", res["media_url"])

    async def test_registry_model_used_when_discovery_fails(self):
        res, discover = await self._resolve("Chromecast", "Unknown")
        discover.assert_called_once()
        self.assertIn("Height=720", res["media_url"])

    async def test_discovery_still_wins_for_other_models(self):
        res, discover = await self._resolve("Chromecast Ultra", "Chromecast Ultra")
        discover.assert_called_once()
        self.assertIn("MaxHeight=1080", res["media_url"])


if __name__ == "__main__":
    unittest.main()
