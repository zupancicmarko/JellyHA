"""Google Nest Hub must use the legacy 720p / H.264 level 4.1 transcode profile."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.media_strategy import (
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
ITEM = "71bc8b3e598d0e79e42a7057d43cfdf9"


class TestNestHubLegacyProfile(unittest.TestCase):
    def _info(self, media, model):
        return MediaStrategy.get_playback_info("http://jellyfin:8096", "k", ITEM, media, model)

    def test_nest_hub_transcodes_to_720p_level_41(self):
        for model in ("Google Nest Hub", "Google Home Hub"):
            url = self._info(HEVC_1080, model)["media_url"]
            self.assertIn("/master.m3u8", url)
            self.assertIn("Height=720", url)
            self.assertIn("h264-level=41", url)
            self.assertNotIn("h264-level=42", url)

    def test_nest_hub_does_not_direct_play_1080p(self):
        url = self._info(H264_1080, "Google Nest Hub")["media_url"]
        self.assertNotIn("Static=true", url)
        self.assertIn("Height=720", url)

    def test_other_modern_devices_unchanged(self):
        url = self._info(HEVC_1080, "Chromecast Ultra")["media_url"]
        self.assertIn("MaxHeight=1080", url)
        self.assertIn("h264-level=42", url)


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
            self.assertEqual(cast_model_from_registry(self.hass, "media_player.bedroom_display"), "Google Nest Hub")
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
