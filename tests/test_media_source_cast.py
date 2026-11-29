"""Tests for Google Cast codec-aware transcoding via JellyHA MediaSource (Issue #78)."""
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.api import JellyfinApiClient
from custom_components.jellyha.const import DOMAIN
from custom_components.jellyha.hls_manager import HlsSessionManager
from custom_components.jellyha.media_source import JellyHAMediaSource
from custom_components.jellyha.media_strategy import MediaStrategy, is_cast_media_player


MOVIE_ID = "71bc8b3e598d0e79e42a7057d43cfdf9"


class TestMediaSourceCastTranscoding(unittest.IsolatedAsyncioTestCase):
    """Verify Media Browser casting to Google Cast devices uses MediaStrategy + HLS."""

    def setUp(self):
        self.hass = MagicMock()
        self.manager = HlsSessionManager(self.hass)
        self.hass.data = {DOMAIN: {"hls_manager": self.manager}}

        async def _run_in_executor(fn, *args):
            return fn(*args)

        self.hass.async_add_executor_job = AsyncMock(side_effect=_run_in_executor)

        self.api = JellyfinApiClient(
            server_url="http://192.168.1.253:8096",
            api_key="super_secret_key",
            session=MagicMock(),
        )

        self.entry = MagicMock()
        self.entry.entry_id = "01M6TK6MJA6WTHN26K9T4K5T6Z"
        self.entry.data = {"user_id": "user_1"}
        self.entry.runtime_data.library.entry = self.entry
        self.entry.runtime_data.library._api = self.api
        self.hass.config_entries.async_get_entry = MagicMock(return_value=self.entry)

        self.source = JellyHAMediaSource(self.hass)

    def _make_item_request(self, target_media_player=None):
        item = MagicMock()
        item.identifier = f"{self.entry.entry_id}/movie/{MOVIE_ID}"
        item.target_media_player = target_media_player
        return item

    def _mock_entity_registry(self, platform: str | None):
        reg = MagicMock()
        if platform is None:
            reg.async_get.return_value = None
        else:
            ent = MagicMock()
            ent.platform = platform
            reg.async_get.return_value = ent
        return reg

    async def test_hevc_eac3_movie_to_chromecast_v1_transcodes_via_hls(self):
        """Issue #78 repro: 1080p HEVC + EAC3 5.1 on Chromecast v1 must transcode via HLS."""
        self.api.get_item = AsyncMock(
            return_value={
                "Id": MOVIE_ID,
                "Type": "Movie",
                "Name": "Le Royaume de Kensuké",
                "ProductionYear": 2024,
                "Container": "mkv",
                "MediaSources": [{"Id": MOVIE_ID}],
                "MediaStreams": [
                    {"Type": "Video", "Codec": "hevc", "Height": 1080, "BitDepth": 8},
                    {"Type": "Audio", "Index": 1, "Codec": "eac3", "Channels": 6},
                ],
            }
        )

        mock_reg = self._mock_entity_registry("cast")
        with (
            patch("homeassistant.helpers.entity_registry.async_get", return_value=mock_reg),
            patch.object(
                MediaStrategy,
                "discover_chromecast_model",
                return_value=("Chromecast", True),
            ),
        ):
            result = await self.source.async_resolve_media(
                self._make_item_request("media_player.living_room_chromecast")
            )

        self.assertEqual(result.mime_type, "application/vnd.apple.mpegurl")
        self.assertTrue(result.url.startswith("/api/jellyha/hls/"))
        self.assertIn("master.m3u8", result.url)
        self.assertIn("Height=720", result.url)
        self.assertIn("VideoCodec=h264", result.url)
        self.assertIn("AudioCodec=aac", result.url)
        self.assertIn("TranscodingMaxAudioChannels=2", result.url)
        self.assertNotIn("super_secret_key", result.url)

    async def test_compatible_h264_aac_720p_to_chromecast_v1_direct_plays(self):
        """Compatible 720p H.264 8-bit + AAC stereo on Chromecast v1 still Direct Plays."""
        self.api.get_item = AsyncMock(
            return_value={
                "Id": MOVIE_ID,
                "Type": "Movie",
                "Name": "Compatible Movie",
                "ProductionYear": 2024,
                "Container": "mp4",
                "MediaSources": [{"Id": MOVIE_ID}],
                "MediaStreams": [
                    {"Type": "Video", "Codec": "h264", "Height": 720, "BitDepth": 8},
                    {"Type": "Audio", "Index": 1, "Codec": "aac", "Channels": 2},
                ],
            }
        )

        mock_reg = self._mock_entity_registry("cast")
        with (
            patch("homeassistant.helpers.entity_registry.async_get", return_value=mock_reg),
            patch.object(
                MediaStrategy,
                "discover_chromecast_model",
                return_value=("Chromecast", True),
            ),
        ):
            result = await self.source.async_resolve_media(
                self._make_item_request("media_player.living_room_chromecast")
            )

        self.assertEqual(result.mime_type, "video/mp4")
        self.assertTrue(result.url.startswith("/api/jellyha/stream/"))
        self.assertIn("authSig=", result.url)
        self.assertNotIn("super_secret_key", result.url)

    async def test_hevc_movie_to_modern_chromecast_uses_1080p_hls_transcode(self):
        """HEVC movie on modern Chromecast uses 1080p Modern HQ HLS transcode."""
        self.api.get_item = AsyncMock(
            return_value={
                "Id": MOVIE_ID,
                "Type": "Movie",
                "Name": "HEVC Movie",
                "ProductionYear": 2025,
                "Container": "mkv",
                "MediaSources": [{"Id": MOVIE_ID}],
                "MediaStreams": [
                    {"Type": "Video", "Codec": "hevc", "Height": 1080, "BitDepth": 10},
                    {"Type": "Audio", "Index": 1, "Codec": "eac3", "Channels": 6},
                ],
            }
        )

        mock_reg = self._mock_entity_registry("cast")
        with (
            patch("homeassistant.helpers.entity_registry.async_get", return_value=mock_reg),
            patch.object(
                MediaStrategy,
                "discover_chromecast_model",
                return_value=("Chromecast Ultra", False),
            ),
        ):
            result = await self.source.async_resolve_media(
                self._make_item_request("media_player.ultra_tv")
            )

        self.assertEqual(result.mime_type, "application/vnd.apple.mpegurl")
        self.assertTrue(result.url.startswith("/api/jellyha/hls/"))
        self.assertIn("MaxHeight=1080", result.url)
        self.assertIn("VideoCodec=h264", result.url)

    async def test_non_cast_player_keeps_direct_stream(self):
        """Non-Cast players (e.g. DLNA/Sonos/Web browser) keep standard signed direct stream."""
        self.api.get_item = AsyncMock(
            return_value={
                "Id": MOVIE_ID,
                "Type": "Movie",
                "Name": "Le Royaume de Kensuké",
                "ProductionYear": 2024,
                "Container": "mkv",
                "MediaStreams": [
                    {"Type": "Video", "Codec": "hevc", "Height": 1080, "BitDepth": 8},
                    {"Type": "Audio", "Index": 1, "Codec": "eac3", "Channels": 6},
                ],
            }
        )

        mock_reg = self._mock_entity_registry("dlna_dmr")
        with (
            patch("homeassistant.helpers.entity_registry.async_get", return_value=mock_reg),
            patch.object(MediaStrategy, "discover_chromecast_model") as mock_discover,
        ):
            result = await self.source.async_resolve_media(
                self._make_item_request("media_player.dlna_tv")
            )

        mock_discover.assert_not_called()
        self.assertEqual(result.mime_type, "video/mp4")
        self.assertTrue(result.url.startswith("/api/jellyha/stream/"))
        self.assertIn("authSig=", result.url)

    async def test_cast_strategy_exception_falls_back_to_direct_stream(self):
        """If Cast resolution fails unexpectedly, gracefully fall back to direct stream."""
        self.api.get_item = AsyncMock(
            return_value={
                "Id": MOVIE_ID,
                "Type": "Movie",
                "Name": "Fallback Movie",
                "ProductionYear": 2024,
                "MediaStreams": [
                    {"Type": "Video", "Codec": "hevc", "Height": 1080, "BitDepth": 8},
                ],
            }
        )

        mock_reg = self._mock_entity_registry("cast")
        with (
            patch("homeassistant.helpers.entity_registry.async_get", return_value=mock_reg),
            patch(
                "custom_components.jellyha.media_source.async_resolve_cast_playback",
                new=AsyncMock(side_effect=RuntimeError("boom")),
            ),
        ):
            result = await self.source.async_resolve_media(
                self._make_item_request("media_player.living_room_chromecast")
            )

        self.assertEqual(result.mime_type, "video/mp4")
        self.assertTrue(result.url.startswith("/api/jellyha/stream/"))

    def test_analyze_media_falls_back_to_media_sources_streams(self):
        """analyze_media reads MediaSources[0].MediaStreams when top-level MediaStreams is absent."""
        info = MediaStrategy.analyze_media(
            {
                "Container": "mkv",
                "MediaSources": [
                    {
                        "MediaStreams": [
                            {"Type": "Video", "Codec": "hevc", "Height": 1080, "BitDepth": 8},
                            {"Type": "Audio", "Index": 1, "Codec": "eac3", "Channels": 6},
                        ]
                    }
                ],
            }
        )
        self.assertEqual(info["video_codec"], "hevc")
        self.assertEqual(info["video_height"], 1080)
        self.assertEqual(info["audio_codec"], "eac3")
        self.assertEqual(info["audio_channels"], 6)

    def test_is_cast_media_player_helper(self):
        """is_cast_media_player returns True only for entity registry entries with platform=='cast'."""
        self.assertFalse(is_cast_media_player(self.hass, None))
        with patch(
            "homeassistant.helpers.entity_registry.async_get",
            return_value=self._mock_entity_registry("cast"),
        ):
            self.assertTrue(is_cast_media_player(self.hass, "media_player.tv"))
        with patch(
            "homeassistant.helpers.entity_registry.async_get",
            return_value=self._mock_entity_registry("sonos"),
        ):
            self.assertFalse(is_cast_media_player(self.hass, "media_player.sonos"))


if __name__ == "__main__":
    unittest.main()
