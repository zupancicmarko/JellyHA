"""Unit tests for Chromecast Gen 1 auto-detection and progressive MP4 transcoding (#78)."""
import io
import json
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.hls_manager import HlsSessionManager
from custom_components.jellyha.media_strategy import (
    MediaStrategy,
    async_resolve_cast_playback,
)
from custom_components.jellyha.views import JellyHAHlsView


class _FakeHttpResp:
    status = 200

    def __init__(self, payload: dict):
        self._bytes = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._bytes


class _FakeHttpConn:
    def __init__(self, payload: dict):
        self._payload = payload

    def request(self, method, path):
        pass

    def getresponse(self):
        return _FakeHttpResp(self._payload)

    def close(self):
        pass


class TestChromecastGen1AutoDetectAndProgressiveMp4(unittest.IsolatedAsyncioTestCase):
    """Verify Gen 1 detection via eureka_info and progressive MP4/MP3 transcoding."""

    def setUp(self):
        MediaStrategy._gen1_cache.clear()

    def test_detect_chromecast_gen1_by_firmware_revision(self):
        """Firmware < 1.40 (e.g. 1.36.159268) is Gen 1; 1.56+ is Gen 2/3."""
        with patch(
            "http.client.HTTPConnection",
            return_value=_FakeHttpConn({"cast_build_revision": "1.36.159268"}),
        ) as mock_conn:
            self.assertTrue(MediaStrategy._detect_chromecast_gen1("192.168.1.50"))
            # Cached on second call
            self.assertTrue(MediaStrategy._detect_chromecast_gen1("192.168.1.50"))
            self.assertEqual(mock_conn.call_count, 1)

        with patch(
            "http.client.HTTPConnection",
            return_value=_FakeHttpConn({"cast_build_revision": "1.56.467165"}),
        ):
            self.assertFalse(MediaStrategy._detect_chromecast_gen1("10.10.20.53"))

    def test_detect_chromecast_gen1_rejects_non_ip_host(self):
        """Non-IP host strings must be rejected without issuing any HTTP request."""
        with patch("http.client.HTTPConnection") as mock_conn:
            self.assertFalse(MediaStrategy._detect_chromecast_gen1("evil.example.com"))
            mock_conn.assert_not_called()

    def test_playback_info_uses_progressive_mp4_for_gen1_hevc_and_hls_for_gen2(self):
        """Gen 1 gets progressive stream.mp4?Static=false; Gen 2/3 keeps HLS master.m3u8."""
        hevc_media = {
            "video_codec": "hevc",
            "video_height": 1080,
            "bit_depth": 8,
            "audio_codec": "eac3",
            "audio_channels": 6,
            "container": "mkv",
        }
        gen1 = MediaStrategy.get_playback_info(
            "http://jellyfin:8096",
            "secret_key",
            "71bc8b3e598d0e79e42a7057d43cfdf9",
            hevc_media,
            "Chromecast Gen 1",
        )
        self.assertEqual(gen1["content_type"], "video/mp4")
        self.assertIn("/Videos/71bc8b3e598d0e79e42a7057d43cfdf9/stream.mp4", gen1["media_url"])
        self.assertIn("Static=false", gen1["media_url"])
        self.assertIn("VideoCodec=h264", gen1["media_url"])
        self.assertIn("AudioCodec=aac", gen1["media_url"])
        self.assertIn("MaxHeight=720", gen1["media_url"])
        self.assertIn("TranscodingMaxAudioChannels=2", gen1["media_url"])

        gen2 = MediaStrategy.get_playback_info(
            "http://jellyfin:8096",
            "secret_key",
            "71bc8b3e598d0e79e42a7057d43cfdf9",
            hevc_media,
            "Chromecast",
        )
        self.assertEqual(gen2["content_type"], "application/vnd.apple.mpegurl")
        self.assertIn("/master.m3u8", gen2["media_url"])

    def test_playback_info_gen1_keeps_direct_play_for_compatible_h264_and_progressive_mp3_for_flac(self):
        """Compatible 720p H.264 stereo still direct-plays on Gen 1; FLAC audio uses progressive MP3."""
        compat_h264 = {
            "video_codec": "h264",
            "video_height": 720,
            "bit_depth": 8,
            "audio_codec": "aac",
            "audio_channels": 2,
            "container": "mp4",
        }
        direct = MediaStrategy.get_playback_info(
            "http://jellyfin:8096",
            "secret_key",
            "71bc8b3e598d0e79e42a7057d43cfdf9",
            compat_h264,
            "Chromecast Gen 1",
        )
        self.assertEqual(direct["content_type"], "video/mp4")
        self.assertIn("Static=true", direct["media_url"])

        flac_audio = {
            "video_codec": "unknown",
            "video_height": 0,
            "bit_depth": 8,
            "audio_codec": "flac",
            "audio_channels": 2,
            "container": "flac",
        }
        audio_info = MediaStrategy.get_playback_info(
            "http://jellyfin:8096",
            "secret_key",
            "71bc8b3e598d0e79e42a7057d43cfdf9",
            flac_audio,
            "Chromecast Gen 1",
            item_type="Audio",
        )
        self.assertEqual(audio_info["content_type"], "audio/mpeg")
        self.assertIn("/Audio/71bc8b3e598d0e79e42a7057d43cfdf9/stream.mp3", audio_info["media_url"])
        self.assertIn("Static=false", audio_info["media_url"])

    async def test_async_resolve_cast_playback_proxies_gen1_progressive_mp4_without_api_key(self):
        """Gen 1 progressive stream.mp4 routes through tokenized JellyHAHlsView with zero key leakage."""
        mock_hass = MagicMock()
        mock_hass.data = {}

        async def run_executor(fn, *args):
            return fn(*args)

        mock_hass.async_add_executor_job = AsyncMock(side_effect=run_executor)

        mock_api = MagicMock()
        mock_api._server_url = "http://jellyfin.local:8096"
        mock_api._api_key = "SUPER_SECRET_KEY"

        item_id = "71bc8b3e598d0e79e42a7057d43cfdf9"
        hevc_item = {
            "Id": item_id,
            "Type": "Movie",
            "Container": "mkv",
            "MediaStreams": [
                {"Type": "Video", "Codec": "hevc", "Height": 1080, "BitDepth": 8},
                {"Type": "Audio", "Codec": "eac3", "Channels": 6},
            ],
        }

        with patch.object(
            MediaStrategy,
            "discover_chromecast_model",
            return_value=("Chromecast Gen 1", True),
        ):
            res = await async_resolve_cast_playback(
                mock_hass,
                "entry_gen1",
                mock_api,
                hevc_item,
                item_id,
                "media_player.gen1_tv",
            )

        self.assertEqual(res["content_type"], "video/mp4")
        self.assertTrue(res["media_url"].startswith("/api/jellyha/hls/"))
        self.assertIn(f"/Videos/{item_id}/stream.mp4", res["media_url"])
        self.assertIn("Static=false", res["media_url"])
        self.assertNotIn("SUPER_SECRET_KEY", res["media_url"])

    async def test_hls_view_progressive_mp4_strips_range_and_touches_session(self):
        """JellyHAHlsView strips Range on Static=false progressive MP4 and touches session per chunk."""
        mock_hass = MagicMock()
        manager = HlsSessionManager(mock_hass)
        mock_hass.data = {"jellyha": {"hls_manager": manager}}

        item_id = "71bc8b3e598d0e79e42a7057d43cfdf9"
        captured_headers = {}

        class _FakeChunkStream:
            async def iter_chunked(self, size):
                yield b"\x00\x00\x00\x18ftypmp42"
                yield b"\x00\x00\x00\x08moov"

        class _FakeUpstreamResp:
            status = 200
            reason = "OK"
            headers = {"Content-Type": "video/mp4"}
            content = _FakeChunkStream()

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

        class _FakeClientSession:
            def get(self, url, params=None, headers=None, timeout=None):
                captured_headers.update(headers or {})
                return _FakeUpstreamResp()

        mock_api = MagicMock()
        mock_api.session = _FakeClientSession()
        mock_api._headers = {"X-Emby-Token": "tok"}

        hls_sess = manager.create_session(
            entry_id="entry_1",
            item_id=item_id,
            play_session_id="ps_gen1",
            media_source_id=item_id,
            server_url="http://jellyfin.local:8096",
            api_key="tok",
            api=mock_api,
        )
        hls_sess.touch = MagicMock(wraps=hls_sess.touch)

        view = JellyHAHlsView(mock_hass)

        # Progressive GET with incoming Range header
        mock_req = MagicMock()
        mock_req.query = {"Static": "false", "VideoCodec": "h264"}
        mock_req.headers = {"Range": "bytes=0-"}

        mock_stream_resp = MagicMock()
        mock_stream_resp.headers = {}
        mock_stream_resp.prepare = AsyncMock()
        mock_stream_resp.write = AsyncMock()

        with patch("custom_components.jellyha.views.web.StreamResponse", return_value=mock_stream_resp):
            await view.get(mock_req, hls_sess.token, f"Videos/{item_id}/stream.mp4")

        self.assertNotIn("Range", captured_headers)
        self.assertEqual(mock_stream_resp.headers["Content-Type"], "video/mp4")
        # 1 touch from get_session() + 2 touches while streaming chunks = 3
        self.assertEqual(hls_sess.touch.call_count, 3)


if __name__ == "__main__":
    unittest.main()
