"""Unit tests for v1.8 features: jellyha.skip_segment and jellyha.transfer_playback."""
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

import tests.ha_mock  # Load HA mock environment
from homeassistant.components.media_player import (
    ATTR_MEDIA_CONTENT_ID,
    DOMAIN as MEDIA_PLAYER_DOMAIN,
)
from homeassistant.exceptions import HomeAssistantError

from custom_components.jellyha.const import DOMAIN
from custom_components.jellyha.hls_manager import HlsSessionManager
from custom_components.jellyha.services import async_register_services


VALID_ITEM_ID = "11d6bf041f2b4cfbbae8d4f17fa2ab2e"
VALID_ENTRY_ID = "01KM6Z3F4HPQZ6QED9SJP1RWA9"


class TestSkipSegmentAndTransferPlayback(unittest.IsolatedAsyncioTestCase):
    """Verify skip_segment and transfer_playback services."""

    async def asyncSetUp(self) -> None:
        self.mock_hass = MagicMock()
        self.mock_hass.data = {DOMAIN: {}}
        self.mock_hass.states = MagicMock()
        self.mock_hass.services = MagicMock()
        self.registered: dict = {}

        self.mock_hass.services.has_service = lambda d, n: n in self.registered
        self.mock_hass.services.async_register = (
            lambda d, n, f, schema=None, supports_response=None: self.registered.__setitem__(n, f)
        )
        self.mock_hass.services.async_call = AsyncMock()

        async def _run_exec(fn, *args):
            return ("Chromecast Ultra", False)

        self.mock_hass.async_add_executor_job = _run_exec

        self.mock_api = MagicMock()
        self.mock_api._server_url = "http://jellyfin.local:8096"
        self.mock_api.server_url = "http://jellyfin.local:8096"
        self.mock_api._api_key = "secret_key_123"
        self.mock_api.api_key = "secret_key_123"
        self.mock_api.session_seek = AsyncMock(return_value=True)
        self.mock_api.session_play = AsyncMock(return_value=True)
        self.mock_api.session_control = AsyncMock(return_value=True)
        self.mock_api.get_user = AsyncMock(return_value={"Configuration": {}})
        self.mock_api.get_stream_path = (
            lambda entry_id, item_id, item_type="Video", filename=None:
            f"/api/jellyha/stream/{entry_id}/{item_id}?media_type=Videos"
        )
        self.mock_api.get_item = AsyncMock(return_value={
            "Id": VALID_ITEM_ID,
            "Name": "Severance S01E01",
            "Type": "Episode",
            "Container": "mp4",
            "MediaSources": [{"Id": VALID_ITEM_ID, "MediaStreams": []}],
            "MediaStreams": [
                {"Type": "Video", "Codec": "h264", "Height": 1080, "BitDepth": 8},
                {"Type": "Audio", "Codec": "aac", "Channels": 2, "Index": 1},
            ],
        })

        self.mock_session_coord = MagicMock()
        self.mock_session_coord.data = [
            {"Id": "target_sess_1", "DeviceId": "shield_dev_1", "DeviceName": "SHIELD"},
        ]

        self.mock_coord = MagicMock()
        self.mock_coord._api = self.mock_api
        self.mock_coord.entry = MagicMock()
        self.mock_coord.entry.entry_id = VALID_ENTRY_ID
        self.mock_coord.entry.data = {"user_id": "user_1"}
        self.mock_coord.entry.runtime_data = MagicMock()
        self.mock_coord.entry.runtime_data.library = self.mock_coord
        self.mock_coord.entry.runtime_data.session = self.mock_session_coord

        await async_register_services(self.mock_hass)

    async def test_skip_segment_native_jellyfin_session(self) -> None:
        """skip_segment seeks native Jellyfin session to segment_end_seconds."""
        state = MagicMock()
        state.attributes = {
            "session_id": "sess_abc",
            "media_segment_type": "Intro",
            "segment_end_seconds": 95.5,
        }
        self.mock_hass.states.get = MagicMock(return_value=state)

        call = MagicMock()
        call.data = {"entity_id": "media_player.jellyha_device_shield"}

        with patch("custom_components.jellyha.services._get_coordinator", return_value=self.mock_coord):
            await self.registered["skip_segment"](call)

        self.mock_api.session_seek.assert_called_once_with("sess_abc", 955_000_000)

    async def test_skip_segment_chromecast_media_seek(self) -> None:
        """skip_segment calls media_player.media_seek for Chromecast entities."""
        state = MagicMock()
        state.attributes = {}
        self.mock_hass.states.get = MagicMock(return_value=state)

        call = MagicMock()
        call.data = {"entity_id": "media_player.office_tv", "end_seconds": 82.0}

        await self.registered["skip_segment"](call)

        self.mock_hass.services.async_call.assert_called_once_with(
            MEDIA_PLAYER_DOMAIN,
            "media_seek",
            {"entity_id": "media_player.office_tv", "seek_position": 82.0},
            blocking=True,
        )

    async def test_skip_segment_rejects_invalid_session_id(self) -> None:
        """skip_segment rejects traversal session_id."""
        call = MagicMock()
        call.data = {"session_id": "../evil", "end_seconds": 50.0}
        with self.assertRaises(HomeAssistantError):
            await self.registered["skip_segment"](call)
        self.mock_api.session_seek.assert_not_called()

    async def test_transfer_playback_jellyfin_to_chromecast_with_rewind(self) -> None:
        """transfer_playback moves Jellyfin session to Chromecast with current_time and stops source."""
        source_state = MagicMock()
        source_state.state = "paused"
        source_state.attributes = {
            "item_id": VALID_ITEM_ID,
            "session_id": "src_sess_1",
            "media_position": 300.0,
        }
        target_state = MagicMock()
        target_state.state = "idle"
        target_state.attributes = {}

        self.mock_hass.states.get = lambda eid: source_state if eid == "media_player.jellyha_device_shield" else target_state

        call = MagicMock()
        call.data = {
            "source_entity_id": "media_player.jellyha_device_shield",
            "target_entity_id": "media_player.office_tv",
            "source_action": "stop",
            "rewind_seconds": 2.0,
        }

        with (
            patch("custom_components.jellyha.services._get_coordinator", return_value=self.mock_coord),
            patch("custom_components.jellyha.services.get_url", return_value="http://ha.local:8123"),
        ):
            await self.registered["transfer_playback"](call)

        self.mock_hass.services.async_call.assert_called()
        play_payload = self.mock_hass.services.async_call.call_args[0][2]
        self.assertEqual(play_payload["entity_id"], "media_player.office_tv")
        self.assertEqual(play_payload["extra"]["current_time"], 298.0)
        self.assertNotIn("secret_key_123", play_payload[ATTR_MEDIA_CONTENT_ID])
        self.mock_api.session_control.assert_called_once_with("src_sess_1", "Stop")

    async def test_transfer_playback_chromecast_hls_to_jellyfin_client(self) -> None:
        """transfer_playback resolves active HLS token on Chromecast and resumes on Jellyfin device."""
        hls_manager = HlsSessionManager(self.mock_hass)
        hls_sess = hls_manager.create_session(
            entry_id=VALID_ENTRY_ID,
            item_id=VALID_ITEM_ID,
            play_session_id="ps_1",
            media_source_id=VALID_ITEM_ID,
            server_url="http://jellyfin.local:8096",
            api_key="k",
            api=self.mock_api,
        )
        self.mock_hass.data = {DOMAIN: {"hls_manager": hls_manager}}

        source_state = MagicMock()
        source_state.state = "paused"
        source_state.attributes = {
            "media_content_id": f"http://ha.local:8123/api/jellyha/hls/{hls_sess.token}/master.m3u8",
            "media_position": 120.0,
        }
        target_state = MagicMock()
        target_state.state = "idle"
        target_state.attributes = {
            "device_id": "shield_dev_1",
            "device_name": "SHIELD",
            "session_id": "target_sess_1",
        }

        self.mock_hass.states.get = lambda eid: source_state if eid == "media_player.office_tv" else target_state

        call = MagicMock()
        call.data = {
            "source_entity_id": "media_player.office_tv",
            "target_entity_id": "media_player.jellyha_device_shield",
            "source_action": "pause",
            "rewind_seconds": 5.0,
        }

        with patch("custom_components.jellyha.services._get_coordinator", return_value=self.mock_coord):
            await self.registered["transfer_playback"](call)

        self.mock_api.session_play.assert_called_once_with(
            "target_sess_1",
            VALID_ITEM_ID,
            play_command="PlayNow",
            start_position_ticks=1_150_000_000,
        )
        self.mock_hass.services.async_call.assert_called_once_with(
            MEDIA_PLAYER_DOMAIN,
            "media_pause",
            {"entity_id": "media_player.office_tv"},
            blocking=True,
        )

    async def test_transfer_playback_rejects_same_source_and_target(self) -> None:
        """transfer_playback rejects identical source and target entities."""
        call = MagicMock()
        call.data = {
            "source_entity_id": "media_player.office_tv",
            "target_entity_id": "media_player.office_tv",
        }
        with self.assertRaises(HomeAssistantError):
            await self.registered["transfer_playback"](call)


if __name__ == "__main__":
    unittest.main()
