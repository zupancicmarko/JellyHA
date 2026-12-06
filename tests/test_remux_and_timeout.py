"""Unit tests for API TimeoutError handling (#83) and Remux session compatibility (#85)."""
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.api import JellyfinApiClient, JellyfinConnectionError
from custom_components.jellyha.const import CONF_SERVER_URL, CONF_USER_ID
from custom_components.jellyha.coordinator import (
    JellyHALibraryCoordinator,
    JellyHASessionCoordinator,
)
from custom_components.jellyha.media_player import JellyHAUserMediaPlayer
from custom_components.jellyha.sensor import (
    JellyHAActiveSessionsSensor,
    JellyHAUserSensor,
)


class _TimeoutRequestCM:
    """Async context manager that raises TimeoutError on enter."""

    async def __aenter__(self):
        raise TimeoutError("request timed out")

    async def __aexit__(self, exc_type, exc, tb):
        return False


class TestApiTimeoutAndSetupResilience(unittest.IsolatedAsyncioTestCase):
    """Ensure TimeoutError is converted to JellyfinConnectionError and Next Up is non-fatal (#83)."""

    async def test_request_converts_timeout_error_to_connection_error(self):
        """TimeoutError from aiohttp must become JellyfinConnectionError so coordinator logs it."""
        mock_session = MagicMock()
        mock_session.request = MagicMock(return_value=_TimeoutRequestCM())

        client = JellyfinApiClient(
            server_url="http://jellyfin.local:8096",
            api_key="test_key",
            session=mock_session,
            timeout=15,
        )

        with patch("custom_components.jellyha.api.asyncio.sleep", new=AsyncMock()):
            with self.assertRaises(JellyfinConnectionError) as ctx:
                await client._request("GET", "/Items")

        self.assertIn("timed out after 15s", str(ctx.exception))
        self.assertIn("/Items", str(ctx.exception))

    async def test_library_refresh_survives_next_up_timeout(self):
        """A timeout on get_next_up_items must not abort initial library setup."""
        mock_hass = MagicMock()
        mock_hass.async_add_executor_job = AsyncMock(return_value="hash_abc")

        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_83"
        mock_entry.data = {
            CONF_SERVER_URL: "http://jellyfin.local:8096",
            CONF_USER_ID: "user_1",
        }
        mock_entry.options = {}

        coord = JellyHALibraryCoordinator(mock_hass, mock_entry)
        mock_api = MagicMock()
        mock_api.get_library_items = AsyncMock(return_value=[])
        mock_api.get_favorite_series_ids = AsyncMock(return_value=[])
        mock_api.get_next_up_items = AsyncMock(
            side_effect=JellyfinConnectionError("Request to /Shows/NextUp timed out after 30s")
        )
        mock_api.get_latest_items = AsyncMock(return_value=[])
        mock_api.get_storage_info = AsyncMock(return_value=None)
        mock_api.get_item_counts = AsyncMock(return_value={})
        coord._api = mock_api
        coord._server_name = "Test Jellyfin"

        data = await coord._async_update_data()
        self.assertEqual(data["count"], 0)
        self.assertEqual(data["next_up_items"], [])


class TestRemuxSessionCompatibility(unittest.IsolatedAsyncioTestCase):
    """Ensure null NowPlayingItem and dashed/cased UserId work cleanly (#85)."""

    async def test_session_coordinator_handles_null_now_playing_item_rest_and_ws(self):
        """Idle sessions with NowPlayingItem: null must not raise AttributeError."""
        mock_hass = MagicMock()
        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_85"
        mock_entry.data = {CONF_USER_ID: "01234567-89ab-cdef-0123-456789abcdef"}

        mock_api = MagicMock()
        mock_api.get_users = AsyncMock(
            return_value=[{"Id": "01234567-89ab-cdef-0123-456789abcdef", "Name": "gareth"}]
        )
        mock_api.get_item = AsyncMock(return_value={"UserData": {"IsFavorite": False}})
        mock_api.get_media_segments = AsyncMock(return_value=[])

        remux_sessions = [
            {
                "Id": "sess_idle",
                "UserId": "0123456789abcdef0123456789abcdef",
                "UserName": "gareth",
                "DeviceName": "Living Room TV",
                "Client": "Remux Web",
                "NowPlayingItem": None,
                "PlayState": None,
            },
            {
                "Id": "sess_playing",
                "UserId": "0123456789ABCDEF0123456789ABCDEF",
                "UserName": "gareth",
                "DeviceName": "Bedroom TV",
                "Client": "Remux TV",
                "NowPlayingItem": {
                    "Id": "item_1",
                    "Name": "Dune",
                    "Type": "Movie",
                    "RunTimeTicks": 90_000_000_000,
                },
                "PlayState": {"IsPaused": False, "PositionTicks": 10_000_000_000},
            },
        ]
        mock_api.get_sessions = AsyncMock(return_value=[dict(s) for s in remux_sessions])

        coord = JellyHASessionCoordinator(mock_hass, mock_entry, mock_api)
        coord._device_id = "ha_dev_85"
        coord.async_set_updated_data = lambda d: setattr(coord, "data", d)

        with patch("custom_components.jellyha.coordinator._sign_path", side_effect=lambda h, p, e: p):
            # REST path
            result = await coord._async_update_data()
            self.assertEqual(len(result), 2)
            self.assertNotIn("NowPlayingItem", result[0])
            self.assertEqual(result[1]["NowPlayingItem"]["Name"], "Dune")

            # WebSocket path with fresh copies containing NowPlayingItem: None
            await coord._handle_ws_session_update([dict(s) for s in remux_sessions])
            self.assertEqual(len(coord.data), 2)
            self.assertNotIn("NowPlayingItem", coord.data[0])

    def test_user_media_player_and_sensors_match_normalized_user_id_and_ignore_null_now_playing(self):
        """Dashed vs undashed/uppercase UserIds match and NowPlayingItem: None is treated as idle."""
        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_85"
        mock_entry.data = {}
        mock_entry.options = {}

        mock_coord = MagicMock()
        # Raw un-normalized sessions (e.g. direct injection) to test defense-in-depth
        mock_coord.data = [
            {
                "Id": "sess_idle",
                "UserId": "01234567-89AB-CDEF-0123-456789ABCDEF",
                "UserName": "gareth",
                "DeviceName": "Idle Client",
                "NowPlayingItem": None,
                "PlayState": None,
            },
            {
                "Id": "sess_active",
                "UserId": "0123456789abcdef0123456789abcdef",
                "UserName": "gareth",
                "DeviceName": "Shield",
                "Client": "Remux",
                "NowPlayingItem": {
                    "Id": "movie_1",
                    "Name": "Arrival",
                    "Type": "Movie",
                },
                "PlayState": {"IsPaused": False},
            },
        ]

        # Entity initialized with dashed uppercase UUID while session has undashed lowercase UUID
        user_mp = JellyHAUserMediaPlayer(
            mock_coord,
            mock_entry,
            "01234567-89AB-CDEF-0123-456789ABCDEF",
            "gareth",
            "JellyHA",
        )
        active = user_mp._get_active_session()
        self.assertIsNotNone(active)
        self.assertEqual(active["Id"], "sess_active")
        self.assertEqual(user_mp.media_title, "Arrival")

        user_sensor = JellyHAUserSensor(
            mock_coord,
            mock_entry,
            "01234567-89AB-CDEF-0123-456789ABCDEF",
            "gareth",
            "JellyHA",
        )
        self.assertEqual(user_sensor._get_active_session()["Id"], "sess_active")

        active_sessions_sensor = JellyHAActiveSessionsSensor(mock_coord, mock_entry, "JellyHA")
        self.assertEqual(active_sessions_sensor.native_value, 1)
        self.assertEqual(len(active_sessions_sensor.extra_state_attributes["sessions"]), 1)


if __name__ == "__main__":
    unittest.main()
