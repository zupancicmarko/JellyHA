"""Unit tests for API TimeoutError handling (#83) and Remux session compatibility (#85)."""
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.api import JellyfinApiClient, JellyfinConnectionError
from custom_components.jellyha.const import (
    CONF_INCLUDE_MEDIA_STREAMS,
    CONF_SERVER_URL,
    CONF_USER_ID,
)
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

    async def test_initialize_fast_seeds_cached_items_without_fetching_full_library(self):
        """Fast startup validates connection and seeds cached items without calling get_library_items (#83)."""
        mock_hass = MagicMock()
        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_83_fast"
        mock_entry.data = {
            CONF_SERVER_URL: "http://jellyfin.local:8096",
            "api_key": "test_key",
            CONF_USER_ID: "user_1",
        }
        mock_entry.options = {}

        mock_storage = MagicMock()
        mock_storage.get_all_items = MagicMock(return_value=[{"id": "cached_1", "name": "Cached Movie"}])

        mock_api = MagicMock()
        mock_api.validate_connection = AsyncMock(return_value={"ServerName": "BigServer", "Version": "10.10.0"})
        mock_api.get_storage_info = AsyncMock(return_value={"Libraries": [{"Id": "lib1", "Name": "Movies"}]})
        mock_api.get_item_counts = AsyncMock(return_value={"movies": 100000})
        mock_api.get_library_items = AsyncMock(side_effect=AssertionError("Must not fetch full library during fast startup"))

        coord = JellyHALibraryCoordinator(mock_hass, mock_entry, mock_storage)

        with (
            patch("custom_components.jellyha.coordinator.async_get_clientsession", return_value=MagicMock()),
            patch("custom_components.jellyha.coordinator.JellyfinApiClient", return_value=mock_api),
        ):
            await coord.async_initialize_fast()

        self.assertTrue(coord.last_update_success)
        self.assertEqual(coord.data["count"], 1)
        self.assertEqual(coord.data["items"][0]["id"], "cached_1")
        self.assertEqual(coord.data["server_name"], "BigServer")
        self.assertEqual(coord.data["storage"]["Libraries"][0]["Name"], "Movies")
        mock_api.get_library_items.assert_not_called()

    async def test_progressive_first_page_publishes_items_before_full_sync_finishes(self):
        """Brand-new install publishes page 1 items immediately while later pages keep syncing."""
        mock_hass = MagicMock()
        mock_hass.async_add_executor_job = AsyncMock(return_value="hash_prog")

        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_83_prog"
        mock_entry.data = {
            CONF_SERVER_URL: "http://jellyfin.local:8096",
            "api_key": "test_key",
            CONF_USER_ID: "user_1",
        }
        mock_entry.options = {}

        coord = JellyHALibraryCoordinator(mock_hass, mock_entry)
        coord._server_name = "BigServer"
        published_snapshots = []
        coord.async_set_updated_data = lambda d: published_snapshots.append(d)

        # Build a real JellyfinApiClient whose _request serves 2 pages (2 items/page, total 3)
        api_client = JellyfinApiClient(
            server_url="http://jellyfin.local:8096",
            api_key="test_key",
            session=MagicMock(),
        )
        page_1 = [
            {"Id": "m1", "Name": "Movie 1", "Type": "Movie"},
            {"Id": "m2", "Name": "Movie 2", "Type": "Movie"},
        ]
        page_2 = [
            {"Id": "m3", "Name": "Movie 3", "Type": "Movie"},
        ]

        async def fake_request(method, endpoint, params=None, **kwargs):
            start = (params or {}).get("StartIndex", 0)
            if start == 0:
                return {"Items": page_1, "TotalRecordCount": 3}
            return {"Items": page_2, "TotalRecordCount": 3}

        api_client._request = AsyncMock(side_effect=fake_request)
        api_client.get_favorite_series_ids = AsyncMock(return_value=[])
        api_client.get_next_up_items = AsyncMock(return_value=[])
        api_client.get_latest_items = AsyncMock(return_value=[])
        api_client.get_storage_info = AsyncMock(return_value=None)
        api_client.get_item_counts = AsyncMock(return_value={})
        coord._api = api_client

        # Patch default page_size=2 in _fetch_items_paginated so 2 items triggers progressive publish
        orig_fetch = api_client._fetch_items_paginated

        async def small_page_fetch(endpoint, params, page_size=2, on_first_page=None):
            return await orig_fetch(endpoint, params, page_size=2, on_first_page=on_first_page)

        api_client._fetch_items_paginated = small_page_fetch

        with patch("custom_components.jellyha.coordinator._sign_path", side_effect=lambda h, p, e: p):
            final_data = await coord._async_update_data()

        # Page 1 was published progressively before page 2 completed
        self.assertEqual(len(published_snapshots), 1)
        self.assertEqual(published_snapshots[0]["count"], 2)
        self.assertEqual([i["id"] for i in published_snapshots[0]["items"]], ["m1", "m2"])
        # Final returned data contains all 3 items
        self.assertEqual(final_data["count"], 3)
        self.assertEqual([i["id"] for i in final_data["items"]], ["m1", "m2", "m3"])

    async def test_bulk_library_sync_omits_media_streams_by_default_and_respects_toggle(self):
        """Bulk library sync omits MediaStreams/MediaSources by default unless opted in."""
        captured_fields = []

        async def capture_request(method, endpoint, params=None, **kwargs):
            if endpoint == "/Items":
                captured_fields.append((params or {}).get("Fields", ""))
            return {"Items": [], "TotalRecordCount": 0}

        for opt_value, expect_streams in [(None, False), (True, True)]:
            captured_fields.clear()
            mock_hass = MagicMock()
            mock_hass.async_add_executor_job = AsyncMock(return_value="hash_ms")

            mock_entry = MagicMock()
            mock_entry.entry_id = "entry_ms"
            mock_entry.data = {
                CONF_SERVER_URL: "http://jellyfin.local:8096",
                "api_key": "test_key",
                CONF_USER_ID: "user_1",
            }
            mock_entry.options = {} if opt_value is None else {CONF_INCLUDE_MEDIA_STREAMS: opt_value}

            api_client = JellyfinApiClient(
                server_url="http://jellyfin.local:8096",
                api_key="test_key",
                session=MagicMock(),
            )
            api_client._request = AsyncMock(side_effect=capture_request)
            api_client.get_favorite_series_ids = AsyncMock(return_value=[])
            api_client.get_next_up_items = AsyncMock(return_value=[])
            api_client.get_latest_items = AsyncMock(return_value=[])
            api_client.get_storage_info = AsyncMock(return_value=None)
            api_client.get_item_counts = AsyncMock(return_value={})

            coord = JellyHALibraryCoordinator(mock_hass, mock_entry)
            coord._api = api_client
            coord._server_name = "TestServer"

            await coord._async_update_data()

            self.assertEqual(len(captured_fields), 1)
            if expect_streams:
                self.assertIn("MediaStreams", captured_fields[0])
                self.assertIn("MediaSources", captured_fields[0])
            else:
                self.assertNotIn("MediaStreams", captured_fields[0])
                self.assertNotIn("MediaSources", captured_fields[0])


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
