"""Unit tests for Cast audio extra payload (#82) and restricted-account setup (#83)."""
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.api import JellyfinAuthError
from custom_components.jellyha.const import CONF_USER_ID, CONF_USERNAME
from custom_components.jellyha.coordinator import JellyHASessionCoordinator
from custom_components.jellyha.services import (
    SERVICE_PLAY_MEDIA,
    async_register_services,
)

PYCHROMECAST_ALLOWED_EXTRA_KEYS = {
    "title",
    "thumb",
    "current_time",
    "autoplay",
    "stream_type",
    "metadata",
    "subtitles",
    "subtitles_lang",
    "subtitles_mime",
    "subtitle_id",
    "enqueue",
    "media_info",
}


class TestCastAudioExtraPayload(unittest.IsolatedAsyncioTestCase):
    """Ensure play_playlist and play_music pass Cast-compatible extra payloads (#82)."""

    async def test_play_playlist_extra_payload_is_cast_compatible(self):
        """play_playlist must not pass unsupported top-level kwargs like 'artist' to play_media."""
        mock_hass = MagicMock()
        registered_services = {}
        mock_hass.services.has_service = MagicMock(return_value=False)
        mock_hass.services.async_register = lambda domain, service, func, **kwargs: registered_services.setdefault(service, func)
        mock_hass.services.async_call = AsyncMock()
        mock_hass.states.get = MagicMock(return_value=MagicMock(state="idle", attributes={}))

        mock_coordinator = MagicMock()
        mock_coordinator.entry.entry_id = "entry_1"
        mock_coordinator.entry.data = {"user_id": "user_1"}
        mock_coordinator.entry.runtime_data.session.data = []

        mock_api = MagicMock()
        mock_api.get_library_items = AsyncMock(
            return_value=[{"Id": "pl_1", "Name": "Christmas", "Type": "Playlist"}]
        )
        mock_api._request = AsyncMock(
            return_value={
                "Items": [
                    {
                        "Id": "track_1",
                        "Name": "Jingle Bells",
                        "Type": "Audio",
                        "Container": "mp3",
                        "Artists": ["Bing Crosby"],
                        "Album": "Merry Christmas",
                    }
                ]
            }
        )
        mock_api.get_stream_path = MagicMock(return_value="/api/jellyha/stream/entry_1/track_1")
        mock_coordinator.api = mock_api
        mock_coordinator._api = mock_api
        mock_coordinator._async_transform_item = AsyncMock(
            return_value={
                "id": "track_1",
                "name": "Jingle Bells",
                "artist_name": "Bing Crosby",
                "album": "Merry Christmas",
                "audio_container": "mp3",
                "stream_url": "/api/jellyha/stream/entry_1/track_1?authSig=abc",
            }
        )

        with (
            patch("custom_components.jellyha.services._get_coordinator", return_value=mock_coordinator),
            patch("custom_components.jellyha.services._sign_path", side_effect=lambda hass, path, exp: f"{path}?authSig=sig"),
            patch("custom_components.jellyha.services.get_url", return_value="https://ha.example.com"),
        ):
            await async_register_services(mock_hass)
            call = MagicMock()
            call.data = {
                "entity_id": "media_player.speaker_salotto",
                "playlist": "Christmas",
                "shuffle": True,
            }
            await registered_services["play_playlist"](call)

        mock_hass.services.async_call.assert_awaited_once()
        _, service, payload = mock_hass.services.async_call.call_args.args
        self.assertEqual(service, SERVICE_PLAY_MEDIA)
        extra = payload["extra"]
        self.assertTrue(
            set(extra.keys()).issubset(PYCHROMECAST_ALLOWED_EXTRA_KEYS),
            f"Unsupported Cast extra keys: {set(extra.keys()) - PYCHROMECAST_ALLOWED_EXTRA_KEYS}",
        )
        self.assertEqual(extra["metadata"]["artist"], "Bing Crosby")
        self.assertEqual(extra["metadata"]["albumTitle"], "Merry Christmas")

    async def test_play_music_extra_payload_is_cast_compatible(self):
        """play_music must not pass unsupported top-level kwargs like 'artist' to play_media."""
        mock_hass = MagicMock()
        registered_services = {}
        mock_hass.services.has_service = MagicMock(return_value=False)
        mock_hass.services.async_register = lambda domain, service, func, **kwargs: registered_services.setdefault(service, func)
        mock_hass.services.async_call = AsyncMock()
        mock_hass.states.get = MagicMock(return_value=MagicMock(state="idle", attributes={}))

        mock_coordinator = MagicMock()
        mock_coordinator.entry.entry_id = "entry_1"
        mock_coordinator.entry.data = {"user_id": "user_1"}
        mock_coordinator.entry.runtime_data.session.data = []

        track_id = "0123456789abcdef0123456789abcdef"
        mock_api = MagicMock()
        mock_api.get_item = AsyncMock(
            return_value={
                "Id": track_id,
                "Name": "Silent Night",
                "Type": "Audio",
                "Container": "flac",
            }
        )
        mock_api.get_stream_path = MagicMock(return_value=f"/api/jellyha/stream/entry_1/{track_id}")
        mock_coordinator.api = mock_api
        mock_coordinator._api = mock_api
        mock_coordinator._async_transform_item = AsyncMock(
            return_value={
                "id": track_id,
                "name": "Silent Night",
                "artist_name": "Frank Sinatra",
                "album": "A Jolly Christmas",
                "audio_container": "flac",
                "stream_url": f"/api/jellyha/stream/entry_1/{track_id}?authSig=abc",
            }
        )

        with (
            patch("custom_components.jellyha.services._get_coordinator", return_value=mock_coordinator),
            patch("custom_components.jellyha.services._sign_path", side_effect=lambda hass, path, exp: f"{path}?authSig=sig"),
            patch("custom_components.jellyha.services.get_url", return_value="https://ha.example.com"),
        ):
            await async_register_services(mock_hass)
            call = MagicMock()
            call.data = {
                "entity_id": "media_player.speaker_salotto",
                "item_id": track_id,
            }
            await registered_services["play_music"](call)

        mock_hass.services.async_call.assert_awaited_once()
        _, service, payload = mock_hass.services.async_call.call_args.args
        self.assertEqual(service, SERVICE_PLAY_MEDIA)
        extra = payload["extra"]
        self.assertTrue(
            set(extra.keys()).issubset(PYCHROMECAST_ALLOWED_EXTRA_KEYS),
            f"Unsupported Cast extra keys: {set(extra.keys()) - PYCHROMECAST_ALLOWED_EXTRA_KEYS}",
        )
        self.assertEqual(extra["metadata"]["artist"], "Frank Sinatra")
        self.assertEqual(extra["metadata"]["albumTitle"], "A Jolly Christmas")


class TestSessionCoordinatorRestrictedAccount(unittest.IsolatedAsyncioTestCase):
    """Ensure restricted/non-admin accounts do not fail setup on /Users or /Sessions 403 (#83)."""

    async def test_setup_fallback_uses_conf_username_without_name_error(self):
        """When /Users returns 403, _async_setup falls back to entry user_id and username."""
        mock_hass = MagicMock()
        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_1"
        mock_entry.data = {CONF_USER_ID: "u_123", CONF_USERNAME: "root"}

        mock_api = MagicMock()
        mock_api.get_users = AsyncMock(side_effect=JellyfinAuthError("Access forbidden"))

        coord = JellyHASessionCoordinator(mock_hass, mock_entry, mock_api)
        await coord._async_setup()

        self.assertEqual(coord.users, {"u_123": "root"})

    async def test_update_data_returns_empty_list_on_sessions_forbidden(self):
        """When /Sessions returns 403, _async_update_data returns [] instead of failing setup."""
        mock_hass = MagicMock()
        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_1"
        mock_entry.data = {CONF_USER_ID: "u_123", CONF_USERNAME: "root"}

        mock_api = MagicMock()
        mock_api.get_users = AsyncMock(side_effect=JellyfinAuthError("Access forbidden"))
        mock_api.get_sessions = AsyncMock(side_effect=JellyfinAuthError("Access forbidden"))

        coord = JellyHASessionCoordinator(mock_hass, mock_entry, mock_api)
        sessions = await coord._async_update_data()

        self.assertEqual(sessions, [])
        self.assertTrue(coord._sessions_forbidden_logged)


if __name__ == "__main__":
    unittest.main()
