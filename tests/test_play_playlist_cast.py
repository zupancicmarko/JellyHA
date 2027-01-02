"""Tests for jellyha.play_playlist on Cast targets (Issue #98)."""
import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha import services


EP1_ID = "11111111111111111111111111111111"
EP2_ID = "22222222222222222222222222222222"
SONG1_ID = "33333333333333333333333333333333"
SONG2_ID = "44444444444444444444444444444444"
PL_ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


class TestPlayPlaylistCast(unittest.IsolatedAsyncioTestCase):
    async def _register_handler(self, hass):
        registered = {}

        def _register(_domain, name, func, schema=None, supports_response=None):
            registered[name] = func

        hass.services.has_service = MagicMock(return_value=False)
        hass.services.async_register = MagicMock(side_effect=_register)
        hass.services.async_call = AsyncMock()
        hass.states.get = MagicMock(return_value=SimpleNamespace(state="idle", attributes={}))
        await services.async_register_services(hass)
        return registered["play_playlist"]

    def _make_coordinator(self, items, *, fail_playlist_endpoint=False):
        api = MagicMock()
        api.get_item = AsyncMock(return_value={"Id": PL_ID, "Type": "Playlist", "Name": "Watchlist"})
        api.get_user = AsyncMock(return_value={"Configuration": {}})
        api.get_stream_path = MagicMock(
            side_effect=lambda entry_id, iid, item_type="Audio": f"/api/jellyha/stream/{entry_id}/{iid}?media_type={item_type}"
        )
        api.get_image_url = MagicMock(side_effect=lambda iid, _t: f"http://jf/Items/{iid}/Images/Primary")

        async def _req(method, endpoint, params=None, **_kwargs):
            if endpoint == f"/Playlists/{PL_ID}/Items":
                if fail_playlist_endpoint:
                    raise RuntimeError("404")
                return {"Items": items}
            if endpoint == "/Items":
                return {"Items": items}
            return {}

        api._request = AsyncMock(side_effect=_req)

        async def _transform(item):
            return {
                "id": item["Id"],
                "name": item.get("Name"),
                "type": item.get("Type"),
                "audio_container": item.get("Container", "flac"),
                "artist_name": "Artist",
                "album": "Album",
                "stream_url": f"/api/jellyha/stream/entry1/{item['Id']}?media_type=Audio",
            }

        entry = SimpleNamespace(
            entry_id="entry1",
            data={"user_id": "u1"},
            runtime_data=SimpleNamespace(session=SimpleNamespace(data=[])),
        )
        coord = MagicMock()
        coord.api = api
        coord._api = api
        coord.entry = entry
        coord._async_transform_item = AsyncMock(side_effect=_transform)
        return coord

    async def test_audio_playlist_enqueues_remaining_tracks(self):
        tracks = [
            {"Id": SONG1_ID, "Name": "Track 1", "Type": "Audio", "Container": "flac"},
            {"Id": SONG2_ID, "Name": "Track 2", "Type": "Audio", "Container": "mp3"},
        ]
        hass = MagicMock()
        handler = await self._register_handler(hass)
        coord = self._make_coordinator(tracks)
        call = SimpleNamespace(data={"entity_id": "media_player.speaker", "playlist_id": PL_ID})

        with patch.object(services, "_get_coordinator", return_value=coord), \
             patch.object(services, "_sign_path", side_effect=lambda _h, p, _e: p + "&authSig=s"), \
             patch.object(services, "get_url", return_value="http://ha:8123"):
            await handler(call)

        self.assertEqual(hass.services.async_call.await_count, 2)
        first_data = hass.services.async_call.await_args_list[0].args[2]
        second_data = hass.services.async_call.await_args_list[1].args[2]
        self.assertNotIn("enqueue", first_data)
        self.assertEqual(first_data[services.ATTR_MEDIA_CONTENT_TYPE], "audio/flac")
        self.assertEqual(first_data["extra"]["metadata"]["metadataType"], 3)
        self.assertEqual(second_data["enqueue"], "add")
        self.assertEqual(second_data[services.ATTR_MEDIA_CONTENT_TYPE], "audio/mpeg")

    async def test_video_playlist_uses_cast_video_path_and_chains_lazily(self):
        episodes = [
            {
                "Id": EP1_ID,
                "Name": "Pilot",
                "Type": "Episode",
                "SeriesName": "Show",
                "SeriesId": "s1",
                "ParentIndexNumber": 1,
                "IndexNumber": 1,
                "RunTimeTicks": 100 * 10_000_000,
                "MediaStreams": [{"Type": "Video", "Codec": "hevc", "Height": 1080}],
            },
            {
                "Id": EP2_ID,
                "Name": "Episode 2",
                "Type": "Episode",
                "SeriesName": "Show",
                "SeriesId": "s1",
                "ParentIndexNumber": 1,
                "IndexNumber": 2,
                "RunTimeTicks": 100 * 10_000_000,
                "MediaStreams": [{"Type": "Video", "Codec": "hevc", "Height": 1080}],
            },
        ]
        hass = MagicMock()
        handler = await self._register_handler(hass)
        coord = self._make_coordinator(episodes)
        call = SimpleNamespace(data={"entity_id": "media_player.nest_hub", "playlist_id": PL_ID})

        captured = {}

        async def _fake_track(_hass, _api, _entity, item_id, _url, **kwargs):
            captured[item_id] = kwargs.get("on_finished")

        async def _fake_resolve(_hass, _entry, _api, _item, item_id, _entity, **_kwargs):
            return {
                "media_url": f"/api/jellyha/hls/tok_{item_id}/Videos/{item_id}/master.m3u8?PlaySessionId=ps_{item_id}",
                "content_type": "application/vnd.apple.mpegurl",
            }

        with patch.object(services, "_get_coordinator", return_value=coord), \
             patch.object(services, "_sign_path", side_effect=lambda _h, p, _e: p + "&authSig=s"), \
             patch.object(services, "get_url", return_value="http://ha:8123"), \
             patch("custom_components.jellyha.media_strategy.async_resolve_cast_playback", side_effect=_fake_resolve) as mock_resolve, \
             patch("custom_components.jellyha.cast_reporter.async_track_cast_playback", side_effect=_fake_track):
            await handler(call)

            # Only the first episode is resolved eagerly (no stale HLS tokens for episode 2)
            self.assertEqual(mock_resolve.await_count, 1)
            first_data = hass.services.async_call.await_args_list[0].args[2]
            self.assertEqual(first_data[services.ATTR_MEDIA_CONTENT_TYPE], "application/vnd.apple.mpegurl")
            self.assertIn(f"/api/jellyha/hls/tok_{EP1_ID}/", first_data[services.ATTR_MEDIA_CONTENT_ID])
            self.assertEqual(first_data["extra"]["metadata"]["metadataType"], 1)
            self.assertEqual(first_data["extra"]["metadata"]["seriesTitle"], "Show")

            # Natural end of episode 1 chains episode 2 with a fresh HLS session
            self.assertIsNotNone(captured[EP1_ID])
            await captured[EP1_ID]()
            self.assertEqual(mock_resolve.await_count, 2)
            second_data = hass.services.async_call.await_args_list[1].args[2]
            self.assertIn(f"/api/jellyha/hls/tok_{EP2_ID}/", second_data[services.ATTR_MEDIA_CONTENT_ID])
            self.assertIsNone(captured[EP2_ID])

    async def test_mixed_playlist_chains_audio_and_video(self):
        items = [
            {"Id": SONG1_ID, "Name": "Intro Song", "Type": "Audio", "Container": "mp3"},
            {
                "Id": EP1_ID,
                "Name": "Main Feature",
                "Type": "Movie",
                "RunTimeTicks": 100 * 10_000_000,
                "MediaStreams": [{"Type": "Video", "Codec": "h264", "Height": 720}],
            },
        ]
        hass = MagicMock()
        handler = await self._register_handler(hass)
        coord = self._make_coordinator(items, fail_playlist_endpoint=True)
        call = SimpleNamespace(data={"entity_id": "media_player.nest_hub", "playlist_id": PL_ID})

        captured = {}

        async def _fake_track(_hass, _api, _entity, item_id, _url, **kwargs):
            captured[item_id] = kwargs.get("on_finished")

        async def _fake_resolve(_hass, _entry, _api, _item, item_id, _entity, **_kwargs):
            return {
                "media_url": f"/api/jellyha/stream/entry1/{item_id}?media_type=Videos&authSig=s",
                "content_type": "video/mp4",
            }

        with patch.object(services, "_get_coordinator", return_value=coord), \
             patch.object(services, "_sign_path", side_effect=lambda _h, p, _e: p + "&authSig=s"), \
             patch.object(services, "get_url", return_value="http://ha:8123"), \
             patch("custom_components.jellyha.media_strategy.async_resolve_cast_playback", side_effect=_fake_resolve), \
             patch("custom_components.jellyha.cast_reporter.async_track_cast_playback", side_effect=_fake_track):
            await handler(call)
            first_data = hass.services.async_call.await_args_list[0].args[2]
            self.assertEqual(first_data[services.ATTR_MEDIA_CONTENT_TYPE], "audio/mpeg")
            await captured[SONG1_ID]()
            second_data = hass.services.async_call.await_args_list[1].args[2]
            self.assertEqual(second_data[services.ATTR_MEDIA_CONTENT_TYPE], "video/mp4")

    async def test_audio_enqueue_failure_is_non_fatal(self):
        tracks = [
            {"Id": SONG1_ID, "Name": "Track 1", "Type": "Audio", "Container": "mp3"},
            {"Id": SONG2_ID, "Name": "Track 2", "Type": "Audio", "Container": "mp3"},
        ]
        hass = MagicMock()
        handler = await self._register_handler(hass)
        hass.services.async_call = AsyncMock(side_effect=[None, RuntimeError("enqueue unsupported")])
        coord = self._make_coordinator(tracks)
        call = SimpleNamespace(data={"entity_id": "media_player.simple_speaker", "playlist_id": PL_ID})

        with patch.object(services, "_get_coordinator", return_value=coord), \
             patch.object(services, "_sign_path", side_effect=lambda _h, p, _e: p + "&authSig=s"), \
             patch.object(services, "get_url", return_value="http://ha:8123"):
            await handler(call)

        self.assertEqual(hass.services.async_call.await_count, 2)

    async def test_skips_non_playable_items_and_broken_chained_item_and_no_apikey_thumb(self):
        ep3_id = "55555555555555555555555555555555"
        items = [
            {"Id": "photo1", "Name": "Cover Photo", "Type": "Photo"},
            {"Name": "Missing ID", "Type": "Audio"},
            {
                "Id": EP1_ID,
                "Name": "Episode 1",
                "Type": "Episode",
                "SeriesName": "Show",
                "SeriesId": "s1",
                "RunTimeTicks": 100 * 10_000_000,
                "MediaStreams": [{"Type": "Video", "Codec": "hevc", "Height": 1080}],
            },
            {
                "Id": EP2_ID,
                "Name": "Broken Episode 2",
                "Type": "Episode",
                "RunTimeTicks": 100 * 10_000_000,
                "MediaSources": [None],
                "MediaStreams": [{"Type": "Video", "Codec": "hevc", "Height": 1080}],
            },
            {
                "Id": ep3_id,
                "Name": "Episode 3",
                "Type": "Episode",
                "RunTimeTicks": 100 * 10_000_000,
                "MediaStreams": [{"Type": "Video", "Codec": "hevc", "Height": 1080}],
            },
        ]
        hass = MagicMock()
        handler = await self._register_handler(hass)
        coord = self._make_coordinator(items)
        call = SimpleNamespace(data={"entity_id": "media_player.nest_hub", "playlist_id": PL_ID})

        captured = {}

        async def _fake_track(_hass, _api, _entity, item_id, _url, **kwargs):
            captured[item_id] = kwargs.get("on_finished")

        async def _fake_resolve(_hass, _entry, _api, _item, item_id, _entity, **_kwargs):
            if item_id == EP2_ID:
                raise RuntimeError("missing file")
            return {
                "media_url": f"/api/jellyha/hls/tok_{item_id}/Videos/{item_id}/master.m3u8?PlaySessionId=ps_{item_id}",
                "content_type": "application/vnd.apple.mpegurl",
            }

        with patch.object(services, "_get_coordinator", return_value=coord), \
             patch.object(services, "_sign_path", return_value=""), \
             patch.object(services, "get_url", return_value="http://ha:8123"), \
             patch("custom_components.jellyha.media_strategy.async_resolve_cast_playback", side_effect=_fake_resolve), \
             patch("custom_components.jellyha.cast_reporter.async_track_cast_playback", side_effect=_fake_track):
            await handler(call)

            first_data = hass.services.async_call.await_args_list[0].args[2]
            self.assertEqual(first_data["extra"]["title"], "Episode 1")
            self.assertNotIn("thumb", first_data["extra"])
            self.assertEqual(first_data["extra"]["metadata"]["images"], [])

            # Broken Episode 2 must be skipped cleanly so Episode 3 plays
            await captured[EP1_ID]()
            second_data = hass.services.async_call.await_args_list[1].args[2]
            self.assertEqual(second_data["extra"]["title"], "Episode 3")
            # User config fetched only once across multiple episodes
            coord._api.get_user.assert_awaited_once()

    async def test_media_source_playlist_falls_back_to_items(self):
        from homeassistant.components.media_source.models import MediaSourceItem
        from custom_components.jellyha.media_source import JellyHAMediaSource

        api = MagicMock()
        api.get_item = AsyncMock(return_value={"Id": EP1_ID, "Type": "Episode", "Name": "Ep 1"})
        api.get_stream_path = MagicMock(return_value=f"/api/jellyha/stream/entry1/{EP1_ID}?media_type=Videos")

        async def _req(_method, endpoint, params=None, **_kwargs):
            if endpoint == f"/Playlists/{PL_ID}/Items":
                raise RuntimeError("404")
            return {"Items": [{"Id": EP1_ID, "Type": "Episode"}]}

        api._request = AsyncMock(side_effect=_req)
        entry = SimpleNamespace(
            entry_id="entry1",
            data={"user_id": "u1"},
            runtime_data=SimpleNamespace(library=SimpleNamespace(_api=api, entry=SimpleNamespace(data={"user_id": "u1"}))),
        )
        hass = MagicMock()
        hass.config_entries.async_get_entry = MagicMock(return_value=entry)
        source = JellyHAMediaSource(hass)

        with patch("homeassistant.components.http.auth.async_sign_path", return_value="/signed/ep1"):
            item = SimpleNamespace(identifier=f"entry1/playlist/{PL_ID}", target_media_player=None)
            res = await source.async_resolve_media(item)

        self.assertIsNotNone(res)
        self.assertEqual(api._request.await_count, 2)


if __name__ == "__main__":
    unittest.main()
