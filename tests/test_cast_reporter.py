"""Cast playback started by JellyHA is reported to Jellyfin as a playback session."""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha import cast_reporter
from custom_components.jellyha.cast_reporter import (
    DATA_CAST_REPORTERS,
    async_track_cast_playback,
    play_method_from_url,
    play_session_id_from_url,
)
from custom_components.jellyha.const import DOMAIN

ENTITY = "media_player.bedroom_display"
ITEM = "71bc8b3e598d0e79e42a7057d43cfdf9"
HLS_URL = (
    "http://homeassistant.local:8123/api/jellyha/hls/tok/Videos/" + ITEM
    + "/master.m3u8?PlaySessionId=abc123&DeviceId=jellyha"
)
NOW = datetime(2027, 1, 1, 8, 0, 0, tzinfo=timezone.utc)


def _state(state, **attrs):
    attrs.setdefault("friendly_name", "Bedroom Display")
    attrs.setdefault("media_content_id", HLS_URL)
    return SimpleNamespace(state=state, attributes=attrs)


class _FakeHass:
    def __init__(self):
        self.data = {}
        self.states = MagicMock()
        self._current = _state("idle")
        self.states.get = lambda entity_id: self._current


class TestUrlHelpers(unittest.TestCase):
    def test_reuses_play_session_id_and_detects_transcode(self):
        self.assertEqual(play_session_id_from_url(HLS_URL), "abc123")
        self.assertEqual(play_method_from_url(HLS_URL), "Transcode")

    def test_direct_play_gets_generated_session_id(self):
        url = "http://ha/api/jellyha/stream/entry/" + ITEM + "?authSig=x"
        self.assertEqual(play_method_from_url(url), "DirectPlay")
        self.assertEqual(len(play_session_id_from_url(url)), 32)


class TestCastPlaybackReporter(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hass = _FakeHass()
        self.api = MagicMock()
        self.api.api_key = "token123"
        self.api._request = AsyncMock(return_value=None)
        self.handlers = {}
        self.unsubs = []

        def track_state(_hass, entities, handler):
            self.handlers["state"] = handler
            return self._unsub()

        def track_interval(_hass, handler, _interval):
            self.handlers["interval"] = handler
            return self._unsub()

        def call_later(_hass, _delay, handler):
            self.handlers["timeout"] = handler
            return self._unsub()

        fake_dt = SimpleNamespace(utcnow=lambda: NOW, parse_datetime=datetime.fromisoformat)
        self._patches = [
            patch.object(cast_reporter, "async_track_state_change_event", track_state),
            patch.object(cast_reporter, "async_track_time_interval", track_interval),
            patch.object(cast_reporter, "async_call_later", call_later),
            patch.object(cast_reporter, "dt_util", fake_dt),
        ]
        for p in self._patches:
            p.start()

    async def asyncTearDown(self):
        for p in self._patches:
            p.stop()

    def _unsub(self):
        unsub = MagicMock()
        self.unsubs.append(unsub)
        return unsub

    async def _emit(self, state):
        self.hass._current = state
        await self.handlers["state"](SimpleNamespace(data={"new_state": state}))

    def _calls(self):
        return [(c.args[1], c.kwargs["json"]) for c in self.api._request.await_args_list]

    async def test_full_lifecycle(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, "ms1")

        # Loading: briefly idle before playing -> nothing reported yet, still tracking
        await self._emit(_state("idle"))
        self.api._request.assert_not_awaited()

        await self._emit(_state("playing", media_position=0, media_position_updated_at=NOW))
        endpoint, body = self._calls()[-1]
        self.assertEqual(endpoint, "/Sessions/Playing")
        self.assertEqual(body["ItemId"], ITEM)
        self.assertEqual(body["MediaSourceId"], "ms1")
        self.assertEqual(body["PlaySessionId"], "abc123")
        self.assertEqual(body["PlayMethod"], "Transcode")
        headers = self.api._request.await_args.kwargs["headers"]
        self.assertIn('DeviceId="jellyha-cast-bedroom_display"', headers["Authorization"])
        self.assertIn('Device="Bedroom Display"', headers["Authorization"])
        self.assertIn('Token="token123"', headers["Authorization"])

        # Periodic progress extrapolates the position while playing
        self.hass._current = _state(
            "playing", media_position=10, media_position_updated_at=NOW - timedelta(seconds=5)
        )
        await self.handlers["interval"](NOW)
        endpoint, body = self._calls()[-1]
        self.assertEqual(endpoint, "/Sessions/Playing/Progress")
        self.assertEqual(body["PositionTicks"], 15 * 10_000_000)

        await self._emit(_state("paused", media_position=42))
        endpoint, body = self._calls()[-1]
        self.assertEqual((endpoint, body["EventName"], body["IsPaused"]), ("/Sessions/Playing/Progress", "Pause", True))

        # Episode ends -> Stopped with last known position, tracking removed
        await self._emit(_state("idle"))
        endpoint, body = self._calls()[-1]
        self.assertEqual(endpoint, "/Sessions/Playing/Stopped")
        self.assertEqual(body["PositionTicks"], 42 * 10_000_000)
        self.assertNotIn(ENTITY, self.hass.data[DOMAIN][DATA_CAST_REPORTERS])
        self.assertTrue(all(u.called for u in self.unsubs))

    async def test_never_started_is_not_reported(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL)
        await self.handlers["timeout"](NOW)
        await self._emit(_state("playing"))
        self.api._request.assert_not_awaited()
        self.assertNotIn(ENTITY, self.hass.data[DOMAIN][DATA_CAST_REPORTERS])

    async def test_new_cast_on_same_device_stops_previous(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL)
        await self._emit(_state("playing"))
        other = "22222222222222222222222222222222"
        await async_track_cast_playback(self.hass, self.api, ENTITY, other, HLS_URL.replace("abc123", "def456"))
        endpoint, body = self._calls()[-1]
        self.assertEqual((endpoint, body["ItemId"]), ("/Sessions/Playing/Stopped", ITEM))

    async def test_other_media_loaded_stops_session(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL)
        await self._emit(_state("playing"))
        await self._emit(_state("playing", media_content_id="https://youtube.example/video"))
        self.assertEqual(self._calls()[-1][0], "/Sessions/Playing/Stopped")

    async def test_resigned_query_is_same_media(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL)
        await self._emit(_state("playing"))
        await self._emit(_state("playing", media_content_id=HLS_URL + "&authSig=zzz"))
        self.assertEqual([c[0] for c in self._calls()], ["/Sessions/Playing"])


if __name__ == "__main__":
    unittest.main()
