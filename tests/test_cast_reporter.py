"""Cast playback started by JellyHA is reported to Jellyfin as a playback session."""
import asyncio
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
    CastPlaybackReporter,
    async_stop_cast_reporters,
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

    def test_non_ascii_device_name_encodes_as_latin1(self):
        reporter = CastPlaybackReporter(
            _FakeHass(),
            MagicMock(api_key="tok"),
            "media_player.spalnica",
            ITEM,
            HLS_URL,
            device_name='Dnevna soba "ČŠŽ" \\ Hub\r\n',
        )
        auth = reporter._headers()["Authorization"]
        auth.encode("latin-1")
        self.assertNotIn("\r", auth)
        self.assertNotIn("\n", auth)
        self.assertIn('Device="Dnevna soba %C4%8C%C5%A0%C5%BD  Hub"', auth)

        non_str_reporter = CastPlaybackReporter(
            _FakeHass(), MagicMock(api_key="tok"), "media_player.x", ITEM, HLS_URL, device_name=12345  # type: ignore[arg-type]
        )
        self.assertIn('Device="12345"', non_str_reporter._headers()["Authorization"])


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

    async def _emit(self, state, old_state=None):
        self.hass._current = state
        await self.handlers["state"](SimpleNamespace(data={"new_state": state, "old_state": old_state}))

    def _calls(self):
        return [(c.args[1], c.kwargs["json"]) for c in self.api._request.await_args_list]

    async def test_full_lifecycle(self):
        hls_manager = MagicMock()
        hls_manager.terminate_session = AsyncMock(return_value=True)
        self.hass.data.setdefault(DOMAIN, {})["hls_manager"] = hls_manager

        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, "ms1", entry_id="e1")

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
        self.assertEqual(
            (endpoint, body["EventName"], body["IsPaused"]),
            ("/Sessions/Playing/Progress", "Pause", True),
        )

        # Buffering while paused must not emit Unpause
        await self._emit(_state("buffering", media_position=42))
        self.assertEqual(self._calls()[-1][1]["EventName"], "Pause")

        # Resume -> Unpause
        await self._emit(_state("playing", media_position=42, media_position_updated_at=NOW))
        self.assertEqual(
            (self._calls()[-1][0], self._calls()[-1][1]["EventName"], self._calls()[-1][1]["IsPaused"]),
            ("/Sessions/Playing/Progress", "Unpause", False),
        )

        # Episode ends -> Stopped with extrapolated old_state position, HLS reaped without double stop
        old = _state("playing", media_position=42, media_position_updated_at=NOW - timedelta(seconds=20))
        await self._emit(_state("idle"), old_state=old)
        endpoint, body = self._calls()[-1]
        self.assertEqual(endpoint, "/Sessions/Playing/Stopped")
        self.assertEqual(body["PositionTicks"], 62 * 10_000_000)
        hls_manager.terminate_session.assert_awaited_once_with("tok", report_stopped=False)
        self.assertNotIn(ENTITY, self.hass.data[DOMAIN][DATA_CAST_REPORTERS])
        self.assertTrue(all(u.called for u in self.unsubs))

    async def test_never_started_is_not_reported(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        await self.handlers["timeout"](NOW)
        await self._emit(_state("playing"))
        self.api._request.assert_not_awaited()
        self.assertNotIn(ENTITY, self.hass.data[DOMAIN][DATA_CAST_REPORTERS])

    async def test_stale_playing_event_before_load_is_ignored(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        await self._emit(_state("playing", media_content_id="https://youtube.example/old-video"))
        self.api._request.assert_not_awaited()
        # Once target stream begins playing, reporting starts normally
        await self._emit(_state("playing", media_position=0, media_position_updated_at=NOW))
        self.assertEqual([c[0] for c in self._calls()], ["/Sessions/Playing"])

    async def test_new_cast_on_same_device_stops_previous(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        await self._emit(_state("playing"))
        other = "22222222222222222222222222222222"
        other_url = HLS_URL.replace("/tok/", "/tok2/").replace("abc123", "def456")
        await async_track_cast_playback(self.hass, self.api, ENTITY, other, other_url, entry_id="e1")
        endpoint, body = self._calls()[-1]
        self.assertEqual((endpoint, body["ItemId"]), ("/Sessions/Playing/Stopped", ITEM))

    async def test_concurrent_replace_does_not_orphan_middle_reporter(self):
        gate = asyncio.Event()

        async def slow_stop():
            await gate.wait()

        first = await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        first.async_stop = AsyncMock(side_effect=slow_stop)

        task_middle = asyncio.create_task(
            async_track_cast_playback(self.hass, self.api, ENTITY, "b" * 32, HLS_URL, entry_id="e1")
        )
        await asyncio.sleep(0)
        final = await async_track_cast_playback(
            self.hass, self.api, ENTITY, "c" * 32, HLS_URL, entry_id="e1"
        )
        gate.set()
        middle = await task_middle

        self.assertIs(self.hass.data[DOMAIN][DATA_CAST_REPORTERS][ENTITY], final)
        self.assertEqual(middle._unsubs, [])
        self.assertEqual(len(final._unsubs), 3)

    async def test_multi_instance_unload_stops_only_matching_entry(self):
        await async_track_cast_playback(
            self.hass, self.api, "media_player.cast_a", ITEM, HLS_URL, entry_id="entry_a"
        )
        handler_a = self.handlers["state"]
        await handler_a(SimpleNamespace(data={"new_state": _state("playing"), "old_state": None}))

        await async_track_cast_playback(
            self.hass, self.api, "media_player.cast_b", "2" * 32, HLS_URL, entry_id="entry_b"
        )
        handler_b = self.handlers["state"]
        await handler_b(SimpleNamespace(data={"new_state": _state("playing"), "old_state": None}))

        await async_stop_cast_reporters(self.hass, entry_id="entry_a")
        self.assertNotIn("media_player.cast_a", self.hass.data[DOMAIN][DATA_CAST_REPORTERS])
        self.assertIn("media_player.cast_b", self.hass.data[DOMAIN][DATA_CAST_REPORTERS])
        stopped_calls = [c for c in self._calls() if c[0] == "/Sessions/Playing/Stopped"]
        self.assertEqual(len(stopped_calls), 1)
        self.assertEqual(stopped_calls[0][1]["ItemId"], ITEM)

    async def test_other_media_loaded_stops_session(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        await self._emit(_state("playing"))
        await self._emit(_state("playing", media_content_id="https://youtube.example/video"))
        self.assertEqual(self._calls()[-1][0], "/Sessions/Playing/Stopped")

    async def test_resigned_query_is_same_media(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        await self._emit(_state("playing"))
        await self._emit(_state("playing", media_content_id=HLS_URL + "&authSig=zzz"))
        self.assertEqual([c[0] for c in self._calls()], ["/Sessions/Playing"])

    async def test_on_finished_called_only_on_natural_end(self):
        finished = AsyncMock()
        await async_track_cast_playback(
            self.hass,
            self.api,
            ENTITY,
            ITEM,
            HLS_URL,
            entry_id="e1",
            duration_seconds=100,
            on_finished=finished,
        )
        await self._emit(_state("playing", media_position=10, media_position_updated_at=NOW))
        # Early manual stop at 10/100s must NOT trigger on_finished
        await self._emit(_state("idle"), old_state=_state("playing", media_position=10))
        finished.assert_not_awaited()

        finished2 = AsyncMock()
        await async_track_cast_playback(
            self.hass,
            self.api,
            ENTITY,
            ITEM,
            HLS_URL,
            entry_id="e1",
            duration_seconds=100,
            on_finished=finished2,
        )
        await self._emit(_state("playing", media_position=95, media_position_updated_at=NOW))
        await self._emit(_state("idle"), old_state=_state("playing", media_position=95))
        finished2.assert_awaited_once()

    async def test_short_clip_manual_stop_does_not_trigger_on_finished(self):
        finished = AsyncMock()
        await async_track_cast_playback(
            self.hass,
            self.api,
            ENTITY,
            ITEM,
            HLS_URL,
            entry_id="e1",
            duration_seconds=20,
            on_finished=finished,
        )
        await self._emit(_state("playing", media_position=5, media_position_updated_at=NOW))
        await self._emit(_state("idle"), old_state=_state("playing", media_position=5))
        finished.assert_not_awaited()

        finished2 = AsyncMock()
        await async_track_cast_playback(
            self.hass,
            self.api,
            ENTITY,
            ITEM,
            HLS_URL,
            entry_id="e1",
            duration_seconds=20,
            on_finished=finished2,
        )
        await self._emit(_state("playing", media_position=19, media_position_updated_at=NOW))
        await self._emit(_state("idle"), old_state=_state("playing", media_position=19))
        finished2.assert_awaited_once()

    async def test_on_finished_skipped_if_new_cast_starts_during_stopped_post(self):
        finished = AsyncMock()
        await async_track_cast_playback(
            self.hass,
            self.api,
            ENTITY,
            ITEM,
            HLS_URL,
            entry_id="e1",
            duration_seconds=100,
            on_finished=finished,
        )
        await self._emit(_state("playing", media_position=98, media_position_updated_at=NOW))

        async def _hijack_on_stop(*_args, **_kwargs):
            # Simulate a brand-new cast claiming the entity while /Stopped is in flight
            self.hass.data[DOMAIN][DATA_CAST_REPORTERS][ENTITY] = MagicMock()

        self.api._request = AsyncMock(side_effect=_hijack_on_stop)
        await self._emit(_state("idle"), old_state=_state("playing", media_position=98))
        finished.assert_not_awaited()

    async def test_already_playing_matching_url_reports_immediately(self):
        self.hass._current = _state("playing", media_position=0, media_position_updated_at=NOW)
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        self.assertEqual([c[0] for c in self._calls()], ["/Sessions/Playing"])

    async def test_timeout_before_start_terminates_unused_hls_session(self):
        hls_manager = MagicMock()
        hls_manager.terminate_session = AsyncMock(return_value=True)
        self.hass.data.setdefault(DOMAIN, {})["hls_manager"] = hls_manager
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        await self.handlers["timeout"](NOW)
        hls_manager.terminate_session.assert_awaited_once_with("tok", report_stopped=False)

    async def test_naive_timestamp_does_not_crash(self):
        await async_track_cast_playback(self.hass, self.api, ENTITY, ITEM, HLS_URL, entry_id="e1")
        naive_ts = datetime(2027, 1, 1, 7, 59, 50)
        await self._emit(_state("playing", media_position=10, media_position_updated_at=naive_ts))
        self.assertEqual(self._calls()[-1][0], "/Sessions/Playing")
        self.assertEqual(self._calls()[-1][1]["PositionTicks"], 20 * 10_000_000)

    def test_connected_clients_sensor_excludes_cast_reporters(self):
        from custom_components.jellyha.sensor import JellyHAConnectedClientsSensor

        coord = SimpleNamespace(
            data=[
                {"DeviceId": "jellyha", "DeviceName": "HACS Integration"},
                {"DeviceId": "jellyha-cast-bedroom_display", "DeviceName": "Bedroom Display"},
                {"DeviceId": "android-tv-123", "DeviceName": "Living Room TV"},
            ]
        )
        entry = SimpleNamespace(entry_id="entry1")
        sensor = JellyHAConnectedClientsSensor(coord, entry, "JellyHA")
        external = sensor._external_sessions()
        self.assertEqual([s["DeviceId"] for s in external], ["android-tv-123"])


if __name__ == "__main__":
    unittest.main()
