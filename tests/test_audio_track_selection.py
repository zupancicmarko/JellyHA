"""Unit tests for native Jellyfin audio-track selection."""
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401
from homeassistant.exceptions import HomeAssistantError

from custom_components.jellyha.media_player import (
    JellyHADeviceMediaPlayer,
    JellyHAUserMediaPlayer,
)


def make_session(**overrides):
    session = {
        "Id": "sess_1",
        "UserId": "user_1",
        "DeviceId": "dev_1",
        "DeviceName": "Living Room TV",
        "Client": "Jellyfin Web",
        "SupportsRemoteControl": True,
        "NowPlayingItem": {
            "Id": "movie_1",
            "Name": "Movie",
            "Type": "Movie",
            "MediaStreams": [
                {"Type": "Video", "Index": 0, "Codec": "h264"},
                {"Type": "Audio", "Index": 1, "DisplayTitle": "English - AAC - Stereo"},
                {"Type": "Audio", "Index": 3, "Language": "eng", "Codec": "ac3"},
                {"Type": "Audio", "Index": 4, "Language": "eng", "Codec": "eac3"},
                {"Type": "Subtitle", "Index": 5, "Language": "eng", "Codec": "srt"},
            ],
        },
        "PlayState": {
            "AudioStreamIndex": 3,
            "IsPaused": False,
        },
    }
    session.update(overrides)
    return session


class TestNativeAudioTrackSelection(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.coordinator = MagicMock()
        self.coordinator.api = MagicMock()
        self.coordinator.api.session_general_command = AsyncMock(return_value=True)
        self.entry = MagicMock()
        self.entry.entry_id = "entry_1"
        self.entry.options = {}

    def make_user_player(self, session):
        self.coordinator.data = [session] if session else []
        player = JellyHAUserMediaPlayer(
            self.coordinator,
            self.entry,
            "user_1",
            "admin",
            "JellyHA",
        )
        player.name = "JellyHA User admin"
        return player

    def make_device_player(self, session):
        self.coordinator.data = [session] if session else []
        player = JellyHADeviceMediaPlayer(
            self.coordinator,
            self.entry,
            "dev_1",
            "Living Room TV",
            "JellyHA",
        )
        player.name = "JellyHA Device Living Room TV"
        return player

    def test_sound_modes_use_jellyfin_indices_and_deduplicate_labels(self):
        player = self.make_user_player(make_session())

        self.assertEqual(
            player.sound_mode_list,
            [
                "English - AAC - Stereo",
                "ENG",
                "ENG (Index 4)",
            ],
        )
        self.assertEqual(player.sound_mode, "ENG")

    def test_sound_mode_accepts_string_index_and_zero(self):
        session = make_session()
        session["PlayState"]["AudioStreamIndex"] = "3"
        self.assertEqual(self.make_user_player(session).sound_mode, "ENG")

        session["NowPlayingItem"]["MediaStreams"] = [
            {"Type": "Audio", "Index": 0, "DisplayTitle": "Main"},
            {"Type": "Audio", "Index": 2, "DisplayTitle": "Commentary"},
        ]
        session["PlayState"]["AudioStreamIndex"] = 0
        self.assertEqual(self.make_user_player(session).sound_mode, "Main")

    def test_media_sources_fallback_extracts_audio_streams(self):
        session = make_session()
        item = session["NowPlayingItem"]
        item.pop("MediaStreams")
        item["MediaSources"] = [
            {
                "MediaStreams": [
                    {"Type": "Audio", "Index": 2, "Title": "Director Commentary"},
                    {"Type": "Audio", "Index": 3},
                    {"Type": "Audio", "Index": 3, "Title": "Duplicate Index"},
                    {"Type": "Audio", "Index": 4, "Language": "und"},
                ]
            }
        ]
        player = self.make_device_player(session)

        self.assertEqual(
            player.sound_mode_list,
            ["Director Commentary", "Audio 3", "Audio 4"],
        )

    def test_media_sources_prefers_active_media_source_id(self):
        session = make_session()
        item = session["NowPlayingItem"]
        item.pop("MediaStreams")
        session["PlayState"]["MediaSourceId"] = "src_4k"
        session["PlayState"]["AudioStreamIndex"] = 5
        item["MediaSources"] = [
            {
                "Id": "src_1080p",
                "MediaStreams": [
                    {"Type": "Audio", "Index": 1, "DisplayTitle": "1080p Stereo"},
                ],
            },
            {
                "Id": "src_4k",
                "MediaStreams": [
                    {"Type": "Audio", "Index": 4, "DisplayTitle": "4K Atmos"},
                    {"Type": "Audio", "Index": 5, "DisplayTitle": "4K Commentary"},
                ],
            },
        ]
        player = self.make_device_player(session)

        self.assertEqual(player.sound_mode_list, ["4K Atmos", "4K Commentary"])
        self.assertEqual(player.sound_mode, "4K Commentary")

    def test_idle_or_missing_streams_returns_no_modes(self):
        player = self.make_user_player(None)
        self.assertIsNone(player.sound_mode_list)
        self.assertIsNone(player.sound_mode)

        session = make_session()
        session["NowPlayingItem"]["MediaStreams"] = [
            {"Type": "Video", "Index": 0, "Codec": "h264"}
        ]
        player = self.make_user_player(session)
        self.assertIsNone(player.sound_mode_list)
        self.assertIsNone(player.sound_mode)

    async def test_select_sound_mode_sends_correct_stream_index(self):
        player = self.make_device_player(make_session())

        await player.async_select_sound_mode("ENG (Index 4)")

        self.coordinator.api.session_general_command.assert_awaited_once_with(
            "sess_1",
            "SetAudioStreamIndex",
            {"Index": "4"},
        )

    async def test_unknown_or_unavailable_selection_raises_without_sending(self):
        player = self.make_user_player(make_session())

        with self.assertRaises(HomeAssistantError):
            await player.async_select_sound_mode("Missing track")

        self.coordinator.api.session_general_command.assert_not_awaited()

    async def test_selection_without_controllable_session_raises(self):
        session = make_session(Client="home-assistant")
        player = self.make_user_player(session)

        with self.assertRaises(HomeAssistantError):
            await player.async_select_sound_mode("ENG")

        self.coordinator.api.session_general_command.assert_not_awaited()

    async def test_failed_jellyfin_command_raises(self):
        player = self.make_user_player(make_session())
        self.coordinator.api.session_general_command = AsyncMock(return_value=False)

        with self.assertRaises(HomeAssistantError):
            await player.async_select_sound_mode("ENG (Index 4)")

        self.coordinator.api.session_general_command.assert_awaited_once_with(
            "sess_1",
            "SetAudioStreamIndex",
            {"Index": "4"},
        )


if __name__ == "__main__":
    unittest.main()
