"""Unit tests for Live TV EPG API and jellyha/get_live_tv_guide WebSocket handler."""
from __future__ import annotations

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import tests.ha_mock  # noqa: F401  # pylint: disable=unused-import

from custom_components.jellyha.websocket import (
    _parse_iso_utc,
    websocket_get_live_tv_guide,
)


def _unwrap_ws(fn):
    while hasattr(fn, "__wrapped__"):
        fn = fn.__wrapped__
    return fn


class TestLiveTvEpgWebSocket(unittest.IsolatedAsyncioTestCase):
    """Verify jellyha/get_live_tv_guide returns On Now, Up Next, and caches results."""

    def test_parse_iso_utc(self):
        dt = _parse_iso_utc("2026-12-28T11:55:00.0000000Z")
        self.assertIsNotNone(dt)
        self.assertEqual(dt.tzinfo, timezone.utc)
        self.assertEqual(dt.hour, 11)
        self.assertIsNone(_parse_iso_utc("not-a-date"))
        self.assertIsNone(_parse_iso_utc(None))

    async def test_guide_returns_on_now_and_up_next_and_uses_cache(self):
        now = datetime.now(timezone.utc)
        start_now = (now - timedelta(minutes=20)).isoformat().replace("+00:00", "Z")
        end_now = (now + timedelta(minutes=40)).isoformat().replace("+00:00", "Z")
        start_next = end_now
        end_next = (now + timedelta(minutes=90)).isoformat().replace("+00:00", "Z")

        mock_api = MagicMock()
        mock_api.get_live_tv_channels = AsyncMock(
            return_value=[
                {
                    "Id": "ch_slo1",
                    "Name": "TV SLO 1",
                    "ChannelNumber": "1",
                    "ChannelType": "TV",
                    "ImageTags": {"Primary": "logo_tag_1"},
                    "UserData": {"IsFavorite": True},
                },
                {
                    "Id": "ch_no_epg",
                    "Name": "Folx Slovenija",
                    "ChannelNumber": None,
                    "ChannelType": "TV",
                    "ImageTags": {},
                },
            ]
        )
        mock_api.get_live_tv_programs = AsyncMock(
            return_value=[
                {
                    "Id": "prog_1",
                    "ChannelId": "ch_slo1",
                    "Name": "Slovenija V Letu 2026",
                    "StartDate": start_now,
                    "EndDate": end_now,
                    "IsLive": True,
                    "ImageTags": {"Primary": "prog_tag_1"},
                },
                {
                    "Id": "prog_2",
                    "ChannelId": "ch_slo1",
                    "Name": "Vreme",
                    "StartDate": start_next,
                    "EndDate": end_next,
                    "IsNews": True,
                    "ImageTags": {},
                },
            ]
        )

        coordinator = SimpleNamespace(
            _api=mock_api,
            entry=SimpleNamespace(entry_id="entry_test"),
        )
        hass = MagicMock()
        connection = MagicMock()

        handler = _unwrap_ws(websocket_get_live_tv_guide)
        msg = {
            "id": 1,
            "type": "jellyha/get_live_tv_guide",
            "hours_ahead": 4,
            "favorites_only": False,
            "force_refresh": False,
        }

        with (
            patch(
                "custom_components.jellyha.websocket._get_coordinator_from_msg",
                return_value=(coordinator, None),
            ),
            patch(
                "custom_components.jellyha.websocket.async_sign_path",
                side_effect=lambda _h, path, _exp: f"{path}&authSig=signed",
            ),
        ):
            await handler(hass, connection, msg)
            # Second call should hit 60s cache
            await handler(hass, connection, {**msg, "id": 2})

        self.assertEqual(mock_api.get_live_tv_channels.await_count, 1)
        self.assertEqual(mock_api.get_live_tv_programs.await_count, 1)
        self.assertEqual(connection.send_result.call_count, 2)

        payload = connection.send_result.call_args_list[0][0][1]
        self.assertEqual(payload["total_channels"], 2)
        self.assertEqual(payload["epg_channels"], 1)

        slo1 = payload["channels"][0]
        self.assertEqual(slo1["name"], "TV SLO 1")
        self.assertTrue(slo1["is_favorite"])
        self.assertIn("/api/jellyha/image/entry_test/ch_slo1/Primary?tag=logo_tag_1", slo1["logo_url"])
        self.assertEqual(slo1["current_program"]["name"], "Slovenija V Letu 2026")
        self.assertTrue(slo1["current_program"]["is_live"])
        self.assertEqual(slo1["next_program"]["name"], "Vreme")
        self.assertTrue(slo1["next_program"]["is_news"])

        no_epg = payload["channels"][1]
        self.assertIsNone(no_epg["current_program"])
        self.assertIsNone(no_epg["next_program"])


if __name__ == "__main__":
    unittest.main()
