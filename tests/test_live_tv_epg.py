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
                    "Id": "0123456789abcdef0123456789abcdef",
                    "Name": "TV SLO 1",
                    "ChannelNumber": "1",
                    "ChannelType": "TV",
                    "ImageTags": {"Primary": "logo_tag_1"},
                    "UserData": {"IsFavorite": True},
                },
                {
                    "Id": "fedcba9876543210fedcba9876543210",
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
                    "Id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "ChannelId": "0123456789abcdef0123456789abcdef",
                    "Name": "Slovenija V Letu 2026",
                    "StartDate": start_now,
                    "EndDate": end_now,
                    "IsLive": True,
                    "ImageTags": {"Primary": "prog_tag_1"},
                },
                {
                    "Id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "ChannelId": "0123456789abcdef0123456789abcdef",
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
        self.assertIn(
            "/api/jellyha/image/entry_test/0123456789abcdef0123456789abcdef/Primary?tag=logo_tag_1",
            slo1["logo_url"],
        )
        self.assertEqual(slo1["current_program"]["name"], "Slovenija V Letu 2026")
        self.assertTrue(slo1["current_program"]["is_live"])
        self.assertEqual(slo1["next_program"]["name"], "Vreme")
        self.assertTrue(slo1["next_program"]["is_news"])

        no_epg = payload["channels"][1]
        self.assertIsNone(no_epg["current_program"])
        self.assertIsNone(no_epg["next_program"])

    def test_sign_epg_image_rejects_invalid_id_and_encodes_tag(self):
        from custom_components.jellyha.websocket import _sign_epg_image

        hass = MagicMock()
        with patch(
            "custom_components.jellyha.websocket.async_sign_path",
            side_effect=lambda _h, path, _exp: path,
        ):
            # Rejects path traversal / invalid item_id
            self.assertIsNone(_sign_epg_image(hass, "entry_1", "../etc/passwd", {"Primary": "abc"}))
            self.assertIsNone(_sign_epg_image(hass, "entry_1", "bad/id", {"Primary": "abc"}))
            # URL-encodes query delimiters in tag
            valid_id = "0123456789abcdef0123456789abcdef"
            signed = _sign_epg_image(hass, "entry_1", valid_id, {"Primary": "a&b=c?d"})
            self.assertEqual(
                signed,
                f"/api/jellyha/image/entry_1/{valid_id}/Primary?tag=a%26b%3Dc%3Fd",
            )

    async def test_get_live_tv_guide_sanitizes_internal_error(self):
        from custom_components.jellyha.websocket import websocket_get_live_tv_guide

        mock_api = MagicMock()
        mock_api.get_live_tv_channels = AsyncMock(
            side_effect=RuntimeError("Cannot connect to host 10.10.10.112:8096")
        )
        coordinator = SimpleNamespace(
            _api=mock_api,
            entry=SimpleNamespace(entry_id="entry_test"),
        )
        hass = MagicMock()
        connection = MagicMock()

        handler = _unwrap_ws(websocket_get_live_tv_guide)
        with patch(
            "custom_components.jellyha.websocket._get_coordinator_from_msg",
            return_value=(coordinator, None),
        ):
            await handler(hass, connection, {"id": 99, "type": "jellyha/get_live_tv_guide"})

        connection.send_error.assert_called_once()
        err_msg = connection.send_error.call_args[0][2]
        self.assertNotIn("10.10.10.112", err_msg)
        self.assertEqual(err_msg, "Failed to fetch Live TV guide")


if __name__ == "__main__":
    unittest.main()
