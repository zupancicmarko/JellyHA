"""Unit tests for the jellyha.scan_library action."""
import asyncio
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from homeassistant.exceptions import HomeAssistantError

from custom_components.jellyha import services
from custom_components.jellyha.api import (
    JellyfinApiClient,
    JellyfinAuthError,
    JellyfinConnectionError,
)

MOVIES = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
MOVIES_4K = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
SHOWS = "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1"
MIXED = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
OLD = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"


def _folders(**status):
    """Return the libraries as sent by GET /Library/VirtualFolders."""
    return [
        {"Name": "Movies", "ItemId": MOVIES, "CollectionType": "movies", "RefreshStatus": status.get("movies", "Idle")},
        {"Name": "Movies 4K", "ItemId": MOVIES_4K, "CollectionType": "movies", "RefreshStatus": status.get("movies_4k", "Idle")},
        {"Name": "Shows", "ItemId": SHOWS, "CollectionType": "tvshows", "RefreshStatus": status.get("shows", "Idle")},
        {"Name": "Old", "ItemId": OLD, "CollectionType": "movies", "LibraryOptions": {"Enabled": False}},
        {"Name": "Mixed", "ItemId": MIXED, "RefreshStatus": "Idle"},
        {"Name": "No ID", "CollectionType": "movies"},
    ]


class TestScanLibrary(unittest.IsolatedAsyncioTestCase):
    """Verify library selection, the Jellyfin request, waiting and errors."""

    async def _scan(self, answers, **data):
        """Call the action; answers are the results of the polls after the first request."""
        hass = MagicMock()
        registered = {}
        hass.services.has_service = MagicMock(return_value=False)
        hass.services.async_register = (
            lambda domain, service, func, **kwargs: registered.setdefault(service, func)
        )
        api = JellyfinApiClient("http://jellyfin.local:8096", MagicMock(), "key")
        self.request = api._request = AsyncMock(
            side_effect=self._answer(answers)
        )
        self.coordinator = MagicMock(api=api, async_refresh=AsyncMock())
        real_sleep = asyncio.sleep

        async def short_sleep(_):
            await real_sleep(0)

        self.sleep = AsyncMock(side_effect=short_sleep)
        with (
            patch.object(
                services, "_get_coordinator", return_value=self.coordinator
            ) as self.get_coordinator,
            patch.object(services.asyncio, "sleep", self.sleep),
        ):
            await services.async_register_services(hass)
            await registered["scan_library"](MagicMock(data=data))

    def _answer(self, answers):
        queue = list(answers)

        async def request(method, endpoint, **kwargs):
            answer = None
            if method == "GET":
                answer = queue.pop(0) if len(queue) > 1 else queue[0]
            elif self.post_error:
                raise self.post_error
            if isinstance(answer, Exception):
                raise answer
            return answer

        return request

    def setUp(self):
        self.post_error = None
        self.request = AsyncMock()

    def _scanned(self):
        return [
            c.args[1].split("/")[2]
            for c in self.request.await_args_list
            if c.args[0] == "POST"
        ]

    async def test_type_scans_every_enabled_library_of_that_type(self):
        await self._scan([_folders()], library_type="movies")
        self.assertEqual(self._scanned(), [MOVIES, MOVIES_4K])
        self.coordinator.async_refresh.assert_not_awaited()
        self.sleep.assert_not_awaited()

    async def test_id_scans_only_that_library(self):
        await self._scan([_folders()], library_id="B1B1B1B1-B1B1-B1B1-B1B1-B1B1B1B1B1B1")
        self.assertEqual(self._scanned(), [SHOWS])

    async def test_mixed_libraries_have_no_type_in_jellyfin(self):
        await self._scan([_folders()], library_type="mixed")
        self.assertEqual(self._scanned(), [MIXED])

    async def test_target_instance(self):
        for data, expected in (
            ({}, (None, None)),
            ({"config_entry_id": "entry_1"}, ("entry_1", None)),
            ({"entity_id": "sensor.a"}, (None, "sensor.a")),
            ({"server_entity_id": "sensor.b"}, (None, "sensor.b")),
        ):
            with self.subTest(data=data):
                await self._scan([_folders()], library_type="movies", **data)
                self.assertEqual(self.get_coordinator.call_args.args[1:], expected)

    async def test_request_is_a_scan_not_a_full_refresh(self):
        await self._scan([_folders()], library_type="tvshows")
        post = self.request.await_args_list[-1]
        self.assertEqual(post.args, ("POST", f"/Items/{SHOWS}/Refresh"))
        self.assertEqual(
            post.kwargs["params"],
            {
                "metadataRefreshMode": "Default",
                "imageRefreshMode": "Default",
                "replaceAllMetadata": "false",
                "replaceAllImages": "false",
            },
        )

    async def test_wait_ignores_short_idle_gaps_then_refreshes(self):
        idle, busy = _folders(shows="Active"), _folders(movies_4k="Active")
        await self._scan(
            [idle, _folders(movies="Queued"), idle, idle, busy, idle],
            library_type="movies",
            wait=True,
        )
        # Queued, 2x idle gap, active, then the required number of idle polls
        self.assertEqual(self.sleep.await_count, 4 + services.SCAN_IDLE_POLLS)
        self.coordinator.async_refresh.assert_awaited_once()

    async def test_wait_gives_up_after_timeout(self):
        with (
            patch.object(services, "SCAN_TIMEOUT", 0.05),
            self.assertRaisesRegex(HomeAssistantError, "still scanning"),
        ):
            await self._scan([_folders(movies="Active")], library_type="movies", wait=True)
        self.coordinator.async_refresh.assert_not_awaited()

    async def test_lost_connection_while_waiting_is_an_error(self):
        with self.assertRaisesRegex(HomeAssistantError, "server gone"):
            await self._scan(
                [_folders(), _folders(movies="Active"), JellyfinConnectionError("server gone")],
                library_type="movies",
                wait=True,
            )
        self.coordinator.async_refresh.assert_not_awaited()

    async def test_missing_rights_are_explained(self):
        self.post_error = JellyfinAuthError("Access forbidden")
        with self.assertRaisesRegex(HomeAssistantError, "administrator"):
            await self._scan([_folders()], library_type="movies")

    async def test_invalid_input(self):
        for data, message in (
            ({}, "is required"),
            ({"library_id": "../System/Shutdown"}, "Invalid library ID"),
            ({"library_type": "books"}, "No matching"),
        ):
            with (
                self.subTest(data=data),
                self.assertRaisesRegex(HomeAssistantError, message),
            ):
                await self._scan([_folders()], **data)
            self.assertEqual(self._scanned(), [])


if __name__ == "__main__":
    unittest.main()
