"""Unit tests for Season and multi-type media_type support in jellyha.search (#89)."""
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.const import CONF_SERVER_URL, CONF_USER_ID
from custom_components.jellyha.coordinator import JellyHALibraryCoordinator
from custom_components.jellyha.services import async_register_services


class TestSearchMediaTypes(unittest.IsolatedAsyncioTestCase):
    """Verify jellyha.search supports Season and multi-value media_type lists (#89)."""

    async def _setup_search(self, raw_items):
        mock_hass = MagicMock()
        registered = {}
        mock_hass.services.has_service = MagicMock(return_value=False)
        mock_hass.services.async_register = (
            lambda domain, service, func, **kwargs: registered.setdefault(service, func)
        )

        mock_entry = MagicMock()
        mock_entry.entry_id = "entry_89"
        mock_entry.data = {
            CONF_SERVER_URL: "http://jellyfin.local:8096",
            CONF_USER_ID: "user_1",
        }
        mock_entry.options = {}

        coord = JellyHALibraryCoordinator(mock_hass, mock_entry)
        mock_api = MagicMock()
        mock_api.get_library_items = AsyncMock(return_value=raw_items)
        mock_api._request = AsyncMock(return_value={"Items": []})
        coord._api = mock_api

        with patch("custom_components.jellyha.services._get_coordinator", return_value=coord):
            await async_register_services(mock_hass)

        return registered["search"], coord, mock_api

    async def test_search_season_transforms_season_fields(self):
        """media_type: Season returns season number, season_name, series_name, and total_episodes."""
        raw_season = {
            "Id": "season_1_id",
            "Name": "Season 2",
            "Type": "Season",
            "IndexNumber": 2,
            "SeriesName": "The Hunting Wives",
            "SeriesId": "series_1_id",
            "ChildCount": 8,
            "UserData": {"Played": False, "UnplayedItemCount": 8, "IsFavorite": False},
        }
        search_fn, coord, mock_api = await self._setup_search([raw_season])

        call = MagicMock()
        call.data = {"media_type": "Season", "sort_by": "DateCreated", "limit": 5}

        with (
            patch("custom_components.jellyha.services._get_coordinator", return_value=coord),
            patch("custom_components.jellyha.coordinator._sign_path", side_effect=lambda h, p, e: p),
        ):
            res = await search_fn(call)

        mock_api.get_library_items.assert_awaited_once()
        self.assertEqual(mock_api.get_library_items.call_args.kwargs["item_types"], ["Season"])
        self.assertEqual(len(res["items"]), 1)
        item = res["items"][0]
        self.assertEqual(item["type"], "Season")
        self.assertEqual(item["series_name"], "The Hunting Wives")
        self.assertEqual(item["season"], 2)
        self.assertEqual(item["season_name"], "Season 2")
        self.assertEqual(item["total_episodes"], 8)
        self.assertNotIn("episode", item)

    async def test_search_accepts_list_of_media_types(self):
        """media_type accepts a list such as ['Movie', 'Season', 'Episode']."""
        search_fn, coord, mock_api = await self._setup_search([])

        call = MagicMock()
        call.data = {
            "media_type": ["Movie", "Season", "Episode"],
            "sort_by": "DateCreated",
            "sort_order": "Descending",
            "limit": 5,
        }

        with patch("custom_components.jellyha.services._get_coordinator", return_value=coord):
            await search_fn(call)

        self.assertEqual(
            mock_api.get_library_items.call_args.kwargs["item_types"],
            ["Movie", "Season", "Episode"],
        )

    async def test_search_omitted_media_type_preserves_default_none(self):
        """Omitting media_type still passes item_types=None for backward compatibility."""
        search_fn, coord, mock_api = await self._setup_search([])

        call = MagicMock()
        call.data = {"sort_by": "DateCreated", "limit": 5}

        with patch("custom_components.jellyha.services._get_coordinator", return_value=coord):
            await search_fn(call)

        self.assertIsNone(mock_api.get_library_items.call_args.kwargs["item_types"])


if __name__ == "__main__":
    unittest.main()
