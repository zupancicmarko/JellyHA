"""Tests for Photos browsing, Genre browsing, and bounded LRU _url_cache."""
from collections import OrderedDict
from datetime import timedelta
import os
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha import browse_media
from custom_components.jellyha.api import JellyfinApiClient
from custom_components.jellyha.coordinator import (
    _URL_CACHE_TTL,
    _get_or_sign_cached_url,
)
from custom_components.jellyha.media_source import JellyHAMediaSource


class _FakeBrowseMedia:
    """Lightweight BrowseMedia stand-in for assertions."""

    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


class TestPhotosAndGenreBrowsing(unittest.IsolatedAsyncioTestCase):
    """Verify Photos and Genre browsing in browse_media and Photo resolution in media_source."""

    def setUp(self):
        self.hass = MagicMock()
        self.api = MagicMock()
        self.api.get_libraries = AsyncMock(return_value=[])
        self.api._request = AsyncMock(return_value={"Items": []})
        self.api.get_item = AsyncMock(return_value={})

        self.entry = MagicMock()
        self.entry.entry_id = "entry_test_01"
        self.entry.data = {
            "user_id": "user_1",
            "device_name": "JellyHA",
            "libraries": [],
        }
        self.entry.options = {}

        self.coordinator = MagicMock()
        self.coordinator.hass = self.hass
        self.coordinator.entry = self.entry
        self.coordinator._api = self.api
        self.coordinator.data = {"items": [], "live_tv_channels": []}

        self.entry.runtime_data.library = self.coordinator
        self.hass.config_entries.async_get_entry = MagicMock(return_value=self.entry)

    def test_parse_item_id_normalizes_photo_and_genre_categories(self):
        """Plural photoalbums, music_genres, and genres normalize to singular when item_id is present."""
        self.assertEqual(
            browse_media.parse_item_id("jellyha://photoalbums/abc123"),
            ("photoalbum", "abc123"),
        )
        self.assertEqual(
            browse_media.parse_item_id("media-source://jellyha/e1/photoalbums/abc123"),
            ("photoalbum", "abc123"),
        )
        self.assertEqual(
            browse_media.parse_item_id("jellyha://music_genres/genre1"),
            ("music_genre", "genre1"),
        )
        self.assertEqual(
            browse_media.parse_item_id("media-source://jellyha/e1/genres/genre2"),
            ("genre", "genre2"),
        )

    async def test_root_menu_includes_photos_and_genres(self):
        """Root menu exposes Photos (for photos/homevideos) and Genres (for movies/tvshows)."""
        self.api.get_libraries = AsyncMock(
            return_value=[
                {"Id": "lib1", "CollectionType": "movies"},
                {"Id": "lib2", "CollectionType": "homevideos"},
            ]
        )

        with patch.object(browse_media, "BrowseMedia", _FakeBrowseMedia):
            root = await browse_media.async_browse_media(self.hass, self.entry.entry_id)

        ids = [c.media_content_id for c in root.children]
        self.assertIn("jellyha://photos", ids)
        self.assertIn("jellyha://genres", ids)

    async def test_photos_list_albums_and_drilldown(self):
        """Photos root lists PhotoAlbums and drills down into sub-albums and playable Photos."""
        album_id = "0123456789abcdef0123456789abcdef"
        sub_album_id = "abcdef0123456789abcdef0123456789"
        photo_id = "11111111222222223333333344444444"

        async def _fake_request(method, endpoint, params=None):
            if endpoint == "/Items" and params.get("IncludeItemTypes") == "PhotoAlbum":
                return {"Items": [{"Id": album_id, "Name": "Summer 2026"}]}
            if endpoint == f"/Items/{album_id}":
                return {"Id": album_id, "Name": "Summer 2026"}
            if endpoint == "/Items" and params.get("ParentId") == album_id:
                return {
                    "Items": [
                        {"Id": sub_album_id, "Type": "PhotoAlbum", "Name": "Beach"},
                        {"Id": photo_id, "Type": "Photo", "Name": "Sunset", "Container": "png"},
                    ]
                }
            return {"Items": []}

        self.api._request = AsyncMock(side_effect=_fake_request)

        with (
            patch.object(browse_media, "BrowseMedia", _FakeBrowseMedia),
            patch.object(
                browse_media,
                "async_sign_path",
                side_effect=lambda hass, path, exp, **kw: f"{path}?authSig=signed",
            ),
        ):
            photos_root = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, "jellyha://photos"
            )
            self.assertEqual(len(photos_root.children), 1)
            self.assertEqual(
                photos_root.children[0].media_content_id,
                f"jellyha://photoalbum/{album_id}",
            )
            self.assertTrue(photos_root.children[0].can_expand)
            self.assertFalse(photos_root.children[0].can_play)

            album_view = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, f"jellyha://photoalbum/{album_id}"
            )
            self.assertEqual(album_view.title, "Summer 2026")
            self.assertEqual(len(album_view.children), 2)
            # Sub-album
            self.assertTrue(album_view.children[0].can_expand)
            self.assertEqual(
                album_view.children[0].media_content_id,
                f"jellyha://photoalbum/{sub_album_id}",
            )
            # Photo
            self.assertTrue(album_view.children[1].can_play)
            self.assertFalse(album_view.children[1].can_expand)
            self.assertEqual(album_view.children[1].media_content_type, "image/png")
            self.assertIn("authSig=signed", album_view.children[1].thumbnail)
            self.assertNotIn("api_key", album_view.children[1].thumbnail)

    async def test_photos_list_falls_back_to_loose_photos(self):
        """When no PhotoAlbum exists, Photos root returns loose Photo items directly."""
        photo_id = "22222222333333334444444455555555"

        async def _fake_request(method, endpoint, params=None):
            if params.get("IncludeItemTypes") == "PhotoAlbum":
                return {"Items": []}
            if params.get("IncludeItemTypes") == "Photo":
                return {"Items": [{"Id": photo_id, "Name": "IMG_001", "Container": "jpg"}]}
            return {"Items": []}

        self.api._request = AsyncMock(side_effect=_fake_request)

        with (
            patch.object(browse_media, "BrowseMedia", _FakeBrowseMedia),
            patch.object(
                browse_media,
                "async_sign_path",
                side_effect=lambda hass, path, exp, **kw: f"{path}?authSig=signed",
            ),
        ):
            photos_root = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, "jellyha://photos"
            )

        self.assertEqual(len(photos_root.children), 1)
        self.assertEqual(photos_root.children[0].media_content_type, "image/jpeg")
        self.assertTrue(photos_root.children[0].can_play)

    async def test_media_source_resolves_photo_to_signed_image_proxy(self):
        """MediaSource resolves Photo items to /api/jellyha/image/... instead of video streaming."""
        photo_id = "33333333444444445555555566666666"
        real_api = JellyfinApiClient(
            server_url="http://192.168.1.253:8096",
            api_key="super_secret_key",
            session=MagicMock(),
        )
        real_api.get_item = AsyncMock(
            return_value={
                "Id": photo_id,
                "Type": "Photo",
                "Name": "Vacation",
                "Container": "webp",
            }
        )
        self.coordinator._api = real_api

        source = JellyHAMediaSource(self.hass)
        item_req = MagicMock()
        item_req.identifier = f"{self.entry.entry_id}/item/{photo_id}"
        item_req.target_media_player = "media_player.living_room_chromecast"

        with patch(
            "homeassistant.components.http.auth.async_sign_path",
            side_effect=lambda hass, path, exp, **kw: f"{path}?authSig=signed",
        ):
            result = await source.async_resolve_media(item_req)

        self.assertEqual(result.mime_type, "image/webp")
        self.assertEqual(
            result.url,
            f"/api/jellyha/image/{self.entry.entry_id}/{photo_id}/Primary?authSig=signed",
        )
        self.assertNotIn("super_secret_key", result.url)

    async def test_music_genres_and_video_genres_browsing(self):
        """Music root exposes Genres; /MusicGenres and /Genres drill down to albums/tracks and movies/series."""
        mgenre_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        album_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        vgenre_id = "cccccccccccccccccccccccccccccccc"
        movie_id = "dddddddddddddddddddddddddddddddd"
        series_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

        async def _fake_request(method, endpoint, params=None):
            if endpoint == "/MusicGenres":
                return {"Items": [{"Id": mgenre_id, "Name": "Rock"}]}
            if endpoint == f"/Items/{mgenre_id}":
                return {"Id": mgenre_id, "Name": "Rock"}
            if endpoint == "/Items" and params.get("GenreIds") == mgenre_id:
                return {
                    "Items": [
                        {"Id": album_id, "Name": "Dark Side", "AlbumArtist": "Pink Floyd"}
                    ]
                }
            if endpoint == "/Genres":
                return {"Items": [{"Id": vgenre_id, "Name": "Sci-Fi"}]}
            if endpoint == f"/Items/{vgenre_id}":
                return {"Id": vgenre_id, "Name": "Sci-Fi"}
            if endpoint == "/Items" and params.get("GenreIds") == vgenre_id:
                return {
                    "Items": [
                        {"Id": movie_id, "Type": "Movie", "Name": "Dune", "ProductionYear": 2021},
                        {"Id": series_id, "Type": "Series", "Name": "Silo", "ProductionYear": 2023},
                    ]
                }
            return {"Items": []}

        self.api._request = AsyncMock(side_effect=_fake_request)

        with (
            patch.object(browse_media, "BrowseMedia", _FakeBrowseMedia),
            patch.object(
                browse_media,
                "async_sign_path",
                side_effect=lambda hass, path, exp, **kw: f"{path}?authSig=signed",
            ),
        ):
            music_root = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, "jellyha://music"
            )
            self.assertIn("jellyha://music_genres", [c.media_content_id for c in music_root.children])

            mgenres = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, "jellyha://music_genres"
            )
            self.assertEqual(len(mgenres.children), 1)
            self.assertEqual(mgenres.children[0].title, "Rock")

            mgenre_items = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, f"jellyha://music_genre/{mgenre_id}"
            )
            self.assertEqual(mgenre_items.title, "Rock")
            self.assertEqual(len(mgenre_items.children), 1)
            self.assertEqual(mgenre_items.children[0].media_content_id, f"jellyha://album/{album_id}")

            vgenres = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, "jellyha://genres"
            )
            self.assertEqual(len(vgenres.children), 1)
            self.assertEqual(vgenres.children[0].title, "Sci-Fi")

            vgenre_items = await browse_media.async_browse_media(
                self.hass, self.entry.entry_id, None, f"jellyha://genre/{vgenre_id}"
            )
            self.assertEqual(len(vgenre_items.children), 2)
            self.assertEqual(vgenre_items.children[0].media_content_id, f"jellyha://item/{movie_id}")
            self.assertFalse(vgenre_items.children[0].can_expand)
            self.assertEqual(vgenre_items.children[1].media_content_id, f"jellyha://show/{series_id}")
            self.assertTrue(vgenre_items.children[1].can_expand)


class TestUrlCacheMaxSize(unittest.TestCase):
    """Verify _get_or_sign_cached_url enforces LRU max-size cap and TTL expiry."""

    def test_lru_eviction_respects_max_size(self):
        cache: OrderedDict[tuple[str, str, str], tuple[str, float]] = OrderedDict()
        hass = MagicMock()
        exp = timedelta(hours=24)

        with patch(
            "custom_components.jellyha.coordinator._sign_path",
            side_effect=lambda h, p, e: f"signed:{p}",
        ) as mock_sign:
            _get_or_sign_cached_url(cache, ("a", "Primary", "1"), hass, "/a", 100.0, exp, max_size=2)
            _get_or_sign_cached_url(cache, ("b", "Primary", "1"), hass, "/b", 101.0, exp, max_size=2)
            # Touch "a" so "b" becomes least-recently-used
            url_a = _get_or_sign_cached_url(cache, ("a", "Primary", "1"), hass, "/a", 102.0, exp, max_size=2)
            self.assertEqual(url_a, "signed:/a")
            self.assertEqual(mock_sign.call_count, 2)

            # Adding "c" must evict "b", keeping "a" and "c"
            _get_or_sign_cached_url(cache, ("c", "Primary", "1"), hass, "/c", 103.0, exp, max_size=2)
            self.assertEqual(len(cache), 2)
            self.assertIn(("a", "Primary", "1"), cache)
            self.assertIn(("c", "Primary", "1"), cache)
            self.assertNotIn(("b", "Primary", "1"), cache)

    def test_expired_entry_is_resigned(self):
        cache: OrderedDict[tuple[str, str, str], tuple[str, float]] = OrderedDict()
        hass = MagicMock()
        exp = timedelta(hours=24)
        counter = {"n": 0}

        def _fake_sign(h, p, e):
            counter["n"] += 1
            return f"signed:{p}:{counter['n']}"

        with patch("custom_components.jellyha.coordinator._sign_path", side_effect=_fake_sign):
            first = _get_or_sign_cached_url(cache, ("x", "Primary", "1"), hass, "/x", 10.0, exp, max_size=10)
            second = _get_or_sign_cached_url(
                cache, ("x", "Primary", "1"), hass, "/x", 10.0 + _URL_CACHE_TTL + 1.0, exp, max_size=10
            )
            self.assertEqual(first, "signed:/x:1")
            self.assertEqual(second, "signed:/x:2")
            self.assertEqual(len(cache), 1)


if __name__ == "__main__":
    unittest.main()
