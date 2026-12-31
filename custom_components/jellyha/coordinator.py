"""DataUpdateCoordinator for JellyHA Library."""
from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timedelta
import base64
import json
import logging
import hashlib
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.update_coordinator import (
    DataUpdateCoordinator,
    UpdateFailed,
)
from homeassistant.components.http.auth import async_sign_path
import asyncio
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.issue_registry import async_create_issue, IssueSeverity
from homeassistant.util import dt as dt_util

from .api import (
    JellyfinApiClient,
    JellyfinApiError,
    JellyfinAuthError,
    JellyfinConnectionError,
)
from .emby_api import EmbyApiClient, emby_web_root, segments_from_chapters
from .ws_client import JellyfinWebSocketClient
from .media_strategy import MediaStrategy
from .const import (
    CONF_API_KEY,
    CONF_API_TIMEOUT,
    CONF_ENABLE_LIVE_TV,
    CONF_INCLUDE_MEDIA_STREAMS,
    CONF_LIBRARIES,
    CONF_REFRESH_INTERVAL,
    CONF_SERVER_URL,
    CONF_SERVER_TYPE,
    SERVER_TYPE_EMBY,
    SERVER_TYPE_JELLYFIN,
    CONF_USER_ID,
    CONF_USERNAME,
    DEFAULT_IMAGE_HEIGHT,
    DEFAULT_IMAGE_QUALITY,
    DEFAULT_INCLUDE_MEDIA_STREAMS,
    DEFAULT_REFRESH_INTERVAL,
    DEFAULT_API_TIMEOUT,
    DOMAIN,
    EVENT_CHAPTER_CHANGE,
    EVENT_SEGMENT_CHANGE,
    CHAPTER_SEGMENT_PATTERNS,
    ITEM_TYPE_MOVIE,
    ITEM_TYPE_SERIES,
    RATING_SOURCE_AUTO,
    RATING_SOURCE_IMDB,
    RATING_SOURCE_TMDB,
    TICKS_PER_MINUTE,
    TICKS_PER_SECOND,
    migrate_refresh_interval,
)

_LOGGER = logging.getLogger(__name__)

# Signed URL cache TTL in seconds.
# JWTs expire after 24h; re-sign 1h early to avoid serving near-expiry tokens.
# Temporarily lower this value (e.g. 60) for quick manual testing.
_URL_CACHE_TTL = 23 * 3600  # 23 hours
_URL_CACHE_MAX_SIZE = 10_000  # Max entries for library signed URL cache
_SESSION_URL_CACHE_MAX_SIZE = 500  # Max entries for active session signed URL cache
_PALETTE_CACHE_MAX_SIZE = 200  # Max entries for extracted poster color palettes


def _sign_path(hass: HomeAssistant, path: str, expiration: timedelta) -> str:
    """Sign a path using Home Assistant's persistent content user rather than a transient WebSocket session."""
    try:
        return async_sign_path(hass, path, expiration, use_content_user=True)
    except TypeError:
        return async_sign_path(hass, path, expiration)


def _get_or_sign_cached_url(
    cache: OrderedDict[tuple[str, str, str], tuple[str, float]],
    cache_key: tuple[str, str, str],
    hass: HomeAssistant,
    path: str,
    now: float,
    expiration: timedelta,
    max_size: int = _URL_CACHE_MAX_SIZE,
) -> str:
    """Return a valid cached signed URL or sign, cache (LRU-bounded), and return a new one."""
    cached = cache.get(cache_key)
    if cached and (now - cached[1]) < _URL_CACHE_TTL:
        cache.move_to_end(cache_key)
        return cached[0]
    url = _sign_path(hass, path, expiration)
    cache[cache_key] = (url, now)
    cache.move_to_end(cache_key)
    while len(cache) > max_size:
        cache.popitem(last=False)
    return url


_IMAGE_URL_FIELDS = ("poster_url", "backdrop_url", "series_poster_url")


def _is_signed_url_stale(url: str, buffer_seconds: int = 3600) -> bool:
    """Return True if a JellyHA proxy image URL's authSig JWT is missing, invalid, or expiring soon."""
    if not url or "/api/jellyha/image/" not in url:
        return False
    try:
        parts = urlsplit(url)
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        token = query.get("authSig")
        if not token:
            return True
        segments = token.split(".")
        if len(segments) < 2:
            return True
        payload_b64 = segments[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64.encode("ascii")).decode("utf-8"))
        exp = payload.get("exp")
        if not isinstance(exp, (int, float)):
            return True
        return exp <= (time.time() + buffer_seconds)
    except Exception:
        return True


def _resign_image_url(hass: HomeAssistant, url: str, expiration: timedelta) -> str:
    """Strip expired authSig from a JellyHA image proxy URL and return a freshly signed URL."""
    parts = urlsplit(url)
    kept_params = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k != "authSig"
    ]
    clean_query = urlencode(kept_params)
    unsigned_path = urlunsplit(("", "", parts.path, clean_query, ""))
    return _sign_path(hass, unsigned_path, expiration)


class JellyHALibraryCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Coordinator to fetch media library items from Jellyfin."""

    def __init__(
        self, 
        hass: HomeAssistant, 
        entry: ConfigEntry, 
        storage: Any = None
    ) -> None:
        """Initialize the coordinator."""
        self.entry = entry
        self.config_entry = entry
        self.storage = storage
        self._api: JellyfinApiClient | None = None
        self._server_name: str | None = None
        self._server_version: str | None = None
        self.last_refresh_time: datetime | None = None
        self.last_data_change_time: datetime | None = None
        self.last_refresh_duration: float | None = None  # Duration of last refresh in seconds
        self._previous_item_ids: set[str] = set()
        self._previous_item_hash: str = ""
        self._favorite_series_ids: set[str] = set()
        self._live_tv_channels: list[dict[str, Any]] = []
        self.item_counts: dict[str, int] = {}
        # Cache signed URLs by (item_id, image_type, tag) -> (url, monotonic timestamp)
        self._url_cache: OrderedDict[tuple[str, str, str], tuple[str, float]] = OrderedDict()

        raw_interval = entry.options.get(
            CONF_REFRESH_INTERVAL,
            entry.data.get(CONF_REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL),
        )
        # Migrate legacy raw-seconds values to nearest valid dropdown option
        interval_seconds = migrate_refresh_interval(int(raw_interval))
        # 0 = Off: disable polling entirely
        update_interval = timedelta(seconds=interval_seconds) if interval_seconds > 0 else None

        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=update_interval,
            always_update=False,
        )

    @property
    def api(self) -> JellyfinApiClient | None:
        """Return the API client."""
        return self._api

    async def _async_setup(self) -> None:
        """Set up the coordinator (called once during first refresh)."""
        session = async_get_clientsession(self.hass)
        timeout = int(self.entry.options.get(
            CONF_API_TIMEOUT,
            self.entry.data.get(CONF_API_TIMEOUT, DEFAULT_API_TIMEOUT),
        ))
        client_kwargs = {
            "server_url": self.entry.data[CONF_SERVER_URL],
            "api_key": self.entry.data[CONF_API_KEY],
            "session": session,
            "timeout": timeout,
        }
        if self.entry.data.get(CONF_SERVER_TYPE) == SERVER_TYPE_EMBY:
            self._api = EmbyApiClient(**client_kwargs, user_id=self.entry.data.get(CONF_USER_ID))
        else:
            self._api = JellyfinApiClient(**client_kwargs)

        try:
            server_info = await self._api.validate_connection()
            self._server_name = server_info.get("ServerName", "Emby" if isinstance(self._api, EmbyApiClient) else "Jellyfin")
            self._server_version = server_info.get("Version")
            _LOGGER.info(
                "Connected to Jellyfin server '%s' version %s at %s",
                self._server_name,
                self._server_version,
                self.entry.data[CONF_SERVER_URL],
            )
        except JellyfinAuthError as err:
            _LOGGER.warning("Jellyfin authentication failed during setup: %s", err)
            raise ConfigEntryAuthFailed(str(err)) from err
        except JellyfinConnectionError as err:
            _LOGGER.warning(
                "Failed to connect to Jellyfin server at %s during setup: %s",
                self.entry.data[CONF_SERVER_URL],
                err,
            )
            raise UpdateFailed(f"Failed to connect to Jellyfin: {err}") from err
        except JellyfinApiError as err:
            _LOGGER.warning(
                "Jellyfin API error during setup at %s: %s",
                self.entry.data[CONF_SERVER_URL],
                err,
            )
            raise UpdateFailed(f"Error connecting to Jellyfin: {err}") from err

    def _get_url_expiration(self) -> timedelta:
        """Return signed URL expiration with headroom above the configured refresh interval."""
        refresh_seconds = self.entry.options.get(
            CONF_REFRESH_INTERVAL,
            self.entry.data.get(CONF_REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL),
        )
        try:
            refresh_seconds = int(refresh_seconds)
        except (TypeError, ValueError):
            refresh_seconds = DEFAULT_REFRESH_INTERVAL
        # Always at least 24h, or refresh_interval + 2h so 24h+ intervals never outlive JWTs
        return timedelta(seconds=max(24 * 3600, refresh_seconds + 2 * 3600))

    def ensure_fresh_image_urls(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Re-sign stale or expired JellyHA proxy image URLs in-place (O(1) fast path when fresh)."""
        if not items or not self.hass:
            return items

        # Fast path: inspect the first signed proxy URL to see if the batch is still fresh
        sample_url = None
        for item in items:
            if not isinstance(item, dict):
                continue
            for field in _IMAGE_URL_FIELDS:
                val = item.get(field)
                if isinstance(val, str) and "/api/jellyha/image/" in val:
                    sample_url = val
                    break
            if sample_url:
                break

        if not sample_url or not _is_signed_url_stale(sample_url):
            return items

        expiration = self._get_url_expiration()
        resigned_count = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            for field in _IMAGE_URL_FIELDS:
                val = item.get(field)
                if isinstance(val, str) and "/api/jellyha/image/" in val:
                    item[field] = _resign_image_url(self.hass, val, expiration)
                    resigned_count += 1

        if resigned_count:
            _LOGGER.debug(
                "Re-signed %d stale/expired image URLs for entry %s",
                resigned_count,
                self.entry.entry_id,
            )
        return items

    async def async_initialize_fast(self) -> None:
        """Validate connection and seed coordinator with cached/lightweight data.

        This avoids blocking Home Assistant startup (and hitting the Bootstrap
        stage 2 timeout) on very large libraries (e.g. 50k-100k+ items) while
        still failing fast on authentication or connectivity errors.
        """
        try:
            await self._async_setup()
        except UpdateFailed as err:
            raise ConfigEntryNotReady(str(err)) from err

        user_id = self.entry.data.get(CONF_USER_ID)
        storage_info = None
        try:
            storage_info = await self._api.get_storage_info()
        except Exception as err:
            _LOGGER.debug("Fast startup: failed to fetch storage info: %s", err)

        if user_id:
            try:
                self.item_counts = await self._api.get_item_counts(user_id)
            except Exception as err:
                _LOGGER.debug("Fast startup: failed to fetch item counts: %s", err)
                self.item_counts = {}

        cached_items = self.storage.get_all_items() if self.storage else []
        if cached_items:
            self.ensure_fresh_image_urls(cached_items)
        self.data = {
            "items": cached_items,
            "count": len(cached_items),
            "server_name": self._server_name,
            "last_refresh": None,
            "last_data_change": None,
            "next_up_items": [],
            "latest_movie": None,
            "latest_episode": None,
            "storage": storage_info,
            "live_tv_channels": [],
            "item_counts": self.item_counts,
        }
        self.last_update_success = True

    async def _async_update_data(self) -> dict[str, Any]:
        """Fetch data from Jellyfin API."""
        start_time = time.monotonic()
        
        if self._api is None:
            await self._async_setup()

        user_id = self.entry.data[CONF_USER_ID]
        libraries = self.entry.data.get(CONF_LIBRARIES, [])

        _LOGGER.debug(
            "Fetching library items for user_id=%s, libraries=%s",
            user_id,
            libraries if libraries else "(all)",
        )

        try:
            # On a brand-new install (empty cache), progressively publish the first
            # 500 items as soon as page 1 arrives so Library Cards show posters immediately
            # while the remaining pages finish syncing in the background.
            on_first_page = None
            if not (self.data and self.data.get("items")):
                first_page_published = False

                async def _publish_first_page(page_raw: list[dict[str, Any]]) -> None:
                    nonlocal first_page_published
                    if first_page_published or not page_raw:
                        return
                    first_page_published = True
                    first_items = list(
                        await asyncio.gather(*(self._async_transform_item(i) for i in page_raw))
                    )
                    base_data = dict(self.data) if isinstance(self.data, dict) else {}
                    base_data.update({
                        "items": first_items,
                        "count": len(first_items),
                        "server_name": self._server_name,
                    })
                    self.async_set_updated_data(base_data)
                    _LOGGER.debug(
                        "Published initial %d library items progressively while full sync continues",
                        len(first_items),
                    )

                on_first_page = _publish_first_page

            include_media_streams = bool(
                self.entry.options.get(
                    CONF_INCLUDE_MEDIA_STREAMS,
                    self.entry.data.get(
                        CONF_INCLUDE_MEDIA_STREAMS, DEFAULT_INCLUDE_MEDIA_STREAMS
                    ),
                )
            )
            raw_items = await self._api.get_library_items(
                user_id=user_id,
                limit=0,  # 0 = no limit, fetch all items
                library_ids=libraries if libraries else None,
                on_first_page=on_first_page,
                include_media_streams=include_media_streams,
            )

            # Pre-compute favorite series IDs from raw items or API so episode transforms inherit favorite status
            self._favorite_series_ids = {
                item["Id"] for item in raw_items
                if item.get("Type") == "Series" and item.get("UserData", {}).get("IsFavorite", False) and item.get("Id")
            }
            if not self._favorite_series_ids:
                try:
                    self._favorite_series_ids = set(await self._api.get_favorite_series_ids(user_id))
                except Exception as err:
                    _LOGGER.debug("Could not fetch favorite series IDs: %s", err)

            items = await asyncio.gather(*(self._async_transform_item(item) for item in raw_items))

            # Fetch Next Up items (limit 20) — non-fatal so slow queries don't block setup
            next_up_limit = 20
            next_up_items = []
            try:
                raw_next_up = await self._api.get_next_up_items(user_id=user_id, limit=next_up_limit)
                if raw_next_up:
                    next_up_items = await asyncio.gather(*(self._async_transform_item(item) for item in raw_next_up))
                    # Enhance Next Up items with season/episode info specifically
                    for i, raw in zip(next_up_items, raw_next_up):
                        i["season"] = raw.get("ParentIndexNumber")
                        i["episode"] = raw.get("IndexNumber")
                        i["season_name"] = raw.get("SeasonName")
                        i["series_name"] = raw.get("SeriesName")
                        series_id = raw.get("SeriesId")
                        i["series_id"] = series_id
                        if series_id and series_id in self._favorite_series_ids:
                            i["is_favorite"] = True
            except Exception as err:
                _LOGGER.debug("Failed to fetch Next Up items: %s", err)

            # Fetch latest items
            latest_movie = None
            latest_episode = None
            try:
                raw_latest_movies = await self._api.get_latest_items(
                    user_id=user_id,
                    item_types=["Movie"],
                    limit=1,
                    library_ids=libraries if libraries else None,
                )
                if raw_latest_movies:
                    latest_movie = await self._async_transform_item(raw_latest_movies[0])
            except Exception as err:
                _LOGGER.debug("Failed to fetch latest movie: %s", err)

            try:
                raw_latest_episodes = await self._api.get_latest_items(
                    user_id=user_id,
                    item_types=["Episode"],
                    limit=1,
                    library_ids=libraries if libraries else None,
                )
                if raw_latest_episodes:
                    latest_episode = await self._async_transform_item(raw_latest_episodes[0])
                    raw_ep = raw_latest_episodes[0]
                    latest_episode["season"] = raw_ep.get("ParentIndexNumber")
                    latest_episode["episode"] = raw_ep.get("IndexNumber")
                    latest_episode["season_name"] = raw_ep.get("SeasonName")
                    latest_episode["series_name"] = raw_ep.get("SeriesName")
                    series_id = raw_ep.get("SeriesId")
                    latest_episode["series_id"] = series_id
                    if series_id and series_id in self._favorite_series_ids:
                        latest_episode["is_favorite"] = True
            except Exception as err:
                _LOGGER.debug("Failed to fetch latest episode: %s", err)

            # Fetch storage info
            storage_info = None
            try:
                storage_info = await self._api.get_storage_info()
            except Exception as err:
                _LOGGER.debug("Failed to fetch storage info: %s", err)

            # Fetch item counts (fast metadata summary for songs, albums, artists, etc.)
            try:
                self.item_counts = await self._api.get_item_counts(user_id)
            except Exception as err:
                _LOGGER.debug("Failed to fetch item counts: %s", err)
                self.item_counts = {}

            if self.entry.options.get(CONF_ENABLE_LIVE_TV, self.entry.data.get(CONF_ENABLE_LIVE_TV, False)):
                try:
                    self._live_tv_channels = await self._api.get_live_tv_channels()
                except Exception as err:
                    # Live TV is optional; a server without Live TV must not make
                    # the library integration unavailable or discard last-good data.
                    _LOGGER.debug("Failed to fetch Live TV channels: %s", err)
            else:
                self._live_tv_channels = []

            # Update last refresh time (always updates)
            self.last_refresh_time = dt_util.utcnow()

            # Evict expired entries from the URL cache
            now_mono = time.monotonic()
            self._url_cache = OrderedDict(
                (k, v) for k, v in self._url_cache.items()
                if (now_mono - v[1]) < _URL_CACHE_TTL
            )

            # Check if data actually changed
            current_item_ids = {item["id"] for item in items}
            # Create a simple hash based on item IDs and key attributes
            current_hash = await self._compute_data_hash(items, next_up_items)
            
            if current_hash != self._previous_item_hash:
                self.last_data_change_time = dt_util.utcnow()
                self._previous_item_hash = current_hash
                self._previous_item_ids = current_item_ids
                _LOGGER.debug("Library data changed, updating last_data_change_time")
                
            # Persist items to storage if available
            if self.storage:
                await self.storage.update_from_coordinator(items)

            # Log timing information
            elapsed = time.monotonic() - start_time
            self.last_refresh_duration = elapsed  # Store for sensor access
            
            refresh_interval = self.entry.options.get(
                CONF_REFRESH_INTERVAL,
                self.entry.data.get(CONF_REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL),
            )
            
            if elapsed > refresh_interval:
                _LOGGER.warning(
                    "Library refresh took %.1fs, which exceeds the configured refresh_interval of %ds. "
                    "Consider increasing refresh_interval to avoid potential data staleness.",
                    elapsed,
                    refresh_interval,
                )
            else:
                _LOGGER.debug("Library refresh completed in %.1fs for %d items", elapsed, len(items))

            return {
                "items": items,
                "count": len(items),
                "server_name": self._server_name,
                "last_refresh": self.last_refresh_time.isoformat(),
                "last_data_change": self.last_data_change_time.isoformat() if self.last_data_change_time else None,
                "next_up_items": next_up_items,
                "latest_movie": latest_movie,
                "latest_episode": latest_episode,
                "storage": storage_info,
                "live_tv_channels": self._live_tv_channels,
                "item_counts": self.item_counts,
            }

        except JellyfinAuthError as err:
            async_create_issue(
                self.hass,
                DOMAIN,
                "invalid_auth",
                is_fixable=False,
                severity=IssueSeverity.ERROR,
                translation_key="invalid_auth",
                learn_more_url="https://github.com/zupancicmarko/jellyha",
            )
            raise ConfigEntryAuthFailed(str(err)) from err
        except JellyfinConnectionError as err:
            _LOGGER.warning(
                "Cannot reach Jellyfin server at %s during library refresh: %s",
                self.entry.data[CONF_SERVER_URL],
                err,
            )
            raise UpdateFailed(
                f"Cannot reach {self._api.server_brand} server at "
                f"{self.entry.data[CONF_SERVER_URL]}: {err}"
            ) from err
        except JellyfinApiError as err:
            _LOGGER.warning(
                "Jellyfin API error during library refresh (server version %s): %s",
                self._server_version or "unknown",
                err,
            )
            raise UpdateFailed(
                f"{self._api.server_brand} API error (server version "
                f"{self._server_version or 'unknown'}): {err}"
            ) from err

    async def async_remove_item_from_cache(self, item_id: str) -> None:
        """Immediately remove item from coordinator data, URL cache, and persistent storage."""
        # 1. Remove from persistent storage cache
        if self.storage:
            await self.storage.async_remove_item(item_id)

        # 2. Evict signed URLs for this item from memory cache
        self._url_cache = OrderedDict(
            (k, v) for k, v in self._url_cache.items()
            if k[0] != item_id
        )

        # 3. Update coordinator data in-place if available
        if self.data and isinstance(self.data, dict):
            new_data = dict(self.data)
            if "items" in new_data and isinstance(new_data["items"], list):
                new_data["items"] = [item for item in new_data["items"] if item.get("id") != item_id]
                new_data["count"] = len(new_data["items"])
            if "next_up_items" in new_data and isinstance(new_data["next_up_items"], list):
                new_data["next_up_items"] = [item for item in new_data["next_up_items"] if item.get("id") != item_id]
            if "latest_movie" in new_data and isinstance(new_data["latest_movie"], dict):
                if new_data["latest_movie"].get("id") == item_id:
                    new_data["latest_movie"] = None
            if "latest_episode" in new_data and isinstance(new_data["latest_episode"], dict):
                if new_data["latest_episode"].get("id") == item_id:
                    new_data["latest_episode"] = None

            self.last_data_change_time = dt_util.utcnow()
            self.async_set_updated_data(new_data)

    async def _compute_data_hash(self, items: list[dict[str, Any]], next_up_items: list[dict[str, Any]] = None) -> str:
        """Compute a hash of item data to detect changes (runs in executor)."""
        return await self.hass.async_add_executor_job(
            self._compute_data_hash_sync, items, next_up_items
        )

    def _compute_data_hash_sync(self, items: list[dict[str, Any]], next_up_items: list[dict[str, Any]] = None) -> str:
        """Synchronous implementation of hash computation."""
        # Include item IDs, count, and key changing attributes like is_played
        hash_data = []
        # Sorting is CPU intensive for large lists
        for item in sorted(items, key=lambda x: x.get("id", "")):
            hash_data.append(f"{item.get('id')}:{item.get('is_played')}:{item.get('is_favorite')}:{item.get('date_added')}")
        
        # Include Next Up in hash
        if next_up_items:
             hash_data.append("NEXT_UP")
             for item in sorted(next_up_items, key=lambda x: x.get("id", "")):
                 hash_data.append(f"{item.get('id')}:{item.get('is_played')}")

        return hashlib.sha256("|".join(hash_data).encode()).hexdigest()

    async def _async_transform_item(self, item: dict[str, Any]) -> dict[str, Any]:
        """Transform raw Jellyfin item to our schema."""
        item_id = item.get("Id", "")
        item_type = item.get("Type", "")

        # Runtime in minutes (Jellyfin returns ticks, 1 tick = 100 nanoseconds)
        runtime_ticks = item.get("RunTimeTicks", 0)
        runtime_minutes = int(runtime_ticks / TICKS_PER_MINUTE) if runtime_ticks else None

        # Simplified rating
        rating = item.get("CommunityRating")

        # Generate signed URLs with caching and TTL-based expiry
        expiration = self._get_url_expiration()
        now = time.monotonic()
        
        poster_tag = item.get('ImageTags', {}).get('Primary', '')
        poster_cache_key = (item_id, "Primary", poster_tag)
        poster_path = f"/api/jellyha/image/{self.entry.entry_id}/{item_id}/Primary?tag={poster_tag}"
        poster_url = _get_or_sign_cached_url(
            self._url_cache, poster_cache_key, self.hass, poster_path, now, expiration, _URL_CACHE_MAX_SIZE
        )

        backdrop_url = None
        backdrop_tags = item.get('BackdropImageTags', [])
        backdrop_item_id = item_id
        if not backdrop_tags:
            backdrop_tags = item.get('ParentBackdropImageTags', [])
            backdrop_item_id = item.get('ParentBackdropItemId') or item.get('SeriesId') or item_id

        if backdrop_tags and backdrop_item_id:
            backdrop_tag = backdrop_tags[0]
            backdrop_cache_key = (backdrop_item_id, "Backdrop", backdrop_tag)
            backdrop_path = f"/api/jellyha/image/{self.entry.entry_id}/{backdrop_item_id}/Backdrop?tag={backdrop_tag}"
            backdrop_url = _get_or_sign_cached_url(
                self._url_cache, backdrop_cache_key, self.hass, backdrop_path, now, expiration, _URL_CACHE_MAX_SIZE
            )

        # Cache series poster URL for episodes
        series_poster_url = None
        if item_type == "Episode":
            series_id = item.get("SeriesId")
            series_tag = item.get("SeriesPrimaryImageTag") or ""
            if series_id:
                series_cache_key = (series_id, "Primary", series_tag)
                series_path = f"/api/jellyha/image/{self.entry.entry_id}/{series_id}/Primary?tag={series_tag}"
                series_poster_url = _get_or_sign_cached_url(
                    self._url_cache, series_cache_key, self.hass, series_path, now, expiration, _URL_CACHE_MAX_SIZE
                )

        # Extract media streams if present
        media_streams = []
        if "MediaStreams" in item and item["MediaStreams"]:
            media_streams = item.get("MediaStreams", [])
        elif "MediaSources" in item and item["MediaSources"]:
            media_streams = item["MediaSources"][0].get("MediaStreams", [])

        # Build music-specific fields conditionally
        artist_name = None
        album_artist = None
        album = None
        if item_type in ("Audio", "MusicAlbum", "MusicVideo"):
            album_artist = item.get("AlbumArtist")
            artists = item.get("Artists", [])
            artist_name = album_artist or (artists[0] if artists else None)
            album = item.get("Album")

        video_attrs = MediaStrategy.extract_video_stream_attributes(item)
        audio_attrs = MediaStrategy.extract_audio_stream_attributes(item)

        is_fav = item.get("UserData", {}).get("IsFavorite", False)
        if not is_fav and item_type == "Episode":
            series_id = item.get("SeriesId")
            if series_id and series_id in getattr(self, "_favorite_series_ids", set()):
                is_fav = True

        year = item.get("ProductionYear")
        if not year and item.get("PremiereDate"):
            try:
                year = int(item["PremiereDate"][:4])
            except (ValueError, TypeError):
                pass

        # Extract media file path
        path = item.get("Path")
        if not path and item.get("MediaSources"):
            path = item["MediaSources"][0].get("Path")

        stream_url = None
        if self._api and item_id and item_type in ("Audio", "MusicAlbum", "MusicArtist"):
            stream_path = self._api.get_stream_path(self.entry.entry_id, item_id, item_type="Audio")
            stream_url = _sign_path(self.hass, stream_path, expiration)

        # Build direct Jellyfin web UI link
        jellyfin_url = None
        if item_id:
            ext_url = self.entry.options.get("external_url") or self.entry.data.get("external_url")
            server_url = getattr(self._api, "_server_url", None) or self.entry.data.get("url", "")
            base = (ext_url or server_url or "").rstrip("/")
            if base:
                if self.entry.data.get(CONF_SERVER_TYPE) == SERVER_TYPE_EMBY:
                    jellyfin_url = f"{emby_web_root(base)}/web/index.html#!/item?id={item_id}"
                else:
                    jellyfin_url = f"{base}/web/index.html#!/details?id={item_id}"

        duration_seconds = int(runtime_ticks / TICKS_PER_SECOND) if runtime_ticks else None

        return {
            "id": item_id,
            "entry_id": self.entry.entry_id,
            "config_entry_id": self.entry.entry_id,
            "server_type": self.entry.data.get(CONF_SERVER_TYPE, SERVER_TYPE_JELLYFIN),
            "name": item.get("Name", ""),
            "type": item_type,
            "year": year,
            "runtime_minutes": runtime_minutes,
            "genres": item.get("Genres", []),
            "rating": rating,
            "description": item.get("Overview", ""),
            "poster_url": poster_url,
            "image_url": poster_url,
            "backdrop_url": backdrop_url,
            "series_poster_url": series_poster_url,
            "jellyfin_url": jellyfin_url,
            "is_played": item.get("UserData", {}).get("Played", False),
            "unplayed_count": (0 if item.get("UserData", {}).get("Played", False) else (item.get("UserData", {}).get("UnplayedItemCount") or 0)) if item_type in ("Series", "Season") else item.get("UserData", {}).get("UnplayedItemCount"),
            "total_episodes": (item.get("RecursiveItemCount") if item.get("RecursiveItemCount") is not None else item.get("ChildCount", 0)) if item_type in ("Series", "Season") else None,
            "is_favorite": is_fav,
            "date_added": item.get("DateCreated"),
            "date_created": item.get("DateCreated"),
            "path": path,
            "filepath": path,

            "official_rating": item.get("OfficialRating"),
            "trailer_url": next((t["Url"] for t in item.get("RemoteTrailers", []) if t.get("Url")), None),
            "last_played_date": item.get("UserData", {}).get("LastPlayedDate"),
            "community_rating": rating,
            "season_name": item.get("Name") if item_type == "Season" else item.get("SeasonName"),
            "index_number": item.get("IndexNumber"),
            "series_name": item.get("SeriesName"),
            "series_id": item.get("SeriesId"),
            "season": item.get("IndexNumber") if item_type == "Season" else item.get("ParentIndexNumber"),
            "episode": None if item_type == "Season" else item.get("IndexNumber"),
            "dynamic_range": video_attrs["dynamic_range"],
            "video_range": video_attrs["video_range"],
            "video_range_type": video_attrs["video_range_type"],
            "video_codec": video_attrs["video_codec"],
            "video_bit_depth": video_attrs["video_bit_depth"],
            "dv_profile": video_attrs["dv_profile"],
            "critic_rating": item.get("CriticRating"),
            "container": (item.get("Container") or "").lower() or None,
            "width": video_attrs.get("width"),
            "height": video_attrs.get("height"),
            "aspect_ratio": video_attrs.get("aspect_ratio"),
            "resolution": video_attrs.get("resolution"),
            "media_streams": media_streams,
            # Music-specific fields
            "artist_name": artist_name,
            "album_artist": album_artist,
            "album": album,
            "album_id": item.get("AlbumId") or (item.get("ParentId") if item_type == "Audio" else None),
            "track_number": item.get("IndexNumber") if item_type == "Audio" else None,
            "disc_number": item.get("ParentIndexNumber") if item_type == "Audio" else None,
            "duration_seconds": duration_seconds,
            "stream_url": stream_url,
            "audio_codec": audio_attrs["audio_codec"],
            "audio_container": audio_attrs["audio_container"],
            "audio_bit_depth": audio_attrs["bit_depth"],
            "audio_sample_rate": audio_attrs["sample_rate"],
            "audio_channels": audio_attrs["channels"],
            "audio_channel_layout": audio_attrs["channel_layout"],
            "audio_bit_rate": audio_attrs["bit_rate"],
            "is_lossless": audio_attrs["is_lossless"],
            "is_hi_res": audio_attrs["is_hi_res"],
            "audio_quality_label": audio_attrs["audio_quality_label"],
        }




class JellyHASessionCoordinator(DataUpdateCoordinator[list[dict[str, Any]]]):
    """Coordinator to fetch active sessions from Jellyfin."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        api: JellyfinApiClient,
        ws_client: JellyfinWebSocketClient | None = None,
    ) -> None:
        """Initialize the coordinator."""
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_sessions",
            update_interval=timedelta(seconds=5),
            always_update=False,
        )
        self.entry = entry
        self._api = api
        self._ws_client = ws_client
        self.users: dict[str, str] = {}  # Map user_id to username
        self._previous_sessions: dict[str, dict[str, Any]] = {}  # Map session_id to session data
        self._device_id: str | None = None
        # Cache signed URLs by (item_id, image_type, tag) -> (url, monotonic timestamp)
        self._url_cache: OrderedDict[tuple[str, str, str], tuple[str, float]] = OrderedDict()
        # Cache extracted poster palettes by (item_id, tag) -> {"rgb", "hex", "palette"} (or {})
        self._palette_cache: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self._palette_pending: set[tuple[str, str]] = set()

        self._session_segments: dict[str, list[dict]] = {}
        self._session_typed_segments: dict[str, list[dict]] = {}
        self._previous_chapter_index: dict[str, int | None] = {}
        self._previous_segment_type: dict[str, str | None] = {}
        self._current_item_id: dict[str, str | None] = {}
        self._sessions_forbidden_logged: bool = False

        if self._ws_client:
            self._ws_client.set_on_session_update(self._handle_ws_session_update)
            self._ws_client.set_on_connect(self._handle_ws_connect)
            self._ws_client.set_on_disconnect(self._handle_ws_disconnect)

    @property
    def api(self) -> JellyfinApiClient:
        """Return the API client for session commands."""
        return self._api

    async def _async_setup(self) -> None:
        """Fetch users once on startup."""
        try:
            users = await self._api.get_users()
            self.users = {u["Id"]: u["Name"] for u in users}
            _LOGGER.debug("Loaded %d users", len(self.users))
        except (JellyfinApiError, JellyfinAuthError) as err:
            _LOGGER.debug("Could not fetch full users list (non-admin account or restricted): %s", err)
            user_id = self.entry.data.get(CONF_USER_ID)
            username = self.entry.data.get(CONF_USERNAME, "User")
            if user_id:
                self.users = {user_id: username}
            else:
                self.users = {"default": "User"}

    @staticmethod
    def _normalize_sessions(sessions: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        """Normalize incoming session payloads from Jellyfin / compatible servers (e.g. Remux).

        Removes null/non-dict NowPlayingItem keys so idle sessions are treated uniformly
        whether the server omits NowPlayingItem or sends `"NowPlayingItem": null`.
        """
        if not sessions:
            return []
        normalized: list[dict[str, Any]] = []
        for s in sessions:
            if not isinstance(s, dict):
                continue
            if "NowPlayingItem" in s and not isinstance(s["NowPlayingItem"], dict):
                s.pop("NowPlayingItem", None)
            if "PlayState" in s and not isinstance(s["PlayState"], dict):
                s["PlayState"] = {}
            normalized.append(s)
        return normalized

    async def _async_update_data(self) -> list[dict[str, Any]]:
        """Fetch sessions from Jellyfin API."""
        if not self.users:
            await self._async_setup()

        try:
            sessions = self._normalize_sessions(await self._api.get_sessions())
            
            # Fetch UserData for playing items since /Sessions endpoint omits it
            for s in sessions:
                user_id = s.get("UserId")
                now_playing = s.get("NowPlayingItem")
                if user_id and isinstance(now_playing, dict):
                    item_id = now_playing.get("Id")
                    if item_id:
                        try:
                            item_details = await self._api.get_item(user_id, item_id)
                            user_data = item_details.get("UserData")
                            if user_data:
                                now_playing["UserData"] = user_data
                            chapters = item_details.get("Chapters")
                            if chapters:
                                now_playing["Chapters"] = chapters
                            if "MediaStreams" in item_details and "MediaStreams" not in now_playing:
                                now_playing["MediaStreams"] = item_details["MediaStreams"]
                            if "MediaSources" in item_details and "MediaSources" not in now_playing:
                                now_playing["MediaSources"] = item_details["MediaSources"]
                            if "Path" in item_details and "Path" not in now_playing:
                                now_playing["Path"] = item_details["Path"]
                        except JellyfinApiError as err:
                            _LOGGER.debug("Failed to fetch UserData for item %s: %s", item_id, err)

            self._enrich_sessions(sessions)
            await self._process_chapters(sessions)
            
            # Fire events even during polling to ensure automation triggers work
            self._fire_session_events(sessions)
            return sessions
        except JellyfinAuthError as err:
            if "forbidden" in str(err).lower():
                if not self._sessions_forbidden_logged:
                    _LOGGER.warning(
                        "Access forbidden fetching Jellyfin sessions (non-admin or restricted account); "
                        "continuing setup with session monitoring disabled: %s",
                        err,
                    )
                    self._sessions_forbidden_logged = True
                return []
            _LOGGER.warning("Authentication error fetching Jellyfin sessions: %s", err)
            raise UpdateFailed(f"Error fetching sessions: {err}") from err
        except JellyfinApiError as err:
            _LOGGER.warning("Error fetching Jellyfin sessions: %s", err)
            raise UpdateFailed(f"Error fetching sessions: {err}") from err

    def _enrich_sessions(self, sessions: list[dict[str, Any]]) -> None:
        """Add signed image URLs to sessions with caching and TTL-based expiry."""
        expiration = timedelta(hours=24)
        now = time.monotonic()

        # Evict expired entries from the URL cache
        self._url_cache = OrderedDict(
            (k, v) for k, v in self._url_cache.items()
            if (now - v[1]) < _URL_CACHE_TTL
        )
        
        for s in sessions:
            item = s.get("NowPlayingItem")
            if isinstance(item, dict):
                item_id = item.get("Id")
                
                if item_id:
                    # Cache poster URL
                    poster_tag = item.get('ImageTags', {}).get('Primary', '')
                    poster_cache_key = (item_id, "Primary", poster_tag)
                    poster_path = f"/api/jellyha/image/{self.entry.entry_id}/{item_id}/Primary?tag={poster_tag}"
                    s["jellyha_poster_url"] = _get_or_sign_cached_url(
                        self._url_cache, poster_cache_key, self.hass, poster_path, now, expiration, _SESSION_URL_CACHE_MAX_SIZE
                    )
                    
                    # Cache backdrop URL
                    backdrop_tags = item.get("BackdropImageTags", [])
                    backdrop_item_id = item_id
                    if not backdrop_tags:
                        backdrop_tags = item.get("ParentBackdropImageTags", [])
                        backdrop_item_id = item.get("ParentBackdropItemId") or item.get("SeriesId") or item_id

                    if backdrop_tags and backdrop_item_id:
                        backdrop_tag = backdrop_tags[0]
                        backdrop_cache_key = (backdrop_item_id, "Backdrop", backdrop_tag)
                        backdrop_path = f"/api/jellyha/image/{self.entry.entry_id}/{backdrop_item_id}/Backdrop?tag={backdrop_tag}"
                        s["jellyha_backdrop_url"] = _get_or_sign_cached_url(
                            self._url_cache, backdrop_cache_key, self.hass, backdrop_path, now, expiration, _SESSION_URL_CACHE_MAX_SIZE
                        )
                    
                    # Cache series poster URL for episodes
                    if item.get("Type") == "Episode":
                        series_id = item.get("SeriesId")
                        series_tag = item.get("SeriesPrimaryImageTag") or ""
                        if series_id:
                            series_cache_key = (series_id, "Primary", series_tag)
                            series_path = f"/api/jellyha/image/{self.entry.entry_id}/{series_id}/Primary?tag={series_tag}"
                            s["jellyha_series_poster_url"] = _get_or_sign_cached_url(
                                self._url_cache, series_cache_key, self.hass, series_path, now, expiration, _SESSION_URL_CACHE_MAX_SIZE
                            )

                    # Attach cached poster palette (or schedule non-blocking extraction)
                    palette_item_id = item_id
                    palette_tag = poster_tag
                    if item.get("Type") == "Episode" and item.get("SeriesId"):
                        palette_item_id = item["SeriesId"]
                        palette_tag = item.get("SeriesPrimaryImageTag") or ""

                    palette_key = (palette_item_id, palette_tag)
                    cached_palette = self._palette_cache.get(palette_key)
                    if cached_palette is not None:
                        self._palette_cache.move_to_end(palette_key)
                        if cached_palette:
                            s["jellyha_poster_rgb"] = cached_palette.get("rgb")
                            s["jellyha_poster_hex"] = cached_palette.get("hex")
                            s["jellyha_poster_palette"] = cached_palette.get("palette")
                    elif palette_key not in self._palette_pending and self._api:
                        self._palette_pending.add(palette_key)
                        coro = self._async_fetch_poster_palette(palette_item_id, palette_tag)
                        task = self.hass.async_create_task(coro)
                        if not isinstance(task, asyncio.Future):
                            coro.close()
                            self._palette_pending.discard(palette_key)

    async def _async_fetch_poster_palette(self, item_id: str, tag: str) -> None:
        """Fetch thumbnail and extract dominant poster RGB palette in the background."""
        from .color_extractor import extract_poster_palette

        palette_key = (item_id, tag)
        try:
            img_bytes = await self._api.get_image_bytes(
                item_id, image_type="Primary", max_width=64, quality=70
            )
            palette = (
                await self.hass.async_add_executor_job(extract_poster_palette, img_bytes)
                if img_bytes
                else None
            )
            self._palette_cache[palette_key] = palette or {}
            self._palette_cache.move_to_end(palette_key)
            while len(self._palette_cache) > _PALETTE_CACHE_MAX_SIZE:
                self._palette_cache.popitem(last=False)

            if palette and self.data:
                updated = False
                for s in self.data:
                    np_item = s.get("NowPlayingItem")
                    if not isinstance(np_item, dict):
                        continue
                    target_id = (
                        np_item.get("SeriesId")
                        if np_item.get("Type") == "Episode" and np_item.get("SeriesId")
                        else np_item.get("Id")
                    )
                    if target_id == item_id:
                        s["jellyha_poster_rgb"] = palette["rgb"]
                        s["jellyha_poster_hex"] = palette["hex"]
                        s["jellyha_poster_palette"] = palette["palette"]
                        updated = True
                if updated:
                    self.async_set_updated_data(self.data)
        except Exception as err:
            _LOGGER.debug("Poster palette extraction failed for %s: %s", item_id, err)
            self._palette_cache[palette_key] = {}
        finally:
            self._palette_pending.discard(palette_key)

    async def _handle_ws_session_update(self, sessions: list[dict[str, Any]]) -> None:
        """Handle session updates from WebSocket."""
        sessions = self._normalize_sessions(sessions)
        _LOGGER.debug("Coordinator received %d sessions from WS", len(sessions))
        
        # Fetch UserData for playing items since WS sessions payload omits it
        for s in sessions:
            user_id = s.get("UserId")
            now_playing = s.get("NowPlayingItem")
            if user_id and isinstance(now_playing, dict):
                item_id = now_playing.get("Id")
                if item_id:
                    try:
                        item_details = await self._api.get_item(user_id, item_id)
                        user_data = item_details.get("UserData")
                        if user_data:
                            now_playing["UserData"] = user_data
                        chapters = item_details.get("Chapters")
                        if chapters:
                            now_playing["Chapters"] = chapters
                        if "MediaStreams" in item_details and "MediaStreams" not in now_playing:
                            now_playing["MediaStreams"] = item_details["MediaStreams"]
                        if "MediaSources" in item_details and "MediaSources" not in now_playing:
                            now_playing["MediaSources"] = item_details["MediaSources"]
                        if "Path" in item_details and "Path" not in now_playing:
                            now_playing["Path"] = item_details["Path"]
                    except JellyfinApiError as err:
                        _LOGGER.debug("Failed to fetch UserData for WS item %s: %s", item_id, err)

        # Enrich with signed URLs (same as polling path)
        self._enrich_sessions(sessions)
        await self._process_chapters(sessions)
        
        # Fire events for device triggers
        self._fire_session_events(sessions)
        
        for s in sessions:
             _LOGGER.debug("Session user: %s, Device: %s, NowPlaying: %s", 
                           s.get("UserId"), s.get("DeviceName"), "Yes" if isinstance(s.get("NowPlayingItem"), dict) else "No")
        self.async_set_updated_data(sessions)

    def _fire_session_events(self, current_sessions: list[dict[str, Any]]) -> None:
        """Fire events based on session state changes."""
        if not self._device_id:
            dev_reg = dr.async_get(self.hass)
            try:
                devices = dr.async_entries_for_config_entry(dev_reg, self.entry.entry_id)
                for d in devices:
                    if (DOMAIN, self.entry.entry_id) in d.identifiers:
                        self._device_id = d.id
                        break
                if not self._device_id and devices:
                    self._device_id = devices[0].id
            except Exception as ex:
                _LOGGER.debug("Could not resolve device_id for %s: %s", self.entry.entry_id, ex)
        
        if not self._device_id:
            return

        curr_map = {s["Id"]: s for s in current_sessions}
        
        # Check for changes
        for s_id, s in curr_map.items():
            prev = self._previous_sessions.get(s_id)
            event_type = None
            
            # Check for Play/Pause logic
            # "NowPlayingItem" must be a dict for it to be a relevant media session
            now_playing = s.get("NowPlayingItem")
            if isinstance(now_playing, dict):
                is_paused = (s.get("PlayState") or {}).get("IsPaused", False)
                
                if not prev or not isinstance(prev.get("NowPlayingItem"), dict):
                    # New media session -> Play
                    event_type = "media_play" if not is_paused else "media_pause"
                else:
                    # Existing session, check state change
                    prev_paused = (prev.get("PlayState") or {}).get("IsPaused", False)
                    if is_paused != prev_paused:
                        event_type = "media_pause" if is_paused else "media_play"
            
            if event_type:
                self.hass.bus.async_fire(
                    f"{DOMAIN}_event",
                    {
                        "type": event_type,
                        "device_id": self._device_id,
                        "session_id": s_id,
                        "user_id": s.get("UserId"),
                        "media_title": (s.get("NowPlayingItem") or {}).get("Name"),
                    }
                )

        # Check for Stops (session removed or media stopped)
        for s_id, prev in self._previous_sessions.items():
            curr = curr_map.get(s_id)
            if not curr or not isinstance(curr.get("NowPlayingItem"), dict):
                if isinstance(prev.get("NowPlayingItem"), dict):
                    self._cleanup_session(s_id, prev)
                    self.hass.bus.async_fire(
                        f"{DOMAIN}_event",
                        {
                            "type": "media_stop",
                            "device_id": self._device_id,
                            "session_id": s_id,
                            "user_id": prev.get("UserId"),
                            "media_title": (prev.get("NowPlayingItem") or {}).get("Name"),
                        }
                    )

        self._previous_sessions = curr_map

    async def _handle_ws_connect(self) -> None:
        """Handle WebSocket connection."""
        _LOGGER.info("WebSocket connected, switching to push updates")
        # Keep a 10s safety polling interval as fallback so sessions never go stale if WS drops
        self.update_interval = timedelta(seconds=10)
        async_dispatcher_send(self.hass, f"{DOMAIN}_{self.entry.entry_id}_ws_status")
        # Trigger an immediate refresh to ensure we have fresh data on connect
        await self.async_request_refresh()

    async def _handle_ws_disconnect(self) -> None:
        """Handle WebSocket disconnection."""
        _LOGGER.info("WebSocket disconnected, switching to polling updates")
        self.update_interval = timedelta(seconds=5)
        async_dispatcher_send(self.hass, f"{DOMAIN}_{self.entry.entry_id}_ws_status")
        # Trigger an immediate refresh to ensure we have data and restart the timer
        await self.async_request_refresh()

    async def _process_chapters(self, sessions: list[dict[str, Any]]) -> None:
        """Process chapters and segments for active sessions."""
        for session in sessions:
            session_id = session.get("Id")
            if not session_id:
                continue
            now_playing = session.get("NowPlayingItem") or {}
            play_state = session.get("PlayState") or {}
            item_id = now_playing.get("Id")
            position = play_state.get("PositionTicks", 0)
            chapters = now_playing.get("Chapters") or []
            runtime = now_playing.get("RunTimeTicks")

            # --- Detect new item ---
            if item_id and item_id != self._current_item_id.get(session_id):
                self._current_item_id[session_id] = item_id
                self._previous_chapter_index[session_id] = None
                self._previous_segment_type[session_id] = None
                await self._build_segment_cache(session_id, item_id, chapters, runtime)

            # --- Resolve current state ---
            current_chapter = self._get_current_chapter(session_id, position)
            current_seg = self._get_current_segment(session_id, position)
            current_seg_type = current_seg["type"] if current_seg else None

            if current_chapter:
                # --- Chapter transition ---
                prev_idx = self._previous_chapter_index.get(session_id)
                if current_chapter["chapter_index"] != prev_idx:
                    self._previous_chapter_index[session_id] = current_chapter["chapter_index"]
                    self._fire_chapter_event(session, current_chapter)

            # --- Segment transition ---
            prev_seg = self._previous_segment_type.get(session_id)
            if current_seg_type != prev_seg:
                self._previous_segment_type[session_id] = current_seg_type
                self._fire_segment_event(
                    session,
                    current_chapter or {"chapter_index": None, "chapter_name": ""},
                    current_seg_type,
                    prev_seg,
                    segment_entry=current_seg,
                )

    def _classify_chapter_name(self, name: str) -> str | None:
        """Apply local regex patterns to a chapter name."""
        for segment_type, pattern in CHAPTER_SEGMENT_PATTERNS:
            if pattern.search(name):
                return segment_type
        return None

    async def _build_segment_cache(
        self,
        session_id: str,
        item_id: str,
        chapters: list[dict],
        runtime_ticks: int | None,
    ) -> None:
        """Populate session segment cache."""
        segments_from_api: list[dict] = []

        if item_id:
            if isinstance(self._api, EmbyApiClient):
                segments_from_api = segments_from_chapters(chapters, runtime_ticks)
            if not segments_from_api:
                segments_from_api = await self._api.get_media_segments(item_id)

        # 1. Parse typed segments from MediaSegments API (Intro Skipper, etc.)
        typed_segments: list[dict] = []
        for seg in segments_from_api:
            stype = seg.get("Type")
            if stype:
                typed_segments.append({
                    "type": stype,
                    "start_ticks": seg.get("StartTicks", 0),
                    "end_ticks": seg.get("EndTicks", seg.get("StartTicks", 0)),
                })

        # 2. If no API segments, extract typed segments from chapter names
        if not typed_segments and chapters:
            for idx, ch in enumerate(chapters):
                classified = self._classify_chapter_name(ch.get("Name", ""))
                if classified:
                    start = ch.get("StartPositionTicks", 0)
                    is_last = (idx == len(chapters) - 1)
                    if not is_last:
                        end = chapters[idx + 1].get("StartPositionTicks", start)
                    elif runtime_ticks:
                        end = runtime_ticks
                    else:
                        end = start + 1
                    typed_segments.append({
                        "type": classified,
                        "start_ticks": start,
                        "end_ticks": end,
                    })

        self._session_typed_segments[session_id] = typed_segments

        # 3. If no embedded chapters but we have typed segments, build synthetic chapters
        if not chapters and typed_segments:
            chapters = self._build_synthetic_chapters(typed_segments, runtime_ticks)

        total = len(chapters)
        enriched: list[dict] = []
        for idx, chapter in enumerate(chapters):
            start = chapter.get("StartPositionTicks", 0)
            is_last = (idx == total - 1)

            if not is_last:
                end = chapters[idx + 1].get("StartPositionTicks", start)
            elif runtime_ticks:
                end = runtime_ticks
            else:
                end = start + 1  # Minimal fallback for zero-duration last chapter

            # Check if chapter overlaps any typed segment
            segment_type = None
            for s in typed_segments:
                if max(start, s["start_ticks"]) < min(end, s["end_ticks"]):
                    segment_type = s["type"]
                    break
            if segment_type is None:
                segment_type = self._classify_chapter_name(chapter.get("Name", ""))

            enriched.append({
                "chapter_index":   idx + 1,
                "chapter_count":   total,
                "chapter_name":    chapter.get("Name", ""),
                "segment_type":    segment_type,
                "start_ticks":     start,
                "end_ticks":       end,
                "is_last_chapter": is_last,
            })

        self._session_segments[session_id] = enriched

    @staticmethod
    def _build_synthetic_chapters(
        segments: list[dict], runtime_ticks: int | None
    ) -> list[dict]:
        """Build synthetic chapter entries from segment data.

        Used when a file has no embedded chapters but Intro Skipper or a
        segment provider has detected segments (e.g. Intro, Outro).
        """
        boundaries: set[int] = {0}
        for seg in segments:
            boundaries.add(seg.get("start_ticks", seg.get("StartTicks", 0)))
            end = seg.get("end_ticks", seg.get("EndTicks"))
            if end is not None:
                boundaries.add(end)
        if runtime_ticks:
            boundaries.add(runtime_ticks)

        sorted_bounds = sorted(boundaries)

        synthetic: list[dict] = []
        for i in range(len(sorted_bounds) - 1):
            start = sorted_bounds[i]
            # Find matching segment type if this slice is within a segment
            seg_type = None
            for seg in segments:
                s_start = seg.get("start_ticks", seg.get("StartTicks", 0))
                s_end = seg.get("end_ticks", seg.get("EndTicks", s_start))
                if s_start <= start < s_end:
                    seg_type = seg.get("type", seg.get("Type"))
                    break
            name = seg_type if seg_type else "Content"
            synthetic.append({
                "StartPositionTicks": start,
                "Name": name,
            })

        return synthetic

    def _get_current_chapter(self, session_id: str, position_ticks: int) -> dict | None:
        """Return the enriched chapter dict that contains position_ticks."""
        segments = self._session_segments.get(session_id)
        if not segments:
            return None

        current = None
        for entry in segments:
            if position_ticks >= entry["start_ticks"]:
                current = entry
            else:
                break
        return current

    def _get_current_segment(self, session_id: str, position_ticks: int) -> dict | None:
        """Return the active typed segment dict for position_ticks."""
        segments = self._session_typed_segments.get(session_id, [])
        for seg in segments:
            if seg["start_ticks"] <= position_ticks < seg["end_ticks"]:
                return seg
        return None

    def _get_current_segment_type(self, session_id: str, position_ticks: int) -> str | None:
        """Return the SegmentType the current position falls within."""
        seg = self._get_current_segment(session_id, position_ticks)
        return seg["type"] if seg else None

    def _get_current_segment_entry(self, session_id: str, position_ticks: int) -> dict | None:
        """Return the typed segment entry for position_ticks."""
        return self._get_current_segment(session_id, position_ticks)

    def _cleanup_session(self, session_id: str, session: dict | None = None) -> None:
        """Remove all cached state for a session that has ended.

        If the session was inside a typed segment when it ended, fire a
        media_segment_change event with in_segment=False so automations
        (e.g. lighting) get a clean exit signal.
        """
        prev_seg = self._previous_segment_type.get(session_id)
        if prev_seg is not None:
            # Build a minimal chapter context from cached data for the event
            segments = self._session_segments.get(session_id, [])
            prev_idx = self._previous_chapter_index.get(session_id)
            chapter_context = {"chapter_index": prev_idx, "chapter_name": ""}
            for entry in segments:
                if entry["chapter_index"] == prev_idx:
                    chapter_context["chapter_name"] = entry["chapter_name"]
                    break

            # Fire exit event — use provided session or build minimal context
            exit_session = session or {"Id": session_id}
            self._fire_segment_event(
                exit_session, chapter_context, None, prev_seg
            )

        self._session_segments.pop(session_id, None)
        self._session_typed_segments.pop(session_id, None)
        self._previous_chapter_index.pop(session_id, None)
        self._previous_segment_type.pop(session_id, None)
        self._current_item_id.pop(session_id, None)

    def _fire_chapter_event(self, session: dict, chapter: dict) -> None:
        """Fire jellyha_event with type=media_chapter_change."""
        now_playing = session.get("NowPlayingItem") or {}
        event_data = {
            "type":            EVENT_CHAPTER_CHANGE,
            "device_id":       self._device_id or session.get("DeviceId"),
            "session_id":      session.get("Id"),
            "user_id":         session.get("UserId"),
            "media_title":     now_playing.get("Name"),
            "chapter_index":   chapter["chapter_index"],
            "chapter_count":   chapter.get("chapter_count"),
            "chapter_name":    chapter["chapter_name"],
            "segment_type":    chapter.get("segment_type"),
            "is_last_chapter": chapter.get("is_last_chapter"),
        }
        # Add segment end position for skip automations
        end_ticks = chapter.get("end_ticks")
        if end_ticks is not None and chapter.get("segment_type"):
            event_data["segment_end_seconds"] = round(end_ticks / TICKS_PER_SECOND, 1)
        self.hass.bus.async_fire(f"{DOMAIN}_event", event_data)

    def _fire_segment_event(
        self,
        session: dict,
        chapter: dict,
        current_segment_type: str | None,
        previous_segment_type: str | None,
        segment_entry: dict | None = None,
    ) -> None:
        """Fire jellyha_event with type=media_segment_change."""
        now_playing = session.get("NowPlayingItem") or {}
        event_data = {
            "type":                  EVENT_SEGMENT_CHANGE,
            "device_id":             self._device_id or session.get("DeviceId"),
            "session_id":            session.get("Id"),
            "user_id":               session.get("UserId"),
            "media_title":           now_playing.get("Name"),
            "segment_type":          current_segment_type,
            "previous_segment_type": previous_segment_type,
            "in_segment":            current_segment_type is not None,
            "chapter_index":         chapter.get("chapter_index"),
            "chapter_name":          chapter.get("chapter_name"),
        }
        # When entering a typed segment, provide exact end position for skip automations
        if current_segment_type is not None:
            if segment_entry and "end_ticks" in segment_entry:
                event_data["segment_end_seconds"] = round(
                    segment_entry["end_ticks"] / TICKS_PER_SECOND, 1
                )
            else:
                session_id = session.get("Id")
                seg = self._get_current_segment(session_id, session.get("PlayState", {}).get("PositionTicks", 0)) if session_id else None
                if seg:
                    event_data["segment_end_seconds"] = round(
                        seg["end_ticks"] / TICKS_PER_SECOND, 1
                    )
        self.hass.bus.async_fire(f"{DOMAIN}_event", event_data)
