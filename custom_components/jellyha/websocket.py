"""WebSocket API for JellyHA."""
from __future__ import annotations

import logging
import asyncio
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

import voluptuous as vol

from homeassistant.components import websocket_api
from homeassistant.components.http.auth import async_sign_path
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import entity_registry as er
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN, ITEM_TYPE_EPISODE
from .api import BROWSER_DEVICE_PROFILE
from .hls_manager import _extract_playlist_path, is_live_tv_item, open_live_tv_hls_session
from .emby_api import EmbyApiClient
from .security import is_valid_item_id

_LOGGER = logging.getLogger(__name__)


def _get_coordinator_from_msg(
    hass: HomeAssistant, msg: dict[str, Any]
) -> tuple[Any, str | None]:
    """Get the JellyHA library coordinator from msg or entities.

    Returns (coordinator, error_message). If coordinator is found, error_message is None.
    """
    config_entry_id = msg.get("config_entry_id")
    entity_id = msg.get("entity_id") or msg.get("server_entity_id")

    # 1. Direct config entry ID
    if config_entry_id:
        entry = hass.config_entries.async_get_entry(config_entry_id)
        if entry and entry.domain == DOMAIN and hasattr(entry, "runtime_data") and entry.runtime_data:
            coord = getattr(entry.runtime_data, "library", None)
            if coord:
                return coord, None
        return None, "Requested JellyHA server is not loaded"

    # 2. Entity lookup
    if entity_id:
        # Check entity registry first
        registry = er.async_get(hass)
        ent = registry.async_get(entity_id)
        if ent and ent.config_entry_id:
            c_entry = hass.config_entries.async_get_entry(ent.config_entry_id)
            if c_entry and c_entry.domain == DOMAIN and hasattr(c_entry, "runtime_data") and c_entry.runtime_data:
                coord = getattr(c_entry.runtime_data, "library", None)
                if coord:
                    return coord, None

        # Check state attributes for entry_id or config_entry_id
        state = hass.states.get(entity_id)
        if state:
            c_id = state.attributes.get("entry_id") or state.attributes.get("config_entry_id")
            if c_id:
                c_entry = hass.config_entries.async_get_entry(c_id)
                if c_entry and c_entry.domain == DOMAIN and hasattr(c_entry, "runtime_data") and c_entry.runtime_data:
                    coord = getattr(c_entry.runtime_data, "library", None)
                    if coord:
                        return coord, None

    # 3. Fallback: first active JellyHA domain entry
    jellyha_entries = hass.config_entries.async_entries(DOMAIN)
    for entry in jellyha_entries:
        if hasattr(entry, "runtime_data") and entry.runtime_data:
            coord = getattr(entry.runtime_data, "library", None)
            if coord:
                return coord, None

    return None, "No active JellyHA integration found"


@callback
def async_register_websocket(hass: HomeAssistant) -> None:
    """Register JellyHA WebSocket handlers."""
    try:
        websocket_api.async_register_command(hass, websocket_get_items)
        websocket_api.async_register_command(hass, websocket_get_next_up)
        websocket_api.async_register_command(hass, websocket_get_user_next_up)
        websocket_api.async_register_command(hass, websocket_get_episodes)
        websocket_api.async_register_command(hass, websocket_search_media)
        websocket_api.async_register_command(hass, websocket_get_latest_items)
        websocket_api.async_register_command(hass, websocket_get_item)
        websocket_api.async_register_command(hass, websocket_resolve_playback)
        websocket_api.async_register_command(hass, websocket_stop_playback)
    except HomeAssistantError:
        # Command already registered, which is fine (e.g. multiple entries)
        pass


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/get_items",
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("config_entry_id"): cv.string,
})
@websocket_api.async_response
async def websocket_get_items(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Handle get items command."""
    coordinator, err = _get_coordinator_from_msg(hass, msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    # Get items from storage
    if not hasattr(coordinator, "storage") or not coordinator.storage:
        connection.send_error(
            msg["id"], websocket_api.ERR_HOME_ASSISTANT_ERROR, "Storage not initialized"
        )
        return

    items = coordinator.storage.get_all_items()

    # Fallback: if storage is empty but coordinator has data
    if not items and coordinator.data and "items" in coordinator.data:
        items = coordinator.data["items"]

    if items and hasattr(coordinator, "ensure_fresh_image_urls"):
        coordinator.ensure_fresh_image_urls(items)

    connection.send_result(msg["id"], {"items": items})


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/get_next_up",
    vol.Required("series_id"): str,
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("config_entry_id"): cv.string,
})
@websocket_api.async_response
async def websocket_get_next_up(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Handle get next up episode command."""
    series_id = msg["series_id"]
    if not is_valid_item_id(series_id):
        connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "Invalid series ID")
        return
    coordinator, err = _get_coordinator_from_msg(hass, msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    if not coordinator._api:
        await coordinator._async_setup()

    try:
        user_id = coordinator.entry.data.get("user_id")
        if not user_id:
            connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "User ID missing from config")
            return

        _LOGGER.debug(f"Fetching Next Up for user {user_id}, series {series_id}")
        next_up = await coordinator._api.get_next_up_episode(user_id, series_id)

        if next_up:
            # Transform using coordinator's helper
            item = await coordinator._async_transform_item(next_up)
            item["season"] = next_up.get("ParentIndexNumber")
            item["episode"] = next_up.get("IndexNumber")
            item["season_name"] = next_up.get("SeasonName")

            if "MediaSources" in next_up and next_up["MediaSources"]:
                item["media_streams"] = next_up["MediaSources"][0].get("MediaStreams", [])

            connection.send_result(msg["id"], {"item": item})
        else:
            connection.send_result(msg["id"], {"item": None})

    except Exception as err:
        _LOGGER.exception("Error fetching Next Up episode: %s", err)
        connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, f"Error: {str(err)}")


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/get_user_next_up",
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("config_entry_id"): cv.string,
})
@websocket_api.async_response
async def websocket_get_user_next_up(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Handle get global next up items command."""
    coordinator, err = _get_coordinator_from_msg(hass, msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    # Serve from coordinator cache if available
    if coordinator.data and "next_up_items" in coordinator.data:
        next_up_items = coordinator.data["next_up_items"]
        if next_up_items and hasattr(coordinator, "ensure_fresh_image_urls"):
            coordinator.ensure_fresh_image_urls(next_up_items)
        connection.send_result(msg["id"], {"items": next_up_items})
        return

    # Fallback to direct fetch if cache miss (e.g. first run)
    try:
        if not coordinator._api:
            await coordinator._async_setup()

        user_id = coordinator.entry.data["user_id"]
        raw_next_up = await coordinator._api.get_next_up_items(user_id=user_id, limit=20)
        items = []
        if raw_next_up:
            items = await asyncio.gather(*(coordinator._async_transform_item(item) for item in raw_next_up))
            fav_series_ids = set()
            if coordinator.data and "items" in coordinator.data:
                fav_series_ids = {
                    s["id"] for s in coordinator.data["items"] if s.get("type") == "Series" and s.get("is_favorite")
                }
            if not fav_series_ids:
                fav_series_ids = await coordinator._api.get_favorite_series_ids(user_id)
            for i, raw in zip(items, raw_next_up):
                i["season"] = raw.get("ParentIndexNumber")
                i["episode"] = raw.get("IndexNumber")
                i["season_name"] = raw.get("SeasonName")
                i["series_name"] = raw.get("SeriesName")
                series_id = raw.get("SeriesId")
                i["series_id"] = series_id
                if series_id and series_id in fav_series_ids:
                    i["is_favorite"] = True

        connection.send_result(msg["id"], {"items": items})
    except Exception as err:
        connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, str(err))


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/get_episodes",
    vol.Required("series_id"): str,
    vol.Optional("season"): vol.Any(int, None),
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("config_entry_id"): cv.string,
})
@websocket_api.async_response
async def websocket_get_episodes(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Handle get episodes command."""
    series_id = msg["series_id"]
    if not is_valid_item_id(series_id):
        connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "Invalid series ID")
        return
    season = msg.get("season")
    _LOGGER.debug(f"Fetching episodes for series {series_id}, season={season}")

    coordinator, err = _get_coordinator_from_msg(hass, msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    try:
        if not coordinator._api:
            await coordinator._async_setup()

        user_id = coordinator.entry.data["user_id"]

        # Use our new API method
        raw_episodes = await coordinator._api.get_episodes_by_season(
            user_id=user_id, series_id=series_id, season=season
        )

        items = []
        if raw_episodes:
            items = await asyncio.gather(*(coordinator._async_transform_item(item) for item in raw_episodes))
            # Enrich items with logic similar to NextUp to ensure consistency
            for i, raw in zip(items, raw_episodes):
                i["season"] = raw.get("ParentIndexNumber")
                i["episode"] = raw.get("IndexNumber")

                # Ensure media streams are present for playback info
                if "MediaSources" in raw and raw["MediaSources"]:
                    i["media_streams"] = raw["MediaSources"][0].get("MediaStreams", [])
                elif "MediaStreams" in raw:
                    i["media_streams"] = raw["MediaStreams"]

        connection.send_result(msg["id"], {"items": items})
    except Exception as err:
        _LOGGER.exception("Error fetching episodes: %s", err)
        connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, str(err))


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/search_media",
    vol.Required("query"): str,
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("config_entry_id"): cv.string,
    vol.Optional("media_type"): vol.In([
        "Movie", "Series", "Episode",
        "Audio", "MusicAlbum", "MusicArtist", "MusicVideo", "Video",
    ]),
    vol.Optional("limit", default=20): vol.All(vol.Coerce(int), vol.Range(min=1, max=200)),
})
@websocket_api.async_response
async def websocket_search_media(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Search Jellyfin server directly (bypasses local cache)."""
    query = msg["query"]
    media_type = msg.get("media_type")
    limit = msg.get("limit", 20)

    coordinator, err = _get_coordinator_from_msg(hass, msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    if not coordinator._api:
        await coordinator._async_setup()

    try:
        user_id = coordinator.entry.data.get("user_id")
        if not user_id:
            connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "User ID missing from config")
            return

        # MusicArtist requires the dedicated AlbumArtists endpoint
        if media_type == "MusicArtist":
            params = {
                "SortBy": "SortName",
                "SortOrder": "Ascending",
                "Recursive": "true",
                "Fields": "PrimaryImageAspectRatio",
                "Limit": str(limit),
            }
            if query:
                params["searchTerm"] = query
            result = await coordinator._api._request("GET", "/Artists/AlbumArtists", params=params)
            raw_items = result.get("Items", [])
        else:
            # Build item_types list from media_type parameter
            item_types = [media_type] if media_type else None

            # Query the Jellyfin server directly via the API
            raw_items = await coordinator._api.get_library_items(
                user_id=user_id,
                limit=limit,
                search_term=query,
                item_types=item_types,
            )

        # Transform items using coordinator's helper
        items_tuple = await asyncio.gather(*(coordinator._async_transform_item(raw) for raw in raw_items))
        items = list(items_tuple)

        # For Audio items, enrich with artist info
        for i, raw in zip(items, raw_items):
            if raw.get("Type") == "Audio":
                album_artist = raw.get("AlbumArtist")
                artists = raw.get("Artists", [])
                i["artist_name"] = album_artist or (artists[0] if artists else None)
                i["album"] = raw.get("Album")
            elif raw.get("Type") == "MusicAlbum":
                i["artist_name"] = raw.get("AlbumArtist")

        connection.send_result(msg["id"], {"items": items})

    except Exception as err:
        _LOGGER.exception("Error searching media: %s", err)
        connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, f"Error: {str(err)}")


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/get_latest_items",
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("config_entry_id"): cv.string,
    vol.Optional("item_types"): [vol.In([
        "Movie", "Series", "Episode",
        "Audio", "MusicAlbum", "MusicArtist", "MusicVideo", "Video",
        "Playlist", "BoxSet",
    ])],
    vol.Optional("limit", default=100): vol.All(vol.Coerce(int), vol.Range(min=1, max=200)),
})
@websocket_api.async_response
async def websocket_get_latest_items(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Handle get latest items command."""
    item_types = msg.get("item_types") or [ITEM_TYPE_EPISODE]
    limit = msg.get("limit", 100)

    coordinator, err = _get_coordinator_from_msg(hass, msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    try:
        if not coordinator._api:
            await coordinator._async_setup()

        user_id = coordinator.entry.data.get("user_id")
        if not user_id:
            connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "User ID missing from config")
            return

        libraries = coordinator.entry.data.get("libraries", [])
        raw_items = await coordinator._api.get_library_items(
            user_id=user_id,
            limit=limit,
            item_types=item_types,
            library_ids=libraries if libraries else None,
        )

        items = []
        if raw_items:
            items = await asyncio.gather(*(coordinator._async_transform_item(item) for item in raw_items))

        connection.send_result(msg["id"], {"items": list(items)})
    except Exception as err:
        _LOGGER.exception("Error fetching latest items: %s", err)
        connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, f"Error: {str(err)}")


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/get_item",
    vol.Optional("item_id"): str,
    vol.Optional("hls_token"): str,
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("config_entry_id"): cv.string,
})
@websocket_api.async_response
async def websocket_get_item(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Handle get single item command (by item_id or active hls_token)."""
    item_id = msg.get("item_id")
    hls_token = msg.get("hls_token")
    effective_msg = dict(msg)

    if not item_id and hls_token:
        manager = hass.data.get(DOMAIN, {}).get("hls_manager")
        hls_session = manager.get_session(hls_token) if manager else None
        if not hls_session:
            connection.send_result(msg["id"], {"item": None})
            return
        item_id = hls_session.item_id
        if hls_session.entry_id and not effective_msg.get("config_entry_id"):
            effective_msg["config_entry_id"] = hls_session.entry_id

    if not item_id or not is_valid_item_id(item_id):
        connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "Invalid item ID")
        return
    coordinator, err = _get_coordinator_from_msg(hass, effective_msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    try:
        if not coordinator._api:
            await coordinator._async_setup()

        user_id = coordinator.entry.data.get("user_id")
        if not user_id:
            connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "User ID missing from config")
            return

        raw_item = await coordinator._api.get_item(user_id, item_id)
        if not raw_item:
            connection.send_result(msg["id"], {"item": None})
            return

        item = await coordinator._async_transform_item(raw_item)
        if "MediaSources" in raw_item and raw_item["MediaSources"]:
            item["media_streams"] = raw_item["MediaSources"][0].get("MediaStreams", [])
        elif "MediaStreams" in raw_item:
            item["media_streams"] = raw_item["MediaStreams"]

        # Enrich Live TV channels with CurrentProgram metadata when available
        current_prog = raw_item.get("CurrentProgram")
        if isinstance(current_prog, dict):
            if not item.get("description") and current_prog.get("Overview"):
                item["description"] = current_prog["Overview"]
            if current_prog.get("Name"):
                item["current_program"] = current_prog["Name"]

        # Include typed MediaSegments (Intro, Recap, Outro, etc.) for Skip Segment UI on Chromecast
        if raw_item.get("Type") in ("Movie", "Episode") and hasattr(coordinator._api, "get_media_segments"):
            try:
                raw_segments = await coordinator._api.get_media_segments(item_id)
                if raw_segments:
                    item["media_segments"] = [
                        {
                            "type": seg.get("Type"),
                            "start_seconds": round(seg.get("StartTicks", 0) / 10_000_000, 1),
                            "end_seconds": round(seg.get("EndTicks", 0) / 10_000_000, 1),
                        }
                        for seg in raw_segments
                        if seg.get("Type") and seg.get("EndTicks", 0) > seg.get("StartTicks", 0)
                    ]
            except Exception as seg_err:
                _LOGGER.debug("Could not fetch media segments for %s: %s", item_id, seg_err)

        connection.send_result(msg["id"], {"item": item})
    except Exception as err:
        _LOGGER.exception("Error fetching item details for %s: %s", item_id, err)
        connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, f"Error: {str(err)}")


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/resolve_playback",
    vol.Required("item_id"): str,
    vol.Optional("config_entry_id"): cv.string,
    vol.Optional("server_entity_id"): cv.entity_id,
    vol.Optional("entity_id"): cv.entity_id,
    vol.Optional("audio_stream_index"): vol.All(vol.Coerce(int), vol.Range(min=0)),
})
@websocket_api.async_response
async def websocket_resolve_playback(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Resolve playback URL for browser player, deciding DirectPlay vs HLS transcode."""
    item_id = msg["item_id"]
    if not is_valid_item_id(item_id):
        connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "Invalid item ID")
        return
    coordinator, err = _get_coordinator_from_msg(hass, msg)
    if not coordinator:
        connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, err or "Integration not loaded")
        return

    try:
        if not coordinator._api:
            await coordinator._async_setup()

        user_id = coordinator.entry.data.get("user_id")
        if not user_id:
            connection.send_error(msg["id"], websocket_api.ERR_INVALID_FORMAT, "User ID missing from config")
            return

        api = coordinator._api
        raw_item = await api.get_item(user_id, item_id)
        if not raw_item:
            connection.send_error(msg["id"], websocket_api.ERR_NOT_FOUND, f"Item {item_id} not found")
            return

        item_type = raw_item.get("Type", "Video")
        audio_stream_index = msg.get("audio_stream_index")

        if is_live_tv_item(raw_item):
            live_hls = await open_live_tv_hls_session(
                hass,
                coordinator.entry.entry_id,
                user_id,
                item_id,
                api,
                profile=BROWSER_DEVICE_PROFILE,
                device_id="jellyha-browser",
            )
            connection.send_result(msg["id"], {
                "play_method": "Transcode",
                "url": live_hls["url"],
                "mime_type": live_hls["mime_type"],
                "play_session_id": live_hls["play_session_id"],
                "token": live_hls["token"],
            })
            return

        playback_info = await api.get_playback_info(user_id, item_id, profile=BROWSER_DEVICE_PROFILE)

        media_sources = playback_info.get("MediaSources", [])
        media_source = media_sources[0] if media_sources else {}
        supports_direct_play = media_source.get("SupportsDirectPlay", False)
        if audio_stream_index is not None:
            supports_direct_play = False
        media_source_id = media_source.get("Id", item_id)

        # 1. Direct Play if supported
        if supports_direct_play:
            entry_id = coordinator.entry.entry_id
            stream_path = api.get_stream_path(entry_id, item_id, item_type=item_type)
            signed_url = async_sign_path(hass, stream_path, timedelta(hours=24))
            mime = "audio/mp4" if item_type == "Audio" else "video/mp4"

            connection.send_result(msg["id"], {
                "play_method": "DirectPlay",
                "url": signed_url,
                "mime_type": mime,
            })
            return

        # 2. HLS Transcode required
        manager = hass.data.get(DOMAIN, {}).get("hls_manager")
        if not manager:
            connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, "HLS session manager not available")
            return

        play_session_id = playback_info.get("PlaySessionId") or uuid.uuid4().hex
        session = manager.create_session(
            entry_id=coordinator.entry.entry_id,
            item_id=item_id,
            play_session_id=play_session_id,
            media_source_id=media_source_id,
            server_url=api.server_url,
            api_key=api.api_key,
            api=api,
            device_id="jellyha-browser",
        )

        # Baseline parameters ensuring browser compatibility and hardware acceleration (VAAPI/NVENC/QSV)
        transcode_params: dict[str, str] = {
            "DeviceId": "jellyha-browser",
            "MediaSourceId": str(media_source_id),
            "VideoCodec": "h264",
            "AudioCodec": "aac",
            "AudioBitrate": "256000",
            "VideoBitrate": "60000000",
            "MaxStreamingBitrate": "60000000",
            "TranscodingMaxAudioChannels": "2",
            "SegmentContainer": "ts",
            "MinSegments": "2",
            "BreakOnNonKeyFrames": "False",
        }

        # Merge server-generated TranscodingUrl parameters if returned by Jellyfin
        # (strip sensitive credential parameters so API keys are never leaked to clients)
        transcoding_url = media_source.get("TranscodingUrl")
        if transcoding_url:
            parsed_query = parse_qsl(urlparse(transcoding_url).query)
            for k, v in parsed_query:
                if k.lower() in ("api_key", "apikey", "token"):
                    continue
                transcode_params[k] = v

        # Enforce required session and transcode parameters
        if audio_stream_index is not None:
            transcode_params["AudioStreamIndex"] = str(audio_stream_index)
        transcode_params["PlaySessionId"] = play_session_id
        if not transcode_params.get("DeviceId"):
            transcode_params["DeviceId"] = "jellyha-browser"
        if not transcode_params.get("VideoCodec"):
            transcode_params["VideoCodec"] = "h264"
        if not transcode_params.get("AudioCodec"):
            transcode_params["AudioCodec"] = "aac"
        if not transcode_params.get("VideoBitrate"):
            transcode_params["VideoBitrate"] = "60000000"
        if not transcode_params.get("MaxStreamingBitrate"):
            transcode_params["MaxStreamingBitrate"] = "60000000"

        playlist = (
            _extract_playlist_path(transcoding_url or "", item_id, api.server_url)
            if isinstance(api, EmbyApiClient) else "master.m3u8"
        )
        hls_url = (
            f"/api/jellyha/hls/{session.token}/{playlist}"
            f"?{urlencode(transcode_params)}"
        )

        connection.send_result(msg["id"], {
            "play_method": "Transcode",
            "url": hls_url,
            "mime_type": "application/x-mpegURL",
            "play_session_id": play_session_id,
            "token": session.token,
        })

    except Exception as err:
        _LOGGER.exception("Error resolving playback for %s: %s", item_id, err)
        connection.send_error(msg["id"], websocket_api.ERR_UNKNOWN_ERROR, f"Error: {str(err)}")


@websocket_api.websocket_command({
    vol.Required("type"): "jellyha/stop_playback",
    vol.Optional("token"): cv.string,
    vol.Optional("play_session_id"): cv.string,
    vol.Optional("config_entry_id"): cv.string,
})
@websocket_api.async_response
async def websocket_stop_playback(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Terminate an active HLS playback session and stop transcode encoding."""
    manager = hass.data.get(DOMAIN, {}).get("hls_manager")
    target = msg.get("token") or msg.get("play_session_id")
    if manager and target:
        await manager.terminate_session(target, explicit_stop=True)
    connection.send_result(msg["id"], {"success": True})