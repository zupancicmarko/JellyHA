from __future__ import annotations

import asyncio
import logging
import re
import aiohttp
from aiohttp import web
from urllib.parse import urlsplit
from .emby_api import EmbyApiClient
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant
from .const import DOMAIN
from .security import (
    ALLOWED_HLS_EXTENSIONS,
    ALLOWED_IMAGE_FORMATS,
    ALLOWED_IMAGE_TYPES,
    ALLOWED_MEDIA_TYPES,
    is_valid_entry_id,
    is_valid_item_id,
    is_valid_stream_index,
)

_LOGGER = logging.getLogger(__name__)

class JellyHAImageView(HomeAssistantView):
    """View to proxy Jellyfin images."""

    url = "/api/jellyha/image/{entry_id}/{item_id}/{image_type}"
    name = "api:jellyha:image"
    requires_auth = False 

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize."""
        self.hass = hass

    async def get(
        self, request: web.Request, entry_id: str, item_id: str, image_type: str
    ) -> web.Response:
        """Handle image request."""
        # Check authentication:
        # 1. Standard HA user session (logged in via UI)
        # 2. Valid signed path (HA sets hass_refresh_token_id when authSig is valid)
        # If neither, reject the request.
        is_authenticated = request.get("hass_user") is not None
        has_valid_signature = request.get("hass_refresh_token_id") is not None

        user = request.get("hass_user")
        user_id = getattr(user, "id", None) or (user.get("id") if isinstance(user, dict) else None)
        sanitized_query = {
            k: v for k, v in request.query.items()
            if k not in ("authSig", "api_key", "ApiKey", "token")
        }

        _LOGGER.debug(
            "Image request: entry=%s, item=%s, type=%s, user_id=%s, has_sig=%s, query=%s",
            entry_id, item_id, image_type,
            user_id,
            has_valid_signature,
            sanitized_query,
        )

        if not is_authenticated and not has_valid_signature:
            _LOGGER.warning("Unauthorized image request - no user session or valid signature")
            return web.Response(status=401, text="Unauthorized")

        if not is_valid_entry_id(entry_id):
            return web.Response(status=400, text="Invalid entry ID")
        if not is_valid_item_id(item_id):
            return web.Response(status=400, text="Invalid item ID")
        if image_type not in ALLOWED_IMAGE_TYPES:
            return web.Response(status=400, text="Invalid image type")

        width = request.query.get("width")
        height = request.query.get("height")
        # Default to WebP if format not specified (Standard 2026 practice)
        # WebP is supported by all relevant HA clients (Mobile, Chrome, Safari)
        format_type = request.query.get("format", "webp")

        # Default quality to 80 to save bandwidth
        quality = request.query.get("quality", "80")

        tag = request.query.get("tag")

        if (width and not width.isdigit()) or (height and not height.isdigit()) or (quality and not quality.isdigit()):
            return web.Response(status=400, text="Invalid query parameters")

        if format_type.lower() not in ALLOWED_IMAGE_FORMATS:
            return web.Response(status=400, text="Invalid image format")

        # Retrieve config entry (case-insensitive fallback for ULIDs modified by routers)
        entry = self.hass.config_entries.async_get_entry(entry_id)
        if not entry:
            for e in self.hass.config_entries.async_entries(DOMAIN):
                if e.entry_id.lower() == entry_id.lower():
                    entry = e
                    break

        if not entry:
            return web.Response(status=404, text="Instance not found")

        # Access runtime_data safely
        try:
            client = entry.runtime_data.library._api
        except AttributeError:
            return web.Response(status=404, text="Integration not loaded")

        if not client:
            return web.Response(status=404, text="API not available")


        params = {}
        if width: params["width"] = width
        if height: params["height"] = height
        if quality: params["quality"] = quality
        if tag: params["tag"] = tag
        
        # Force the requested format
        params["format"] = format_type

        # Fix: Ensure we correctly map 'Primary' to actual endpoint logic if needed
        # But for now, passing to Jellyfin as-is.
        
        url = f"{client.server_url}/Items/{item_id}/Images/{image_type}"
        
        prepared = False
        try:
            session = client.session
            async with session.get(
                url, 
                headers=client._headers, 
                params=params, 
                timeout=aiohttp.ClientTimeout(total=10)
            ) as resp:
                if resp.status != 200:
                    return web.Response(status=resp.status, text=resp.reason)
                
                response = web.StreamResponse(status=200, reason='OK')
                
                # Correct Content-Type based on format
                content_type = resp.headers.get("Content-Type", "image/jpeg")
                    
                response.headers["Content-Type"] = content_type
                if "Cache-Control" in resp.headers:
                    response.headers["Cache-Control"] = resp.headers["Cache-Control"]
                if "ETag" in resp.headers:
                    response.headers["ETag"] = resp.headers["ETag"]
                
                # If a tag is provided, we can cache aggressively (1 year) in private caches only
                if tag:
                    response.headers["Cache-Control"] = "private, max-age=31536000, immutable"
                
                await response.prepare(request)
                prepared = True
                
                # Increase chunk size to 64KB for better throughput
                async for chunk in resp.content.iter_chunked(65536):
                    await response.write(chunk)
                
                return response

        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            if prepared:
                return response
            raise
        except Exception as err:
            if prepared:
                _LOGGER.debug("Image request disconnected for %s: %s", item_id, err)
                return response
            _LOGGER.error("Image proxy error for %s: %s", item_id, err)
            return web.Response(status=500, text="Image proxy error")


class JellyHAStreamView(HomeAssistantView):
    """View to proxy Jellyfin media streams without exposing the API key."""

    url = "/api/jellyha/stream/{entry_id}/{item_id}"
    extra_urls = [
        "/api/jellyha/stream/{entry_id}/{item_id}/{filename}",
        "/api/jellyha/stream/{entry_id}/{media_type}/{item_id}/{filename}",
    ]
    name = "api:jellyha:stream"
    requires_auth = False

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize."""
        self.hass = hass

    async def head(
        self,
        request: web.Request,
        entry_id: str,
        item_id: str,
        media_type: str | None = None,
        filename: str | None = None,
    ) -> web.Response:
        """Handle HEAD stream request to inspect stream headers without streaming body."""
        return await self._handle_stream(request, entry_id, item_id, media_type, filename, is_head=True)

    async def get(
        self,
        request: web.Request,
        entry_id: str,
        item_id: str,
        media_type: str | None = None,
        filename: str | None = None,
    ) -> web.Response:
        """Handle GET stream request."""
        return await self._handle_stream(request, entry_id, item_id, media_type, filename, is_head=False)

    @staticmethod
    def _guess_audio_mime(filename: str | None) -> str:
        """Guess audio mime type from filename extension."""
        if filename:
            lower = filename.lower()
            if lower.endswith(".flac"):
                return "audio/flac"
            if lower.endswith(".mp3"):
                return "audio/mpeg"
            if lower.endswith((".m4a", ".aac")):
                return "audio/mp4"
            if lower.endswith((".ogg", ".oga")):
                return "audio/ogg"
            if lower.endswith(".wav"):
                return "audio/wav"
        return "audio/mpeg"

    async def _handle_stream(
        self,
        request: web.Request,
        entry_id: str,
        item_id: str,
        media_type: str | None = None,
        filename: str | None = None,
        is_head: bool = False,
    ) -> web.Response:
        """Handle stream request for both GET and HEAD."""
        is_authenticated = request.get("hass_user") is not None
        has_valid_signature = request.get("hass_refresh_token_id") is not None

        if not is_authenticated and not has_valid_signature:
            _LOGGER.warning("Unauthorized stream request for item %s", item_id)
            return web.Response(status=401, text="Unauthorized")

        if not is_valid_entry_id(entry_id):
            return web.Response(status=400, text="Invalid entry ID")

        # Handle 3-segment route if item_id was matched as media_type
        # e.g. /api/jellyha/stream/{entry_id}/{media_type}/{item_id}
        if item_id in ("Audio", "Videos"):
            media_type = item_id
            item_id = filename or ""
            filename = None

        if not item_id:
            return web.Response(status=400, text="Missing item_id")

        if not is_valid_item_id(item_id):
            return web.Response(status=400, text="Invalid item ID")

        # media_type can be in path or query parameters (fallback)
        if not media_type:
            media_type = request.query.get("media_type", "Videos")
        if media_type not in ALLOWED_MEDIA_TYPES:
            return web.Response(status=400, text="Invalid media_type")

        # Retrieve config entry
        entry = self.hass.config_entries.async_get_entry(entry_id)
        if not entry:
            for e in self.hass.config_entries.async_entries(DOMAIN):
                if e.entry_id.lower() == entry_id.lower():
                    entry = e
                    break

        if not entry:
            return web.Response(status=404, text=f"Instance not found for ID: {entry_id}")

        try:
            client = entry.runtime_data.library._api
        except AttributeError:
            return web.Response(status=404, text="Integration not loaded")

        if not client:
            return web.Response(status=404, text="API not available")

        url = f"{client.server_url}/{media_type}/{item_id}/stream?static=true"

        session = client.session
        req_headers = dict(client._headers)
        if "Range" in request.headers:
            req_headers["Range"] = request.headers["Range"]

        _LOGGER.info(
            "JellyHA stream %s: item=%s, media_type=%s, filename=%s, Range=%s, signed=%s",
            "HEAD" if is_head else "GET",
            item_id,
            media_type,
            filename,
            request.headers.get("Range"),
            bool(has_valid_signature),
        )

        if is_head:
            try:
                async with session.head(
                    url,
                    headers=req_headers,
                    timeout=aiohttp.ClientTimeout(total=10),
                ) as resp:
                    if resp.status not in (200, 206):
                        return web.Response(status=resp.status, text=resp.reason)

                    headers: dict[str, str] = {
                        "Access-Control-Allow-Origin": "*",
                        "Accept-Ranges": "bytes",
                    }
                    content_type = resp.headers.get("Content-Type")
                    if not content_type or content_type == "application/octet-stream":
                        if media_type == "Audio":
                            content_type = self._guess_audio_mime(filename)
                        else:
                            content_type = "video/mp4"
                    headers["Content-Type"] = content_type

                    for header_key in ("Content-Length", "Content-Range", "Last-Modified", "ETag"):
                        if header_key in resp.headers:
                            headers[header_key] = resp.headers[header_key]

                    if filename:
                        import urllib.parse
                        display_filename = re.sub(
                            r'[\x00-\x1f\x7f";\\]', "", urllib.parse.unquote(filename)
                        ).strip()
                        if display_filename:
                            headers["Content-Disposition"] = f'inline; filename="{display_filename}"'

                    return web.Response(status=resp.status, headers=headers)
            except Exception as err:
                _LOGGER.error("Stream HEAD error for %s: %s", item_id, err)
                return web.Response(status=500, text="Stream proxy error")

        prepared = False
        try:
            async with session.get(
                url,
                headers=req_headers,
                timeout=aiohttp.ClientTimeout(total=None),
            ) as resp:
                if resp.status not in (200, 206):
                    return web.Response(status=resp.status, text=resp.reason)

                response = web.StreamResponse(status=resp.status, reason=resp.reason)
                content_type = resp.headers.get("Content-Type")
                if not content_type or content_type == "application/octet-stream":
                    if media_type == "Audio":
                        content_type = self._guess_audio_mime(filename)
                    else:
                        content_type = "video/mp4"
                response.headers["Content-Type"] = content_type
                response.headers["Access-Control-Allow-Origin"] = "*"
                response.headers["Accept-Ranges"] = "bytes"
                for header_key in ("Content-Length", "Content-Range", "Last-Modified", "ETag"):
                    if header_key in resp.headers:
                        response.headers[header_key] = resp.headers[header_key]
                if filename:
                    import urllib.parse
                    display_filename = re.sub(
                        r'[\x00-\x1f\x7f";\\]', "", urllib.parse.unquote(filename)
                    ).strip()
                    if display_filename:
                        response.headers["Content-Disposition"] = f'inline; filename="{display_filename}"'

                await response.prepare(request)
                prepared = True

                async for chunk in resp.content.iter_chunked(65536):
                    await response.write(chunk)

                return response

        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            if prepared:
                return response
            raise
        except Exception as err:
            if prepared:
                _LOGGER.debug("Stream playback disconnected for %s: %s", item_id, err)
                return response
            _LOGGER.error("Stream proxy error for %s: %s", item_id, err)
            return web.Response(status=500, text="Stream proxy error")


class JellyHASubtitleView(HomeAssistantView):
    """View to proxy Jellyfin WebVTT subtitles without exposing the API key."""

    url = "/api/jellyha/subtitles/{entry_id}/{item_id}/{stream_index}"
    extra_urls = [
        "/api/jellyha/subtitles/{entry_id}/{item_id}/{stream_index}/{filename}",
    ]
    name = "api:jellyha:subtitles"
    requires_auth = False

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize."""
        self.hass = hass

    async def get(
        self,
        request: web.Request,
        entry_id: str,
        item_id: str,
        stream_index: str,
        filename: str | None = None,
    ) -> web.Response:
        """Handle subtitle request."""
        is_authenticated = request.get("hass_user") is not None
        has_valid_signature = request.get("hass_refresh_token_id") is not None

        if not is_authenticated and not has_valid_signature:
            _LOGGER.warning(
                "Unauthorized subtitle request for item %s, stream %s",
                item_id, stream_index
            )
            return web.Response(status=401, text="Unauthorized")

        if not is_valid_entry_id(entry_id):
            return web.Response(status=400, text="Invalid entry ID")

        if not is_valid_item_id(item_id):
            return web.Response(status=400, text="Invalid item ID")

        if not is_valid_stream_index(stream_index):
            return web.Response(status=400, text="Invalid stream index")

        media_source_id = request.query.get("media_source_id") or item_id
        if not is_valid_item_id(media_source_id):
            return web.Response(status=400, text="Invalid media_source_id")

        entry = self.hass.config_entries.async_get_entry(entry_id)
        if not entry:
            for e in self.hass.config_entries.async_entries(DOMAIN):
                if e.entry_id.lower() == entry_id.lower():
                    entry = e
                    break

        if not entry:
            return web.Response(status=404, text=f"Instance not found for ID: {entry_id}")

        try:
            client = entry.runtime_data.library._api
        except AttributeError:
            return web.Response(status=404, text="Integration not loaded")

        if not client:
            return web.Response(status=404, text="API not available")

        # In Jellyfin, the primary WebVTT path is /Videos/{itemId}/{mediaSourceId}/Subtitles/{index}/Stream.vtt
        url = f"{client.server_url}/Videos/{item_id}/{media_source_id}/Subtitles/{stream_index}/Stream.vtt"

        _LOGGER.debug(
            "Fetching subtitle from Jellyfin for item=%s, ms_id=%s, stream=%s: %s",
            item_id, media_source_id, stream_index, url
        )

        req_headers = {"Accept": "text/vtt, text/plain, */*"}
        if client._api_key:
            req_headers["X-Emby-Token"] = client._api_key

        try:
            session = client.session
            async with session.get(
                url,
                headers=req_headers,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                # If 404, fallback to 3-part URL without media_source_id
                if resp.status == 404:
                    fallback_url = f"{client.server_url}/Videos/{item_id}/Subtitles/{stream_index}/Stream.vtt"
                    _LOGGER.debug("Subtitle 404, retrying with fallback URL: %s", fallback_url)
                    async with session.get(
                        fallback_url,
                        headers=req_headers,
                        timeout=aiohttp.ClientTimeout(total=10),
                    ) as fb_resp:
                        if fb_resp.status != 200:
                            _LOGGER.warning("Subtitle fallback fetch failed with status %s: %s", fb_resp.status, fallback_url)
                            return web.Response(status=fb_resp.status, text=fb_resp.reason)
                        body = await fb_resp.read()
                        return web.Response(
                            body=body,
                            content_type="text/vtt",
                            charset="utf-8",
                            headers={
                                "Access-Control-Allow-Origin": "*",
                                "Cache-Control": "private, max-age=86400",
                            },
                        )

                if resp.status != 200:
                    _LOGGER.warning("Subtitle fetch from Jellyfin failed with status %s: %s", resp.status, url)
                    return web.Response(status=resp.status, text=resp.reason)

                body = await resp.read()
                return web.Response(
                    body=body,
                    content_type="text/vtt",
                    charset="utf-8",
                    headers={
                        "Access-Control-Allow-Origin": "*",
                        "Cache-Control": "private, max-age=86400",
                    },
                )
        except Exception as err:
            _LOGGER.exception("Subtitle proxy error for item %s, stream %s", item_id, stream_index)
            return web.Response(status=500, text="Subtitle proxy error")


class JellyHAHlsView(HomeAssistantView):
    """View to proxy Jellyfin HLS transcode streams using capability tokens."""

    url = "/api/jellyha/hls/{token}/{path:.*}"
    name = "api:jellyha:hls"
    requires_auth = False  # Authenticated via short-lived in-memory capability token

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize."""
        self.hass = hass

    async def head(self, request: web.Request, token: str, path: str) -> web.Response:
        """Handle HEAD requests for HLS playlists and segments without starting extra transcodes."""
        manager = self.hass.data.get(DOMAIN, {}).get("hls_manager")
        if not manager:
            return web.Response(status=503, text="HLS manager not initialized")

        if not path or ".." in path or path.startswith("/") or path.startswith("\\"):
            return web.Response(status=400, text="Invalid path")

        clean_path = path.split("?")[0].split("#")[0]
        session = manager.get_session(token)
        if not session:
            ext = ("." + clean_path.rsplit(".", 1)[-1].lower()) if "." in clean_path else ""
            if ext not in ALLOWED_HLS_EXTENSIONS:
                return web.Response(status=400, text="Invalid HLS file type")
            return web.Response(status=404, text="HLS session expired or invalid")

        is_alias = bool(getattr(session, "alias_path", None) and clean_path == session.alias_path)
        effective_path = (session.upstream_playlist or "master.m3u8") if is_alias else clean_path
        ext = ("." + effective_path.rsplit(".", 1)[-1].lower()) if "." in effective_path else ""
        if not is_alias and ext not in ALLOWED_HLS_EXTENSIONS:
            return web.Response(status=400, text="Invalid HLS file type")

        if effective_path.lower().startswith(("videos/", "audio/")):
            parts = effective_path.split("/")
            normalized_path_id = parts[1].replace("-", "").lower() if len(parts) > 1 else ""
            normalized_session_id = session.item_id.replace("-", "").lower()
            if len(parts) > 1 and normalized_path_id not in (normalized_session_id, "activeencodings"):
                return web.Response(status=403, text="Forbidden: Token item mismatch")

        if is_alias or ext == ".m3u8":
            content_type = "application/vnd.apple.mpegurl"
        elif ext in (".m4s", ".mp4"):
            content_type = "video/mp4"
        elif ext == ".mp3":
            content_type = "audio/mpeg"
        elif ext in (".vtt", ".webvtt"):
            content_type = "text/vtt"
        else:
            content_type = "video/mp2t"

        return web.Response(
            status=200,
            headers={
                "Content-Type": content_type,
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "no-cache",
            },
        )

    async def get(self, request: web.Request, token: str, path: str) -> web.Response:
        """Handle HLS playlist and segment requests."""
        manager = self.hass.data.get(DOMAIN, {}).get("hls_manager")
        if not manager:
            return web.Response(status=503, text="HLS manager not initialized")

        if not path or ".." in path or path.startswith("/") or path.startswith("\\"):
            return web.Response(status=400, text="Invalid path")

        clean_path = path.split("?")[0].split("#")[0]
        session = manager.get_session(token)
        if not session:
            ext = ("." + clean_path.rsplit(".", 1)[-1].lower()) if "." in clean_path else ""
            if ext not in ALLOWED_HLS_EXTENSIONS:
                return web.Response(status=400, text="Invalid HLS file type")
            return web.Response(status=404, text="HLS session expired or invalid")

        is_alias = bool(getattr(session, "alias_path", None) and clean_path == session.alias_path)
        effective_path = (session.upstream_playlist or "master.m3u8") if is_alias else path
        effective_clean_path = effective_path.split("?")[0].split("#")[0]
        ext = ("." + effective_clean_path.rsplit(".", 1)[-1].lower()) if "." in effective_clean_path else ""
        if not is_alias and ext not in ALLOWED_HLS_EXTENSIONS:
            return web.Response(status=400, text="Invalid HLS file type")

        params: dict[str, str] = {}
        if is_alias and getattr(session, "initial_params", None):
            params.update(session.initial_params)
        for k, v in request.query.items():
            if k != "authSig":
                params[k] = v
        params["api_key"] = session.api_key
        params["PlaySessionId"] = session.play_session_id
        if session.live_stream_id and "LiveStreamId" not in params:
            params["LiveStreamId"] = session.live_stream_id

        if effective_path.lower().startswith(("videos/", "audio/")):
            parts = effective_path.split("/")
            normalized_path_id = parts[1].replace("-", "").lower() if len(parts) > 1 else ""
            normalized_session_id = session.item_id.replace("-", "").lower()
            if len(parts) > 1 and normalized_path_id not in (normalized_session_id, "activeencodings"):
                return web.Response(status=403, text="Forbidden: Token item mismatch")
            target_url = f"{session.server_url}/{effective_path}"
        else:
            target_url = f"{session.server_url}/Videos/{session.item_id}/{effective_path}"

        is_playlist = is_alias or effective_clean_path.endswith(".m3u8")
        if not is_playlist or not effective_clean_path.lower().endswith("master.m3u8"):
            session.stream_started = True
        client_session = session.api.session

        if is_playlist:
            playlist_timeout = 45 if session.live_stream_id else 15
            try:
                async with client_session.get(
                    target_url,
                    params=params,
                    headers=session.api._headers,
                    timeout=aiohttp.ClientTimeout(total=playlist_timeout),
                ) as resp:
                    if resp.status != 200:
                        return web.Response(status=resp.status, text=resp.reason)
                    raw_text = await resp.text()

                # Rewrite playlist: strip api_key/ApiKey/token query parameters while preserving '?'
                cleaned_text = re.sub(r'&(api_key|ApiKey|token|Token)=[^&"\s\n]+', '', raw_text)
                cleaned_text = re.sub(r'\?(api_key|ApiKey|token|Token)=[^&"\s\n]+&', '?', cleaned_text)
                cleaned_text = re.sub(r'\?(api_key|ApiKey|token|Token)=[^&"\s\n]+', '', cleaned_text)
                cleaned_text = re.sub(r'(\?|\&)\s*$', '', cleaned_text, flags=re.MULTILINE)

                # Match both compact 32-hex and hyphenated UUID representations of session.item_id
                raw_hex = session.item_id.replace("-", "")
                if len(raw_hex) == 32:
                    hyphenated = (
                        f"{raw_hex[0:8]}-{raw_hex[8:12]}-{raw_hex[12:16]}-"
                        f"{raw_hex[16:20]}-{raw_hex[20:32]}"
                    )
                    item_id_pattern = rf"(?:{re.escape(raw_hex)}|{re.escape(hyphenated)})"
                else:
                    item_id_pattern = re.escape(session.item_id)

                # Normalize Emby's REST prefix on root-relative playlist URLs.
                # Absolute server URLs are handled below using the configured API root.
                if isinstance(session.api, EmbyApiClient):
                    api_prefix = urlsplit(session.server_url).path.rstrip("/")
                    prefixes = [re.escape(value) for value in {"/emby", api_prefix} if value]
                    if prefixes:
                        prefix_pattern = "|".join(sorted(prefixes, key=len, reverse=True))
                        cleaned_text = re.sub(
                            rf'(^|["\'])(?:{prefix_pattern})/Videos/',
                            r'\1/Videos/',
                            cleaned_text,
                            flags=re.IGNORECASE | re.MULTILINE,
                        )

                # Rewrite absolute Jellyfin server URLs and /Videos/ paths to token proxy routes
                if session.server_url:
                    cleaned_text = re.sub(
                        rf'{re.escape(session.server_url)}/Videos/{item_id_pattern}/',
                        "",
                        cleaned_text,
                        flags=re.IGNORECASE,
                    )
                    cleaned_text = re.sub(
                        rf'{re.escape(session.server_url)}/Videos/',
                        f"/api/jellyha/hls/{token}/Videos/",
                        cleaned_text,
                        flags=re.IGNORECASE,
                    )

                cleaned_text = re.sub(
                    rf'(["\']?)/Videos/{item_id_pattern}/',
                    rf'\1/api/jellyha/hls/{token}/',
                    cleaned_text,
                    flags=re.IGNORECASE,
                )
                cleaned_text = re.sub(
                    r'(["\']?)/Videos/',
                    rf'\1/api/jellyha/hls/{token}/Videos/',
                    cleaned_text,
                    flags=re.IGNORECASE,
                )

                return web.Response(
                    text=cleaned_text,
                    content_type="application/vnd.apple.mpegurl",
                    charset="utf-8",
                    headers={
                        "Access-Control-Allow-Origin": "*",
                        "Cache-Control": "no-cache",
                    },
                )
            except Exception as err:
                _LOGGER.error("Error proxying HLS playlist %s: %s", path, err)
                return web.Response(status=500, text="HLS proxy error")

        # Media segments (.ts / .m4s / .mp4 / .key) and progressive transcodes (stream.mp4 / stream.mp3)
        is_progressive_transcode = (
            params.get("Static", "").lower() == "false"
            or params.get("static", "").lower() == "false"
        )
        prepared = False
        try:
            req_headers = dict(session.api._headers)
            if "Range" in request.headers and not is_progressive_transcode:
                req_headers["Range"] = request.headers["Range"]

            async with client_session.get(
                target_url,
                params=params,
                headers=req_headers,
                timeout=aiohttp.ClientTimeout(total=None),
            ) as resp:
                if resp.status not in (200, 206):
                    return web.Response(status=resp.status, text=resp.reason)

                response = web.StreamResponse(status=resp.status, reason=resp.reason)
                fallback_ct = (
                    "video/mp4"
                    if ext in (".m4s", ".mp4")
                    else "audio/mpeg"
                    if ext == ".mp3"
                    else "video/mp2t"
                )
                response.headers["Content-Type"] = resp.headers.get("Content-Type", fallback_ct)
                response.headers["Access-Control-Allow-Origin"] = "*"
                if "Accept-Ranges" in resp.headers and not is_progressive_transcode:
                    response.headers["Accept-Ranges"] = resp.headers["Accept-Ranges"]
                if "Content-Length" in resp.headers:
                    response.headers["Content-Length"] = resp.headers["Content-Length"]
                if "Content-Range" in resp.headers:
                    response.headers["Content-Range"] = resp.headers["Content-Range"]

                await response.prepare(request)
                prepared = True

                async for chunk in resp.content.iter_chunked(65536):
                    session.touch()
                    await response.write(chunk)
                return response
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            if prepared:
                return response
            raise
        except Exception as err:
            if prepared:
                _LOGGER.debug("HLS segment streaming disconnected for %s: %s", path, err)
                return response
            _LOGGER.error("HLS segment streaming error for %s: %s", path, err)
            return web.Response(status=500, text="HLS proxy error")

