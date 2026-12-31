"""Emby-specific differences, reusing JellyHA's shared Jellyfin client contract."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import aiohttp

from .api import JellyfinApiClient, JellyfinApiError, JellyfinConnectionError
from .const import DEFAULT_API_TIMEOUT, SERVER_TYPE_EMBY, SERVER_TYPE_JELLYFIN

# Emby returns these DTO properties without requesting them as ItemFields.
# UserData is controlled separately by EnableUserData.
_IMPLICIT_FIELDS = frozenset({
    "RunTimeTicks", "CommunityRating", "UserData", "RemoteTrailers",
    "AlbumArtist", "Artists", "ParentIndexNumber", "IndexNumber",
    "SeriesName", "SeriesId", "SeasonName", "SeasonId",
    "SeriesPrimaryImageTag", "BackdropImageTags", "ParentBackdropImageTags",
    "ParentBackdropItemId", "ChildCount", "Album", "OfficialRating",
    "ProductionYear", "PremiereDate", "Container", "ExternalUrls",
    "SeasonUserData", "CumulativeRunTimeTicks",
})


def identify_server(info: Any) -> str | None:
    """Identify a server by public product metadata, not its name or port."""
    if not isinstance(info, dict):
        return None
    product = str(info.get("ProductName") or "").strip().lower()
    if product:
        if product == "emby" or product.startswith("emby server"):
            return SERVER_TYPE_EMBY
        if product == "jellyfin" or product.startswith("jellyfin server"):
            return SERVER_TYPE_JELLYFIN
        return None
    # Some Emby releases omit ProductName. Use known version families only
    # when there is also a server ID; never guess from an arbitrary response.
    if not info.get("Id"):
        return None
    version = str(info.get("Version") or "")
    if re.fullmatch(r"[45]\.[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+].*)?", version):
        return SERVER_TYPE_EMBY
    if re.fullmatch(r"(?:10|11|12)\.[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+].*)?", version):
        return SERVER_TYPE_JELLYFIN
    return None


def emby_web_root(url: str) -> str:
    """Strip the REST suffix but preserve a reverse-proxy path."""
    root = url.strip().rstrip("/")
    return root[:-5] if root.lower().endswith("/emby") else root


def emby_api_root(url: str) -> str:
    """Return Emby's canonical REST base, accepting a URL already ending /emby."""
    root = emby_web_root(url)
    parts = urlsplit(root)
    if (parts.scheme not in ("http", "https") or not parts.hostname
            or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment):
        raise JellyfinConnectionError("Enter a valid HTTP(S) Emby server URL without credentials or query parameters")
    return root + "/emby"


def segments_from_chapters(chapters: list[dict], runtime: int | None) -> list[dict]:
    """Convert native Emby markers; do not infer missing intro boundaries."""
    segments: list[dict] = []
    starts: dict[str, int] = {}
    markers = {
        "introstart": ("Intro", True), "introend": ("Intro", False),
        "creditsstart": ("Outro", True), "creditsend": ("Outro", False),
        "commercialsstart": ("Commercial", True), "commercialsend": ("Commercial", False),
    }
    valid_chapters = [
        chapter for chapter in chapters
        if isinstance(chapter, dict)
        and isinstance(chapter.get("StartPositionTicks"), int)
        and chapter["StartPositionTicks"] >= 0
    ]
    for chapter in sorted(valid_chapters, key=lambda x: x["StartPositionTicks"]):
        marker = markers.get(str(chapter.get("MarkerType") or "").lower())
        if not marker:
            continue
        kind, start = marker
        tick = chapter["StartPositionTicks"]
        if start:
            starts[kind] = tick
        elif kind in starts:
            begin = starts.pop(kind)
            if tick > begin:
                segments.append({"Type": kind, "StartTicks": begin, "EndTicks": tick})
    if isinstance(runtime, int) and "Outro" in starts and runtime > starts["Outro"]:
        segments.append({"Type": "Outro", "StartTicks": starts["Outro"], "EndTicks": runtime})
    return sorted(segments, key=lambda x: x["StartTicks"])


class EmbyApiClient(JellyfinApiClient):
    """Emby adapter with the same public interface as JellyfinApiClient."""

    server_brand = "Emby"
    _auth_scheme = "Emby"
    _allow_auth_redirects = False

    def __init__(
        self,
        server_url: str,
        session: aiohttp.ClientSession,
        api_key: str | None = None,
        timeout: int | float = DEFAULT_API_TIMEOUT,
        *,
        user_id: str | None = None,
    ) -> None:
        super().__init__(emby_api_root(server_url), session, api_key, timeout)
        self._user_id = user_id

    @property
    def _headers(self) -> dict[str, str]:
        headers = super()._headers
        headers.pop("X-MediaBrowser-Token", None)
        if self._user_id and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", str(self._user_id)):
            # The user ID comes from the authenticated server or saved entry.
            auth = headers["Authorization"] + f', UserId="{self._user_id}"'
            headers["Authorization"] = auth
            headers["X-Emby-Authorization"] = auth
        return headers

    async def _decode_response(self, response: aiohttp.ClientResponse, method: str) -> Any:
        if 300 <= response.status < 400:
            raise JellyfinConnectionError("Unexpected Emby redirect; configure the final server URL")
        if method != "GET" and not (await response.read()).strip():
            return None
        return await super()._decode_response(response, method)

    async def _request(
        self, method: str, endpoint: str, timeout: int | float | None = None, **kwargs: Any
    ) -> Any:
        """Adapt route and query differences before using the shared transport."""
        if (not endpoint.startswith("/") or endpoint.startswith("//")
                or any(part in (".", "..") for part in unquote(endpoint).split("/"))
                or "\\" in unquote(endpoint) or "?" in endpoint or "#" in endpoint):
            raise ValueError("Invalid Emby API endpoint")
        originals = kwargs.get("params")
        params = dict(originals) if isinstance(originals, dict) else {}
        user_id = params.get("UserId") or params.get("userId")

        if method == "GET" and endpoint == "/Users":
            endpoint = "/Users/Query"
        elif method == "GET" and endpoint == "/UserViews" and user_id:
            endpoint = f"/Users/{quote(str(user_id), safe='')}/Views"
            params.pop("UserId", None)
            params.pop("userId", None)
        elif (method == "GET" and user_id and endpoint != "/Items/Counts"
              and re.fullmatch(r"/Items/[^/]+", endpoint)):
            endpoint = f"/Users/{quote(str(user_id), safe='')}/Items/{endpoint.rsplit('/', 1)[-1]}"
            params.pop("UserId", None)
            params.pop("userId", None)
        elif user_id and method in ("POST", "DELETE"):
            for jellyfin_route, emby_route in (
                ("/UserFavoriteItems/", "FavoriteItems"),
                ("/UserPlayedItems/", "PlayedItems"),
            ):
                if endpoint.startswith(jellyfin_route):
                    item_id = endpoint[len(jellyfin_route):]
                    endpoint = f"/Users/{quote(str(user_id), safe='')}/{emby_route}/{item_id}"
                    params.pop("UserId", None)
                    params.pop("userId", None)
                    break

        if method == "POST" and re.fullmatch(r"/Sessions/[^/]+/Playing/TogglePause", endpoint):
            endpoint = endpoint.removesuffix("TogglePause") + "PlayPause"
        # Emby documents the seek position in the PlaystateRequest body.
        if method == "POST" and re.fullmatch(r"/Sessions/[^/]+/Playing/Seek", endpoint):
            if "SeekPositionTicks" in params:
                kwargs["json"] = {**(kwargs.get("json") or {}), "SeekPositionTicks": params.pop("SeekPositionTicks")}

        if "Fields" in params:
            fields = str(params["Fields"]).split(",")
            if "UserData" in fields:
                params["EnableUserData"] = "true"
            fields = [field for field in fields if field not in _IMPLICIT_FIELDS]
            if fields:
                params["Fields"] = ",".join(fields)
            else:
                params.pop("Fields")
        if originals is not None:
            kwargs["params"] = params if isinstance(originals, dict) else originals
        elif params:
            kwargs["params"] = params
        # Do not forward authentication headers to a redirected host.
        kwargs["allow_redirects"] = False
        return await super()._request(method, endpoint, timeout=timeout, **kwargs)

    async def validate_connection(self) -> dict[str, Any]:
        info = await super().validate_connection()
        if identify_server(info) != SERVER_TYPE_EMBY:
            raise JellyfinConnectionError("The configured server did not identify itself as Emby")
        return info

    async def get_users(self) -> list[dict[str, Any]]:
        result = await super().get_users()
        return result.get("Items", []) if isinstance(result, dict) else (result or [])

    def get_jellyfin_url(self, item_id: str) -> str:
        # Keep the existing public method and frontend field name for compatibility.
        return f"{emby_web_root(self.server_url)}/web/index.html#!/item?id={quote(str(item_id), safe='')}"

    async def get_media_segments(self, item_id: str) -> list[dict]:
        if not self._user_id:
            return []
        try:
            item = await self.get_item(self._user_id, item_id)
            if isinstance(item, dict):
                return segments_from_chapters(item.get("Chapters") or [], item.get("RunTimeTicks"))
        except JellyfinApiError:
            pass
        return []

    async def get_storage_info(self) -> dict[str, Any] | None:
        """No documented Emby equivalent for Jellyfin's storage-capacity API."""
        return None
