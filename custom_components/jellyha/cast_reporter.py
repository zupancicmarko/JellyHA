"""Report Home Assistant-initiated Cast playback back to Jellyfin.

When JellyHA casts an item with ``play_on_chromecast`` (or a video playlist via
``play_playlist``), the Cast device only fetches the stream: it never talks to
the Jellyfin session API (unlike the official Jellyfin Cast receiver). As a
result the playback is invisible in Jellyfin (no active session, no
"Now Playing", ``active_sessions`` stays 0).

``CastPlaybackReporter`` follows the target ``media_player`` entity and reports
``/Sessions/Playing``, ``/Sessions/Playing/Progress`` and
``/Sessions/Playing/Stopped`` on its behalf, using one Jellyfin device per Cast
entity so several Cast devices show up as separate sessions.
"""
from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta, timezone
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

from homeassistant.core import Event, HomeAssistant
from homeassistant.helpers.event import (
    async_call_later,
    async_track_state_change_event,
    async_track_time_interval,
)
from homeassistant.util import dt as dt_util

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

DATA_CAST_REPORTERS = "cast_reporters"
CAST_DEVICE_ID_PREFIX = "jellyha-cast-"
PROGRESS_INTERVAL = timedelta(seconds=30)
START_TIMEOUT_SECONDS = 90
ACTIVE_STATES = ("playing", "paused", "buffering")
TICKS_PER_SECOND = 10_000_000
_HLS_TOKEN_RE = re.compile(r"/api/jellyha/hls/([A-Za-z0-9_-]+)/")


def play_session_id_from_url(media_url: str) -> str:
    """Reuse the PlaySessionId of the stream URL so Jellyfin links the transcode job."""
    values = parse_qs(urlparse(media_url).query).get("PlaySessionId")
    return values[0] if values and values[0] else uuid.uuid4().hex


def _url_path(url: str) -> str:
    """Compare media by path only: HA may add or re-sign query parameters."""
    return urlparse(url).path


def _hls_token_from_url(media_url: str) -> str | None:
    """Extract the JellyHA HLS capability token from a proxied URL, if any."""
    match = _HLS_TOKEN_RE.search(media_url or "")
    return match.group(1) if match else None


def play_method_from_url(media_url: str) -> str:
    """JellyHA HLS / progressive transcodes go through /api/jellyha/hls/."""
    return "Transcode" if "/api/jellyha/hls/" in media_url else "DirectPlay"


def _encode_device_header_value(device_name: Any) -> str:
    """Sanitize and percent-encode a Cast friendly name for HTTP Authorization headers.

    aiohttp encodes HTTP headers using latin-1, so raw Unicode names (e.g. č/š/ž,
    em-dash, emoji) raise UnicodeEncodeError. Keeping common ASCII punctuation
    readable preserves clean names in Jellyfin while escaping quotes, backslashes,
    control characters, and non-ASCII text.
    """
    raw = "" if device_name is None else str(device_name)
    cleaned = re.sub(r'[\x00-\x1f\x7f"\\]', "", raw).strip()
    if not cleaned:
        return "Cast"
    return quote(cleaned, safe=" -_.()'")


class CastPlaybackReporter:
    """Mirror one Cast playback into a Jellyfin playback session."""

    def __init__(
        self,
        hass: HomeAssistant,
        api: Any,
        entity_id: str,
        item_id: str,
        media_url: str,
        media_source_id: str | None = None,
        device_name: str | None = None,
        *,
        entry_id: str | None = None,
        duration_seconds: float | None = None,
        on_finished: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._hass = hass
        self._api = api
        self.entity_id = entity_id
        self.entry_id = entry_id
        self._item_id = item_id
        self._media_url = media_url
        self._media_source_id = media_source_id or item_id
        self._play_session_id = play_session_id_from_url(media_url)
        self._play_method = play_method_from_url(media_url)
        self._hls_token = _hls_token_from_url(media_url)
        self._device_name = device_name or entity_id
        self._device_id = f"{CAST_DEVICE_ID_PREFIX}{entity_id.split('.', 1)[-1]}"
        self._duration_seconds = float(duration_seconds) if duration_seconds and duration_seconds > 0 else None
        self._on_finished = on_finished
        self._started = False
        self._stopped = False
        self._is_paused = False
        self._position = 0.0
        self._unsubs: list[Any] = []

    def _headers(self) -> dict[str, str]:
        safe_device = _encode_device_header_value(self._device_name)
        auth = (
            'MediaBrowser Client="Home Assistant", '
            f'Device="{safe_device}", '
            f'DeviceId="{self._device_id}", '
            'Version="1.0.0"'
        )
        token = getattr(self._api, "api_key", None)
        if token:
            auth += f', Token="{token}"'
        return {"Authorization": auth, "X-Emby-Authorization": auth}

    def _payload(self, **extra: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ItemId": self._item_id,
            "MediaSourceId": self._media_source_id,
            "PlaySessionId": self._play_session_id,
            "PlayMethod": self._play_method,
            "CanSeek": True,
            "IsPaused": self._is_paused,
            "PositionTicks": max(0, int(self._position * TICKS_PER_SECOND)),
        }
        payload.update(extra)
        return payload

    async def _post(self, endpoint: str, **extra: Any) -> None:
        try:
            await self._api._request(
                "POST", endpoint, json=self._payload(**extra), headers=self._headers()
            )
        except Exception as err:
            _LOGGER.debug("Cast playback report %s failed for %s: %s", endpoint, self.entity_id, err)

    def _update_position(self, state: Any) -> None:
        if state is None:
            return
        attrs = getattr(state, "attributes", None) or {}
        raw_position = attrs.get("media_position")
        if raw_position is None:
            return
        try:
            position = float(raw_position)
        except (TypeError, ValueError):
            return
        if position < 0:
            position = 0.0

        updated_at = attrs.get("media_position_updated_at")
        if getattr(state, "state", None) == "playing" and updated_at is not None:
            try:
                if isinstance(updated_at, str):
                    updated_at = dt_util.parse_datetime(updated_at)
                if updated_at is not None:
                    now = dt_util.utcnow()
                    if updated_at.tzinfo is None and now.tzinfo is not None:
                        updated_at = updated_at.replace(tzinfo=timezone.utc)
                    elif updated_at.tzinfo is not None and now.tzinfo is None:
                        now = now.replace(tzinfo=timezone.utc)
                    position += max(0.0, (now - updated_at).total_seconds())
            except (TypeError, ValueError):
                pass

        raw_duration = attrs.get("media_duration")
        duration = self._duration_seconds
        if raw_duration is not None:
            try:
                parsed_duration = float(raw_duration)
                if parsed_duration > 0:
                    duration = parsed_duration
                    self._duration_seconds = parsed_duration
            except (TypeError, ValueError):
                pass

        if duration:
            position = min(position, duration)
        self._position = position

    def _reached_natural_end(self) -> bool:
        """Return True if playback reached near the end of the media duration."""
        if not self._duration_seconds or self._duration_seconds <= 0:
            return False
        threshold = min(60.0, max(2.0, self._duration_seconds * 0.05))
        return self._position >= max(0.0, self._duration_seconds - threshold)

    def async_start(self) -> None:
        """Start following the Cast entity."""
        self._unsubs.append(
            async_track_state_change_event(self._hass, [self.entity_id], self._async_on_state)
        )
        self._unsubs.append(
            async_track_time_interval(self._hass, self._async_on_interval, PROGRESS_INTERVAL)
        )
        self._unsubs.append(
            async_call_later(self._hass, START_TIMEOUT_SECONDS, self._async_on_start_timeout)
        )

    def _detach(self) -> None:
        for unsub in self._unsubs:
            unsub()
        self._unsubs.clear()
        reporters = self._hass.data.get(DOMAIN, {}).get(DATA_CAST_REPORTERS, {})
        if reporters.get(self.entity_id) is self:
            reporters.pop(self.entity_id, None)

    async def _terminate_hls_if_active(self) -> None:
        """Kill any linked HLS FFmpeg transcode immediately without double-reporting Stopped."""
        if not self._hls_token:
            return
        manager = self._hass.data.get(DOMAIN, {}).get("hls_manager")
        if not manager or not hasattr(manager, "terminate_session"):
            return
        try:
            await manager.terminate_session(self._hls_token, report_stopped=False)
        except TypeError:
            # Compatibility if a mocked/custom manager lacks report_stopped kwarg
            _LOGGER.debug("HLS manager does not support report_stopped=False; skipping early reap")
        except Exception as err:
            _LOGGER.debug("Could not terminate HLS session %s on cast stop: %s", self._hls_token, err)

    async def async_stop(self) -> None:
        """Report Stopped (if playback had started) and stop following the entity."""
        if self._stopped:
            return
        self._stopped = True
        self._detach()
        if self._started:
            await self._post("/Sessions/Playing/Stopped")
        await self._terminate_hls_if_active()

    async def _async_on_start_timeout(self, _now: Any) -> None:
        if not self._started:
            _LOGGER.debug("Cast on %s never started playing; not reporting to Jellyfin", self.entity_id)
            self._stopped = True
            self._detach()
            await self._terminate_hls_if_active()

    async def _async_on_interval(self, _now: Any) -> None:
        state = self._hass.states.get(self.entity_id)
        if self._started and state is not None and state.state in ACTIVE_STATES:
            self._update_position(state)
            await self._post("/Sessions/Playing/Progress", EventName="TimeUpdate")

    async def _async_on_state(self, event: Event) -> None:
        state = event.data.get("new_state")
        old_state = event.data.get("old_state")
        if self._stopped:
            return

        content_id = state.attributes.get("media_content_id") if state is not None else None
        is_other_media = bool(content_id and _url_path(content_id) != _url_path(self._media_url))

        # Another media was loaded on the device: this playback is over (or hasn't loaded yet).
        if is_other_media:
            if self._started:
                self._update_position(old_state)
                await self.async_stop()
            return

        if state is None or state.state not in ACTIVE_STATES:
            # Before the first "playing" the Cast entity may briefly be idle while loading.
            if self._started or (state is not None and state.state == "off"):
                self._update_position(old_state)
                natural_end = (
                    self._started
                    and state is not None
                    and state.state == "idle"
                    and self._reached_natural_end()
                )
                on_finished = self._on_finished if natural_end else None
                await self.async_stop()
                if on_finished is not None:
                    active_reporters = self._hass.data.get(DOMAIN, {}).get(DATA_CAST_REPORTERS, {})
                    if self.entity_id in active_reporters:
                        return
                    try:
                        await on_finished()
                    except Exception as err:
                        _LOGGER.warning("Cast on_finished callback failed for %s: %s", self.entity_id, err)
            return

        self._update_position(state)

        if not self._started:
            if state.state == "playing":
                self._started = True
                self._is_paused = False
                await self._post("/Sessions/Playing")
            return

        # Ignore "buffering" for pause transitions so paused -> buffering -> paused
        # does not emit spurious Unpause / Pause progress events.
        if state.state in ("playing", "paused"):
            paused = state.state == "paused"
            if paused != self._is_paused:
                self._is_paused = paused
                await self._post(
                    "/Sessions/Playing/Progress",
                    EventName="Pause" if paused else "Unpause",
                )


async def async_track_cast_playback(
    hass: HomeAssistant,
    api: Any,
    entity_id: str,
    item_id: str,
    media_url: str,
    media_source_id: str | None = None,
    *,
    entry_id: str | None = None,
    duration_seconds: float | None = None,
    on_finished: Callable[[], Awaitable[None]] | None = None,
) -> CastPlaybackReporter:
    """Replace any reporter on ``entity_id`` with a new one for this playback."""
    reporters: dict[str, CastPlaybackReporter] = hass.data.setdefault(DOMAIN, {}).setdefault(
        DATA_CAST_REPORTERS, {}
    )
    previous = reporters.pop(entity_id, None)

    state = hass.states.get(entity_id)
    device_name = state.attributes.get("friendly_name") if state is not None else None
    reporter = CastPlaybackReporter(
        hass,
        api,
        entity_id,
        item_id,
        media_url,
        media_source_id,
        device_name,
        entry_id=entry_id,
        duration_seconds=duration_seconds,
        on_finished=on_finished,
    )
    # Claim the slot before awaiting previous.async_stop() so concurrent casts on
    # the same entity cannot leave an earlier reporter orphaned and subscribed.
    reporters[entity_id] = reporter

    if previous is not None:
        await previous.async_stop()

    if reporters.get(entity_id) is not reporter:
        return reporter

    reporter.async_start()

    # If the Cast entity already transitioned to playing during play_media(blocking=True),
    # process that state immediately so the initial /Sessions/Playing report isn't missed.
    current_state = hass.states.get(entity_id)
    if current_state is not None and getattr(current_state, "state", None) == "playing":
        current_content_id = (getattr(current_state, "attributes", None) or {}).get("media_content_id")
        if current_content_id and _url_path(current_content_id) == _url_path(media_url):
            await reporter._async_on_state(
                SimpleNamespace(data={"new_state": current_state, "old_state": None})  # type: ignore[arg-type]
            )

    return reporter


async def async_stop_cast_reporters(
    hass: HomeAssistant, entry_id: str | None = None
) -> None:
    """Report Stopped for tracked Cast playbacks, optionally scoped to one config entry."""
    reporters: dict[str, CastPlaybackReporter] = hass.data.get(DOMAIN, {}).get(DATA_CAST_REPORTERS, {})
    for reporter in list(reporters.values()):
        if entry_id is not None and reporter.entry_id != entry_id:
            continue
        await reporter.async_stop()


async def async_stop_all_cast_reporters(hass: HomeAssistant) -> None:
    """Report Stopped for every tracked Cast playback."""
    await async_stop_cast_reporters(hass, entry_id=None)
