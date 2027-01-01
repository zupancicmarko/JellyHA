"""Report Home Assistant-initiated Cast playback back to Jellyfin.

When JellyHA casts an item with ``play_on_chromecast``, the Cast device only
fetches the stream: it never talks to the Jellyfin session API (unlike the
official Jellyfin Cast receiver). As a result the playback is invisible in
Jellyfin (no active session, no "Now Playing", ``active_sessions`` stays 0).

``CastPlaybackReporter`` follows the target ``media_player`` entity and reports
``/Sessions/Playing``, ``/Sessions/Playing/Progress`` and
``/Sessions/Playing/Stopped`` on its behalf, using one Jellyfin device per Cast
entity so several Cast devices show up as separate sessions.
"""
from __future__ import annotations

import logging
import uuid
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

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
PROGRESS_INTERVAL = timedelta(seconds=30)
START_TIMEOUT_SECONDS = 90
ACTIVE_STATES = ("playing", "paused", "buffering")
TICKS_PER_SECOND = 10_000_000


def play_session_id_from_url(media_url: str) -> str:
    """Reuse the PlaySessionId of the stream URL so Jellyfin links the transcode job."""
    values = parse_qs(urlparse(media_url).query).get("PlaySessionId")
    return values[0] if values and values[0] else uuid.uuid4().hex


def _url_path(url: str) -> str:
    """Compare media by path only: HA may add or re-sign query parameters."""
    return urlparse(url).path


def play_method_from_url(media_url: str) -> str:
    """JellyHA HLS / progressive transcodes go through /api/jellyha/hls/."""
    return "Transcode" if "/api/jellyha/hls/" in media_url else "DirectPlay"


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
    ) -> None:
        self._hass = hass
        self._api = api
        self.entity_id = entity_id
        self._item_id = item_id
        self._media_url = media_url
        self._media_source_id = media_source_id or item_id
        self._play_session_id = play_session_id_from_url(media_url)
        self._play_method = play_method_from_url(media_url)
        self._device_name = device_name or entity_id
        self._device_id = f"jellyha-cast-{entity_id.split('.', 1)[-1]}"
        self._started = False
        self._stopped = False
        self._is_paused = False
        self._position = 0.0
        self._unsubs: list[Any] = []

    def _headers(self) -> dict[str, str]:
        auth = (
            'MediaBrowser Client="Home Assistant", '
            f'Device="{self._device_name.replace(chr(34), "")}", '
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
            "PositionTicks": int(self._position * TICKS_PER_SECOND),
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
        attrs = state.attributes
        position = attrs.get("media_position")
        if position is None:
            return
        position = float(position)
        updated_at = attrs.get("media_position_updated_at")
        if state.state == "playing" and updated_at is not None:
            if isinstance(updated_at, str):
                updated_at = dt_util.parse_datetime(updated_at)
            if updated_at is not None:
                position += max(0.0, (dt_util.utcnow() - updated_at).total_seconds())
        duration = attrs.get("media_duration")
        if duration:
            position = min(position, float(duration))
        self._position = position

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

    async def async_stop(self) -> None:
        """Report Stopped (if playback had started) and stop following the entity."""
        if self._stopped:
            return
        self._stopped = True
        self._detach()
        if self._started:
            await self._post("/Sessions/Playing/Stopped")

    async def _async_on_start_timeout(self, _now: Any) -> None:
        if not self._started:
            _LOGGER.debug("Cast on %s never started playing; not reporting to Jellyfin", self.entity_id)
            self._stopped = True
            self._detach()

    async def _async_on_interval(self, _now: Any) -> None:
        state = self._hass.states.get(self.entity_id)
        if self._started and state is not None and state.state in ACTIVE_STATES:
            self._update_position(state)
            await self._post("/Sessions/Playing/Progress", EventName="TimeUpdate")

    async def _async_on_state(self, event: Event) -> None:
        state = event.data.get("new_state")
        if self._stopped:
            return

        # Another media was loaded on the device: this playback is over.
        content_id = state.attributes.get("media_content_id") if state is not None else None
        if self._started and content_id and _url_path(content_id) != _url_path(self._media_url):
            await self.async_stop()
            return

        if state is None or state.state not in ACTIVE_STATES:
            # Before the first "playing" the Cast entity may briefly be idle while loading.
            if self._started or (state is not None and state.state == "off"):
                await self.async_stop()
            return

        self._update_position(state)
        paused = state.state == "paused"

        if not self._started:
            if state.state == "playing":
                self._started = True
                self._is_paused = False
                await self._post("/Sessions/Playing")
            return

        if paused != self._is_paused:
            self._is_paused = paused
            await self._post("/Sessions/Playing/Progress", EventName="Pause" if paused else "Unpause")


async def async_track_cast_playback(
    hass: HomeAssistant,
    api: Any,
    entity_id: str,
    item_id: str,
    media_url: str,
    media_source_id: str | None = None,
) -> CastPlaybackReporter:
    """Replace any reporter on ``entity_id`` with a new one for this playback."""
    reporters: dict[str, CastPlaybackReporter] = hass.data.setdefault(DOMAIN, {}).setdefault(
        DATA_CAST_REPORTERS, {}
    )
    previous = reporters.pop(entity_id, None)
    if previous is not None:
        await previous.async_stop()

    state = hass.states.get(entity_id)
    device_name = state.attributes.get("friendly_name") if state is not None else None
    reporter = CastPlaybackReporter(
        hass, api, entity_id, item_id, media_url, media_source_id, device_name
    )
    reporters[entity_id] = reporter
    reporter.async_start()
    return reporter


async def async_stop_all_cast_reporters(hass: HomeAssistant) -> None:
    """Report Stopped for every tracked Cast playback (used on unload)."""
    reporters: dict[str, CastPlaybackReporter] = hass.data.get(DOMAIN, {}).get(DATA_CAST_REPORTERS, {})
    for reporter in list(reporters.values()):
        await reporter.async_stop()
