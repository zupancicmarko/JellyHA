"""JellyHA integration for Home Assistant."""
from __future__ import annotations

import logging
from typing import Any, TypeAlias

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant

from homeassistant.loader import async_get_integration
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.components.http import StaticPathConfig
from homeassistant.components.frontend import add_extra_js_url
import os

from .const import (
    DOMAIN,
    CONF_SERVER_URL,
    CONF_API_KEY,
    CONF_DEVICE_NAME,
    DEFAULT_DEVICE_NAME,
)
from .ws_client import JellyfinWebSocketClient
from .coordinator import JellyHALibraryCoordinator, JellyHASessionCoordinator
from .services import async_register_services
from .storage import JellyfinLibraryData
from .websocket import async_register_websocket
from .views import JellyHAImageView, JellyHAStreamView, JellyHASubtitleView, JellyHAHlsView
from .hls_manager import HlsSessionManager

_LOGGER = logging.getLogger(__name__)

from dataclasses import dataclass

@dataclass
class JellyHAData:
    """JellyHA data stored in the config entry."""
    library: JellyHALibraryCoordinator
    session: JellyHASessionCoordinator
    ws_client: JellyfinWebSocketClient

PLATFORMS: list[Platform] = [Platform.SENSOR, Platform.MEDIA_PLAYER]

# Type alias for the config entry
JellyHAConfigEntry: TypeAlias = ConfigEntry[JellyHAData]

__all__ = [
    "DOMAIN",
    "JellyHAConfigEntry",
    "JellyHAData",
    "async_setup_entry",
    "async_unload_entry",
    "async_reload_entry",
]






async def async_setup_entry(hass: HomeAssistant, entry: JellyHAConfigEntry) -> bool:
    """Set up JellyHA from a config entry."""
    integration = await async_get_integration(hass, DOMAIN)
    _LOGGER.info("Setting up JellyHA integration version %s", integration.version)
    storage = JellyfinLibraryData(hass, entry.entry_id)
    await storage.async_load()

    lib_coordinator = JellyHALibraryCoordinator(hass, entry, storage)
    await lib_coordinator.async_initialize_fast()

    # Initialize WebSocket Client
    session = async_get_clientsession(hass)
    server_url = entry.data.get(CONF_SERVER_URL)
    api_key = entry.data.get(CONF_API_KEY)
    device_name = entry.data.get(CONF_DEVICE_NAME, DEFAULT_DEVICE_NAME)
    
    # Ensure WebSocket deviceId matches the integration's authenticated session DeviceId
    ws_device_id = "jellyha"
    ws_client = JellyfinWebSocketClient(session, server_url, api_key, ws_device_id)

    # Initialize session coordinator (api is initialized in library coordinator)
    session_coordinator = JellyHASessionCoordinator(
        hass, entry, lib_coordinator._api, ws_client
    )
    # Start session coordinator refresh (non-blocking)
    await session_coordinator.async_config_entry_first_refresh()
    
    entry.runtime_data = JellyHAData(
        library=lib_coordinator,
        session=session_coordinator,
        ws_client=ws_client,
    )
    


    
    # Ensure integration-wide data and HLS session manager exist
    hass.data.setdefault(DOMAIN, {})
    if "hls_manager" not in hass.data[DOMAIN]:
        hass.data[DOMAIN]["hls_manager"] = HlsSessionManager(hass)

    # Register services and websocket
    await async_register_services(hass)
    async_register_websocket(hass)

    # Register static paths and proxy views only once per Home Assistant start
    if not hass.data.get(f"{DOMAIN}_views_registered"):
        static_path = os.path.join(os.path.dirname(__file__), "static")
        www_path = os.path.join(os.path.dirname(__file__), "www")
        await hass.http.async_register_static_paths([
            StaticPathConfig("/jellyha_static", static_path, False),
            StaticPathConfig("/jellyha", www_path, False)
        ])
        
        # Register image, stream, subtitle, and HLS proxy views
        hass.http.register_view(JellyHAImageView(hass))
        hass.http.register_view(JellyHAStreamView(hass))
        hass.http.register_view(JellyHASubtitleView(hass))
        hass.http.register_view(JellyHAHlsView(hass))
        
        # Register frontend cards and seek polyfill globally across all panels (e.g. Media Browser)
        add_extra_js_url(hass, f"/jellyha/jellyha-cards.js?v={integration.version}")
        
        # Register or update Lovelace dashboard resource with cache-busting version query
        await _async_register_lovelace_resource(hass, str(integration.version))

        hass.data[f"{DOMAIN}_views_registered"] = True
    


    # Remove deprecated v1.x sensor.jellyha_now_playing_* entities from entity registry
    _async_cleanup_legacy_now_playing_sensors(hass, entry)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Start WebSocket client
    await ws_client.start()

    # Run the initial full library refresh in the background so large libraries
    # never block Home Assistant startup or trigger the bootstrap stage 2 timeout
    if hasattr(entry, "async_create_background_task"):
        entry.async_create_background_task(
            hass,
            lib_coordinator.async_refresh(),
            f"{DOMAIN}_initial_library_refresh_{entry.entry_id}",
        )
    else:
        hass.async_create_task(lib_coordinator.async_refresh())

    # Listen for media events to trigger library refresh
    async def _handle_media_event(event):
        """Handle media events to trigger library refresh."""
        event_data = event.data
        event_type = event_data.get("type")
        
        # Only refresh on stop (or maybe pause if we want to be aggressive, but stop is key for Next Up)
        if event_type == "media_stop":
            _LOGGER.debug("Media stop event received, requesting library refresh for Next Up update")
            # We want to refresh the library to update "Next Up" list
            # A short delay might be needed for Jellyfin to update its internal state?
            # Let's try immediate first, coordinator handles debouncing usually if built-in, 
            # but here we force refresh.
            await lib_coordinator.async_request_refresh()

    entry.async_on_unload(
        hass.bus.async_listen(f"{DOMAIN}_event", _handle_media_event)
    )
    entry.async_on_unload(entry.add_update_listener(async_reload_entry))
    
    return True


async def async_unload_entry(hass: HomeAssistant, entry: JellyHAConfigEntry) -> bool:
    """Unload a config entry."""
    if unload_ok := await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        data = entry.runtime_data
        ws_client = data.ws_client
        if ws_client:
            await ws_client.stop()
        
        # Close API client session
        lib_coordinator = data.library
        if lib_coordinator and lib_coordinator._api:
            await lib_coordinator._api.close()
    
    return unload_ok


async def async_reload_entry(hass: HomeAssistant, entry: JellyHAConfigEntry) -> None:
    """Reload config entry."""
    await hass.config_entries.async_reload(entry.entry_id)


def _async_cleanup_legacy_now_playing_sensors(
    hass: HomeAssistant, entry: JellyHAConfigEntry
) -> None:
    """Remove retired v1.x sensor.jellyha_now_playing_* entities from the registry."""
    try:
        registry = er.async_get(hass)
        prefix = f"{entry.entry_id}_now_playing_"
        for entity_entry in list(er.async_entries_for_config_entry(registry, entry.entry_id)):
            if (
                entity_entry.domain == Platform.SENSOR
                and entity_entry.unique_id
                and entity_entry.unique_id.startswith(prefix)
            ):
                _LOGGER.info(
                    "Removing retired legacy Now Playing sensor %s (replaced by media_player.jellyha_user_*)",
                    entity_entry.entity_id,
                )
                registry.async_remove(entity_entry.entity_id)
    except Exception as err:
        _LOGGER.debug("Skipping legacy Now Playing sensor cleanup: %s", err)


async def _async_register_lovelace_resource(hass: HomeAssistant, version: str) -> None:
    """Register or update JellyHA cards in Lovelace resources with cache-busting version query."""
    try:
        lovelace_data = hass.data.get("lovelace")
        resources = getattr(lovelace_data, "resources", None)
        if resources is not None:
            if not getattr(resources, "loaded", False):
                await resources.async_load()
            target_url = f"/jellyha/jellyha-cards.js?v={version}"
            
            for item in resources.async_items():
                url = item.get("url", "")
                if url.startswith("/jellyha/jellyha-cards.js"):
                    if url != target_url:
                        _LOGGER.debug("Updating JellyHA Lovelace resource from %s to %s", url, target_url)
                        await resources.async_update_item(item["id"], {"res_type": "module", "url": target_url})
                    return
            
            _LOGGER.info("Registering JellyHA Lovelace resource: %s", target_url)
            await resources.async_create_item({"res_type": "module", "url": target_url})
    except Exception as err:
        _LOGGER.warning("Could not automatically register Lovelace resource: %s", err)

