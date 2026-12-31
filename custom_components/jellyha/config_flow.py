"""Config flow for JellyHA integration."""
from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResult
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .api import (
    JellyfinApiClient,
    JellyfinApiError,
    JellyfinAuthError,
    JellyfinConnectionError,
)
from .emby_api import EmbyApiClient, emby_web_root, identify_server
from .const import (
    CONF_API_KEY,
    CONF_API_TIMEOUT,
    CONF_AUTH_METHOD,
    CONF_DEVICE_NAME,
    CONF_DEVICE_NAMES,
    CONF_DEVICE_PLAYERS,
    CONF_ENABLE_LIVE_TV,
    CONF_INCLUDE_MEDIA_STREAMS,
    CONF_LIBRARIES,
    CONF_PASSWORD,
    CONF_REFRESH_INTERVAL,
    CONF_SERVER_URL,
    CONF_SERVER_TYPE,
    SERVER_TYPE_AUTO,
    SERVER_TYPE_EMBY,
    SERVER_TYPE_JELLYFIN,
    server_display_name,
    CONF_EXTERNAL_URL,
    CONF_INSTANCE_LABEL,
    CONF_USER_ID,
    CONF_USERNAME,
    DEFAULT_DEVICE_NAME,
    DEFAULT_ENABLE_LIVE_TV,
    DEFAULT_INCLUDE_MEDIA_STREAMS,
    DEFAULT_REFRESH_INTERVAL,
    DEFAULT_API_TIMEOUT,
    DOMAIN,
    REFRESH_INTERVAL_OPTIONS,
    migrate_refresh_interval,
)

_LOGGER = logging.getLogger(__name__)





def _client_type(server_type: str) -> type[JellyfinApiClient]:
    """Select the adapter without changing the existing Jellyfin default."""
    return EmbyApiClient if server_type == SERVER_TYPE_EMBY else JellyfinApiClient


async def async_probe_server(hass, url: str, server_type: str = SERVER_TYPE_AUTO) -> tuple[str, str]:
    """Detect the server by public metadata before sending any credentials."""
    url = url.strip().rstrip("/")
    urls_to_try = [url] if url.startswith(("http://", "https://")) else [
        f"https://{url}", f"http://{url}"
    ]
    session = async_get_clientsession(hass)
    types = (SERVER_TYPE_JELLYFIN, SERVER_TYPE_EMBY) if server_type == SERVER_TYPE_AUTO else (server_type,)

    for try_url in urls_to_try:
        for candidate in types:
            try:
                api = _client_type(candidate)(try_url, session=session, timeout=8)
                info = await api.validate_connection()
                detected = identify_server(info)
                if detected != candidate:
                    # Explicit Jellyfin selection also supports older public
                    # metadata without ProductName, but never a known Emby server.
                    if not (server_type == SERVER_TYPE_JELLYFIN and detected is None
                            and isinstance(info, dict) and info.get("Id") and info.get("Version")
                            and not info.get("ProductName")):
                        continue
                return (emby_web_root(try_url) if candidate == SERVER_TYPE_EMBY else try_url, candidate)
            except (JellyfinApiError, ValueError):
                continue

    raise JellyfinConnectionError("Cannot connect to the selected media server")


async def async_probe_url(hass, url: str) -> str:
    """Preserve the Jellyfin URL-only helper used by legacy entries."""
    resolved, _ = await async_probe_server(hass, url, SERVER_TYPE_JELLYFIN)
    return resolved


async def _probe_existing_url(hass, url: str, server_type: str) -> str:
    """Reconfiguration must retain the adapter selected at initial setup."""
    if server_type == SERVER_TYPE_EMBY:
        resolved, _ = await async_probe_server(hass, url, server_type)
        return resolved
    return await async_probe_url(hass, url)


def _build_device_name(label: str) -> str:
    """Build device name with guaranteed JellyHA prefix."""
    label = label.strip()
    if not label:
        return "JellyHA"
    # Smart dedup: remove leading "JellyHA" if user typed it
    cleaned = label
    if cleaned.lower().startswith("jellyha"):
        cleaned = cleaned[7:].strip()
        # Edge case: user only typed "JellyHA" with nothing after
        if not cleaned:
            return "JellyHA"
    return f"JellyHA {cleaned}"


class JellyHAConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for JellyHA."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the config flow."""

        self._server_url: str | None = None
        self._server_type = SERVER_TYPE_JELLYFIN
        self._external_url: str | None = None
        self._api_key: str | None = None
        self._username: str | None = None
        self._password: str | None = None
        self._users: list[dict[str, Any]] = []
        self._user_id: str | None = None
        self._libraries: list[dict[str, Any]] = []
        self._selected_libraries: list[str] = []
        self._refresh_interval: int = DEFAULT_REFRESH_INTERVAL
        self._devices: list[dict[str, Any]] = []
        self._device_map: dict[str, str] = {}
        self._selected_devices: list[str] = []
        self._device_names: dict[str, str] = {}
        self._api: JellyfinApiClient | None = None
        self._server_id: str | None = None

    async def async_step_reauth(
        self, entry_data: dict[str, Any]
    ) -> FlowResult:
        """Handle re-authentication with Jellyfin."""
        self._server_url = entry_data[CONF_SERVER_URL]
        self._server_type = entry_data.get(CONF_SERVER_TYPE, SERVER_TYPE_JELLYFIN)
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Confirm re-authentication."""
        errors: dict[str, str] = {}

        if user_input is not None:
            try:
                self._server_url = await _probe_existing_url(self.hass, user_input[CONF_SERVER_URL], self._server_type)
                auth_method = user_input[CONF_AUTH_METHOD]

                if auth_method == "API Key":
                    return await self.async_step_auth_api_key()
                return await self.async_step_auth_login()
            except JellyfinConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:  # pylint: disable=broad-except
                _LOGGER.exception("Unexpected exception")
                errors["base"] = "unknown"

        return self.async_show_form(
            step_id="reauth_confirm",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_SERVER_URL, default=self._server_url
                    ): str,
                    vol.Required(CONF_AUTH_METHOD, default="API Key"): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=["API Key", "Username/Password"],
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle the initial step - server URL and auth method."""
        errors: dict[str, str] = {}

        if user_input is not None:
            try:
                self._server_url, self._server_type = await async_probe_server(
                    self.hass, user_input[CONF_SERVER_URL],
                    user_input.get(CONF_SERVER_TYPE, SERVER_TYPE_AUTO),
                )
                self._external_url = user_input.get(CONF_EXTERNAL_URL, "")
                if self._server_type == SERVER_TYPE_EMBY:
                    self._external_url = emby_web_root(self._external_url or "")
                auth_method = user_input[CONF_AUTH_METHOD]

                if auth_method == "API Key":
                    return await self.async_step_auth_api_key()
                return await self.async_step_auth_login()
            except JellyfinConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:  # pylint: disable=broad-except
                _LOGGER.exception("Unexpected exception")
                errors["base"] = "unknown"

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_SERVER_URL): str,
                    vol.Required(CONF_SERVER_TYPE, default=SERVER_TYPE_AUTO): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=[
                                selector.SelectOptionDict(value=SERVER_TYPE_AUTO, label="Auto"),
                                selector.SelectOptionDict(value=SERVER_TYPE_JELLYFIN, label="Jellyfin"),
                                selector.SelectOptionDict(value=SERVER_TYPE_EMBY, label="Emby"),
                            ],
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                    vol.Optional(CONF_EXTERNAL_URL, default=""): str,
                    vol.Required(CONF_AUTH_METHOD, default="API Key"): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=["API Key", "Username/Password"],
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_auth_api_key(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle API Key authentication."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._api_key = user_input[CONF_API_KEY]
            session = async_get_clientsession(self.hass)
            self._api = _client_type(self._server_type)(self._server_url, session=session, api_key=self._api_key)

            try:
                server_info = await self._api.validate_connection()
                
                # Store Server ID for later validation
                if unique_id := server_info.get("Id"):
                    self._server_id = unique_id
                
                # Check if this is a reauth flow
                if self.context.get("source") == config_entries.SOURCE_REAUTH:
                     return await self._async_update_existing_entry()
                     
                self._users = await self._api.get_users()
                return await self.async_step_user_select()
            except JellyfinAuthError:
                errors["base"] = "invalid_auth"
            except JellyfinConnectionError:
                errors["base"] = "cannot_connect"
            except JellyfinApiError:
                errors["base"] = "unknown"

        return self.async_show_form(
            step_id="auth_api_key",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_API_KEY): str,
                }
            ),
            errors=errors,
        )

    async def async_step_auth_login(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle Username/Password authentication."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._username = user_input[CONF_USERNAME]
            self._password = user_input[CONF_PASSWORD]
            
            session = async_get_clientsession(self.hass)
            # Initialize without API key first
            self._api = _client_type(self._server_type)(self._server_url, session=session)

            try:
                auth_data = await self._api.authenticate(self._username, self._password)
                
                # Store Server ID
                if unique_id := auth_data.get("ServerId"):
                     self._server_id = unique_id

                self._api_key = auth_data.get("AccessToken")
                logged_in_user = auth_data.get("User", {})
                self._user_id = logged_in_user.get("Id")
                self._username = logged_in_user.get("Name", self._username)
                
                # Re-initialize API client with AccessToken
                self._api = _client_type(self._server_type)(self._server_url, session=session, api_key=self._api_key)

                # Check if this is a reauth flow
                if self.context.get("source") == config_entries.SOURCE_REAUTH:
                     return await self._async_update_existing_entry()

                # Try fetching all users (succeeds for administrator accounts)
                try:
                    self._users = await self._api.get_users()
                    if self._users:
                        return await self.async_step_user_select()
                except (JellyfinAuthError, JellyfinApiError) as err:
                    _LOGGER.debug(
                        "Cannot list all users (non-admin account or restricted permissions: %s). "
                        "Using authenticated user profile '%s' (%s).",
                        err,
                        self._username,
                        self._user_id,
                    )

                # Non-admin user (or get_users empty): proceed directly with the authenticated user
                self._users = [{"Id": self._user_id, "Name": self._username}]
                self._libraries = await self._api.get_libraries(self._user_id)
                return await self.async_step_library_select()
                
            except JellyfinAuthError:
                errors["base"] = "invalid_auth"
            except JellyfinConnectionError:
                errors["base"] = "cannot_connect"
            except JellyfinApiError:
                errors["base"] = "unknown"

        return self.async_show_form(
            step_id="auth_login",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_USERNAME): str,
                    vol.Required(CONF_PASSWORD): str,
                }
            ),
            errors=errors,
        )

    async def async_step_user_select(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle user selection step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            self._user_id = user_input[CONF_USER_ID]
            self._username = next(
                (u["Name"] for u in self._users if u["Id"] == self._user_id),
                self._username,
            )
            try:
                self._libraries = await self._api.get_libraries(self._user_id)
                return await self.async_step_library_select()
            except JellyfinApiError as e:
                _LOGGER.error("Jellyfin API error getting libraries: %s", e)
                errors["base"] = "unknown"
            except Exception as e:
                _LOGGER.error("Unexpected error getting libraries: %s", e, exc_info=True)
                errors["base"] = "unknown"

        user_options = {user["Id"]: user["Name"] for user in self._users}

        return self.async_show_form(
            step_id="user_select",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_USER_ID): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=[
                                selector.SelectOptionDict(value=uid, label=name)
                                for uid, name in user_options.items()
                            ],
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_library_select(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle library selection step."""
        if user_input is not None:
            self._selected_libraries = user_input.get(CONF_LIBRARIES, [])
            self._refresh_interval = int(user_input.get(CONF_REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL))
            return await self.async_step_device_select()

        # Filter to only show movie/series/mixed libraries
        library_options = [
            selector.SelectOptionDict(value=lib["Id"], label=lib.get("Name", "Unknown"))
            for lib in self._libraries
            if lib.get("CollectionType") in ("movies", "tvshows", "mixed", "musicvideos", "homevideos", "music", "photos", None)
        ]

        if not library_options:
            library_options = [
                selector.SelectOptionDict(value="none", label="No compatible libraries found")
            ]

        return self.async_show_form(
            step_id="library_select",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_LIBRARIES): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=library_options,
                            mode=selector.SelectSelectorMode.DROPDOWN,
                            multiple=True,
                        )
                    ),
                    vol.Optional(
                        CONF_REFRESH_INTERVAL,
                        default=str(DEFAULT_REFRESH_INTERVAL),
                    ): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=[
                                selector.SelectOptionDict(value=str(v), label=label)
                                for label, v in REFRESH_INTERVAL_OPTIONS
                            ],
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            ),
            description_placeholders={
                "hint": "Leave libraries empty to include all",
            },
        )

    async def async_step_device_select(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle device selection step."""
        if user_input is not None:
            self._selected_devices = user_input.get(CONF_DEVICE_PLAYERS, [])
            self._device_names = {
                dev_id: self._device_map[dev_id]
                for dev_id in self._selected_devices
                if dev_id in self._device_map
            }
            return await self.async_step_instance_label()

        if not self._devices and self._server_url and self._api_key:
            try:
                session = async_get_clientsession(self.hass)
                api = _client_type(self._server_type)(self._server_url, session=session, api_key=self._api_key)
                self._devices = await api.get_devices()
            except Exception as err:
                _LOGGER.debug("Could not fetch Jellyfin devices for wizard (non-admin or restricted): %s", err)
                self._devices = []

        device_options: list[selector.SelectOptionDict] = []
        self._device_map = {}
        for device_data in self._devices:
            dev_id = device_data.get("Id")
            if not dev_id:
                continue
            dev_name = (
                device_data.get("CustomName")
                or device_data.get("Name")
                or device_data.get("DeviceName")
                or device_data.get("AppName")
                or "Unknown Device"
            )
            app_name = device_data.get("AppName")
            label = f"{dev_name} ({app_name})" if app_name and app_name != dev_name else dev_name
            device_options.append(selector.SelectOptionDict(value=dev_id, label=label))
            self._device_map[dev_id] = label

        if not device_options:
            _LOGGER.debug("No client devices found or accessible, advancing directly to instance label step")
            return await self.async_step_instance_label()

        return self.async_show_form(
            step_id="device_select",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_DEVICE_PLAYERS, default=[]): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=device_options,
                            multiple=True,
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            ),
        )

    async def async_step_instance_label(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle instance label and naming step."""
        if user_input is not None:
            # Get user name for title
            user_name = next(
                (u["Name"] for u in self._users if u["Id"] == self._user_id),
                server_display_name(self._server_type),
            )

            # Set unique ID using Server ID + User ID + Instance Label
            if self._server_id and self._user_id:
                instance_label = user_input.get(CONF_INSTANCE_LABEL, "").strip()
                unique_id = f"{self._server_id}_{self._user_id}"
                if self._server_type == SERVER_TYPE_EMBY:
                    # Preserve every existing Jellyfin unique ID; separate the
                    # Emby namespace in case server/user IDs overlap.
                    unique_id = f"emby_{unique_id}"
                if instance_label:
                    # Only append label if provided, leaving empty legacy unchanged
                    unique_id = f"{unique_id}_{instance_label.lower().replace(' ', '_')}"
                
                await self.async_set_unique_id(unique_id)
                if self.context.get("source") == config_entries.SOURCE_REAUTH:
                    return await self._async_update_existing_entry()
                self._abort_if_unique_id_configured()

            # Build the smart device name
            instance_label = user_input.get(CONF_INSTANCE_LABEL, "").strip()
            device_name = _build_device_name(instance_label)

            return self.async_create_entry(
                title=f"{device_name} ({user_name})",
                data={
                    CONF_SERVER_URL: self._server_url,
                    **({CONF_SERVER_TYPE: SERVER_TYPE_EMBY} if self._server_type == SERVER_TYPE_EMBY else {}),
                    CONF_API_KEY: self._api_key,
                    CONF_USER_ID: self._user_id,
                    CONF_USERNAME: self._username or user_name,
                    CONF_LIBRARIES: self._selected_libraries,
                    CONF_DEVICE_NAME: device_name,
                    CONF_INSTANCE_LABEL: instance_label,
                },
                options={
                    CONF_REFRESH_INTERVAL: self._refresh_interval,
                    CONF_EXTERNAL_URL: self._external_url or "",
                    CONF_DEVICE_PLAYERS: self._selected_devices,
                    CONF_DEVICE_NAMES: self._device_names,
                },
            )

        return self.async_show_form(
            step_id="instance_label",
            data_schema=vol.Schema(
                {
                    vol.Optional(CONF_INSTANCE_LABEL, default=""): str,
                }
            ),
        )
        
    async def _async_update_existing_entry(self) -> FlowResult:
        """Update existing entry with new credentials."""
        entry: config_entries.ConfigEntry | None = None
        try:
            entry = self._get_reauth_entry()
        except Exception:
            entry = None

        if not entry and (entry_id := self.context.get("entry_id")):
            entry = self.hass.config_entries.async_get_entry(entry_id)

        if entry:
            return self.async_update_reload_and_abort(
                entry,
                data={
                    **entry.data,
                    CONF_SERVER_URL: self._server_url,
                    CONF_API_KEY: self._api_key,
                },
            )

        return self.async_abort(reason="reauth_failed")

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> config_entries.OptionsFlow:
        """Get the options flow for this handler."""
        return JellyHAOptionsFlowHandler(config_entry)


class JellyHAOptionsFlowHandler(config_entries.OptionsFlow):
    """Handle options flow for JellyHA."""

    def __init__(self, config_entry: config_entries.ConfigEntry) -> None:
        """Initialize options flow."""
        self._config_entry = config_entry
        self._server_url = config_entry.data.get(CONF_SERVER_URL)
        self._server_type = config_entry.data.get(CONF_SERVER_TYPE, SERVER_TYPE_JELLYFIN)
        self._api_key = config_entry.data.get(CONF_API_KEY)
        self._username: str | None = None
        self._password: str | None = None
        self._users: list[dict[str, Any]] = []
        self._user_id: str | None = None
        self._libraries: list[dict[str, Any]] = []

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Manage the options."""
        errors: dict[str, str] = {}
        
        # Fetch available libraries for the dropdown
        library_options = []
        user_id = self._config_entry.data.get(CONF_USER_ID)
        current_libraries = self._config_entry.data.get(CONF_LIBRARIES, [])
        
        # Fetch available devices for the dropdown
        device_options: list[selector.SelectOptionDict] = []
        device_map: dict[str, str] = {}

        if self._server_url and self._api_key:
            session = async_get_clientsession(self.hass)
            api = _client_type(self._server_type)(self._server_url, session=session, api_key=self._api_key)
            if user_id:
                try:
                    libraries = await api.get_libraries(user_id)
                    library_options = [
                        selector.SelectOptionDict(value=lib["Id"], label=lib.get("Name", "Unknown"))
                        for lib in libraries
                        if lib.get("CollectionType") in ("movies", "tvshows", "mixed", "musicvideos", "homevideos", "music", "photos", None)
                    ]
                except Exception as err:
                    _LOGGER.debug("Failed to fetch libraries for Options Flow: %s", err)

            try:
                devices = await api.get_devices()
                for device_data in devices:
                    dev_id = device_data.get("Id")
                    if not dev_id:
                        continue
                    dev_name = (
                        device_data.get("CustomName")
                        or device_data.get("Name")
                        or device_data.get("DeviceName")
                        or device_data.get("AppName")
                        or "Unknown Device"
                    )
                    app_name = device_data.get("AppName")
                    label = f"{dev_name} ({app_name})" if app_name and app_name != dev_name else dev_name
                    device_options.append(selector.SelectOptionDict(value=dev_id, label=label))
                    device_map[dev_id] = label
            except Exception as err:
                _LOGGER.debug("Could not fetch Jellyfin devices for Options Flow (non-admin or restricted): %s", err)

        if not library_options:
            library_options = [
                selector.SelectOptionDict(value="none", label="No compatible libraries found")
            ]

        # Ensure any currently configured device IDs are present in the list
        existing_device_ids = self._config_entry.options.get(CONF_DEVICE_PLAYERS, [])
        existing_names = self._config_entry.options.get(CONF_DEVICE_NAMES, {})
        for dev_id in existing_device_ids:
            if not any(opt["value"] == dev_id for opt in device_options):
                cached_name = existing_names.get(dev_id, dev_id)
                device_options.append(selector.SelectOptionDict(value=dev_id, label=f"{cached_name} (Saved)"))
                device_map[dev_id] = cached_name

        if user_input is not None:
            # Update generic options
            new_data = dict(self._config_entry.data)
            new_options = dict(self._config_entry.options)
            
            # Update Server URL if changed
            if CONF_SERVER_URL in user_input:
                try:
                    self._server_url = await _probe_existing_url(self.hass, user_input[CONF_SERVER_URL], self._server_type)
                    new_data[CONF_SERVER_URL] = self._server_url
                except JellyfinConnectionError:
                    errors["base"] = "cannot_connect"
            
            if not errors:
                if CONF_REFRESH_INTERVAL in user_input:
                    new_options[CONF_REFRESH_INTERVAL] = int(user_input[CONF_REFRESH_INTERVAL])

                if CONF_EXTERNAL_URL in user_input:
                    new_options[CONF_EXTERNAL_URL] = (
                        emby_web_root(user_input[CONF_EXTERNAL_URL] or "")
                        if self._server_type == SERVER_TYPE_EMBY else user_input[CONF_EXTERNAL_URL]
                    )

                if CONF_API_TIMEOUT in user_input:
                    new_options[CONF_API_TIMEOUT] = int(user_input[CONF_API_TIMEOUT])

                if CONF_LIBRARIES in user_input:
                    new_data[CONF_LIBRARIES] = user_input[CONF_LIBRARIES]

                if CONF_ENABLE_LIVE_TV in user_input:
                    new_options[CONF_ENABLE_LIVE_TV] = user_input[CONF_ENABLE_LIVE_TV]

                if CONF_INCLUDE_MEDIA_STREAMS in user_input:
                    new_options[CONF_INCLUDE_MEDIA_STREAMS] = user_input[CONF_INCLUDE_MEDIA_STREAMS]

                if CONF_DEVICE_PLAYERS in user_input:
                    selected_devs = user_input[CONF_DEVICE_PLAYERS]
                    new_options[CONF_DEVICE_PLAYERS] = selected_devs
                    current_names = dict(self._config_entry.options.get(CONF_DEVICE_NAMES, {}))
                    for dev_id in selected_devs:
                        if dev_id in device_map:
                            current_names[dev_id] = device_map[dev_id]
                    # Retain only selected devices in name cache
                    new_options[CONF_DEVICE_NAMES] = {
                        k: v for k, v in current_names.items() if k in selected_devs
                    }

                # Update the entry with any data changes
                self.hass.config_entries.async_update_entry(
                    self._config_entry,
                    data=new_data,
                    options=new_options,
                )

                # Check if user wants to update credentials
                if user_input.get("update_credentials"):
                    return await self.async_step_auth_method()
                
                # Check if user wants an immediate refresh
                if user_input.get("trigger_library_refresh"):
                    await self.hass.config_entries.async_reload(self._config_entry.entry_id)

                return self.async_create_entry(title="", data=new_options)

        return self.async_show_form(
            step_id="init",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_SERVER_URL,
                        default=self._config_entry.data.get(CONF_SERVER_URL, ""),
                    ): selector.TextSelector(
                        selector.TextSelectorConfig(
                            type=selector.TextSelectorType.URL,
                        )
                    ),
                    vol.Optional(
                        CONF_EXTERNAL_URL,
                        description={"suggested_value": self._config_entry.options.get(CONF_EXTERNAL_URL, "")},
                    ): selector.TextSelector(
                        selector.TextSelectorConfig(
                            type=selector.TextSelectorType.URL,
                        )
                    ),
                    vol.Optional(
                        CONF_LIBRARIES,
                        default=current_libraries,
                    ): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=library_options,
                            multiple=True,
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                    vol.Optional(
                        CONF_REFRESH_INTERVAL,
                        default=str(migrate_refresh_interval(
                            int(self._config_entry.options.get(
                                CONF_REFRESH_INTERVAL, DEFAULT_REFRESH_INTERVAL
                            ))
                        ))
                    ): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=[
                                selector.SelectOptionDict(value=str(v), label=label)
                                for label, v in REFRESH_INTERVAL_OPTIONS
                            ],
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                    vol.Optional(
                        CONF_ENABLE_LIVE_TV,
                        default=self._config_entry.options.get(CONF_ENABLE_LIVE_TV, DEFAULT_ENABLE_LIVE_TV),
                    ): selector.BooleanSelector(),
                    vol.Optional(
                        CONF_INCLUDE_MEDIA_STREAMS,
                        default=self._config_entry.options.get(
                            CONF_INCLUDE_MEDIA_STREAMS,
                            self._config_entry.data.get(
                                CONF_INCLUDE_MEDIA_STREAMS, DEFAULT_INCLUDE_MEDIA_STREAMS
                            ),
                        ),
                    ): selector.BooleanSelector(),
                    vol.Optional(
                        CONF_API_TIMEOUT,
                        default=int(self._config_entry.options.get(
                            CONF_API_TIMEOUT,
                            self._config_entry.data.get(CONF_API_TIMEOUT, DEFAULT_API_TIMEOUT),
                        )),
                    ): selector.NumberSelector(
                        selector.NumberSelectorConfig(
                            min=10,
                            max=120,
                            step=5,
                            mode=selector.NumberSelectorMode.BOX,
                        )
                    ),
                    vol.Optional(
                        CONF_DEVICE_PLAYERS,
                        default=self._config_entry.options.get(CONF_DEVICE_PLAYERS, []),
                    ): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=device_options,
                            multiple=True,
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                    vol.Optional("trigger_library_refresh", default=False): selector.BooleanSelector(),
                    vol.Optional("update_credentials", default=False): selector.BooleanSelector(),
                }
            ),
            errors=errors
        )

    async def async_step_auth_method(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Step to select authentication method."""
        if user_input is not None:
            auth_method = user_input[CONF_AUTH_METHOD]
            if auth_method == "API Key":
                return await self.async_step_auth_api_key()
            return await self.async_step_auth_login()

        return self.async_show_form(
            step_id="auth_method",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_AUTH_METHOD, default="Username/Password"): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=["API Key", "Username/Password"],
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            ),
        )

    async def async_step_auth_api_key(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle API Key update."""
        errors: dict[str, str] = {}
        if user_input is not None:
             # Validate
             api = _client_type(self._server_type)(
                 self._server_url, 
                 session=async_get_clientsession(self.hass), 
                 api_key=user_input[CONF_API_KEY]
             )
             try:
                 await api.validate_connection()
                 # Verify auth works by fetching users
                 self._api_key = user_input[CONF_API_KEY]
                 self._users = await api.get_users()
                 
                 return await self.async_step_user_select()
                 
             except (JellyfinAuthError, JellyfinConnectionError):
                 errors["base"] = "invalid_auth"

        return self.async_show_form(
            step_id="auth_api_key",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema({vol.Required(CONF_API_KEY): str}),
            errors=errors
        )

    async def async_step_auth_login(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle Username/Password update."""
        errors: dict[str, str] = {}
        if user_input is not None:
             session = async_get_clientsession(self.hass)
             api = _client_type(self._server_type)(self._server_url, session=session)
             try:
                 auth_data = await api.authenticate(user_input[CONF_USERNAME], user_input[CONF_PASSWORD])
                 self._api_key = auth_data.get("AccessToken")
                 logged_in_user = auth_data.get("User", {})
                 self._user_id = logged_in_user.get("Id", self._user_id)
                 self._username = logged_in_user.get("Name", user_input[CONF_USERNAME])

                 # If reauth flow, update entry immediately
                 if self.context.get("source") == config_entries.SOURCE_REAUTH:
                     return await self._async_update_existing_entry()

                 api_with_key = _client_type(self._server_type)(self._server_url, session=session, api_key=self._api_key)
                 try:
                     self._users = await api_with_key.get_users()
                     if self._users:
                         return await self.async_step_user_select()
                 except (JellyfinAuthError, JellyfinApiError):
                     _LOGGER.debug("Cannot list all users during reauth, proceeding with authenticated user")

                 self._users = [{"Id": self._user_id, "Name": self._username}]
                 self._libraries = await api_with_key.get_libraries(self._user_id)
                 return await self.async_step_library_select()
                 
             except (JellyfinAuthError, JellyfinConnectionError):
                 errors["base"] = "invalid_auth"

        return self.async_show_form(
            step_id="auth_login",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema({
                vol.Required(CONF_USERNAME): str,
                vol.Required(CONF_PASSWORD): str
            }),
            errors=errors
        )

    async def async_step_user_select(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Step to select user."""
        errors: dict[str, str] = {}
        if user_input is not None:
            self._user_id = user_input[CONF_USER_ID]
            
            # Fetch libraries for the new user
            session = async_get_clientsession(self.hass)
            api = _client_type(self._server_type)(self._server_url, session=session, api_key=self._api_key)
            try:
                self._libraries = await api.get_libraries(self._user_id)
                return await self.async_step_library_select()
            except Exception as err:
                _LOGGER.error("Error fetching libraries: %s", err)
                errors["base"] = "unknown"

        user_options = [
            selector.SelectOptionDict(value=user["Id"], label=user.get("Name", "Unknown"))
            for user in self._users
        ]

        if not user_options:
            errors["base"] = "unknown"

        return self.async_show_form(
            step_id="user_select",
            description_placeholders={"server": server_display_name(self._server_type)},
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_USER_ID): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=user_options,
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_library_select(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Step to select libraries specific to the user."""
        if user_input is not None:
            new_data = dict(self._config_entry.data)
            new_data[CONF_API_KEY] = self._api_key
            new_data[CONF_USER_ID] = self._user_id
            new_data[CONF_LIBRARIES] = user_input.get(CONF_LIBRARIES, [])
            
            self.hass.config_entries.async_update_entry(self._config_entry, data=new_data)
            await self.hass.config_entries.async_reload(self._config_entry.entry_id)
            return self.async_abort(reason="configuration_saved")

        library_options = [
            selector.SelectOptionDict(value=lib["Id"], label=lib.get("Name", "Unknown"))
            for lib in self._libraries
            if lib.get("CollectionType") in ("movies", "tvshows", "mixed", "musicvideos", "homevideos", "music", "photos", None)
        ]

        if not library_options:
            library_options = [
                selector.SelectOptionDict(value="none", label="No compatible libraries found")
            ]

        return self.async_show_form(
            step_id="library_select",
            data_schema=vol.Schema(
                {
                    vol.Optional(
                        CONF_LIBRARIES,
                        default=[],
                    ): selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=library_options,
                            multiple=True,
                            mode=selector.SelectSelectorMode.DROPDOWN,
                        )
                    ),
                }
            )
        )
