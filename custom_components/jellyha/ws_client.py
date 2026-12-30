import asyncio
import logging
import json
import re
import aiohttp
from typing import Optional, Callable, List, Dict, Any
from urllib.parse import quote

from .const import EVENT_SESSIONS, SERVER_TYPE_EMBY, SERVER_TYPE_JELLYFIN
from .emby_api import emby_web_root

_LOGGER = logging.getLogger(__name__)

class JellyfinWebSocketClient:
    """Jellyfin WebSocket Client."""

    def __init__(self, session: aiohttp.ClientSession, server_url: str, api_key: str, device_id: str, *, server_type: str = SERVER_TYPE_JELLYFIN):
        """Initialize the WebSocket client."""
        self._session = session
        self._server_type = server_type
        self._server_url = server_url
        self._api_key = api_key
        self._device_id = device_id
        self._ws: Optional[aiohttp.ClientWebSocketResponse] = None
        self._connected = False
        self._on_session_update: Optional[Callable[[List[Dict[str, Any]]], Any]] = None
        self._on_connect: Optional[Callable[[], Any]] = None
        self._on_disconnect: Optional[Callable[[], Any]] = None
        self._stop_event = asyncio.Event()
        self._loop_task: Optional[asyncio.Task] = None

    def set_on_session_update(self, callback: Callable[[List[Dict[str, Any]]], Any]):
        """Set the callback for session updates."""
        self._on_session_update = callback

    def set_on_connect(self, callback: Callable[[], Any]):
        """Set the callback for connection."""
        self._on_connect = callback

    def set_on_disconnect(self, callback: Callable[[], Any]):
        """Set the callback for disconnection."""
        self._on_disconnect = callback

    async def start(self):
        """Start the WebSocket client loop."""
        self._stop_event.clear()
        self._loop_task = asyncio.create_task(self._run())

    async def stop(self):
        """Stop the WebSocket client."""
        self._stop_event.set()
        if self._ws:
            await self._ws.close()
        if self._loop_task:
            await self._loop_task

    @property
    def connected(self) -> bool:
        """Return True if connected."""
        return self._connected

    def _redact_secret(self, text: str) -> str:
        """Scrub API keys and tokens from URLs and exception messages before logging."""
        sanitized = re.sub(
            r'([?&])(api_key|apikey|token)=[^&\s"\']+',
            r'\1\2=REDACTED',
            text,
            flags=re.IGNORECASE,
        )
        if self._api_key:
            sanitized = sanitized.replace(self._api_key, "REDACTED")
            encoded_key = quote(self._api_key)
            if encoded_key != self._api_key:
                sanitized = sanitized.replace(encoded_key, "REDACTED")
        return sanitized

    async def _run(self):
        """Run the WebSocket loop."""
        # Construct WebSocket URL
        # server_url might be http://... or https://...
        # We need to switch protocol to ws or wss
        is_emby = self._server_type == SERVER_TYPE_EMBY
        url = emby_web_root(self._server_url) if is_emby else self._server_url
        if url.startswith("https://"):
            url = url.replace("https://", "wss://", 1)
        elif url.startswith("http://"):
            url = url.replace("http://", "ws://", 1)
            
        encoded_id = quote(self._device_id)
        encoded_key = quote(self._api_key)
        root = url
        websocket_paths = ("/embywebsocket", "/socket", "/emby/socket") if is_emby else ("/socket",)
        path_index = 0

        def connection_url() -> str:
            query = f"api_key={encoded_key}&deviceId={encoded_id}"
            if not is_emby:
                query = f"api_key={encoded_key}&token={encoded_key}&deviceId={encoded_id}"
            return f"{root}{websocket_paths[path_index]}?{query}"

        # Jellyfin 12 dropped query-string api_key auth on the API and /socket
        # routes (image/stream routes still accept it), so the token is also sent
        # in the Authorization header. Older servers ignore the header and use the
        # query parameter, so sending both keeps 10.x working.
        auth_scheme = "Emby" if is_emby else "MediaBrowser"
        auth_str = (
            f'{auth_scheme} Client="Home Assistant", '
            f'Device="HACS Integration", '
            f'DeviceId="{self._device_id}", '
            f'Version="1.0.0", '
            f'Token="{self._api_key}"'
        )
        headers = {
            "Authorization": auth_str,
            "X-Emby-Authorization": auth_str,
            "X-Emby-Token": self._api_key,
            "X-MediaBrowser-Token": self._api_key,
        }

        if is_emby:
            headers.pop("X-MediaBrowser-Token", None)

        retry_delay = 2  # Start with 2 seconds
        
        while not self._stop_event.is_set():
            try:
                url = connection_url()
                safe_log_url = self._redact_secret(url)
                _LOGGER.debug("Connecting to Jellyfin WebSocket: %s", safe_log_url)
                async with self._session.ws_connect(url, headers=headers) as ws:
                    self._ws = ws
                    self._connected = True
                    _LOGGER.info("Connected to Jellyfin WebSocket")
                    if self._on_connect:
                        if asyncio.iscoroutinefunction(self._on_connect):
                            await self._on_connect()
                        else:
                            self._on_connect()
                    
                    # Send a message to get initial state if needed, or wait for automatic init
                    # Jellyfin usually sends SessionsStart immediately after connection for authenticated devices
                    
                    await ws.send_str('{"MessageType": "SessionsStart", "Data": "0,500"}')
                    
                    async for msg in ws:
                        if self._stop_event.is_set():
                            break
                        
                        if msg.type == aiohttp.WSMsgType.TEXT:
                            await self._handle_message(msg.data)
                        elif msg.type == aiohttp.WSMsgType.ERROR:
                            _LOGGER.error("WebSocket connection error: %s", self._redact_secret(str(ws.exception())))
                            break
            except Exception as ex:  # pylint: disable=broad-except
                 if is_emby and isinstance(ex, aiohttp.WSServerHandshakeError) and ex.status in (400, 404, 405):
                     path_index = (path_index + 1) % len(websocket_paths)
                 if not self._stop_event.is_set():
                     safe_ex = self._redact_secret(str(ex))
                     if "503" in safe_ex:
                         _LOGGER.debug("Jellyfin server is loading (503), retrying WebSocket in %ds: %s", retry_delay, safe_ex)
                     else:
                         _LOGGER.warning("WebSocket connection failed, retrying in %ds: %s", retry_delay, safe_ex)
            finally:
                if self._connected:
                    # Successful connection happened, reset backoff
                    retry_delay = 2
                    
                was_connected = self._connected
                self._connected = False
                self._ws = None
                if was_connected and self._on_disconnect:
                    if asyncio.iscoroutinefunction(self._on_disconnect):
                        await self._on_disconnect()
                    else:
                        self._on_disconnect()
            
            if not self._stop_event.is_set():
                await asyncio.sleep(retry_delay)
                # Exponential backoff with jitter could be better, but simple doubling is fine
                retry_delay = min(retry_delay * 2, 30)

    async def _handle_message(self, data: str):
        """Handle incoming WebSocket message."""
        try:
            message = json.loads(data)
            msg_type = message.get("MessageType")
            
            if msg_type == "SessionsStart" or msg_type == EVENT_SESSIONS:
                # SessionsStart gives us the initial list of sessions
                # Sessions gives us updates
                sessions = message.get("Data", [])
                if not isinstance(sessions, list):
                    return
                _LOGGER.debug("Received session update (%s): %d sessions", msg_type, len(sessions))
                if self._on_session_update:
                    if asyncio.iscoroutinefunction(self._on_session_update):
                        await self._on_session_update(sessions)
                    else:
                        self._on_session_update(sessions)
            elif msg_type == "KeepAlive":
                 _LOGGER.debug("Received KeepAlive")
            elif msg_type == "ForceKeepAlive":
                 _LOGGER.debug("Received ForceKeepAlive from Jellyfin, replying with KeepAlive")
                 if self._ws and not self._ws.closed:
                     await self._ws.send_str('{"MessageType": "KeepAlive"}')
            else:
                 _LOGGER.debug("Received unknown message type: %s", msg_type)
        except Exception as ex:  # pylint: disable=broad-except
            _LOGGER.error("Error handling WebSocket message: %s", ex)
