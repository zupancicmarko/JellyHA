"""Offline regression tests for the adapter; require aiohttp, not Home Assistant."""
import importlib
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import AsyncMock, MagicMock

# Isolate API modules from the HA-dependent integration initializer.
PACKAGE = "_jellyha_adapter_tests"
package = types.ModuleType(PACKAGE)
package.__path__ = [str(Path(__file__).resolve().parents[1] / "custom_components" / "jellyha")]
sys.modules[PACKAGE] = package
api = importlib.import_module(f"{PACKAGE}.api")
emby = importlib.import_module(f"{PACKAGE}.emby_api")
security = importlib.import_module(f"{PACKAGE}.security")
ws = importlib.import_module(f"{PACKAGE}.ws_client")


class AdapterTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.session = MagicMock()
        self.client = emby.EmbyApiClient(
            "https://example.test/media/emby/", self.session, "fake-key", user_id="123"
        )
        self.response = MagicMock()
        self.response.status = 200
        self.response.json = AsyncMock(return_value={})
        self.response.read = AsyncMock(return_value=b"{}")
        self.session.request.return_value.__aenter__.return_value = self.response
        self.session.post.return_value.__aenter__.return_value = self.response

    def request(self, method, path):
        args, kwargs = self.session.request.call_args
        self.assertEqual(args, (method, "https://example.test/media/emby" + path))
        self.assertFalse(kwargs["allow_redirects"])
        return kwargs

    async def test_detect_product(self):
        data = {"ProductName": "Emby Server", "Id": "123", "Version": "4.9.0.0"}
        self.response.json.return_value = data
        self.assertEqual(await self.client.validate_connection(), data)
        self.request("GET", "/System/Info/Public")
        self.response.json.return_value = {"ProductName": "Jellyfin Server"}
        with self.assertRaises(api.JellyfinConnectionError):
            await self.client.validate_connection()

    def test_detect_legacy_metadata(self):
        self.assertEqual(emby.identify_server({"Id": "1", "Version": "4.9.0.1"}), "emby")
        self.assertEqual(emby.identify_server({"Id": "2", "Version": "10.11.0"}), "jellyfin")
        self.assertIsNone(emby.identify_server({"Version": "4.9.0"}))
        self.assertIsNone(emby.identify_server({"ProductName": "Other", "Id": "1", "Version": "4.9.0"}))

    def test_base_url(self):
        self.assertEqual(self.client.server_url, "https://example.test/media/emby")
        self.assertEqual(self.client.get_jellyfin_url("675"), "https://example.test/media/web/index.html#!/item?id=675")
        for url in ("file:///tmp", "https://user:pw@example.test", "https://example.test/?x=1"):
            with self.assertRaises(api.JellyfinConnectionError):
                emby.emby_api_root(url)

    async def test_users_and_auth_header(self):
        self.response.json.return_value = {"Items": [{"Id": "123"}]}
        self.assertEqual(await self.client.get_users(), [{"Id": "123"}])
        headers = self.request("GET", "/Users/Query")["headers"]
        self.assertTrue(headers["Authorization"].startswith("Emby "))
        self.assertIn('UserId="123"', headers["Authorization"])
        self.assertEqual(headers["X-Emby-Token"], "fake-key")
        self.assertNotIn("X-MediaBrowser-Token", headers)

    async def test_login(self):
        self.response.json.return_value = {"AccessToken": "token-from-login", "User": {"Id": "123"}}
        await self.client.authenticate("test-user", "test-password")
        args, kwargs = self.session.post.call_args
        self.assertEqual(args[0], "https://example.test/media/emby/Users/AuthenticateByName")
        self.assertTrue(kwargs["headers"]["Authorization"].startswith("Emby "))
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(self.client.api_key, "token-from-login")

    async def test_redirect_rejected(self):
        self.response.status = 302
        with self.assertRaises(api.JellyfinConnectionError):
            await self.client.validate_connection()
        with self.assertRaises(api.JellyfinConnectionError):
            await self.client.authenticate("test-user", "test-password")

    async def test_item_and_library_routes(self):
        self.response.json.return_value = {"Items": [{"Id": "891"}]}
        self.assertEqual(await self.client.get_libraries("123"), [{"Id": "891"}])
        self.assertNotIn("UserId", self.request("GET", "/Users/123/Views")["params"])
        self.response.json.return_value = {"Id": "891"}
        await self.client.get_item("123", "891")
        params = self.request("GET", "/Users/123/Items/891")["params"]
        self.assertNotIn("UserId", params)
        self.assertNotIn("UserData", params["Fields"].split(","))
        self.assertEqual(params["EnableUserData"], "true")

    async def test_favorite_and_played(self):
        self.response.read.return_value = b""
        self.assertTrue(await self.client.update_favorite("123", "891", True))
        self.request("POST", "/Users/123/FavoriteItems/891")
        self.assertTrue(await self.client.update_played_status("123", "891", False))
        self.request("DELETE", "/Users/123/PlayedItems/891")

    async def test_playback_commands(self):
        self.response.read.return_value = b""
        self.assertTrue(await self.client.session_control("session123", "TogglePause"))
        self.request("POST", "/Sessions/session123/Playing/PlayPause")
        self.assertTrue(await self.client.session_seek("session123", 123456))
        self.assertEqual(self.request("POST", "/Sessions/session123/Playing/Seek")["json"], {"SeekPositionTicks": 123456})
        self.assertTrue(await self.client.session_general_command("session123", "SetVolume", {"Volume": "30"}))
        self.assertEqual(self.request("POST", "/Sessions/session123/Command")["json"],
                         {"Name": "SetVolume", "Arguments": {"Volume": "30"}})

    async def test_jellyfin_legacy_paths_and_headers(self):
        client = api.JellyfinApiClient("https://example.test/media", self.session, "fake-key")
        self.response.json.return_value = []
        self.assertEqual(await client.get_users(), [])
        args, kwargs = self.session.request.call_args
        self.assertEqual(args, ("GET", "https://example.test/media/Users"))
        self.assertTrue(kwargs["headers"]["Authorization"].startswith("MediaBrowser "))
        self.assertNotIn("allow_redirects", kwargs)
        await client.session_control("session123", "TogglePause")
        self.assertTrue(self.session.request.call_args.args[1].endswith("/Playing/TogglePause"))

    def test_native_markers(self):
        chapters = [{"MarkerType": "IntroStart", "StartPositionTicks": 10},
                    {"MarkerType": "IntroEnd", "StartPositionTicks": 20},
                    {"MarkerType": "CreditsStart", "StartPositionTicks": 90}]
        self.assertEqual(emby.segments_from_chapters(chapters, 100),
                         [{"Type": "Intro", "StartTicks": 10, "EndTicks": 20},
                          {"Type": "Outro", "StartTicks": 90, "EndTicks": 100}])
        self.assertEqual(emby.segments_from_chapters(chapters[:1], 100), [])

    async def test_unknown_storage(self):
        self.assertIsNone(await self.client.get_storage_info())

    async def test_invalid_paths(self):
        for endpoint in ("/../System", "/Items/%2e%2e/System", "//other.test/x"):
            with self.assertRaises(ValueError):
                await self.client._request("GET", endpoint)
        self.session.request.assert_not_called()

    def test_numeric_item_ids(self):
        self.assertEqual(security.validate_item_id("12345"), "12345")
        self.assertTrue(security.is_valid_item_id("abcdef1234567890abcdef1234567890"))
        for bad in ("12/34", "../123", "1.5", "123456789012345678901", "123%2F123"):
            self.assertFalse(security.is_valid_item_id(bad))

    async def test_websocket_session_messages(self):
        client = ws.JellyfinWebSocketClient(self.session, "https://example.test", "fake-key", "device", server_type="emby")
        callback = MagicMock()
        client.set_on_session_update(callback)
        await client._handle_message(json.dumps({"MessageType": "SessionsStart", "Data": "0,500"}))
        callback.assert_not_called()
        sessions = [{"Id": "123"}]
        await client._handle_message(json.dumps({"MessageType": "Sessions", "Data": sessions}))
        callback.assert_called_once_with(sessions)


if __name__ == "__main__":
    unittest.main()
