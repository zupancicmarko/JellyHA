"""Tests for v2.0.0 removal of legacy sensor.jellyha_now_playing_* entities."""
from __future__ import annotations

import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import tests.ha_mock  # noqa: F401  # pylint: disable=unused-import

from homeassistant.const import Platform
from custom_components.jellyha import (
    _async_cleanup_legacy_now_playing_sensors,
    sensor as sensor_module,
)


class TestLegacyNowPlayingSensorRemoval(unittest.IsolatedAsyncioTestCase):
    """Verify legacy JellyHAUserSensor is retired and cleaned up on upgrade."""

    def test_user_sensor_class_removed(self):
        """JellyHAUserSensor should no longer exist in sensor.py."""
        self.assertFalse(hasattr(sensor_module, "JellyHAUserSensor"))

    async def test_setup_entry_creates_no_now_playing_sensors(self):
        """async_setup_entry must not create per-user now_playing sensors."""
        entry = MagicMock()
        entry.entry_id = "entry_v2"
        entry.data = {"device_name": "JellyHA"}
        entry.options = {}

        lib_coord = MagicMock()
        lib_coord.data = {}
        session_coord = MagicMock()
        session_coord.users = {"u1": "marko", "u2": "guest"}
        ws_client = MagicMock()

        entry.runtime_data = SimpleNamespace(
            library=lib_coord,
            session=session_coord,
            ws_client=ws_client,
        )

        added: list = []
        await sensor_module.async_setup_entry(MagicMock(), entry, added.extend)

        unique_ids = [getattr(entity, "_attr_unique_id", "") for entity in added]
        self.assertTrue(len(unique_ids) > 0)
        for uid in unique_ids:
            self.assertFalse(
                uid.startswith("entry_v2_now_playing_"),
                f"Unexpected legacy now_playing sensor created: {uid}",
            )

    def test_registry_cleanup_removes_only_legacy_now_playing_sensors(self):
        """Startup cleanup should remove only sensor.jellyha_now_playing_* for the entry."""
        entry = MagicMock()
        entry.entry_id = "entry_v2"

        legacy_sensor = SimpleNamespace(
            entity_id="sensor.jellyha_now_playing_marko",
            domain=Platform.SENSOR,
            unique_id="entry_v2_now_playing_u1",
        )
        library_sensor = SimpleNamespace(
            entity_id="sensor.jellyha_library",
            domain=Platform.SENSOR,
            unique_id="entry_v2_library",
        )
        user_media_player = SimpleNamespace(
            entity_id="media_player.jellyha_user_marko",
            domain=Platform.MEDIA_PLAYER,
            unique_id="entry_v2_media_player_u1",
        )

        mock_registry = MagicMock()
        with (
            patch(
                "custom_components.jellyha.er.async_get",
                return_value=mock_registry,
            ),
            patch(
                "custom_components.jellyha.er.async_entries_for_config_entry",
                return_value=[legacy_sensor, library_sensor, user_media_player],
            ),
        ):
            _async_cleanup_legacy_now_playing_sensors(MagicMock(), entry)

        mock_registry.async_remove.assert_called_once_with(
            "sensor.jellyha_now_playing_marko"
        )


if __name__ == "__main__":
    unittest.main()
