"""Tests for automatic re-signing of expired/stale JellyHA proxy image URLs."""
from __future__ import annotations

import base64
from datetime import timedelta
import json
import os
import sys
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
import tests.ha_mock  # noqa: F401

from custom_components.jellyha.coordinator import (
    JellyHALibraryCoordinator,
    _is_signed_url_stale,
    _resign_image_url,
)


def _make_jwt(exp: float) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps({"exp": int(exp)}).encode()).decode().rstrip("=")
    return f"{header}.{payload}.sig"


class TestUrlResign(unittest.TestCase):
    """Verify stale/expired signed image URLs are detected and re-signed."""

    def test_is_signed_url_stale_detects_expired_and_fresh(self):
        fresh_tok = _make_jwt(time.time() + 10 * 3600)
        near_expiry_tok = _make_jwt(time.time() + 1800)  # < 1h buffer
        expired_tok = _make_jwt(time.time() - 3600)

        base = "/api/jellyha/image/entry1/item1/Primary?tag=abc"
        self.assertFalse(_is_signed_url_stale(f"{base}&authSig={fresh_tok}"))
        self.assertTrue(_is_signed_url_stale(f"{base}&authSig={near_expiry_tok}"))
        self.assertTrue(_is_signed_url_stale(f"{base}&authSig={expired_tok}"))
        self.assertTrue(_is_signed_url_stale(base))
        self.assertFalse(_is_signed_url_stale("https://example.com/poster.jpg"))

    def test_resign_image_url_strips_old_sig_and_preserves_tag(self):
        hass = MagicMock()
        expired_tok = _make_jwt(time.time() - 100)
        old_url = f"/api/jellyha/image/entry1/item1/Primary?tag=abc123&authSig={expired_tok}"

        with patch("custom_components.jellyha.coordinator._sign_path") as mock_sign:
            mock_sign.return_value = "/api/jellyha/image/entry1/item1/Primary?tag=abc123&authSig=NEW"
            new_url = _resign_image_url(hass, old_url, timedelta(hours=26))

        self.assertEqual(new_url, "/api/jellyha/image/entry1/item1/Primary?tag=abc123&authSig=NEW")
        mock_sign.assert_called_once_with(
            hass,
            "/api/jellyha/image/entry1/item1/Primary?tag=abc123",
            timedelta(hours=26),
        )

    def test_coordinator_ensure_fresh_image_urls_resigns_expired_and_skips_fresh(self):
        coord = object.__new__(JellyHALibraryCoordinator)
        coord.hass = MagicMock()
        coord.entry = MagicMock()
        coord.entry.entry_id = "entry1"
        coord.entry.options = {"refresh_interval": 86400}
        coord.entry.data = {}

        # Expiration should include +2h headroom above 24h refresh_interval
        self.assertEqual(coord._get_url_expiration(), timedelta(hours=26))

        fresh_tok = _make_jwt(time.time() + 12 * 3600)
        fresh_items = [
            {"id": "1", "poster_url": f"/api/jellyha/image/entry1/1/Primary?tag=t1&authSig={fresh_tok}"}
        ]
        with patch("custom_components.jellyha.coordinator._sign_path") as mock_sign:
            coord.ensure_fresh_image_urls(fresh_items)
            mock_sign.assert_not_called()

        expired_tok = _make_jwt(time.time() - 3600)
        stale_items = [
            {
                "id": "1",
                "poster_url": f"/api/jellyha/image/entry1/1/Primary?tag=t1&authSig={expired_tok}",
                "backdrop_url": f"/api/jellyha/image/entry1/1/Backdrop?tag=b1&authSig={expired_tok}",
            }
        ]
        with patch("custom_components.jellyha.coordinator._sign_path", side_effect=lambda h, p, e: f"{p}&authSig=FRESH"):
            coord.ensure_fresh_image_urls(stale_items)

        self.assertTrue(stale_items[0]["poster_url"].endswith("&authSig=FRESH"))
        self.assertTrue(stale_items[0]["backdrop_url"].endswith("&authSig=FRESH"))


if __name__ == "__main__":
    unittest.main()
