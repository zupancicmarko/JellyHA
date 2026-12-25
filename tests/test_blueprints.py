"""Validation tests for Official JellyHA Home Assistant Blueprints."""
import glob
import os
import unittest

import yaml


class _BlueprintLoader(yaml.SafeLoader):
    """YAML SafeLoader that supports Home Assistant's !input tag."""


def _construct_input(loader, node):
    return {"__input__": loader.construct_scalar(node)}


_BlueprintLoader.add_constructor("!input", _construct_input)


class TestJellyHABlueprints(unittest.TestCase):
    """Ensure every blueprint YAML parses cleanly and matches HA automation schema."""

    def test_all_blueprints_valid_schema(self):
        root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        blueprint_dir = os.path.join(root, "blueprints", "automation", "jellyha")
        files = sorted(glob.glob(os.path.join(blueprint_dir, "*.yaml")))
        self.assertGreaterEqual(len(files), 1, "Expected at least 1 active official blueprint")

        for filepath in files:
            with self.subTest(blueprint=os.path.basename(filepath)):
                with open(filepath, "r", encoding="utf-8") as f:
                    data = yaml.load(f, Loader=_BlueprintLoader)

                self.assertIsInstance(data, dict)
                self.assertIn("blueprint", data)
                bp = data["blueprint"]
                self.assertEqual(bp.get("domain"), "automation")
                self.assertTrue(bp.get("name"))
                self.assertTrue(bp.get("description"))
                self.assertIsInstance(bp.get("input"), dict)
                self.assertGreater(len(bp["input"]), 0)
                self.assertTrue("triggers" in data or "trigger" in data)
                self.assertTrue("actions" in data or "action" in data)


if __name__ == "__main__":
    unittest.main()
