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
        self.assertGreaterEqual(len(files), 6, "Expected all 6 official blueprints")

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

                # Verify collapsed sections have defaults on every child input (HA requirement)
                for key, cfg in bp["input"].items():
                    if isinstance(cfg, dict) and cfg.get("collapsed") is True:
                        sub_inputs = cfg.get("input", {})
                        self.assertIsInstance(sub_inputs, dict)
                        self.assertGreater(len(sub_inputs), 0)
                        for sub_key, sub_cfg in sub_inputs.items():
                            self.assertIn(
                                "default",
                                sub_cfg,
                                f"Collapsed input '{key}.{sub_key}' must define a default value",
                            )


if __name__ == "__main__":
    unittest.main()
