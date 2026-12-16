"""Offline UI data validation and renderer contract; no appliance access."""
import hashlib
import json
from pathlib import Path
import runpy
import unittest

web = runpy.run_path("src/pveups-web.py")
raw = Path("ui/theme.json").read_bytes()


class ThemeTests(unittest.TestCase):
    def test_manifest_and_renderer(self):
        self.assertEqual(Path("ui/theme.sha256").read_text(),
                         hashlib.sha256(raw).hexdigest() + "  ui/theme.json\n")
        css = web["ui_theme_css"](raw)
        self.assertIn("sidebar-width:", css)
        self.assertNotIn("<", css)
        self.assertNotIn("url(", css)
        self.assertNotIn("display:", css)
        self.assertNotIn("visibility:", css)
        self.assertNotIn("--danger:", css)
        self.assertNotIn("--warning:", css)

    def test_invalid_themes(self):
        original = json.loads(raw)
        cases = [b"", b"x"*4097, b'{"schema":1,"schema":1}',
                 json.dumps(dict(original, sidebar_width=True)).encode(),
                 json.dumps(dict(original, sidebar_width=10000)).encode(),
                 json.dumps(dict(original, palette="</style><script>")).encode(),
                 json.dumps(dict(original, extra="display:none")).encode()]
        for case in cases:
            with self.subTest(case=case[:40]), self.assertRaises(ValueError):
                web["ui_theme_css"](case)

    def test_defaults_on_missing_file(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(web["installed_ui_theme_css"](Path(directory)/"missing"), "")


if __name__ == "__main__":
    unittest.main()
