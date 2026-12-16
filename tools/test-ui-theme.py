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


    def layout(self):
        theme = json.loads(raw)
        theme["schema"] = 2
        theme["layout"] = {
            "menu": [{"id": k, "label": web["UI_PRIMARY_MENU"][k][0]} for k in
                     ("dashboard", "ups", "nodes", "protection", "testing", "events", "history", "settings")],
            "protection_menu": [{"id": k, "label": v} for k, v in web["UI_PROTECTION_MENU"].items()],
            "settings_menu": [{"id": k, "label": v} for k, v in web["UI_SETTINGS_MENU"].items()],
            "shortcuts": {"dashboard": ["add-cluster", "test-all-ups", "open-history", "test-history"]},
        }
        return theme

    def test_layout_rendering(self):
        theme = self.layout()
        theme["layout"]["menu"][0]["label"] = "Overview"
        theme["layout"]["menu"].reverse()
        parsed = web["ui_theme_parse"](json.dumps(theme).encode())
        nav = web["ui_primary_nav"](parsed)
        self.assertIn('data-nav="nodes"', nav)
        self.assertIn('aria-label="Overview"', nav)
        self.assertLess(nav.index('data-nav="settings"'), nav.index('data-nav="dashboard"'))
        bar = web["ui_apply_shortcuts"]('<div data-page="dashboard" id="dashboard">BODY</div>',
                                          "csrf", {"ups": []}, parsed)
        self.assertIn('data-dialog="add-cluster"', bar)
        self.assertIn('href="#history"', bar)
        self.assertIn('name="action" value="test_ups_all"', bar)
        self.assertIn('disabled', bar)
        self.assertIn('name="action" value="testing_history"', bar)
        self.assertIn('name="csrf" value="csrf"', bar)
        self.assertIn("BODY</div>", bar)
        self.assertEqual(web["ui_apply_shortcuts"]("original", "csrf", {}, {}), "original")

    def test_layout_rejects_arbitrary_destinations_and_missing_safety_pages(self):
        for mutation in (
            lambda d: d["menu"].pop(),
            lambda d: d["menu"].append({"id":"https://example.com","label":"External"}),
            lambda d: d["menu"][0].update(label='<script>'),
            lambda d: d["menu"].append(d["menu"][0]),
            lambda d: d["protection_menu"].pop(),
            lambda d: d["shortcuts"].update(dashboard=["manual_shutdown"]),
            lambda d: d["shortcuts"].update(dashboard=["enable_protection"]),
            lambda d: d["shortcuts"].update(dashboard=[{"action":"save_ups","fields":{}}]),
            lambda d: d["shortcuts"].update(dashboard=["add-ups","add-ups"]),
            lambda d: d["shortcuts"].update(unknown=["add-ups"]),
        ):
            theme = self.layout()
            mutation(theme["layout"])
            with self.assertRaises(ValueError):
                web["ui_theme_css"](json.dumps(theme).encode())

    def test_menu_text_escaped_and_default_unchanged(self):
        theme = self.layout()
        theme["layout"]["menu"][0]["label"] = "UPS & nodes"
        parsed = web["ui_theme_parse"](json.dumps(theme).encode())
        self.assertIn("UPS &amp; nodes", web["ui_primary_nav"](parsed))
        self.assertNotIn('data-nav="nodes"', web["ui_primary_nav"]({}))
        self.assertEqual(web["ui_theme_css"](raw), web["ui_theme_render_css"](web["ui_theme_parse"](raw)))


if __name__ == "__main__":
    unittest.main()
