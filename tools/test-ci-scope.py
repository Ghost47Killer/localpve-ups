"""Exercise fail-closed CI selection."""
import runpy
import unittest
classify = runpy.run_path("tools/ci-scope.py")["classify"]

class ScopeTests(unittest.TestCase):
    def test_isolated(self):
        self.assertEqual(classify(["tools/stage-receiver-v2-reenrollment.py", "SHA256SUMS"]), "receiver")
        self.assertEqual(classify(["src/pveups_modules/nut_transport.py", "tools/test-nut-transport.py"]), "nut")
        self.assertEqual(classify(["ui/theme.json", "ui/theme.sha256"]), "theme")
        self.assertEqual(classify(["tools/test-history-export.py"]), "history")
    def test_full(self):
        for files in ([], ["README.md"], ["src/pveups.py"], ["src/pveups-web.py"],
                      ["tools/test-nut-transport.py", "tools/test-removal.py"],
                      ["ui/theme.json", "updates/pveups-upgrade.py"], [".github/workflows/lab-regression.yml"],
                      ["tools/unknown.py"], ["pveups-install.sh"]):
            self.assertEqual(classify(files), "full")
if __name__ == "__main__":
    unittest.main()
