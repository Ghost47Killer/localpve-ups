"""Security audit regression: no live networking, privileges or secret reads."""
import ast
import importlib.util
from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

effective = load("effective", "tools/verify-controller-effective.py")
web = load("web", "src/pveups-web.py")

def info(mode, uid=0, links=1):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_nlink=links)

def path_fixture(mode=stat.S_IFREG | 0o600, uid=0, links=1,
                 directory_mode=stat.S_IFDIR | 0o700):
    directory = Mock()
    directory.parent = Mock()
    directory.parent.parents = []
    directory.parent.lstat.return_value = info(stat.S_IFDIR | 0o755)
    directory.lstat.return_value = info(directory_mode)
    archive = Mock()
    archive.lstat.return_value = info(mode, uid, links)
    directory.glob.return_value = [archive]
    return directory, archive

class Security(unittest.TestCase):
    def test_backup_valid(self):
        directory, archive = path_fixture()
        self.assertEqual(web.backup_files(directory), (directory, [archive]))

    def test_backup_rejects_public_link_and_foreign_archive(self):
        for mode, uid, links in (
            (stat.S_IFREG | 0o644, 0, 1),
            (stat.S_IFLNK | 0o600, 0, 1),
            (stat.S_IFREG | 0o600, 1000, 1),
            (stat.S_IFREG | 0o600, 0, 2),
            (stat.S_IFDIR | 0o600, 0, 1),
        ):
            directory, _ = path_fixture(mode, uid, links)
            with self.subTest(mode=mode, uid=uid, links=links):
                with self.assertRaises(ValueError):
                    web.backup_files(directory)

    def test_backup_rejects_unsafe_directory_and_parent(self):
        for mode in (stat.S_IFLNK | 0o700, stat.S_IFDIR | 0o755):
            directory, _ = path_fixture(directory_mode=mode)
            with self.assertRaises(ValueError):
                web.backup_files(directory)
        directory, _ = path_fixture()
        directory.parent.lstat.return_value = info(stat.S_IFDIR | 0o777)
        with self.assertRaises(ValueError):
            web.backup_files(directory)

    def test_tls_expired_and_renewal_warning(self):
        def runner(codes):
            return Mock(side_effect=[subprocess.CompletedProcess([], c) for c in codes])
        with self.assertRaises(effective.Refused):
            effective.tls_status(Path("/fixture/tls.crt"), runner([1]))
        for codes, expected in (([0, 1], "renew_within_30_days"),
                                ([0, 0], "valid_over_30_days")):
            check = runner(codes)
            self.assertEqual(effective.tls_status(Path("/fixture/tls.crt"), check), expected)
            self.assertEqual(check.call_args_list[1].args[0][-1], "2592000")

    def test_legacy_algorithms_count_only(self):
        cfg = {"ups": [{"version":"3", "auth":"MD5", "privacy":"AES"},
                       {"version":"3", "auth":"SHA", "privacy":"DES"},
                       {"version":"3", "auth":"SHA-256", "privacy":"AES"},
                       {"version":"2c"}]}
        self.assertEqual(effective.legacy_snmp_count(cfg), 2)

    def test_no_shell_true_in_active_runtime_or_update(self):
        paths = [ROOT / "src/pveups.py", ROOT / "src/pveups-web.py",
                 ROOT / "src/pveups-notify.py",
                 *sorted((ROOT / "src/pveups_modules").glob("*.py")),
                 *sorted((ROOT / "updates").glob("*.py"))]
        for path in paths:
            tree = ast.parse(path.read_text(), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    for arg in node.keywords:
                        if arg.arg == "shell" and isinstance(arg.value, ast.Constant):
                            self.assertIsNot(arg.value.value, True, f"{path.name}:{node.lineno}")

if __name__ == "__main__":
    unittest.main(verbosity=2)
