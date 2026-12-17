"""Exercise the CI transport without accessing GitHub or reading real credentials."""
import os
from urllib.error import HTTPError
import runpy
import unittest
from unittest.mock import patch

fetch = runpy.run_path("tools/verify-publication-security.py")["fetch"]
resource = "security-runs/" + "a"*40


@patch.dict(os.environ, {"GITHUB_ACTIONS":"true", "RECEIPT_TOKEN":"fixture"})
@patch("urllib.request.build_opener")
class Transport(unittest.TestCase):
    def test_scoped_token_and_limit(self, connect):
        conn = connect.return_value
        response = conn.open.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b"{}"
        self.assertEqual(fetch(resource, 2), b"{}")
        self.assertEqual(conn.open.call_args.args[0].host, "api.github.com")
        self.assertEqual(conn.open.call_args.args[0].get_header("Authorization"), "Bearer fixture")
        response.read.assert_called_once_with(3)
        for body in (b"", b"123"):
            response.read.return_value = body
            with self.assertRaises(ValueError):
                fetch(resource, 2)

    def test_fail_closed(self, connect):
        with self.assertRaises(ValueError):
            fetch(resource + "/other", 10)
        with patch.dict(os.environ, {"RECEIPT_TOKEN":""}), self.assertRaises(RuntimeError):
            fetch(resource, 10)
        connect.assert_not_called()
        opener = connect.return_value
        for status in (302, 401, 403, 429, 503):
            opener.open.side_effect = HTTPError("url", status, "fixture", {"X-RateLimit-Remaining":"0"}, None)
            with self.assertRaisesRegex(RuntimeError, f"HTTP {status}, quota remaining 0") as error:
                fetch(resource, 10)
            self.assertNotIn("fixture", str(error.exception))
        self.assertEqual(opener.open.call_count, 5)


if __name__ == "__main__":
    unittest.main()
