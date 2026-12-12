import unittest
from unittest.mock import patch
import domainguard


class DomainTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(domainguard.normalize_domain(" Example.COM. "), "example.com")

    def test_idna(self):
        self.assertEqual(domainguard.normalize_domain("bücher.de"), "xn--bcher-kva.de")

    def test_invalid(self):
        for value in ("https://example.com", "localhost", "-bad.com",
                      "127.0.0.1", "a..com", "example.com/path"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                domainguard.normalize_domain(value)

    @patch("domainguard.https_check", return_value={"ok": True, "status": 200})
    @patch("domainguard.tls_check", return_value={"ok": True})
    @patch("domainguard.dns_check", return_value={"ok": True})
    def test_success(self, dns, tls, https):
        self.assertTrue(domainguard.run_checks("example.com")["ok"])

    @patch("domainguard.https_check", return_value={"ok": True})
    @patch("domainguard.tls_check", return_value={"ok": True})
    @patch("domainguard.dns_check", side_effect=OSError("DNS error"))
    def test_failure(self, dns, tls, https):
        result = domainguard.run_checks("example.com")
        self.assertFalse(result["ok"])
        self.assertEqual(result["checks"]["dns"]["error"], "DNS error")


if __name__ == "__main__":
    unittest.main()
