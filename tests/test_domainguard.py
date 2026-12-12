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

    @patch("domainguard.txt_records", side_effect=[["v=spf1 -all"], ["v=DMARC1; p=reject"]])
    def test_email_enforced(self, lookup):
        result = domainguard.email_check("example.com", 5)
        self.assertTrue(result["ok"])
        self.assertTrue(result["enforcement"])

    @patch("domainguard.txt_records", side_effect=[["v=spf1 -all"], ["v=DMARC1; p=none"]])
    def test_email_monitoring(self, lookup):
        result = domainguard.email_check("example.com", 5)
        self.assertTrue(result["ok"])
        self.assertFalse(result["enforcement"])

    @patch("domainguard.txt_records", side_effect=[[], []])
    def test_email_missing(self, lookup):
        self.assertFalse(domainguard.email_check("example.com", 5)["ok"])

    @patch("domainguard.txt_records", side_effect=[["v=spf1 -all", "v=spf1 ~all"], ["v=DMARC1; p=reject"]])
    def test_duplicate_spf(self, lookup):
        self.assertFalse(domainguard.email_check("example.com", 5)["ok"])


if __name__ == "__main__":
    unittest.main()
