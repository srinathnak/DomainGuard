import http.client
import json
import threading
import unittest
from http.server import HTTPServer
from unittest.mock import patch
from urllib.parse import urlencode
from domainguard_web import Dashboard, render_result


class DashboardTests(unittest.TestCase):
    def test_escaping(self):
        result = {"domain": "<script>", "checks": {"dns": {"ok": False, "error": "<img>"}}}
        rendered = render_result(result)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;img&gt;", rendered)

    def test_local_scan(self):
        with HTTPServer(("127.0.0.1", 0), Dashboard) as server:
            server.token = "test-token"
            server.report = None
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            try:
                conn.request("GET", "/")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                self.assertIn(b"test-token", response.read())
                conn.request("POST", "/scan", urlencode({"domain": "example.com", "token": "wrong"}),
                             {"Content-Type": "application/x-www-form-urlencoded"})
                response = conn.getresponse()
                self.assertEqual(response.status, 403)
                response.read()
                expected = {"domain": "example.com", "ok": True, "checks": {"dns": {"ok": True}}}
                with patch("domainguard_web.run_checks", return_value=expected):
                    conn.request("POST", "/scan", urlencode({"domain": "example.com", "token": server.token}),
                                 {"Content-Type": "application/x-www-form-urlencoded"})
                    response = conn.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertIn(b"Download JSON report", response.read())
                conn.request("GET", "/report/" + server.token)
                response = conn.getresponse()
                self.assertEqual(json.loads(response.read()), expected)
            finally:
                conn.close()
                server.shutdown()
                thread.join()
