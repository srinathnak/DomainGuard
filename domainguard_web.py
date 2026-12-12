"""Local-only browser dashboard for DomainGuard."""
import argparse
import hmac
import json
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
import html

from domainguard import run_checks

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DomainGuard</title>
<style>
*{box-sizing:border-box}body{font:16px system-ui,sans-serif;background:#101827;color:#e9eef8;margin:0}
main{max-width:880px;margin:48px auto;padding:24px}h1{font-size:2.6rem;margin:0}
p{color:#b8c6da;line-height:1.6}.panel,article{background:#1b2639;border:1px solid #36445a;border-radius:14px;padding:24px;margin:20px 0}
input[type=text]{background:#101827;color:white;border:1px solid #64748b;padding:12px;width:100%;border-radius:8px;font:inherit;margin:8px 0 16px}
button{background:#7dd3fc;color:#102235;border:0;border-radius:8px;padding:12px 20px;font:bold 15px system-ui;cursor:pointer}
label{display:block;margin-bottom:16px}.pass{color:#86efac}.fail{color:#fca5a5}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:14px}small{color:#b8c6da}
</style></head><body><main><h1>DomainGuard</h1><p>DNS, TLS, HTTPS and optional email policy diagnostics.</p>
<section class="panel"><form method="post" action="/scan">
<input type="hidden" name="token" value="TOKEN">
<label>Domain<input type="text" name="domain" placeholder="example.com" maxlength="253" required></label>
<label><input type="checkbox" name="email" value="1"> Include SPF and DMARC via Google Public DNS</label>
<button type="submit">Check domain</button></form>
<p><small>Only assess domains you own or have permission to check. Results are diagnostic, not a security certification.</small></p></section>
RESULT</main></body></html>"""


def render_result(result):
    esc = html.escape
    sections = ["<h2>" + esc(result["domain"]) + "</h2>"]
    for name, check in result["checks"].items():
        status = "PASS" if check["ok"] else "FAIL"
        sections.append('<article><h3>' + esc(name.upper()) +
                        ' <span class="' + status.lower() + '">' + status +
                        '</span></h3><pre>' +
                        esc(json.dumps(check, indent=2, ensure_ascii=False)) +
                        '</pre></article>')
    return "".join(sections)


class Dashboard(BaseHTTPRequestHandler):
    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def send_page(self, content="", status=200):
        page = PAGE.replace("TOKEN", self.server.token).replace("RESULT", content)
        self.send_body(page.encode(), "text/html; charset=utf-8", status)

    def send_body(self, body, mime, status=200, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
        if filename:
            self.send_header("Content-Disposition", 'attachment; filename="' + filename + '"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.valid_host():
            return self.send_error(403)
        if self.path == "/":
            return self.send_page()
        if self.path == "/report/" + self.server.token and self.server.report is not None:
            return self.send_body(json.dumps(self.server.report, indent=2).encode(),
                                  "application/json", filename="domainguard-report.json")
        self.send_error(404)

    def do_POST(self):
        if not self.valid_host():
            return self.send_error(403)
        if self.path != "/scan":
            return self.send_error(404)
        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            return self.send_error(415)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 4096:
                return self.send_error(400)
            data = parse_qs(self.rfile.read(size).decode(), max_num_fields=8)
            token = data.get("token", [""])[0]
            if not hmac.compare_digest(token.encode(), self.server.token.encode()):
                return self.send_error(403)
            result = run_checks(data.get("domain", [""])[0], email=data.get("email") == ["1"])
        except (ValueError, UnicodeError) as exc:
            return self.send_page("<p class='fail'>" + html.escape(str(exc)) + "</p>", 400)
        self.server.report = result
        self.send_page(render_result(result) +
                       '<p><a style="color:#7dd3fc" href="/report/' +
                       self.server.token + '">Download JSON report</a></p>')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    with HTTPServer(("127.0.0.1", args.port), Dashboard) as server:
        server.token = secrets.token_urlsafe(32)
        server.report = None
        print(f"Open http://127.0.0.1:{server.server_port} (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
