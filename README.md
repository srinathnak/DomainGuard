# DomainGuard

**Know whether your domain is working, from your terminal or browser.**

[![Tests](https://github.com/srinathnak/DomainGuard/actions/workflows/tests.yml/badge.svg)](https://github.com/srinathnak/DomainGuard/actions/workflows/tests.yml) [![Package](https://github.com/srinathnak/DomainGuard/actions/workflows/package.yml/badge.svg)](https://github.com/srinathnak/DomainGuard/actions/workflows/package.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

DomainGuard is a lightweight Python CLI and local web dashboard for domain health checks. It requires no third-party runtime Python packages.

| Diagnostic | What it reports |
| --- | --- |
| DNS | Resolved IPv4 and IPv6 addresses |
| TLS | Trusted certificate and expiry warning |
| HTTPS | Response status and common security headers |
| Email (optional) | Basic SPF and DMARC record checks |
| Reports | JSON output for scripts and local downloads |

Useful for developers, small website operators and maintainers checking their own domains.

## Quick start

Requires Python 3.10 or newer.

```sh
git clone https://github.com/srinathnak/DomainGuard.git
cd DomainGuard
python -m pip install .
domainguard example.com
domainguard example.com --json
domainguard example.com --email --json
```

Checks DNS address resolution, trusted TLS certificate validity and expiry, and HTTPS response status. A failed check produces a nonzero exit status. This is a point-in-time diagnostic, not a comprehensive security scanner or continuous monitoring service.

Only check domains you own or have permission to assess. HTTPS checks may contact the target directly; no telemetry is collected by DomainGuard.

## Email and HTTPS diagnostics

HTTPS reports the presence of common security headers; missing headers are informational, not a full security assessment. The optional `--email` flag checks SPF and DMARC TXT record presence and basic DMARC policy using Google Public DNS over HTTPS. This sends the queried domain to Google and requires internet access; it does not validate SPF mechanisms, DKIM, or inherited DMARC policy. A `p=none` policy is monitoring-only. The socket timeout does not bound operating-system DNS resolution.

## Local web dashboard

After installing, run `domainguard-web` and open http://127.0.0.1:8765 in your browser. Enter a domain, optionally enable email checks, and download the latest report as JSON. Stop the server with Ctrl+C. Use `--port 8766` if the default port is occupied.

The dashboard binds only to loopback, keeps the latest report in memory, and is intended for trusted local users, not public hosting or shared servers.

## Troubleshooting

- DNS failure: verify the hostname and your network resolver.
- TLS failure: check certificate expiry, hostname matching and certificate trust.
- HTTPS failure: check whether the server accepts HTTPS and whether access requires authentication. Redirects are reported as successful responses but are not followed.
- Email failure: check TXT records at the domain and `_dmarc` subdomain. Monitoring-only DMARC is not enforcement.
- Dashboard port in use: try `domainguard-web --port 8766` and open the corresponding loopback URL.

## Development

```sh
python -m unittest discover -s tests -v
```

Contributions are welcome: reproducible bugs, documentation improvements, tests, and new DNS checks. See [CONTRIBUTING.md](CONTRIBUTING.md) and the [open issues](https://github.com/srinathnak/DomainGuard/issues). See [SECURITY.md](SECURITY.md) for vulnerability reporting and [CHANGELOG.md](CHANGELOG.md) for version history.

Licensed under MIT. Initial development uses AI assistance; maintainers should review changes before release.
