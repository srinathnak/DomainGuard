# DomainGuard

A lightweight, dependency-free Python CLI for basic domain health checks.

## Quick start

Requires Python 3.10 or newer.

```sh
python -m pip install .
domainguard example.com
domainguard example.com --json
domainguard example.com --email --json
```

Checks DNS address resolution, trusted TLS certificate validity and expiry, and HTTPS response status. A failed check produces a nonzero exit status. This is a point-in-time diagnostic, not a comprehensive security scanner or continuous monitoring service.

Only check domains you own or have permission to assess. HTTPS checks may contact the target directly; no telemetry is collected by DomainGuard.

## Email and HTTPS diagnostics

HTTPS reports the presence of common security headers; missing headers are informational, not a full security assessment. The optional `--email` flag checks SPF and DMARC TXT record presence and basic DMARC policy using Google Public DNS over HTTPS. This sends the queried domain to Google and requires internet access; it does not validate SPF mechanisms, DKIM, or inherited DMARC policy. A `p=none` policy is monitoring-only. The socket timeout does not bound operating-system DNS resolution.

## Development

```sh
python -m unittest discover -s tests -v
```

Contributions are welcome: reproducible bugs, documentation improvements, tests, and new DNS checks. See [CONTRIBUTING.md](CONTRIBUTING.md).

Licensed under MIT. Initial development uses AI assistance; maintainers should review changes before release.
