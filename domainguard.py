"""Basic DNS, TLS and HTTPS diagnostics."""
import argparse
import datetime as dt
import http.client
import ipaddress
import json
import re
import socket
import ssl


def normalize_domain(value):
    value = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    if len(value) > 253 or "." not in value:
        raise ValueError("Enter a fully qualified domain name, not a URL.")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
           for label in value.split(".")):
        raise ValueError("Invalid domain name.")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("Enter a domain name rather than an IP address.")


def dns_check(domain):
    addresses = sorted({item[4][0] for item in socket.getaddrinfo(
        domain, 443, type=socket.SOCK_STREAM)})
    return {"ok": bool(addresses), "addresses": addresses}


def tls_check(domain, timeout):
    context = ssl.create_default_context()
    with socket.create_connection((domain, 443), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=domain) as conn:
            expiry = ssl.cert_time_to_seconds(conn.getpeercert()["notAfter"])
    expires = dt.datetime.fromtimestamp(expiry, dt.timezone.utc)
    days = (expires - dt.datetime.now(dt.timezone.utc)).days
    return {"ok": days >= 0, "expires_at": expires.isoformat(),
            "days_remaining": days, "renewal_warning": days < 30}


def https_check(domain, timeout):
    conn = http.client.HTTPSConnection(domain, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"User-Agent": "DomainGuard/0.1"})
        status = conn.getresponse().status
        return {"ok": 200 <= status < 400, "status": status}
    finally:
        conn.close()


def run_checks(domain, timeout=5):
    domain = normalize_domain(domain)
    checks = {}
    for name, check in (
        ("dns", lambda: dns_check(domain)),
        ("tls", lambda: tls_check(domain, timeout)),
        ("https", lambda: https_check(domain, timeout)),
    ):
        try:
            checks[name] = check()
        except (OSError, ValueError, http.client.HTTPException) as exc:
            checks[name] = {"ok": False, "error": str(exc)}
    return {"domain": domain, "ok": all(c["ok"] for c in checks.values()),
            "checks": checks}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--timeout", type=float, default=5,
                        help="Socket timeout in seconds (default: 5)")
    args = parser.parse_args(argv)
    if not 0 < args.timeout <= 120:
        parser.error("timeout must be between 0 and 120 seconds")
    try:
        result = run_checks(args.domain, args.timeout)
    except (ValueError, UnicodeError) as exc:
        parser.error(str(exc))
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("DomainGuard:", result["domain"])
        for name, check in result["checks"].items():
            print(f"{name.upper()}: {'PASS' if check['ok'] else 'FAIL'}")
            for key, value in check.items():
                if key != "ok":
                    print(f"  {key}: {value}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
