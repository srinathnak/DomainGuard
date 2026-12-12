"""Basic DNS, TLS and HTTPS diagnostics."""
import argparse
import datetime as dt
import http.client
import ipaddress
import json
import re
import socket
import ssl
import urllib.parse
import urllib.request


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
        response = conn.getresponse()
        status = response.status
        headers = {name: response.getheader(name) for name in (
            "Strict-Transport-Security", "Content-Security-Policy",
            "X-Content-Type-Options", "Referrer-Policy")}
        return {"ok": 200 <= status < 400, "status": status,
                "security_headers": headers,
                "missing_headers": [k for k, v in headers.items() if not v]}
    finally:
        conn.close()


def txt_records(name, timeout):
    """Query public DNS using Google's DNS-over-HTTPS JSON endpoint."""
    query = urllib.parse.urlencode({"name": name, "type": "TXT"})
    with urllib.request.urlopen("https://dns.google/resolve?" + query,
                                timeout=timeout) as response:
        data = json.load(response)
    if data.get("Status") not in (0, 3):
        raise ValueError("DNS query failed: " + str(data.get("Status")))
    records = []
    for answer in data.get("Answer", []):
        if answer.get("type") == 16:
            raw = answer["data"]
            chunks = re.findall(r'"([^"]*)"', raw)
            records.append("".join(chunks) if chunks else raw)
    return records


def email_check(domain, timeout):
    spf = [r for r in txt_records(domain, timeout)
           if re.match(r"^v=spf1(?:\\s|$)", r, re.I)]
    dmarc = [r for r in txt_records("_dmarc." + domain, timeout)
             if re.match(r"^v=DMARC1(?:;|$)", r, re.I)]
    policy = None
    if len(dmarc) == 1:
        for tag in dmarc[0].split(";"):
            key, sep, value = tag.strip().partition("=")
            if sep and key.lower() == "p":
                policy = value.strip().lower()
    return {"ok": len(spf) == 1 and len(dmarc) == 1
            and policy in ("none", "quarantine", "reject"),
            "spf_records": spf, "dmarc_records": dmarc,
            "dmarc_policy": policy,
            "enforcement": policy in ("quarantine", "reject"),
            "note": "Presence and basic policy checks only; not full validation."}


def run_checks(domain, timeout=5, email=False):
    domain = normalize_domain(domain)
    checks = {}
    tasks = [
        ("dns", lambda: dns_check(domain)),
        ("tls", lambda: tls_check(domain, timeout)),
        ("https", lambda: https_check(domain, timeout)),
    ]
    if email:
        tasks.append(("email", lambda: email_check(domain, timeout)))
    for name, check in tasks:
        try:
            checks[name] = check()
        except (OSError, ValueError, http.client.HTTPException) as exc:
            checks[name] = {"ok": False, "error": str(exc)}
    return {"domain": domain, "ok": all(c["ok"] for c in checks.values()),
            "checks": checks}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("domain")
    parser.add_argument("--email", action="store_true", help="Check SPF and DMARC via public DNS-over-HTTPS")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--timeout", type=float, default=5,
                        help="Socket timeout in seconds (default: 5)")
    args = parser.parse_args(argv)
    if not 0 < args.timeout <= 120:
        parser.error("timeout must be between 0 and 120 seconds")
    try:
        result = run_checks(args.domain, args.timeout, args.email)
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
