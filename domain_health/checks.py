"""DNS, email-authentication and SSL checks for one domain.

Each check returns a Result: a status (PASS, WARN, FAIL or INFO), a short
message and optional details. Network access goes through two small
functions, `txt_records` / `mx_records` and `fetch_certificate`, so tests
can replace them.
"""

from __future__ import annotations

import datetime as dt
import socket
import ssl
from dataclasses import dataclass, field

import dns.exception
import dns.resolver

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "INFO"

# Common DKIM selectors. Amazon SES and some other senders use random
# selectors, so "not found" here is a warning, not a failure.
DKIM_SELECTORS = ["selector1", "selector2", "google", "default", "k1", "s1", "s2", "dkim", "mail"]

PROVIDERS = {
    "mail.protection.outlook.com": "Microsoft 365",
    "google.com": "Google Workspace",
    "googlemail.com": "Google Workspace",
    "zoho.com": "Zoho Mail",
    "zoho.eu": "Zoho Mail",
    "secureserver.net": "GoDaddy email",
    "mimecast.com": "Mimecast",
    "pphosted.com": "Proofpoint",
}

SPF_INCLUDES = {
    "Microsoft 365": "spf.protection.outlook.com",
    "Google Workspace": "_spf.google.com",
    "Zoho Mail": "zoho",
}


@dataclass
class Result:
    check: str
    status: str
    message: str
    details: dict = field(default_factory=dict)


# ---------------------------------------------------------------- network

def _resolve(name: str, rtype: str) -> list:
    try:
        return list(dns.resolver.resolve(name, rtype, lifetime=8))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        raise RuntimeError(f"DNS timeout for {name} {rtype}")


def txt_records(name: str) -> list[str]:
    return [b"".join(r.strings).decode(errors="replace") for r in _resolve(name, "TXT")]


def mx_records(name: str) -> list[tuple[int, str]]:
    return sorted((r.preference, str(r.exchange).rstrip(".").lower()) for r in _resolve(name, "MX"))


def fetch_certificate(host: str, port: int = 443, timeout: float = 8) -> dict:
    """Return the server certificate, or raise ssl.SSLCertVerificationError / OSError."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.getpeercert()


# ----------------------------------------------------------------- checks

def check_mx(domain: str) -> Result:
    mx = mx_records(domain)
    if not mx:
        return Result("MX", FAIL, "No MX records: the domain cannot receive email.")
    provider = "Unknown / self-hosted"
    for _, host in mx:
        for suffix, name in PROVIDERS.items():
            if host.endswith(suffix):
                provider = name
                break
    hosts = ", ".join(f"{p} {h}" for p, h in mx)
    return Result("MX", PASS, f"{len(mx)} record(s). Provider: {provider}.",
                  {"records": mx, "provider": provider, "summary": hosts})


def _count_spf_lookups(record: str) -> int:
    """Count the mechanisms in this record that cost a DNS lookup (RFC 7208 limit: 10).

    Only counts this record, not the records it includes.
    """
    lookups = 0
    for t in record.split()[1:]:
        t = t.lstrip("+-~?").lower()
        name = t.split(":", 1)[0].split("/", 1)[0].split("=", 1)[0]
        if name in ("include", "a", "mx", "ptr", "exists", "redirect"):
            lookups += 1
    return lookups


def check_spf(domain: str, provider: str | None = None) -> Result:
    spf = [t for t in txt_records(domain) if t.lower().startswith("v=spf1")]
    if not spf:
        return Result("SPF", FAIL, "No SPF record. Add one, e.g. v=spf1 include:<provider> -all")
    if len(spf) > 1:
        return Result("SPF", FAIL, f"{len(spf)} SPF records found. A domain must have exactly one.",
                      {"records": spf})
    rec = spf[0]
    lookups = _count_spf_lookups(rec)
    details = {"record": rec, "direct_lookups": lookups}
    problems = []
    if " +all" in f" {rec}" or rec.rstrip().endswith(" all"):
        return Result("SPF", FAIL, "SPF ends with +all: anyone can send as this domain.", details)
    if lookups > 10:
        problems.append(f"{lookups} DNS lookups (limit is 10)")
    if "~all" not in rec and "-all" not in rec:
        problems.append("no ~all or -all at the end")
    want = SPF_INCLUDES.get(provider or "")
    if want and want not in rec:
        problems.append(f"missing include for {provider} ({want})")
    if problems:
        return Result("SPF", WARN, "SPF found, but: " + "; ".join(problems) + ".", details)
    return Result("SPF", PASS, f"Valid, {lookups} direct lookup(s).", details)


def _parse_tags(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


def check_dmarc(domain: str) -> Result:
    recs = [t for t in txt_records(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    if not recs:
        return Result("DMARC", FAIL, "No DMARC record. Start with v=DMARC1; p=none; rua=mailto:<you>")
    if len(recs) > 1:
        return Result("DMARC", FAIL, "More than one DMARC record.", {"records": recs})
    tags = _parse_tags(recs[0])
    policy = tags.get("p", "").lower()
    details = {"record": recs[0], "policy": policy, "rua": tags.get("rua")}
    if policy not in ("none", "quarantine", "reject"):
        return Result("DMARC", FAIL, "DMARC has no valid p= policy.", details)
    notes = []
    if policy == "none":
        notes.append("policy is p=none (monitoring only)")
    if not tags.get("rua"):
        notes.append("no rua= reports address")
    if notes:
        return Result("DMARC", WARN, "Found, but " + " and ".join(notes) + ".", details)
    return Result("DMARC", PASS, f"Policy p={policy}, reports enabled.", details)


def check_dkim(domain: str, extra_selectors: list[str] | None = None) -> Result:
    found = {}
    for sel in (extra_selectors or []) + DKIM_SELECTORS:
        name = f"{sel}._domainkey.{domain}"
        txt = [t for t in txt_records(name) if "p=" in t]
        if txt:
            found[sel] = txt[0][:80] + ("..." if len(txt[0]) > 80 else "")
            continue
        try:  # Microsoft 365 / SES publish DKIM as CNAME
            cname = [str(r.target).rstrip(".") for r in _resolve(name, "CNAME")]
        except RuntimeError:
            cname = []
        if cname:
            found[sel] = f"CNAME -> {cname[0]}"
    if found:
        return Result("DKIM", PASS, f"Found selector(s): {', '.join(found)}.", {"selectors": found})
    return Result("DKIM", WARN,
                  "No DKIM key on common selectors. If you know the selector, pass --selector.",
                  {"tried": (extra_selectors or []) + DKIM_SELECTORS})


def check_ssl(host: str, now: dt.datetime | None = None, warn_days: int = 21) -> Result:
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        cert = fetch_certificate(host)
    except ssl.SSLCertVerificationError as e:
        msg = getattr(e, "verify_message", str(e))
        hint = " (name mismatch: the certificate does not cover this hostname)" \
            if "hostname" in msg.lower() or "mismatch" in msg.lower() else ""
        return Result(f"SSL {host}", FAIL, f"Certificate not trusted: {msg}{hint}")
    except (OSError, socket.timeout) as e:
        return Result(f"SSL {host}", INFO, f"Could not connect on port 443: {e}")
    expires = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    days = (expires - now).days
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    details = {"expires": expires.date().isoformat(), "days_left": days, "names": sans}
    if days < 0:
        return Result(f"SSL {host}", FAIL, f"Certificate expired {-days} day(s) ago.", details)
    if days < warn_days:
        return Result(f"SSL {host}", WARN, f"Certificate expires in {days} day(s).", details)
    return Result(f"SSL {host}", PASS, f"Valid, expires in {days} days ({details['expires']}).", details)


def run_all(domain: str, selectors: list[str] | None = None, ssl_hosts: list[str] | None = None) -> list[Result]:
    domain = domain.strip().lower().rstrip(".")
    results = []
    mx = check_mx(domain)
    results.append(mx)
    provider = mx.details.get("provider")
    results.append(check_spf(domain, provider))
    results.append(check_dkim(domain, selectors))
    results.append(check_dmarc(domain))
    for host in ssl_hosts if ssl_hosts is not None else [domain, f"www.{domain}"]:
        results.append(check_ssl(host))
    return results
