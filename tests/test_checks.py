"""Tests with fake DNS and fake certificates, so no network is needed."""

import datetime as dt
import ssl

import pytest

from domain_health import checks
from domain_health.__main__ import main

NOW = dt.datetime(2026, 12, 20, tzinfo=dt.timezone.utc)


def fake_dns(monkeypatch, txt=None, mx=None, cname=None):
    txt, mx, cname = txt or {}, mx or {}, cname or {}
    monkeypatch.setattr(checks, "txt_records", lambda n: txt.get(n, []))
    monkeypatch.setattr(checks, "mx_records", lambda n: mx.get(n, []))

    class R:
        def __init__(self, t):
            self.target = t

    def resolve(name, rtype):
        if rtype == "CNAME" and name in cname:
            return [R(cname[name] + ".")]
        return []
    monkeypatch.setattr(checks, "_resolve", resolve)


def cert(days_left, names=("example.com",)):
    exp = NOW + dt.timedelta(days=days_left)
    return {"notAfter": exp.strftime("%b %d %H:%M:%S %Y GMT"),
            "subjectAltName": tuple(("DNS", n) for n in names)}


# ---- MX / provider

def test_mx_detects_m365(monkeypatch):
    fake_dns(monkeypatch, mx={"ex.com": [(0, "ex-com.mail.protection.outlook.com")]})
    r = checks.check_mx("ex.com")
    assert r.status == checks.PASS and r.details["provider"] == "Microsoft 365"


def test_mx_detects_google(monkeypatch):
    fake_dns(monkeypatch, mx={"ex.com": [(1, "smtp.google.com")]})
    assert checks.check_mx("ex.com").details["provider"] == "Google Workspace"


def test_mx_missing(monkeypatch):
    fake_dns(monkeypatch)
    assert checks.check_mx("ex.com").status == checks.FAIL


# ---- SPF

def test_spf_ok_for_m365(monkeypatch):
    fake_dns(monkeypatch, txt={"ex.com": ["v=spf1 include:spf.protection.outlook.com -all"]})
    assert checks.check_spf("ex.com", "Microsoft 365").status == checks.PASS


def test_spf_missing_provider_include(monkeypatch):
    fake_dns(monkeypatch, txt={"ex.com": ["v=spf1 include:_spf.google.com -all"]})
    r = checks.check_spf("ex.com", "Microsoft 365")
    assert r.status == checks.WARN and "spf.protection.outlook.com" in r.message


def test_spf_two_records_fail(monkeypatch):
    fake_dns(monkeypatch, txt={"ex.com": ["v=spf1 -all", "v=spf1 include:x -all"]})
    assert checks.check_spf("ex.com").status == checks.FAIL


def test_spf_plus_all_fail(monkeypatch):
    fake_dns(monkeypatch, txt={"ex.com": ["v=spf1 include:x +all"]})
    assert checks.check_spf("ex.com").status == checks.FAIL


def test_spf_too_many_lookups(monkeypatch):
    rec = "v=spf1 " + " ".join(f"include:s{i}.example" for i in range(11)) + " -all"
    fake_dns(monkeypatch, txt={"ex.com": [rec]})
    r = checks.check_spf("ex.com")
    assert r.status == checks.WARN and "11 DNS lookups" in r.message


def test_spf_lookup_count_ignores_all_and_ip():
    assert checks._count_spf_lookups("v=spf1 ip4:1.2.3.4 a mx include:x -all") == 3


# ---- DMARC

def test_dmarc_missing(monkeypatch):
    fake_dns(monkeypatch)
    assert checks.check_dmarc("ex.com").status == checks.FAIL


def test_dmarc_none_without_reports_warns(monkeypatch):
    fake_dns(monkeypatch, txt={"_dmarc.ex.com": ["v=DMARC1; p=none;"]})
    r = checks.check_dmarc("ex.com")
    assert r.status == checks.WARN and "p=none" in r.message and "rua" in r.message


def test_dmarc_reject_with_reports_pass(monkeypatch):
    fake_dns(monkeypatch, txt={"_dmarc.ex.com": ["v=DMARC1; p=reject; rua=mailto:d@ex.com"]})
    assert checks.check_dmarc("ex.com").status == checks.PASS


# ---- DKIM

def test_dkim_txt_selector(monkeypatch):
    fake_dns(monkeypatch, txt={"google._domainkey.ex.com": ["v=DKIM1; k=rsa; p=MIIB"]})
    r = checks.check_dkim("ex.com")
    assert r.status == checks.PASS and "google" in r.details["selectors"]


def test_dkim_m365_cname(monkeypatch):
    fake_dns(monkeypatch, cname={"selector1._domainkey.ex.com": "selector1-ex-com._domainkey.ex.onmicrosoft.com"})
    assert checks.check_dkim("ex.com").status == checks.PASS


def test_dkim_custom_selector(monkeypatch):
    fake_dns(monkeypatch, cname={"abc123._domainkey.ex.com": "abc123.dkim.amazonses.com"})
    assert checks.check_dkim("ex.com").status == checks.WARN
    assert checks.check_dkim("ex.com", ["abc123"]).status == checks.PASS


# ---- SSL

def test_ssl_valid(monkeypatch):
    monkeypatch.setattr(checks, "fetch_certificate", lambda h: cert(90))
    assert checks.check_ssl("example.com", now=NOW).status == checks.PASS


def test_ssl_expiring_soon(monkeypatch):
    monkeypatch.setattr(checks, "fetch_certificate", lambda h: cert(5))
    assert checks.check_ssl("example.com", now=NOW).status == checks.WARN


def test_ssl_expired(monkeypatch):
    monkeypatch.setattr(checks, "fetch_certificate", lambda h: cert(-3))
    assert checks.check_ssl("example.com", now=NOW).status == checks.FAIL


def test_ssl_name_mismatch(monkeypatch):
    def boom(h):
        e = ssl.SSLCertVerificationError("verify failed")
        e.verify_message = "Hostname mismatch, certificate is not valid for 'www.example.com'."
        raise e
    monkeypatch.setattr(checks, "fetch_certificate", boom)
    r = checks.check_ssl("www.example.com", now=NOW)
    assert r.status == checks.FAIL and "name mismatch" in r.message


def test_ssl_no_https(monkeypatch):
    def refuse(h):
        raise ConnectionRefusedError("refused")
    monkeypatch.setattr(checks, "fetch_certificate", refuse)
    assert checks.check_ssl("example.com").status == checks.INFO


# ---- whole run and exit codes

def test_cli_exit_codes(monkeypatch, capsys):
    fake_dns(monkeypatch,
             mx={"ex.com": [(0, "ex-com.mail.protection.outlook.com")]},
             txt={"ex.com": ["v=spf1 include:spf.protection.outlook.com -all"],
                  "_dmarc.ex.com": ["v=DMARC1; p=reject; rua=mailto:d@ex.com"]},
             cname={"selector1._domainkey.ex.com": "selector1-ex-com._domainkey.ex.onmicrosoft.com"})
    assert main(["ex.com", "--no-ssl"]) == 0
    out = capsys.readouterr().out
    assert "Microsoft 365" in out and "Summary: 0 fail" in out


def test_cli_fail_exit_and_json(monkeypatch, capsys):
    fake_dns(monkeypatch)
    assert main(["ex.com", "--no-ssl", "--json"]) == 2
    assert '"status": "FAIL"' in capsys.readouterr().out
