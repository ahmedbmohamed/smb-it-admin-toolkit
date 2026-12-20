"""Command line: python -m domain_health example.com [--selector s1] [--json]"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from .checks import FAIL, WARN, run_all

ICONS = {"PASS": "[PASS]", "WARN": "[WARN]", "FAIL": "[FAIL]", "INFO": "[INFO]"}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="domain_health",
                                description="Check a domain's MX, SPF, DKIM, DMARC and SSL in one run.")
    p.add_argument("domain")
    p.add_argument("--selector", action="append", default=[], help="extra DKIM selector to try (repeatable)")
    p.add_argument("--ssl-host", action="append", help="host to check SSL on (default: domain and www.domain)")
    p.add_argument("--no-ssl", action="store_true", help="skip SSL checks")
    p.add_argument("--json", action="store_true", help="print JSON instead of a text report")
    a = p.parse_args(argv)

    hosts = [] if a.no_ssl else a.ssl_host
    try:
        results = run_all(a.domain, a.selector, hosts)
    except RuntimeError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 3

    if a.json:
        print(json.dumps({"domain": a.domain, "results": [asdict(r) for r in results]}, indent=2, default=str))
    else:
        print(f"Domain health report: {a.domain}\n")
        width = max(len(r.check) for r in results)
        for r in results:
            print(f"{ICONS[r.status]} {r.check.ljust(width)}  {r.message}")
        fails = sum(r.status == FAIL for r in results)
        warns = sum(r.status == WARN for r in results)
        print(f"\nSummary: {fails} fail, {warns} warning(s).")

    if any(r.status == FAIL for r in results):
        return 2
    if any(r.status == WARN for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
