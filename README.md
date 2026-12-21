# SMB IT Admin Toolkit

Small, practical tools for the day-to-day work of a small-business IT admin: domains, email and certificates.

## 1. Domain health check

One command checks the things that break most often when a small business moves email, changes host or adds a sending service:

| Check | What it looks at |
|---|---|
| **MX** | Records present, and which provider hosts the mail (Microsoft 365, Google Workspace, Zoho, GoDaddy, Mimecast, Proofpoint) |
| **SPF** | Exactly one record, no `+all`, ends in `~all`/`-all`, direct DNS lookups within the limit of 10, and the include for the detected provider |
| **DKIM** | Keys on common selectors (`selector1`/`selector2` for Microsoft 365, `google`, `default`, `k1`, ...), as TXT or CNAME; extra selectors with `--selector` |
| **DMARC** | One record, a valid `p=` policy, and a `rua=` reports address |
| **SSL** | Certificate trusted for the domain and `www.`, days until expiry, and a clear hint on a hostname (name) mismatch |

### Install

```bash
git clone https://github.com/ahmedbmohamed/smb-it-admin-toolkit.git
cd smb-it-admin-toolkit
pip install -r requirements.txt
```

### Use

```bash
python -m domain_health example.com
python -m domain_health example.com --selector s1   # a DKIM selector you know
python -m domain_health example.com --no-ssl        # DNS checks only
python -m domain_health example.com --json          # machine-readable output
```

Example report for a Microsoft 365 domain:

```
Domain health report: example.com

[PASS] MX                1 record(s). Provider: Microsoft 365.
[PASS] SPF               Valid, 1 direct lookup(s).
[PASS] DKIM              Found selector(s): selector1, selector2.
[WARN] DMARC             Found, but policy is p=none (monitoring only) and no rua= reports address.
[PASS] SSL example.com   Valid, expires in 74 days (2027-03-04).
[FAIL] SSL www.example.com  Certificate not trusted: Hostname mismatch ... (name mismatch: the certificate does not cover this hostname)

Summary: 1 fail, 1 warning(s).
```

Exit codes: `0` all pass, `1` warnings, `2` at least one failure, `3` DNS error. That makes it usable in scripts and scheduled checks.

### Notes

- The SPF lookup count covers the record itself, not the records it includes.
- Some senders (for example Amazon SES) use random DKIM selectors. If none of the common ones is found, the result is a warning, and you can pass the real selector with `--selector`.

### Tests

```bash
pip install pytest
python -m pytest
```

The tests use fake DNS answers and certificates, so they run without network access.

## 2. Microsoft 365 offboarding

`m365_offboarding/Invoke-M365Offboarding.ps1` offboards a leaving user in the safe order: block sign-in, revoke sessions, optional password reset and MFA removal, convert the mailbox to shared, give the manager access, set an automatic reply, hide from the address book, remove groups and distribution lists, and remove licences **last**.

```powershell
Install-Module Microsoft.Graph, ExchangeOnlineManagement -Scope CurrentUser

# Dry run: prints every change, changes nothing
.\m365_offboarding\Invoke-M365Offboarding.ps1 -UserPrincipalName jane@contoso.com -Manager tom@contoso.com -WhatIf
```

- Asks before every change (`ConfirmImpact = High`); `-WhatIf` changes nothing.
- Writes a CSV report of every step: Done, Skipped, Failed or Manual.
- Leaves dynamic groups and groups synced from on-premises AD for manual follow-up instead of guessing.
- Works in Windows PowerShell 5.1 and PowerShell 7.

Status: written against the Microsoft Graph and Exchange Online cmdlets; not yet run against a live tenant. Run it with `-WhatIf` first.

## 3. Runbooks

Step-by-step checklists for the tickets that come up most:

- [Offboard a Microsoft 365 user](runbooks/m365-offboarding.md) (with the script or by hand in the admin centers)
- [Reset MFA for a user who lost their phone](runbooks/mfa-reset.md) (Microsoft 365 and Google Workspace)
- [Recover a locked admin account](runbooks/locked-admin-recovery.md) (Microsoft 365, Google Workspace, registrars)

## Roadmap

- SSL checker for a list of hosts with an expiry report
- Runbooks: adding a domain to Microsoft 365, Google Workspace to Microsoft 365 migration checklist

## License

MIT
