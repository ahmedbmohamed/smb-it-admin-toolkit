# Runbook: offboard a Microsoft 365 user

Use this when an employee leaves. Get written approval from the client first: who is leaving, when, and who takes over their mail.

## Before you start

- [ ] Written approval with the leaving date and the **manager** who takes over the mailbox
- [ ] Is this a normal leave or a **termination**? For a termination, block access at the agreed minute, not before
- [ ] Does the user own files the team needs (OneDrive, Teams files, shared calendars)?
- [ ] Is the user an **admin** anywhere (M365 roles, domain registrar, DNS host, password manager)? Move those first

## Order matters

| # | Step | Why this order |
|---|---|---|
| 1 | Block sign-in | Stops new logins immediately |
| 2 | Revoke sessions | Signs the user out of phones and browsers that are already logged in |
| 3 | Reset password | Stops anyone who knew the old one |
| 4 | Remove MFA methods | Their phone can no longer approve sign-ins |
| 5 | Convert mailbox to **shared** | Keeps all mail **without** a licence (up to 50 GB) |
| 6 | Give the manager Full Access | The manager sees the mailbox in Outlook |
| 7 | Automatic reply | Senders know who to contact now |
| 8 | Hide from address book | Colleagues stop picking the old address |
| 9 | Remove from groups and lists | Stops new mail and access through groups |
| 10 | Remove licences | **Last**: removing the licence before step 5 can lose the mailbox after 30 days |

## With the script

```powershell
# 1. See what would change (changes nothing)
.\m365_offboarding\Invoke-M365Offboarding.ps1 -UserPrincipalName jane@contoso.com -Manager tom@contoso.com -WhatIf

# 2. Run it (asks before each step; add -Confirm:$false to skip the questions)
.\m365_offboarding\Invoke-M365Offboarding.ps1 -UserPrincipalName jane@contoso.com -Manager tom@contoso.com `
    -ResetPassword -RemoveMfaMethods -AutoReplyMessage "Jane has left the company. Please contact tom@contoso.com."
```

The CSV report lists every step as Done, Skipped, Failed or **Manual**. Manual means the script could not do it (dynamic groups, groups synced from on-premises AD, unknown MFA types). Do those by hand.

## By hand (admin centers)

1. **admin.microsoft.com** > Users > Active users > the user > **Block sign-in**, and on the same panel **Sign out of all sessions**.
2. Same panel > **Reset password** (random, do not email it).
3. **entra.microsoft.com** > Users > the user > **Authentication methods** > delete each method.
4. User panel > **Mail** > **Convert to shared mailbox**.
5. User panel > Mail > **Mailbox permissions** > Read and manage > add the manager.
6. Mail > **Automatic replies** > on, with the new contact.
7. **admin.exchange.microsoft.com** > Mailboxes > the mailbox > **Hide from global address list**.
8. User panel > **Groups** > remove from each group.
9. User panel > **Licenses and apps** > untick all > Save. Only after step 4.

## After

- [ ] Send the client the report: what changed and when
- [ ] Remove the user from outside services too: registrar, DNS host, CRM, password manager, phone system
- [ ] Note the date to delete the shared mailbox if the client wants it gone (for example after 90 days)
