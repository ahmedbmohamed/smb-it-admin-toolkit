# Runbook: recover a locked admin account

Work from the least to the most disruptive option. Keep the client informed at each step.

## 1. Look for another way in

- [ ] Another global admin or super admin in the same tenant
- [ ] A **break-glass** (emergency) account in the password manager
- [ ] The admin's own recovery: alternate email, phone, backup codes

If any of these works, sign in, fix the locked account, and skip to step 4.

## 2. Vendor recovery

**Microsoft 365**: from the sign-in page choose *Can't access your account*. If self-service reset is not set up for admins, open a support request from another tenant or by phone; Microsoft may ask you to prove domain ownership, for example with a **TXT record** they give you to add in the domain's DNS.

**Google Workspace**: on the sign-in page use *Forgot password* with the admin's recovery email or phone. If none is set, use **admin recovery**: Google gives a CNAME or TXT record to add to the domain's DNS to prove ownership.

**Domain registrar** (GoDaddy, Namecheap, VentraIP...): use the registrar's account recovery. Expect identity checks: ID, billing details, the card used.

DNS access is often the key to all three, so check early who controls it.

## 3. While waiting

- Do not delete or recreate the tenant or domain.
- Write down every ticket number and what support asked for.

## 4. After access is back

- [ ] Reset the password and MFA of the recovered account
- [ ] Add a **second admin** and a **break-glass account** (strong password, stored in the password manager, excluded from conditional access with care, monitored)
- [ ] Set recovery email and phone for every admin
- [ ] Send the client a short report: what happened, what changed, what prevents it next time
