# Runbook: reset MFA for a user who lost their phone

## 1. Confirm it is really the user

Never reset MFA on a chat message alone. Call the user back on a number the client already has, or get written approval from their manager. MFA resets are a common way attackers take over accounts.

## 2. Reset

**Microsoft 365 / Entra ID**

1. **entra.microsoft.com** > Users > the user > **Authentication methods**.
2. Delete the old Authenticator or phone method, or click **Require re-register multifactor authentication**.
3. Optional: create a **Temporary Access Pass** (one-time code, for example valid 1 hour) so the user can sign in and register the new phone.
4. Also **Revoke sessions** if the phone was lost or stolen, not just replaced.

**Google Workspace**

1. **admin.google.com** > Directory > Users > the user > **Security**.
2. **2-step verification** > **Get backup verification codes**, give one code to the user by phone, or turn 2SV off for a short time if the policy allows.
3. If the phone was stolen: **Sign-in cookies** > **Reset**, and reset the password.

## 3. After

- [ ] The user has registered the new phone
- [ ] Temporary Access Pass expired or deleted
- [ ] Short note to the client: who, when, why, approved by whom
