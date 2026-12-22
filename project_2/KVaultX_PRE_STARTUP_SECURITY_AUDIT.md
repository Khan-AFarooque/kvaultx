# KVaultX — Pre-Startup Security Audit & Launch Readiness Report

**Audit Date:** 2026-12-22  
**Scope:** Full-stack read-only security, architecture, testing, and SaaS readiness audit of KVaultX (`backend/` and `frontend/`)  
**Target Market:** Early-stage startups and small teams in India (initial target: ₹5,000–₹10,000 MRR)  

---

## 1. Executive Summary

KVaultX has a clean public growth funnel (Landing Page, Web Crypto Password Generator, Strength Checker, k-Anonymity Breach Checker, Interactive Demo, SEO, and Privacy-Conscious Analytics) and solid foundational ideas (Bcrypt hashing, TOTP/WebAuthn passkeys, session tracking, and 1-click emergency lockdown).

However, **KVaultX is NOT ready for paying startup customers or pilot teams in its current state**. Our source-code audit identified **four P0 critical authentication and secret-management vulnerabilities**—including an unauthenticated passkey session endpoint that allows full account takeover without credentials, an unauthenticated TOTP secret/QR endpoint, and hardcoded fallback cryptographic keys. Additionally, **multi-tenant SaaS team capabilities do not exist** (every vault item is strictly single-user).

**Recommendation:** Block all customer pilots until all **P0** findings are fixed and verified with automated security tests. Fix **P1** findings before storing any real production customer credentials.

---

## 2. Actual Architecture Discovered (Verified in Source)

- **Backend:** Node.js + Express 5 (`backend/server.js`, `backend/app.js`), MongoDB Atlas via Mongoose (`backend/config/db.js`).
- **Vault Encryption:** Server-side **AES-256-CBC** (`backend/utils/encryption.js:10-55`) using a single global key derived via `crypto.scryptSync(ENCRYPTION_KEY, "secure_vault_salt", 32)` and a 16-byte random IV per item. Vault passwords and notes are encrypted/decrypted on the server (`backend/controllers/passwordController.js:177, 215-219, 263`). **It is not zero-knowledge encryption.**
- **Password Hashing:** Bcrypt with 10 salt rounds (`backend/controllers/authController.js:577, 894, 939`).
- **Authentication & Sessions:** JWT access tokens (15m) + refresh tokens (7d) stored in both `httpOnly` cookies (`authController.js:101-118`) and `localStorage` (`frontend/js/utils.js:31, 90-91`), backed by `Session` documents (`backend/models/Session.js`).
- **MFA & Passkeys:** TOTP (`otplib`), Email OTP (10-minute expiry), and FIDO2/WebAuthn (`@simplewebauthn/server`).
- **Public Growth & Analytics:** Landing page (`/`), `/password-generator`, `/password-checker`, `/data-breach-checker`, `/demo`, `/feedback`, and owner-gated `/owner-analytics`.

---

## 3. Critical Findings (P0 — Must Fix Before Any Customer Pilot)

### P0-1: Unauthenticated Account Takeover via `passkeySessionLogin`
- **Where:** `backend/routes/authRoutes.js:46` (`POST /api/auth/passkey-session`), `backend/controllers/authController.js:1290-1339` (`exports.passkeySessionLogin`).
- **What is wrong:** This public endpoint accepts `{ email }` (or falls back to `User.findOne()`—the first user in the database—or even auto-creates a user) and **issues valid JWT access/refresh tokens and cookies without verifying any WebAuthn signature, password, or MFA**.
- **Customer & Business Impact:** Any attacker on the internet can call `POST /api/auth/passkey-session` with any customer's email (or an empty body) to hijack their account and decrypt their entire vault.
- **Fix:** Remove `POST /api/auth/passkey-session` entirely (passkey login must only complete inside `webauthnLoginVerify` after `verifyAuthenticationResponse` succeeds).

### P0-2: Unauthenticated TOTP Secret Exposure & Reset via `getLoginQr`
- **Where:** `backend/routes/authRoutes.js:39` (`POST /api/auth/mfa/login-qr`), `backend/controllers/authController.js:1003-1037` (`exports.getLoginQr`).
- **What is wrong:** A public, unauthenticated endpoint accepts `{ email }` and returns the user's `qrCode` and `otpAuthUrl` (which contains `user.mfaSecret` in plaintext). If `mfaSecret` was unset, it generates and saves one.
- **Customer & Business Impact:** Anyone knowing a customer's email can extract their TOTP secret before login, generate valid 6-digit MFA codes, and bypass TOTP 2FA.
- **Fix:** Remove `POST /api/auth/mfa/login-qr` or gate QR retrieval strictly behind `authMiddleware` + current password verification.

### P0-3: Hardcoded Fallback Encryption Key & JWT Secrets
- **Where:**
  - `backend/utils/encryption.js:5-7` (`ENCRYPTION_KEY` fallback `"default_secure_vault_super_key_change_me_123456789"` + static salt `"secure_vault_salt"`).
  - `backend/middleware/authMiddleware.js:14` and `backend/controllers/authController.js:86` (`JWT_SECRET` fallback `"kvaultx_secret_jwt_key_2026_super_secure"`).
  - `backend/controllers/authController.js:96, 800` (`JWT_REFRESH_SECRET` fallback `"kvaultx_refresh_secret_jwt_key_2026"`).
- **What is wrong:** If environment variables are missing or misconfigured, the server silently uses public hardcoded secrets committed in source code. Additionally, all users share one global vault key with no key rotation support, and `AES-256-CBC` lacks an authentication tag (vulnerable to undetected ciphertext tampering).
- **Customer & Business Impact:** If fallback secrets are ever active, any attacker can forge JWTs for any user and decrypt every vault entry in MongoDB.
- **Fix:** Fail fast on server startup if `JWT_SECRET`, `JWT_REFRESH_SECRET`, or `ENCRYPTION_KEY` are missing in production; add an explicit key-versioning/rotation strategy before onboarding teams.

### P0-4: MFA & CAPTCHA Bypass + Zero Rate Limiting on Auth Endpoints
- **Where:** `backend/controllers/authController.js:642-661` (`exports.login`), `backend/controllers/authController.js:1416-1440` (`exports.updateSettings`), `backend/routes/authRoutes.js`.
- **What is wrong:**
  1. In `login`, `if (!mfaCode)` skips CAPTCHA verification whenever *any* `mfaCode` is provided.
  2. In `updateSettings`, an authenticated user can disable MFA (`twoFactorMethod: "disabled"`) without re-entering their password or current MFA code.
  3. There is **no rate limiting** (`express-rate-limit` is not installed) on `/login`, `/signup`, `/forgot-password`, `/reset-password`, or OTP verification—allowing unlimited brute-force attempts against 6-digit Email OTPs and TOTP codes.
- **Customer & Business Impact:** Automated credential stuffing and 6-digit OTP brute-forcing (1,000,000 combinations) are unthrottled.
- **Fix:** Add strict IP + account rate limiting (`express-rate-limit`) and lockout counters on failed logins/OTPs; require password + active MFA verification in `updateSettings` to weaken/disable 2FA.

---

## 4. High-Severity Findings (P1 — Must Fix Before Production Customer Credentials)

### P1-1: TOTP Secrets and OTPs Logged to Server Console
- **Where:** `backend/controllers/authController.js:711` (`console.log('[LOGIN TOTP FAIL] Code: ..., secret: ${user.mfaSecret}')`), `1055` (`[verifyMFA FAIL]`), and `284` (`[DEV MODE - MOCK EMAIL] OTP for ${email}: ${otp}`).
- **Impact:** Anyone with access to Render/cloud logs can read users' live TOTP secrets and Email OTPs.
- **Fix:** Remove `user.mfaSecret` and `otp` from all `console.log` statements; only allow mock OTP logging when `NODE_ENV === "development"` and never in production.

### P1-2: Revoked Sessions Remain Active Until 15-Minute Access Token Expiry
- **Where:** `backend/middleware/authMiddleware.js:15-29` and `backend/controllers/authController.js:1359-1377` (`revokeSession`).
- **What is wrong:** `revokeSession` sets `session.isValid = false`, but `authMiddleware` only checks `user.isBlocked`—it never checks whether `Session.findById(decoded.sessionId)` still exists and has `isValid: true`. Also, `webauthnLoginVerify` (`authController.js:1275`) calls `sendLoginAlertEmail(user.email, user.name, ip, userAgent)` with missing `blockToken` and `req` arguments, and does not set `sendTokenCookies`.
- **Fix:** Validate `Session` existence and `isValid === true` in `authMiddleware.js`; fix `sendLoginAlertEmail` arguments and cookie setting in `webauthnLoginVerify`.

### P1-3: Stored XSS Sinks in Vault UI + JWTs in `localStorage`
- **Where:** `frontend/js/dashboard.js:606` (`item.url` rendered raw into `innerHTML` inside `<a href="${item.url}">`), `frontend/js/dashboard.js:588` (`onclick="copyVaultPassword('${escapeHtml(item.password)}')"`—single quotes/backslashes in passwords can break JS string context), and `frontend/js/utils.js:31-34, 90-91` (`localStorage` token storage).
- **Impact:** A malicious URL (`javascript:alert(1)`) or crafted password stored in a vault item (e.g., via CSV import or shared team entry in the future) executes JavaScript in the user's browser and steals `localStorage` tokens.
- **Fix:** Validate URLs (`http:`/`https:` only), escape all fields, replace inline `onclick="..."` string interpolation with `data-*` attributes + `addEventListener`, and rely solely on `httpOnly` cookies rather than `localStorage` for JWTs.

### P1-4: Permissive CORS + Missing Security Headers (`helmet` / CSP)
- **Where:** `backend/app.js:9-12` (`cors({ origin: true, credentials: true })`).
- **What is wrong:** Any external origin is reflected in `Access-Control-Allow-Origin` with `credentials: true`. There is no `helmet` middleware, `Content-Security-Policy`, `X-Frame-Options`, or `Strict-Transport-Security`.
- **Fix:** Restrict `cors` `origin` to an explicit production allowlist (`https://kvaultx.onrender.com`, plus `localhost` only in development) and add `helmet` with a strict CSP.

---

## 5. Medium-Severity Findings (P2 — Important Improvements)

1. **Weak CAPTCHA Implementation (`authController.js:618-634`):** `getCaptcha` returns `captchaText` in plaintext JSON (`res.json({ captchaText, captchaToken })`) and uses `Math.random()`. Any automated script can read `captchaText` directly from the JSON response.
2. **Non-Cryptographic PRNG for OTPs (`authController.js:717, 852`):** `Math.random()` is used instead of `crypto.randomInt(100000, 1000000)` for 6-digit Email OTPs.
3. **Account Enumeration on Password Reset (`authController.js:847-849`):** `forgotPassword` returns `"User with this email does not exist"` (`400`), allowing attackers to enumerate registered customer emails.
4. **GET-Based Account Lockdown (`authRoutes.js:40`, `authController.js:1454-1498`):** `GET /api/auth/report-block?email=...&token=...` mutates account state (`isBlocked = true`) on a `GET` request. Email security scanners/link prefetchers can accidentally trigger account lockouts.
5. **No `isBlocked` Check in `refreshToken` (`authController.js:793-825`):** Refresh token rotation checks `session.isValid` but does not check `user.isBlocked`.
6. **Weak Master Password Enforcement on `resetPassword` (`authController.js:876-895`):** Unlike `changePassword`, `resetPassword` does not enforce minimum length or complexity on `newPassword`.

---

## 6. Low-Severity Findings (P3 — Future Enhancements)

1. **Bcrypt Cost Factor (`authController.js:577`):** Uses 10 salt rounds; increasing to 12 is recommended for modern hardware.
2. **Inconsistent Branding in TOTP/WebAuthn (`authController.js:1018, 1113`):** Some prompts still emit `"SecureVault AI"` instead of `"KVaultX"`.
3. **Static `RP_ID` / `RP_ORIGIN` Defaults (`authController.js:1114, 1154`):** Default to `localhost` if env vars are omitted; production deployment must set `RP_ID` and `RP_ORIGIN` explicitly.
4. **No Automated Backup/DR Runbook or Account Deletion Endpoint:** Needed for India's DPDP Act (2023) and startup customer offboarding.

---

## 7. Existing Security Controls Verified in Source

- **Bcrypt Hashing:** Verified in `authController.js:577, 894, 939` (plaintext master passwords are not stored).
- **HttpOnly Cookie Flags:** `sendTokenCookies` (`authController.js:101-118`) sets `httpOnly: true`, `sameSite: "lax"`, `secure: isProd`.
- **Cross-User Vault Isolation (Single-User):** `passwordController.js:164, 248, 291, 325, 538, 802` consistently scopes queries with `{ user: req.user.id }`.
- **Emergency Lockdown Session Deletion:** `reportAndBlockAccount` (`authController.js:1481-1486`) atomically sets `isBlocked: true` and runs `Session.deleteMany({ user: user._id })`.
- **Public Tools & Analytics Privacy:** Verified in `tools-generator.js`, `tools-checker.js`, `tools-breach.js`, `demo.js`, `analyticsRoutes.js`, and `ownerMiddleware.js`.

---

## 8. Tests Executed & Missing Test Coverage

### Executed Non-Destructive Local Tests
- **Command:** `node --test backend/tests/regression.test.js`
- **Result:** **20 passed, 0 failed** (`duration_ms: 4509`).
- **Scope Covered:** Landing page, public tools (`/password-generator`, `/password-checker`, `/data-breach-checker`, `/demo`), SEO/sitemap/robots, analytics validation, `ownerMiddleware`, feedback validation, `AES-256-CBC` encrypt/decrypt roundtrip, and `/api/vault` DB-offline guard.

### Missing Tests (Verified Gap)
- **Authentication & Security Tests:** No automated tests for `signup`, `login`, CAPTCHA verification, `refreshToken`, `forgotPassword`, `resetPassword`, `changePassword`, `setupMFA`/`verifyMFA`, WebAuthn registration/login, or `reportAndBlockAccount`.
- **Cross-User Authorization Tests:** No automated IDOR tests verifying User A cannot read/edit/delete User B's vault items or revoke User B's sessions.
- **Analytics & Feedback DB Integration Tests:** Current suite tests validation/middleware unit logic; live MongoDB aggregation and TTL index behavior are untested in CI.
- **Multi-User / Multi-Organization Tests:** None (feature does not exist yet).

---

## 9. Multi-Tenant SaaS Readiness Assessment (Part B)

Inspected `backend/models/*.js` (`User.js`, `Password.js`, `Category.js`, `Session.js`, `AnalyticsEvent.js`, `Feedback.js`).

| Startup Team Capability | Current Status | Notes |
|---|---|---|
| Organization / Workspace creation | **Missing** | No `Organization` or `Workspace` model exists |
| Team member invitations | **Missing** | No invite tokens or member onboarding flow |
| Role-based access control (RBAC) | **Missing** | Only single-user ownership + `OWNER_EMAIL` env check |
| Shared credentials & folders | **Missing** | `Password` schema is bound strictly to `user: ObjectId` |
| Permission management | **Missing** | No read/write/admin per-vault or per-item ACLs |
| Removing members & offboarding revocation | **Missing** | No org membership revocation or key rotation on departure |
| Audit logs | **Missing** | No immutable audit trail of who viewed/copied/edited secrets |
| Subscription & billing architecture | **Missing** | No Razorpay/Stripe plans, seats, or entitlement checks |
| Organization-level data isolation | **Missing** | No `organizationId` tenant scoping |

**Verdict:** KVaultX is currently a **single-user personal vault**. It cannot yet support Indian startup teams without adding an `Organization` + `Membership` + `AuditLog` + `Billing` layer.

---

## 10. Privacy & Compliance Considerations (India DPDP Act, 2023)

- **Data Minimization:** Analytics (`AnalyticsEvent.js`) avoids raw IPs and PII and enforces a 90-day TTL.
- **Gaps for Compliance:** No self-service **Account Deletion / Data Erasure** endpoint (`DELETE /api/auth/account`), no **Breach Notification SOP**, and no **Data Processing Addendum (DPA)** for B2B startup customers.

---

## 11. Production Launch Blockers & Recommended Remediation Order

### Phase 7A — Immediate P0 Blockers (Before Any Pilot)
1. **Delete `passkeySessionLogin` (`POST /api/auth/passkey-session`)** and fix `webauthnLoginVerify` cookies/alert call.
2. **Delete or authenticate `getLoginQr` (`POST /api/auth/mfa/login-qr`)** so TOTP secrets are never exposed publicly.
3. **Remove hardcoded secret fallbacks** (`JWT_SECRET`, `JWT_REFRESH_SECRET`, `ENCRYPTION_KEY`) and fail fast if unset in production.
4. **Add `express-rate-limit` & OTP attempt lockouts**, fix `login` CAPTCHA bypass when `mfaCode` is present, and require password + MFA to disable 2FA in `updateSettings`.

### Phase 7B — P1 Hardening (Before Real Customer Credentials)
5. Strip `mfaSecret` and OTPs from all `console.log` calls.
6. Verify `Session.isValid === true` inside `authMiddleware.js`.
7. Fix Stored XSS (`item.url` sanitization, remove inline `onclick` string interpolation) and migrate frontend auth away from `localStorage` to `httpOnly` cookies.
8. Lock down `cors` `origin` allowlist and add `helmet` security headers.

### Phase 7C — P2 & SaaS Foundation (Before Charging ₹5,000–₹10,000 MRR)
9. Fix `getCaptcha` (do not return `captchaText` in JSON), use `crypto.randomInt` for OTPs, prevent email enumeration in `forgotPassword`, and require `POST` confirmation for `reportAndBlockAccount`.
10. Add automated auth/IDOR integration tests, account deletion, MongoDB Atlas automated backups, and then design the multi-tenant `Organization` + RBAC + Audit Log + Razorpay/Stripe billing architecture.
