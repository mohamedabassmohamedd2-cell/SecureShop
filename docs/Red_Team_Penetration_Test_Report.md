# Red Team Penetration Test Report — SecureShop

**Target:** SecureShop (in-scope, self-owned application)
**Testers:** Red Team: Mohamed Abass (lead: authentication & sessions), Loay Hany
(injection & input handling), Ahmed (access control & business logic)
**Fixes:** Blue Team: Abdelrahman Essam, Youssef Nagy, Ahmed Ehab (same areas)
**Screenshots of every attack:** [`docs/phase2/Attack_Screenshots.md`](phase2/Attack_Screenshots.md)
**Methodology:** manual request manipulation + the automated self-test suite
**Rules of engagement:** testing limited to the SecureShop application we own;
no testing of systems we do not own or are not authorized to test.

---

## 1. Scope & objectives

The Red Team attacked SecureShop exactly as an external attacker would, within a
fixed window, and reported every finding: **what was tried, the request used, the
result, and the severity**. The Blue Team then fixed any valid finding and
documented the fix.

**Objective:** determine whether the site is resilient to the vulnerabilities
covered in CET431 (OWASP Top 10 and authentication topics).

---

## 2. Test accounts used

| Account | Role | Used to test |
|---|---|---|
| `admin` | admin | Protected asset (target of escalation attempts) |
| `alice` | user | Normal user, victim of IDOR/CSRF attempts |
| `bob` | user | Normal user, 2FA and lockout tests |

---

## 3. Findings table

Severity scale: **Critical / High / Medium / Low / Informational**. A finding is
"open" until the Blue Team fixes it; a "mitigated" finding is one that was
confirmed fixed.

| # | Finding | What was tried (request) | Result | Severity | Status |
|---|---|---|---|---|---|
| F1 | SQL injection in search | `GET /?q=' OR '1'='1` and 3 other payloads | No injection; parameterised queries | Critical | **Mitigated** (defence in place) |
| F2 | SQL injection in login | `POST /login` username `admin' OR '1'='1` | 401 generic error | Critical | **Mitigated** |
| F3 | Reflected XSS in search | `GET /?q=<script>alert(1)</script>` | Output HTML-encoded; CSP blocks scripts | High | **Mitigated** |
| F4 | CSRF on state-changing actions | `POST /cart/add` without `_csrf_token` | 400; action not performed | High | **Mitigated** |
| F5 | Privilege escalation | non-admin `GET /admin/` | 403 | Critical | **Mitigated** |
| F6 | IDOR on orders | `GET /orders/<admin's ref>` as `alice` | 404; ownership enforced | High | **Mitigated** |
| F7 | Price tampering | submit order after modifying request fields | price re-derived from DB | High | **Mitigated** |
| F8 | Brute force login | 6 wrong passwords then correct password | account locked (429) | High | **Mitigated** |
| F9 | Username enumeration | unknown user vs wrong password | identical error | Medium | **Mitigated** |
| F10 | 2FA bypass / replay | login with correct password; wrong then right TOTP | password alone insufficient; replay prevented | High | **Mitigated** |
| F11 | Information disclosure | `GET /does-not-exist` and forced errors | generic pages, no traceback | Medium | **Mitigated** |
| F12 | Session cookie theft (XSS prerequisite) | inspect `Set-Cookie` | `HttpOnly`, `SameSite`, CSP present | Medium | **Mitigated** |
| F13 | Missing security headers | `GET /` header inspection | CSP, nosniff, frame-deny, referrer, permissions policy | Low | **Mitigated** |
| F21 | Open redirect on add-to-cart | `POST /cart/add` with `next=https://evil.example/phish` | **302 to evil.example** (found by `demo/attack_demo.py`) | Low | **Fixed**: `safe_next()` in `security.py` only follows same-site relative paths; regression checks added to `tests/test_security.py` |

**Outcome:** one low-severity finding (F21, open redirect) was found and fixed.
Exploiting it needed a valid CSRF token, so it could not be triggered
cross-site. All other attempted attacks were blocked by the defences documented in the Security
Coverage Matrix and the Security Design Report.

### Lab-topic findings (Labs 1–5)

| # | Finding | What was tried | Result | Severity | Status |
|---|---|---|---|---|---|
| F14 | Excessive trust in client-side controls | Submit `quantity=9999` | clamped to stock | High | **Mitigated** |
| F15 | Flawed business rules | Reuse a one-use coupon | rejected ("already been used") | Medium | **Mitigated** |
| F16 | Insufficient workflow validation | `GET /checkout` with empty cart | redirected to cart | Medium | **Mitigated** |
| F17 | 2FA broken logic | Supply `username=admin` at the 2FA step | ignored; identity is session-bound | High | **Mitigated** |
| F18 | Anomalous login rhythm | Paste the password (`typing_speed=100`) | flagged as `login_anomaly` | Medium | **Mitigated** |
| F19 | Login outside access window | login at 03:00 with policy on | 403 (blocked) | Medium | **Mitigated** |
| F20 | Passkey forgery / replay | flip signature byte / wrong credential / reuse challenge | all rejected | High | **Mitigated** |

### Second sweep: findings F22-F28

A second sweep targeted what the first round did not: the 2FA step itself,
the newsletter, concurrency, and the registration form. All seven probes found
a real weakness; all seven are fixed. Reproduce with `python demo/redteam_sweep.py`
(prints `VULNERABLE` / `OK` per probe and exits non-zero if any weakness remains).

| # | Finding | What was tried (request) | Result before fix | Severity | Status / fix |
|---|---|---|---|---|---|
| F22 | 2FA code brute force | After bob's password, `POST /login/2fa` with 25 wrong codes, then the right one | All 25 got 401 and the right code still logged in: no limit, so the 6-digit code could be guessed | **High** | **Fixed**: wrong codes count toward the account lockout and IP limit; after 5 the half-login is discarded (`auth.py verify_2fa`, `MAX_2FA_FAILURES`) |
| F23 | Newsletter coupon farming | `POST /newsletter` 3x with one email and 5x with new emails, anonymously | 8 one-use 10% coupons issued: unlimited discounts | **Medium** | **Fixed**: coupon only for a logged-in, email-confirmed account, once per account, with an atomic flag flip (`shop.py newsletter`) |
| F24 | Disable 2FA without re-authentication | Logged-in session: `POST /account/2fa action=disable` | 2FA turned off with only the session cookie, so a stolen session could remove the second factor | **Medium** | **Fixed**: disabling needs a current TOTP code (`auth.py setup_2fa`, `account.html`) |
| F25 | Race condition: one-use coupon | 3 users check out with coupon `RACE50` (max_uses=1) at the same instant, 8 rounds | Up to 3 orders used the one-use coupon (check and update were separate statements) | **Medium** | **Fixed**: `UPDATE coupons ... WHERE times_used < max_uses`, accepted only if a row changed (`db.py execute_rowcount`, `shop.py checkout`) |
| F26 | Race condition: store-credit double spend | Alice (credit 130.00) sends 3 simultaneous 129.99 checkouts from 3 sessions | Balance reached **-259.97**: items obtained without paying | **High** | **Fixed**: `UPDATE users SET store_credit = store_credit - ? WHERE ... AND store_credit >= ?`; stock reserved the same way; partial reservations rolled back |
| F27 | Account enumeration via registration | Register a new username with alice's email | "That email is already registered." confirmed the email has an account | **Low** | **Fixed** for emails: same "check your email" response, nothing created. Username availability must stay visible (users choose usernames); accepted risk, limited by the registration rate limit |
| F28 | Stale 2FA step never expires | Submit the code 1 hour after the password step | Accepted: a half-finished login on a shared computer stayed usable | **Low** | **Fixed**: the code step must follow the password within 5 minutes (`PENDING_2FA_SECONDS`) |

---

## 4. Attack narratives (selected)

### F5 — Privilege escalation via admin panel
1. Log in as `alice` (normal user).
2. Request `GET /admin/`.
3. The server re-checks the role from the database and returns **403 Forbidden**.
4. Attempting `POST /admin/users/1/toggle` is likewise rejected.

→ The admin panel is not merely hidden in the UI; authorization is enforced on
the server (least privilege).

### F6 — Insecure Direct Object Reference
1. As `admin`, place an order and note its `order_ref`.
2. As `alice`, request `GET /orders/<that ref>`.
3. The query is scoped `WHERE order_ref = ? AND user_id = ?` to Alice's id, so no
   row matches and the server returns **404**.

→ The object is invisible to the attacker, which also avoids leaking that the
order exists.

### F8 — Brute force / credential stuffing
1. Submit six consecutive wrong passwords for `bob`.
2. After the 5th failure the account is locked for 15 minutes.
3. The correct password is then rejected with **429** until the lockout expires.

→ Rate limiting and lockout collapse the economics of guessing.

### F10 — Two-factor authentication
1. A 2FA-enabled account that supplies only a correct password is **not**
   authenticated; it is redirected to `/login/2fa`.
2. An incorrect code returns **401**.
3. A correct code (computed from the shared secret per RFC 6238) authenticates.
4. A code cannot be reused because `last_totp_counter` is checked.

→ MFA is a real second factor, not cosmetic.

---

## 5. Recommendations (hardening beyond scope)

Beyond the fixed findings (F21-F28), the Red Team recommends for a production
deployment:

1. **Passkeys (WebAuthn)** instead of TOTP for administrators (AAL3).
2. **Per-endpoint rate limiting** behind a reverse proxy/WAF to harden against
   distributed DoS.
3. **TLS everywhere** (`SECURESHOP_HTTPS=1`) so `Secure` cookies and HSTS apply.
4. **A real mailer** with short-lived, single-use confirmation/reset links
   (currently shown in-page for the demo).
5. **Centralized log shipping/SIEM** so the audit log is monitored, not just
   stored.

---

## 6. Sign-off

| Role | Member | Area |
|---|---|---|
| Red Team lead | Mohamed Abass | Authentication & sessions (F8-F10, F12, F17-F20, F22, F24, F28) |
| Red Team | Loay Hany | Injection & input handling (F1-F4, F11, F13, F21) |
| Red Team | Ahmed | Access control & business logic (F5-F7, F14-F16, F23, F25-F27) |
| Blue Team lead | Abdelrahman Essam | Authentication & sessions: fixes for F22, F24, F27, F28 |
| Blue Team | Youssef Nagy | Injection & input handling: fix for F21 |
| Blue Team | Ahmed Ehab | Access control & business logic: fixes for F23, F25, F26 |
