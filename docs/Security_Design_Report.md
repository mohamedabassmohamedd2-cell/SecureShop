# Security Design Report — SecureShop

**Course:** CET431 Software Security · Fall 2026
**Application:** SecureShop (small e-commerce website)
**Team:** Blue Team: Abdelrahman Essam (lead), Youssef Nagy, Ahmed Ehab ·
Red Team: Mohamed Abass (lead), Loay Hany, Ahmed

---

## 1. Scope & purpose

This report describes the security design of **SecureShop**, a small e-commerce
web application built for the CET431 project. SecureShop lets users register and
log in, browse and search a product catalogue, manage a shopping cart, apply
coupon codes, subscribe to a newsletter, check out using store credit, view
their order history, and (for administrators) manage users, products and
coupons.

The site must be **resilient to the vulnerabilities and attacks covered in the
course**. This report presents:

1. the **threat model** — assets, entry points, and attackers;
2. the **security requirements** derived from those threats;
3. the **security architecture** and the controls that satisfy each requirement;
4. the **Security Coverage Matrix**, reproduced in full in Appendix A
   (`docs/Security_Coverage_Matrix.md` is the working copy kept up to date
   during the project).

### 1.1 Ownership

The attack surface is split into three areas. Each Blue member owns the
defences (and the code) in one area; the matching Red member attacks it.

| Area | Code | Blue (owner) | Red (attacker) |
|---|---|---|---|
| Authentication & sessions | `auth.py`, `totp.py`, `security.py` (hashing, throttling), `config.py` | Abdelrahman Essam | Mohamed Abass |
| Injection & input handling | `db.py`, `security.py` (CSRF, headers, `safe_next`), `templates/`, error handlers | Youssef Nagy | Loay Hany |
| Access control & business logic | `admin.py`, `shop.py`, `security.py` (`admin_required`, `clean_int`), `behavior.py`, `risk.py`, `passkey.py` | Ahmed Ehab | Ahmed |

---

## 1A. Architecture

### 1A.1 Components

SecureShop is a single Flask application with a small number of modules. All
security controls are built into the application itself; nothing relies on a
hidden page or on the hosting environment.

| Component | File(s) | Responsibility | Security role |
|---|---|---|---|
| Entry points | `run.py` (development), `wsgi.py` (production), `api/index.py` (Vercel) | Create the app with `create_app()` | `debug=False`; host/port from environment |
| App factory | `secure_shop/__init__.py` | Load config, register blueprints, error handlers, after-request headers, seed demo data | Generic error pages; security headers on every response |
| Configuration | `config.py` | Secrets, cookie flags, lockout and rate-limit policy, Lab 4/5 thresholds | Secret key and pepper never in source; generated per installation |
| Security layer | `security.py` | Password hashing, CSRF, throttling/lockout, validators, `safe_next`, authz decorators, audit log, headers | One shared, tested implementation of each control |
| Data layer | `db.py` | `query`, `execute`, `execute_rowcount`; SQLite or PostgreSQL schema | The only path to the database; parameterised SQL only |
| Blueprints | `auth.py`, `shop.py`, `admin.py` | Features | Each route declares its own guards (`login_required`, `admin_required`, `csrf_protect`) |
| Lab modules | `totp.py`, `behavior.py`, `risk.py`, `passkey.py` | RFC 6238 TOTP, anomaly scoring, location/time policy, Ed25519 passkeys | Pure functions, unit-tested in `tests/test_labs.py` |
| Presentation | `templates/`, `static/` | Jinja2 templates (auto-escaped), CSS, `typing.js` (keystroke timing for Lab 4), `theme.js` | No inline scripts, so the CSP can forbid them |

### 1A.2 Request lifecycle

Every request passes the same sequence of checks, so a new route inherits the
defences by default:

1. **Session load**: Flask verifies the HMAC signature of the session cookie;
   a forged or modified cookie is discarded (attack 18 in the evidence report).
2. **Route guard**: `login_required` / `admin_required` re-read the user from
   the database on every request (`current_user()` ignores deactivated users),
   so a role change or deactivation takes effect immediately.
3. **CSRF check**: `csrf_protect` rejects any unsafe method without a valid
   per-session token (constant-time comparison) before the view runs.
4. **Input validation**: the view validates every field against a whitelist or
   range (`valid_username`, `valid_email`, `valid_price`, `clean_int`, category
   and sort whitelists).
5. **Database access**: parameterised `query` / `execute`; state changes that
   depend on a check use one atomic conditional `UPDATE` (`execute_rowcount`).
6. **Audit**: security-relevant outcomes are written to `audit_log`.
7. **Response**: Jinja2 escapes all output; `apply_security_headers` adds CSP,
   `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`,
   `Cache-Control: no-store` (and HSTS behind TLS). Errors render generic pages.

### 1A.3 Data flow and trust boundaries

```mermaid
flowchart LR
  B["Browser<br/>(untrusted: attacker controls every byte)"] -- "TB1: HTTPS request<br/>forms, URL, cookies" --> A
  subgraph A["SecureShop (Flask)"]
    G["Guards<br/>session signature, login/admin, CSRF"] --> V["Views<br/>validation + business rules"]
    V --> S["security.py<br/>hashing, throttling, audit"]
  end
  V -- "TB2: parameterised SQL only" --> D[("SQLite / PostgreSQL<br/>users, orders, coupons,<br/>audit_log")]
  A -- "TB3: escaped HTML + security headers" --> B
  ADM["Admin browser"] -- "TB4: admin_required on every request" --> A
  C["config / instance secret file"] -. "secret key, pepper<br/>(never in source or DB)" .-> A
```

| Boundary | What crosses it | Rule applied |
|---|---|---|
| TB1 Browser → app | Every form field, URL parameter, header and cookie | Hostile until validated; the client is never trusted for price, total, quantity, role or ownership |
| TB2 App → database | SQL statements and values | Values travel as parameters, never as SQL text; checks and updates are atomic |
| TB3 App → browser | HTML | Auto-escaped output; CSP forbids inline script; no stack traces |
| TB4 User → admin functions | Admin requests | Role re-checked server-side on each request; hiding links is not relied upon |

### 1A.4 Data model and sensitivity

| Table | Sensitive columns | Protection |
|---|---|---|
| `users` | `password_hash`, `email`, `store_credit`, `role`, `totp_secret`, `email_confirm_token` | Peppered bcrypt; role only changed by admins; credit changed only by checkout (atomic) or admins; token single-use |
| `orders`, `order_items` | Who bought what, totals | Read only with `user_id = session user`; random 10-hex-character `order_ref`; prices copied from `products` at purchase |
| `products` | `price`, `stock` (integrity) | Edited only by admins; `CHECK (price >= 0)`, `CHECK (stock >= 0)`; stock reserved atomically |
| `coupons` | `code`, `times_used` (integrity) | One-use enforcement in the same statement as the increment |
| `audit_log` | Accountability record | Append-only from the application; visible only to admins |
| `login_throttle`, `login_behavior` | Attack and behaviour counters | Written only by the auth layer |

---

## 2. Assets

The starting point for any security discussion is an inventory of what we must
protect.

| Asset | Type | Confidentiality | Integrity | Availability |
|---|---|---|---|---|
| User accounts (credentials) | Data | High — password hashes must never leak or be crackable | High — must not be altered | High |
| Personal data (email, name) | Data | Medium-high | High | Medium |
| Order history & store credit | Data | High — a customer's orders are private | High — credit must not be forged | High |
| Product catalogue & pricing | Data | Low (public) | **High** — prices must not be tampered with | High |
| Coupon codes | Data | Medium | High — discounts must not be forged | Medium |
| Admin functions | Function | High | High | High |
| The application itself | Service | — | High | High (no DoS from trivial input) |
| Audit log | Data | Medium | **High** — must be tamper-evident for accountability | Medium |

---

## 3. Entry points (attack surface)

Every point where an attacker can send input or trigger an action:

| # | Entry point | Inputs | Attack relevance |
|---|---|---|---|
| 1 | `/register` | username, email, full name, password | Mass signup, injection, weak-password | 
| 2 | `/login` | username, password (then TOTP code) | Brute force, enumeration, SQLi |
| 3 | `/` (search & filter) | `q`, `category`, `sort`, `order` | SQLi, reflected XSS |
| 4 | `/cart/add`, `/cart/update` | `product_id`, `quantity` | Business-logic, CSRF |
| 5 | `/checkout` | `coupon_code` | Coupon abuse, price tampering, CSRF |
| 6 | `/newsletter` | (logged-in user only) | Coupon farming, race to double-issue |
| 7 | `/account` | `full_name`, `email` | Stored XSS, email enumeration |
| 8 | `/account/2fa`, `/login/2fa` | TOTP code, enable/disable | Code brute force, replay, removing 2FA with a stolen session |
| 8b | `/confirm/<token>`, `/orders/<ref>`, `/product/<id>` | Path parameters | Token guessing, IDOR, error disclosure |
| 8c | `/cart/add` `next` field | Redirect target | Open redirect / phishing |
| 9 | `/admin/*` (users, products, coupons) | many | Privilege escalation, CSRF, injection |
| 10 | Every HTTP request (headers) | URL, headers | Clickjacking, header-based attacks |

The design principle applied at **every** entry point: *data crossing a trust
boundary is hostile until validated*.

---

## 4. Attackers

| Attacker | Motivation | Capability |
|---|---|---|
| Script kiddie | Deface / fun | Uses public tools and payloads; low skill |
| Malicious customer | Get free items / steal credit | Logged-in user; can tamper with their own requests |
| Competitor / criminal | Steal customer data | Automated attacks, credential stuffing, targeted phishing |
| Insider (mistaken admin) | Accidental / opportunistic | Has some legitimate access |

The strongest assumed adversary in this exercise is a **malicious customer with
full control of their own browser and traffic** (they can modify any request).
SecureShop therefore never trusts the client for prices, totals, quantities,
roles, or ownership.

---

## 5. Threat model (STRIDE)

STRIDE is used to *identify* threats by category. For each we state the threat in
SecureShop and the countering control.

| STRIDE | Violated property | Threat in SecureShop | Control |
|---|---|---|---|
| **S**poofing | Authentication | Attacker logs in as admin or another user (credential stuffing / session hijack) | Peppered bcrypt, account lockout, rate limiting, session regeneration, optional TOTP MFA, `HttpOnly` cookies |
| **T**ampering | Integrity | Attacker changes a price/quantity in the cart or a request | Server re-derives prices/stock; signed session; parameterised SQL |
| **R**epudiation | Non-repudiation | Attacker (or insider) denies an action | Structured audit log of security events with user/IP/time |
| **I**nformation Disclosure | Confidentiality | Attacker reads another user's order or internal error details | Ownership checks (no IDOR), generic error pages, no stack traces |
| **D**enial of Service | Availability | Attacker floods login or abuses endpoints to break the store | Rate limiting/lockout, input length limits, stock clamps |
| **E**levation of Privilege | Authorization | Customer reaches admin functions | Server-side `admin_required` on every admin route |

The continuous iterative cycle used for each threat:

1. **Plan** — decompose the system (routes + data flows above).
2. **Model** — apply STRIDE per element.
3. **Mitigate** — choose *Mitigate* (most), *Eliminate* (remove risky features),
   or *Accept* (e.g., low-impact public catalogue info).
4. **Validate** — the `tests/test_security.py` suite re-checks each control.

### 5.1 Risk rating (DREAD)

Each threat was rated before mitigation on Damage, Reproducibility,
Exploitability, Affected users and Discoverability (1 = low, 3 = high). The
total decided the order in which defences were built.

| Threat | Dam. | Rep. | Expl. | Aff. | Disc. | Total | Priority | Mitigated by |
|---|---|---|---|---|---|---|---|---|
| SQL injection in login/search | 3 | 3 | 3 | 3 | 3 | 15 | Critical | Parameterised SQL |
| Customer reaches admin panel | 3 | 3 | 3 | 3 | 2 | 14 | Critical | `admin_required` |
| Price / quantity tampering | 3 | 3 | 3 | 1 | 3 | 13 | High | Server-side pricing, `clean_int` |
| Stored XSS stealing sessions | 3 | 3 | 2 | 3 | 2 | 13 | High | Autoescaping, CSP, HttpOnly |
| Credential stuffing / brute force | 3 | 3 | 2 | 2 | 3 | 13 | High | Lockout, IP throttle, bcrypt |
| IDOR on orders | 2 | 3 | 3 | 3 | 2 | 13 | High | Ownership-scoped queries |
| Username/email enumeration | 1 | 3 | 3 | 3 | 3 | 13 | Medium | Generic login error, silent duplicate-email sign-up |
| CSRF on cart/checkout/admin | 2 | 3 | 2 | 3 | 2 | 12 | High | Synchroniser token |
| Coupon reuse / farming | 2 | 3 | 3 | 1 | 2 | 11 | Medium | One-use enforcement, one coupon per account |
| Stack-trace disclosure | 1 | 3 | 3 | 1 | 3 | 11 | Low | Generic error pages |
| Store-credit double spend (race) | 3 | 2 | 2 | 2 | 1 | 10 | High | Atomic conditional updates |
| 2FA code guessing | 3 | 2 | 2 | 1 | 2 | 10 | High | Code attempts count toward lockout |
| Open redirect | 1 | 3 | 2 | 2 | 2 | 10 | Low | `safe_next` |

### 5.2 Each topic applied to every feature

The brief requires each topic to be applied to every feature where it is
relevant, not just one. Rows are the required features; a cell names the
control that applies there ("-" means the topic does not apply).

| Feature | Injection | XSS | CSRF | Access control | Authentication | Business logic | Race conditions |
|---|---|---|---|---|---|---|---|
| Registration & login | Parameterised lookup | Escaped echo of username | Token on register/login/logout | Inactive/unconfirmed users refused | bcrypt, lockout, generic errors, 2FA | Email confirmation before login | Throttle counters |
| Catalogue & search | Parameterised `LIKE`, sort whitelist | Escaped `q` | - (GET only) | Inactive products hidden | - | Category whitelist | - |
| Shopping cart | Integer IDs | Escaped names | Token on add/update | Session-scoped cart | - | Quantity 1-99, capped at stock; price never from client | - |
| Coupons & newsletter | Parameterised code lookup | Escaped code | Token | Coupon only for logged-in, confirmed account | - | One-use enforced, one coupon per account | Atomic `times_used` and `newsletter` flags |
| Checkout & orders | Parameterised | Escaped confirmation | Token | Orders scoped to owner; random refs | Login required | Empty cart refused; prices from DB | Atomic stock, coupon and credit updates with rollback |
| Account page | Parameterised update | Escaped profile fields | Token | Only own profile/orders | 2FA disable needs a code | Email format validated | - |
| Admin panel | Parameterised | Escaped user/product data | Token on every action | `admin_required`; cannot demote/deactivate self | Admin login + optional 2FA | Price/stock/percent ranges validated | - |
| Usability / errors | - | Generic pages | - | - | - | Helpful, non-revealing messages | - |

---

## 6. Security requirements → design controls

### 6.1 Authentication & session management (AAL1 + optional AAL2)

- **Passwords** are stored as **peppered bcrypt**: the password is first
  HMAC-SHA256'd with a server-side pepper (kept out of the database), then
  hashed with bcrypt (which adds a per-user salt and is intentionally slow).
  Verification uses a constant-time `bcrypt.checkpw`.
- **Lockout & rate limiting**: after **5 failed attempts** an account is locked
  for 15 minutes; a per-IP throttle caps login attempts; a separate throttle
  caps registrations.
- **User enumeration resistance**: a single generic message
  ("Invalid username or password.") is returned whether the user is unknown, the
  password is wrong, or the account is disabled. A dummy bcrypt hash is verified
  when the user does not exist so response timing does not leak existence.
- **Session fixation**: `_regenerate_session()` clears the session and issues a
  fresh CSRF token whenever the privilege level changes (login, 2FA, logout).
- **Session cookies**: `HttpOnly`, `SameSite=Lax`, and `Secure` (when
  `SECURESHOP_HTTPS=1`), with a 30-minute idle lifetime.
- **Two-factor authentication (optional)**: a self-service RFC 6238 TOTP flow.
  The secret is generated server-side, stored base32, and verified with ±30 s
  clock drift **and** replay prevention (`last_totp_counter`).
- **The code step is protected like the password step** (second Red Team
  sweep): wrong codes count toward the same account lockout and IP limit, and
  after 5 wrong codes the half-finished login is thrown away (F22). The code must
  be entered within 5 minutes of the password (F28). Turning 2FA off requires a
  current code, so a stolen session cannot remove the second factor (F24).
- **Registration does not reveal existing emails**: signing up with an email
  that already has an account gives the same "check your email" response and
  creates nothing (F27). A taken username must still be reported (users choose
  usernames); this is accepted and rate-limited.

### 6.2 Authorization & access control (A1)

- **Role-based access control**: `role` ∈ {`user`, `admin`}. Every admin route
  is wrapped in `admin_required`, which re-checks the database role on every
  request (least privilege).
- **Object-level access**: orders are always fetched with
  `WHERE order_ref = ? AND user_id = ?`, scoped to the session user, so an IDOR
  attempt returns 404 (the object is invisible to the attacker).
- **Account state**: deactivated users (`active=0`) are treated as non-existent
  by `current_user()`, and are rejected at login.

### 6.3 Input validation & injection defence (A5)

- **SQL injection**: the only way to touch the database is through
  `db.query`/`db.execute`, which use parameterised `?` placeholders. User input
  is never string-interpolated into SQL. Dynamic `ORDER BY` columns and
  directions come from a **whitelist** (`ALLOWED_SORTS`, `ALLOWED_ORDERS`,
  `ALLOWED_CATEGORIES`).
- **Command injection / path traversal**: the application never invokes a shell
  (`os.system`/`subprocess`) and never builds file paths from user input, so
  these classes are eliminated rather than merely mitigated.
- **Format validation**: usernames, emails, coupon codes and prices are
  validated against strict whitelist regexes/ranges server-side. Quantities are
  coerced to integers and clamped to stock.

### 6.4 Output encoding & XSS (A5)

- **Template auto-escaping**: every value rendered into Jinja2 templates is
  HTML-escaped by default. No user content is rendered with `|safe`.
- **Content-Security-Policy**: a strict CSP allows scripts/styles only from
  `'self'` and blocks `object`, framing, and other injection vectors, as a
  second layer if a reflection ever occurred.

### 6.5 CSRF

- Every state-changing request (`POST`) requires a synchroniser token stored in
  the session and compared with `hmac.compare_digest` (constant time). The token
  is embedded in forms as a hidden field. Missing or invalid tokens are rejected
  with 400 before the action runs.

### 6.6 Cryptography (A4)

- Passwords: peppered bcrypt (above).
- Session integrity: Flask's signed cookies (HMAC-SHA256 via itsdangerous).
- Secrets: session key and pepper are generated per-installation or supplied via
  environment; never hard-coded in the source.

### 6.7 Security misconfiguration & headers (A2)

- `debug=False` in the entry point; a strict set of security headers is applied
  to every response (CSP, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`,
  `Permissions-Policy`, `Cache-Control: no-store`, HSTS behind TLS).

### 6.8 Logging & monitoring (A9)

- A structured `audit_log` records security-relevant events (login success and
  failure, lockout, 2FA, CSRF failure, admin actions, order placement,
  newsletter signup) with timestamp, actor, IP, and detail. It is viewable in the
  admin dashboard for incident response and accountability.

### 6.9 Fail secure & exceptional conditions (A10)

- Custom handlers return generic pages for 400/401/403/404/405/500. The 500
  handler logs the exception server-side and shows only a generic message — no
  stack traces or internal paths leak to the client.

### 6.9a Concurrency and race conditions

The first version checked a business rule and then applied the change in two
separate statements ("is there enough credit?" then "subtract the total").
Three checkouts sent at the same instant all passed the check: a one-use coupon
was used three times (F25) and a balance of 130.00 paid for three 129.99 orders,
ending at -259.97 (F26).

The fix makes each check and its change a single atomic statement and accepts
the result only if a row actually changed:

```sql
UPDATE products SET stock = stock - ? WHERE id = ? AND active = 1 AND stock >= ?;
UPDATE coupons  SET times_used = times_used + 1
               WHERE id = ? AND active = 1 AND (max_uses IS NULL OR times_used < max_uses);
UPDATE users    SET store_credit = store_credit - ? WHERE id = ? AND store_credit >= ?;
```

`db.execute_rowcount` returns how many rows changed. Checkout reserves stock,
then the coupon, then the credit; if any step changes no rows, the reservations
already made are undone and the user sees a clear error. The newsletter coupon
uses the same pattern (`UPDATE users SET newsletter = 1 WHERE ... AND newsletter = 0`)
so two simultaneous sign-ups cannot both receive a coupon.
`demo/redteam_sweep.py` re-runs the race with three parallel requests, eight
times, and checks that only one wins.

### 6.10 Security principles (Lectures 2–3)

- **Least privilege**, **separation of duties**, **minimize common mechanism**,
  **defence in depth**, **fail secure**, **open design**, and **psychological
  acceptability** are applied as summarised in the Coverage Matrix
  (Appendix A, section C).

### 6.11 Lab-driven defences (Labs 1–5)

The hands-on labs are the course's attack/defence tooling; the following
controls are built into the application itself.

- **Business-logic (Labs 1–2)**. No value that must be trusted is taken from the
  client: prices/totals/stock/roles are re-derived server-side, coupon
  `max_uses` is enforced server-side, and workflow steps (login → non-empty cart
  → confirmed email → checkout) are validated server-side.
- **2FA broken logic (Lab 3)**. The pending two-factor user lives in the signed
  session, never in a client-supplied field, so an attacker cannot redirect the
  second factor to a different account.
- **Behavioural anomaly detection (Lab 4)**. A z-score detector (mean/std per
  feature over the user's login history) scores `typing_speed`, `gap_mean`, and
  the server-side `hour`. An anomaly is written to the audit log and triggers a
  step-up where MFA is enrolled.
- **Location, time, passkeys (Lab 5)**. `haversine_km` + an enrolled radius
  implement the location policy; an optional `[08:00, 22:00)` access window
  implements the time policy (opt-in via configuration); an Ed25519 passkey
  module demonstrates FIDO2-style challenge signing where only the public key is
  stored. The practical login path uses sessions + TOTP; passkeys are the
  documented AAL3 upgrade.

---

## 7. Security requirements traceability

| Requirement (from threat) | Control | Verification |
|---|---|---|
| R1 Only admins reach admin functions | `admin_required` | Self-test 5 |
| R2 Users can only read their own orders | ownership-scoped SQL | Self-test 6 |
| R3 Login cannot be brute-forced | lockout + throttle | Self-test 9 |
| R4 Login must not reveal which field failed | generic error | Self-test 10 |
| R5 Passwords un-crackable if DB stolen | peppered bcrypt | Self-test 7 |
| R6 SQL injection fails | parameterised SQL | Self-test 2 |
| R7 Reflected XSS fails | auto-escaping + CSP | Self-test 3 |
| R8 CSRF fails | synchroniser token | Self-test 4 |
| R9 Price tampering fails | server-side pricing | Self-test 11 |
| R10 Errors leak nothing | generic pages | Self-test 12 |
| R11 Optional 2FA strengthens login | TOTP | Self-test 8 |
| R12 The 2FA code cannot be guessed | code attempts feed lockout; 5-minute expiry | Sweep F22, F28 |
| R13 A stolen session cannot remove 2FA | code required to disable | Sweep F24 |
| R14 Promotions cannot be farmed | one coupon per confirmed account | Sweep F23 |
| R15 Parallel requests cannot break business rules | atomic conditional updates | Sweep F25, F26 |
| R16 Sign-up does not reveal registered emails | identical response | Sweep F27 |
| R17 Redirects stay on the site | `safe_next` | Self-test 11b |
| R18 Each attack fails where a naive build fails | all controls together | `demo/attack_demo.py` (21/21), screenshots |

---

## 7A. Verification and testing strategy

Defences are only credited when an attack against them has been run and has
failed. Five layers of evidence, all reproducible from the README:

| Layer | Command | What it proves |
|---|---|---|
| Security self-tests | `python tests/test_security.py` (25 checks) | Each OWASP/authentication control works, including unexpected input |
| Lab-topic tests | `python tests/test_labs.py` (21 checks) | Business logic, 2FA logic, anomaly scoring, location/time policy, passkeys |
| Naive vs. secure | `python demo/attack_demo.py` (21 attacks) | The same request succeeds on a deliberately vulnerable copy and fails on SecureShop |
| Browser evidence | `python demo/capture_screenshots.py` | 63 screenshots: attack on NaiveShop, blocked on SecureShop, vulnerable vs. fixed code |
| Red Team sweep 2 | `python demo/redteam_sweep.py` | F22-F28 (2FA brute force, coupon farming, races, enumeration) stay fixed |

**Unexpected input and sequences** are part of every layer, not only the normal
path: negative and huge quantities, SQL and script payloads, forged cookies,
missing tokens, skipping the 2FA step, completing it an hour late, checking out
an empty cart, reusing coupons, and parallel requests.

**Red vs. Blue process.** Each Red member attacks their area within a fixed time
window and records every attempt (request, result, severity) in the Red Team
Penetration Test Report. The Blue owner fixes each valid finding, adds a
regression check, and the Red member re-tests. F21 (open redirect) and F22-F28
went through this cycle.

---

## 8. Residual risk & accepted risks

- **Accepted**: the public catalogue is readable without authentication (by
  design for a storefront); denial-of-service is only partially mitigated (a
  production deployment would add a WAF/CDN and per-endpoint rate limits).
- **Accepted**: a taken username is reported at sign-up (inherent to
  user-chosen usernames), limited by the registration rate limit.
- **Residual**: the 2FA lockout means someone who knows a victim's password can
  lock the account for 15 minutes; this is preferred to allowing code guessing.
- **Residual**: the TOTP shared secret lives on the server (inherent to TOTP);
  a DB compromise would require rotating secrets. Passkeys (AAL3) are noted as a
  stronger future option but are out of scope for this exercise.
- **Environment note**: TLS termination is assumed to be provided by a reverse
  proxy in production (`SECURESHOP_HTTPS=1`). The app itself enforces the
  cookie/header behaviours that make TLS effective.

---

## 9. References

- OWASP Top 10 (2021) — risk categories A1–A10.
- RFC 4226 (HOTP) and RFC 6238 (TOTP) for the two-factor implementation.
- NIST SP 800-63-4 (Authenticator Assurance Levels) — motivation for the MFA
  design.
- Course study guide (Lectures 1–5) — STRIDE/DREAD, secure SDLC, and the
  security principles applied throughout.

---

## Appendix A. Security Coverage Matrix

Complete copy of `docs/Security_Coverage_Matrix.md` at the time of submission.

The project requires a matrix with **one row per topic**: the attack scenario in
SecureShop, the root cause, the defence implemented, where it lives in the code,
and the evidence. This matrix is kept up to date throughout the project.

Legend for "Where in the code": paths are relative to the repository root
(`secure_shop/…`).

---

### A. OWASP Top 10 (2021) coverage

#### A1 — Broken Access Control
| Field | Detail |
|---|---|
| **Attack scenario** | A logged-in customer guesses `/admin/`, or requests another user's order by changing the `order_ref` in the URL (IDOR). |
| **Root cause** | Trusting the client to self-police, or only hiding admin links in the UI instead of enforcing authorization on the server. |
| **Defence** | Server-side role check on every admin route (`admin_required`); order lookups are always scoped to the session user's `id`; deactivated users can't act. |
| **Where in the code** | `security.py::admin_required`, `admin.py` (all routes), `shop.py::order_confirmation` (`WHERE order_ref = ? AND user_id = ?`). |
| **Evidence** | `tests/test_security.py` checks 5 (non-admin → 403) and 6 (cross-user order → 404). |

#### A1b — Open Redirect (CWE-601, part of A01:2021)
| Field | Detail |
|---|---|
| **Attack scenario** | Attacker gets a victim to add an item via a link or form carrying `next=https://evil.example/phish`; SecureShop then redirects the victim to a look-alike phishing page that appears to come from the shop. |
| **Root cause** | `shop.py::cart_add` passed the client-supplied `next` value straight to `redirect()`, trusting user input as a redirect destination. Found by `demo/attack_demo.py` (Red Team report finding F21). |
| **Defence** | `safe_next()` follows only same-site relative paths; absolute URLs (`https://…`), scheme-relative URLs (`//evil.example`), backslash tricks (`/\evil.example`) and control characters fall back to `/cart`. CSRF protection on the route already prevented cross-site triggering, so this is defence in depth. |
| **Where in the code** | `security.py::safe_next`, used in `shop.py::cart_add`. |
| **Evidence** | `tests/test_security.py` check 11b (3 payloads, all blocked); `python demo/attack_demo.py --only open_redirect` (NaiveShop → 302 to evil.example, SecureShop → `/cart`); `docs/evidence/naive_vs_secure.md`. |

#### A2 — Security Misconfiguration
| Field | Detail |
|---|---|
| **Attack scenario** | Attacker exploits default/debug settings, or frames the site / injects scripts because no hardening headers are present. |
| **Root cause** | Default configs, `debug=True`, missing security headers. |
| **Defence** | `debug=False`; strict CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cache-Control: no-store`; HSTS behind TLS. |
| **Where in the code** | `security.py::apply_security_headers` (registered in `__init__.py` as `after_request`), `run.py`. |
| **Evidence** | Self-test check 1; `curl -I` shows the headers on every response. |

#### A3 — Software & Data Integrity Failures (Supply Chain)
| Field | Detail |
|---|---|
| **Attack scenario** | A vulnerable or backdoored dependency is pulled in and exploited. |
| **Root cause** | Unpinned/unaudited dependencies, or deserializing/evaluating untrusted data. |
| **Defence** | Dependencies pinned with exact versions; no `pickle`/`eval`/`yaml.unsafe_load` anywhere; no third-party data is interpreted as code. |
| **Where in the code** | `requirements.txt` (pinned), `shop.py`/`admin.py` (no unsafe deserialization). |
| **Evidence** | `requirements.txt` review; no dynamic code evaluation in the codebase. |

#### A4 — Cryptographic Failures
| Field | Detail |
|---|---|
| **Attack scenario** | The user table is stolen and passwords are cracked (plaintext / fast hash / missing salt). |
| **Root cause** | Weak or missing crypto for secrets at rest. |
| **Defence** | Passwords stored as **peppered bcrypt** (per-user salt built into bcrypt, server-side pepper via HMAC-SHA256); constant-time comparison; session cookie `HttpOnly`/`SameSite`. |
| **Where in the code** | `security.py::hash_password` / `verify_password`. |
| **Evidence** | Self-test check 7 (hash starts with `$2b$`, plaintext absent). |

#### A5 — Injection (SQL, Command, Path Traversal)
| Field | Detail |
|---|---|
| **Attack scenario** | `' OR '1'='1` in search/login, or a payload that tries to run a shell command / read a file. |
| **Root cause** | String-concatenating user input into SQL or commands, or using user input in file paths. |
| **Defence** | **Parameterised SQL everywhere** (`?` placeholders); no `os.system`/`subprocess`; no file paths derived from user input; sort/category columns from a strict whitelist. |
| **Where in the code** | `db.py::query/execute` (only API for SQL), `shop.py::index` (whitelisted sort), all routes. |
| **Evidence** | Self-test check 2 (4 SQLi payloads in search + login all blocked). |

#### A6 — Insecure Design
| Field | Detail |
|---|---|
| **Attack scenario** | The client supplies a price/quantity that the server accepts (business-logic abuse), e.g. buying a $129 item for $1. |
| **Root cause** | Designing trust in the client rather than validating at a trust boundary. |
| **Defence** | Threat model + "no client trust" principle: prices, totals, stock and ownership are always re-derived server-side; defence in depth (see Design Report). |
| **Where in the code** | `shop.py::checkout` (re-reads DB prices and stock), `shop.py::_cart_lines`. |
| **Evidence** | Self-test check 11 (order price equals DB price, not any client value). |

#### A7 — Authentication Failures
| Field | Detail |
|---|---|
| **Attack scenario** | Credential stuffing/brute force; username enumeration via distinct error messages; session fixation; cookie theft. |
| **Root cause** | No rate-limiting, revealing errors, weak session handling. |
| **Defence** | Account lockout after 5 failures + per-IP rate limit; identical generic error for unknown user vs wrong password; session regenerated on login; `HttpOnly`/`SameSite` cookies; optional TOTP MFA. |
| **Where in the code** | `security.py` (throttle/lockout, `csrf` session), `auth.py::login`, `totp.py`. |
| **Evidence** | Self-test checks 8 (2FA), 9 (lockout), 10 (no user enumeration). |

#### A8 — Software & Data Integrity Failures
| Field | Detail |
|---|---|
| **Attack scenario** | Attacker tampers with the shopping cart (stored in the session cookie) to change a price or quantity. |
| **Root cause** | Trusting client-supplied state for integrity-sensitive values. |
| **Defence** | Session cookie is cryptographically signed by Flask (tamper → invalid session); cart stores only `product_id`+`quantity`; quantity is clamped to stock and prices re-derived. |
| **Where in the code** | `shop.py::_cart_lines`, `shop.py::checkout`, Flask signed sessions. |
| **Evidence** | Self-test check 11; attempt to submit an arbitrary `quantity` is clamped to stock. |

#### A9 — Security Logging & Monitoring Failures
| Field | Detail |
|---|---|
| **Attack scenario** | An attacker brute-forces or tampers and the incident goes unnoticed (no record of who did what). |
| **Root cause** | No audit trail. |
| **Defence** | Structured `audit_log` table records security events (login success/failure, lockout, admin actions, CSRF failures, order placement) with timestamp, user, IP and detail; visible in the admin dashboard. |
| **Where in the code** | `security.py::audit`, `db.py` (`audit_log` table), `admin.py::dashboard`. |
| **Evidence** | Admin panel "Recent security events"; events written by every `audit(...)` call. |

#### A10 — Mishandling of Exceptional Conditions
| Field | Detail |
|---|---|
| **Attack scenario** | Attacker triggers a 404/500 to read a stack trace with DB paths or internals. |
| **Root cause** | Exposing exception details to the client. |
| **Defence** | Custom generic error pages (400/401/403/404/405/500) with no traceback; the exception is logged server-side only. |
| **Where in the code** | `__init__.py` error handlers, `templates/errors/*.html`. |
| **Evidence** | Self-test check 12 (404 body contains no "Traceback"). |

---

### B. Authentication topics (Lectures 4–5)

| Topic | Attack scenario | Root cause | Defence | Where | Evidence |
|---|---|---|---|---|---|
| **Weak password storage** | Stolen DB → passwords cracked | Fast/unsalted hash | Peppered bcrypt (salt built-in) | `security.py` | test 7 |
| **Brute force / stuffing** | Repeated login guesses | No throttle | Lockout (5) + IP rate-limit | `security.py` | test 9 |
| **User enumeration** | Distinct "no such user" error | Revealing errors | Single generic message | `auth.py::login` | test 10 |
| **Session fixation** | Attacker fixes a session id then victim logs in | Reusing pre-login session | `session.clear()` + fresh token on login | `auth.py::_regenerate_session` | code review |
| **Cookie theft (XSS → session)** | Stolen session cookie replayed | Cookie readable by JS | `HttpOnly` + `SameSite` + CSP | `config.py`, `security.py` | headers (test 1) |
| **Missing MFA** | Password alone is enough | Single factor | Optional TOTP (RFC 6238) with replay prevention | `totp.py`, `auth.py` | test 8 |
| **TOTP replay** | Sniffed code reused within window | No one-time enforcement | `last_totp_counter` rejects reuse | `totp.py::verify` | code review |

---

### C. Software security principles (Lectures 2–3)

| Principle | How SecureShop applies it | Where |
|---|---|---|
| **Least privilege** | Users have `role='user'`; admin actions require `role='admin'`; DB connection has no exposed admin path | `security.py::admin_required`, `admin.py` |
| **Separation of duties** | Admin "user management" vs "order placement" are distinct flows; a customer cannot manage products | `admin.py` vs `shop.py` |
| **Minimize common mechanism** | No shared super-account; per-user sessions and per-user CSRF tokens | `security.py` |
| **Defence in depth** | Validation → parameterised SQL → output encoding → headers → CSRF → logging, all layered | `shop.py`, `security.py` |
| **Fail secure** | Generic error pages, lockout on failure, abort on invalid input | `__init__.py`, `security.py` |
| **Open design** | No security-through-obscurity; algorithm choices documented; only keys are secret | `config.py`, README |
| **Psychological acceptability** | Clear nav, helpful messages, optional (not forced) 2FA, reasonable password rules | templates, `config.py` |

---

### D. Web attacks exercised in self-test

| Attack | Payload / action | Result |
|---|---|---|
| SQL injection (search) | `' OR '1'='1`, `' UNION SELECT 1--`, `" OR 1=1--`, `'; DROP TABLE users;--` | No rows leaked, no error, normal page |
| SQL injection (login) | `admin' OR '1'='1` | 401, generic error |
| Reflected XSS (search) | `<script>alert(1)</script>` | HTML-encoded, script not executed |
| CSRF | state-changing POST without token | 400, action not performed |
| Broken access control | non-admin → `/admin/` | 403 |
| IDOR | read another user's order | 404 |
| Price tampering | place order | server re-derives price from DB |
| Brute force | 6 wrong passwords | account locked (429) |
| 2FA code brute force (F22) | 25 wrong codes after the password step | half-login discarded after 5; account locked |
| Newsletter coupon farming (F23) | repeated anonymous `POST /newsletter` | login required; one coupon per account |
| Disable 2FA with a stolen session (F24) | `POST /account/2fa action=disable` without a code | refused |
| Race: one-use coupon (F25) | 3 simultaneous checkouts with the same coupon | only 1 succeeds (atomic conditional UPDATE) |
| Race: credit double spend (F26) | 3 simultaneous checkouts on 130.00 credit | only 1 succeeds, balance never negative |
| Email enumeration at sign-up (F27) | register with an existing email | same response as a new account |
| Stale 2FA step (F28) | code sent 1 hour after the password | refused (5-minute limit) |
| Open redirect | `POST /cart/add` with `next=https://evil.example/phish`, `//evil.example`, `/\evil.example` | redirected to `/cart`, never off-site |

---

### E. Lab topics (Labs 1–5)

The hands-on labs define the course's attack/defence tooling. Each lab topic is
mapped to the SecureShop control that counters it.

#### Lab 1 & 2 — Business-logic vulnerabilities
| Lab topic | Attack scenario in SecureShop | Root cause | Defence | Where in the code | Evidence |
|---|---|---|---|---|---|
| Excessive trust in client-side controls | Attacker edits the price/quantity/role in a request | Trusting browser-supplied values | Prices & totals re-derived server-side; role from DB; quantity clamped to stock | `shop.py::checkout`, `shop.py::_cart_lines`, `security.py::clean_int` | test_labs "absurd quantity clamped", test_security 11 |
| Flawed enforcement of business rules | Reuse a single-use coupon / get money back | Rules only checked client-side | `max_uses`/`times_used` enforced server-side; discount can't exceed total | `shop.py::checkout` | test_labs "one-use coupon rejected" |
| Inconsistent handling of exceptional input | Send `quantity=9999` or invalid types | No coercion/validation | Strict whitelist + integer coercion + clamping | `security.py` (validators, `clean_int`) | test_labs |
| Insufficient workflow validation | Check out with an empty cart / skip steps | Workflow not enforced server-side | `checkout` requires login + non-empty cart + confirmed email | `shop.py::checkout` | test_labs "empty-cart redirected" |
| Race conditions (F25, F26) | Several checkouts at the same instant reuse a one-use coupon or spend the same store credit twice | Check ("is there enough credit?") and update were separate statements, so parallel requests all passed the check | Each check-and-update is one conditional `UPDATE ... WHERE stock >= ? / times_used < max_uses / store_credit >= ?`, accepted only if a row changed; partial reservations rolled back | `db.py::execute_rowcount`, `shop.py::checkout` | `demo/redteam_sweep.py` F25/F26 |
| Abusable promotion (F23) | Farm unlimited newsletter coupons with throwaway emails | Coupon issued per anonymous request | One coupon per confirmed account, atomic flag flip | `shop.py::newsletter` | `demo/redteam_sweep.py` F23 |

#### Lab 3 — Authentication (2FA broken logic)
| Lab topic | Attack scenario in SecureShop | Root cause | Defence | Where in the code | Evidence |
|---|---|---|---|---|---|
| 2FA broken logic | Attacker switches the target user during the 2FA step | Trusting a client-supplied username/user-id to decide whose code to check | The pending 2FA user is stored in the **signed session** only; the endpoint ignores any client-supplied identity | `auth.py::login` (stages `_pending_2fa_user`), `auth.py::verify_2fa` | test_labs "2FA step ignores client-supplied username" |
| 2FA code brute force (F22) | Attacker who knows the password guesses the 6-digit code without limit | No attempt counter on the code step | Wrong codes feed the account lockout + IP limit; 5 wrong codes discard the half-login | `auth.py::verify_2fa` (`MAX_2FA_FAILURES`) | `demo/redteam_sweep.py` F22 |
| Stale 2FA step (F28) | Half-finished login left on a shared computer is completed later | Pending 2FA state never expired | Code must follow the password within 5 minutes | `auth.py::verify_2fa` (`PENDING_2FA_SECONDS`) | `demo/redteam_sweep.py` F28 |
| Removing 2FA with a stolen session (F24) | Session thief turns off the victim's 2FA | Sensitive change protected only by the session | Disabling requires a current TOTP code | `auth.py::setup_2fa`, `templates/account.html` | `demo/redteam_sweep.py` F24 |

#### Lab 4 — Behavioural anomaly detection
| Lab topic | Attack scenario in SecureShop | Root cause | Defence | Where in the code | Evidence |
|---|---|---|---|---|---|
| Keystroke/typing anomaly | A pasted or scripted password (different rhythm) after a real password | Authenticate once, trust forever | z-score anomaly detector over `typing_speed`, `gap_mean`, `hour`; flags anomalous logins (audit + step-up when MFA present) | `behavior.py`, `auth.py::_record_and_score_behavior`, `static/typing.js` | test_labs Lab4 unit + integration |

#### Lab 5 — Location, time, and passkeys
| Lab topic | Attack scenario in SecureShop | Root cause | Defence | Where in the code | Evidence |
|---|---|---|---|---|---|
| Location (haversine) | Login from a far-away location | No distance policy | `haversine_km` / `location_ok` with an enrolled radius (50 km) | `risk.py` | test_labs haversine checks |
| Time window | Login at an unexpected hour | No access window | Optional `[08:00, 22:00)` login window enforced server-side (opt-in via config) | `risk.py::time_allowed`, `auth.py` | test_labs time-window integration |
| TOTP (time-based) | Sniffed/replayed one-time code | No one-time enforcement | RFC 6238 TOTP with ±30 s drift and `last_totp_counter` replay prevention | `totp.py`, `auth.py` | test_security 8 |
| Passkey (FIDO2) | A look-alike site or replay signs a stolen challenge | Shared secrets / missing signature verification | Ed25519 passkey: server stores only the public key; verifies signature **and** credential id | `passkey.py` | test_labs passkey unit tests |
