# SecureShop: Phase 2 plan, roles and presentation script

CET431 Software Security, Phase 2 (Week 14, 15 marks): complete website, Security
Coverage Matrix, all reports, Red Team testing, and a 10-15 minute live demo with
individual Q&A.

## 1. Team and ownership

Each Blue member owns one area of the code and must be able to explain every line
of it. Each Red member attacks the matching area. In the presentation, the Red
member shows the attack and the Blue member shows the fix.

| Area | Red Team (attacks) | Blue Team (defends, owns the code) | Attacks (see `docs/phase2/Attack_Screenshots.md`) |
|---|---|---|---|
| Authentication & sessions | **Mohamed Abass** (Red lead) | **Abdelrahman Essam** (Blue lead) | brute force, username enumeration, 2FA bypass, plaintext passwords, forged session cookie, HttpOnly cookie |
| Injection & input handling | **Loay Hany** | **Youssef Nagy** | SQLi login bypass, SQLi UNION, reflected XSS, stored XSS, CSRF, open redirect (F21), stack traces, security headers |
| Access control & business logic | **Ahmed** (Red) | **Ahmed Ehab** | admin panel access, IDOR, mass assignment, price tampering, negative quantity, coupon reuse, empty-cart checkout, Labs 4-5 |

Code each Blue member must know:

- **Abdelrahman Essam:** `secure_shop/auth.py` (register, confirm, login, 2FA, logout), `security.py` (`hash_password`, `verify_password`, `is_throttled`, `record_login_failure`), `totp.py`, `config.py` (secrets, cookie flags).
- **Youssef Nagy:** `db.py` (`query`/`execute`, parameterised SQL), `security.py` (`csrf_protect`, `safe_next`, `apply_security_headers`, CSP), `templates/` (autoescaping), `__init__.py` (error handlers).
- **Ahmed Ehab:** `admin.py`, `security.py` (`admin_required`, `login_required`, `clean_int`), `shop.py` (cart, coupons, checkout, `order_confirmation` ownership check), `behavior.py`, `risk.py`, `passkey.py`.

## 2. Phase 2 checklist

| Deliverable (project brief) | Status | Owner | Where |
|---|---|---|---|
| Complete website, all 8 features | Done | Blue Team | `secure_shop/`, feature screenshots in `docs/phase2/screenshots/feature_*.png` |
| Security Coverage Matrix (one row per topic) | Done | Youssef Nagy | `docs/Security_Coverage_Matrix.md` |
| Security Design Report (8-12 pages) | Done: architecture, data flow, DREAD, feature-by-topic table, full matrix in Appendix A (each owner reviews their sections) | Abdelrahman Essam | `docs/Security_Design_Report.md` |
| Attack Evidence Report (attack works on naive, fails on ours) | Done, with screenshots | Ahmed Ehab | `docs/Attack_Evidence_Report.md`, `docs/phase2/Attack_Screenshots.md`, `docs/evidence/naive_vs_secure.md` |
| Red Team Penetration Test Report | Done (F1-F28; F22-F28 from sweep 2, all fixed) | Mohamed Abass | `docs/Red_Team_Penetration_Test_Report.md`, `demo/redteam_sweep.py` |
| Self-test with lab tools (Step 1) | Done (automated); add Burp/ZAP screenshots | Loay Hany | `tests/`, `demo/` |
| Red vs Blue exercise (Step 2) | Sweep 2 done (7 findings fixed); the live timed session with Burp must still be run by the team (section 3) | Red Team | Pentest report |
| README: setup, test accounts, architecture | Done | Abdelrahman Essam | `README.md` |
| Commit history from every member | **Not yet balanced** (see section 4) | Everyone | Git |
| Presentation + live demo | Deck ready; rehearse | Everyone | `docs/SecureShop-Phase2-Presentation.pptx` |

## 3. Timeline to Week 14

| When | What | Who |
|---|---|---|
| Week 11 | Each member reads their own code area (section 1) and re-runs the tests: `python tests/test_security.py`, `python tests/test_labs.py`, `python demo/attack_demo.py` | Everyone |
| Week 11 | Expand the Security Design Report to 8-12 pages: one page per area with diagrams, merge the full matrix into it | Abdelrahman Essam (lead), Youssef Nagy, Ahmed Ehab |
| Week 12 | **Red vs Blue exercise**: fixed 2-hour window against a fresh local copy. Each Red member attacks their area by hand with Burp Suite (or browser devtools + curl), records every request, result and severity | Mohamed Abass, Loay Hany, Ahmed |
| Week 12 | Add the manual findings (with Burp screenshots) to the pentest report as F22+; Blue fixes any valid finding and adds a regression test | Red writes, Blue fixes |
| Week 13 | Re-run `python demo/capture_screenshots.py` after the last fix so every screenshot matches the final code | Loay Hany |
| Week 13 | Two full rehearsals with a timer (target 13-14 min), then swap questions from section 7 | Everyone |
| Week 14 | Presentation, live demo, Q&A | Everyone |

## 4. Commit history (graded: "meaningful commit history from every team member")

Today almost all commits are from one account. Each member should commit their **own**
real Phase 2 work from their own Git account, for example:

- Abdelrahman Essam: the expanded Security Design Report sections.
- Youssef Nagy: merging the full matrix into the design report; any input-handling fix from the Red vs Blue exercise.
- Ahmed Ehab: logic fixes from the exercise and their regression tests.
- Mohamed Abass: the manual pentest findings (F22+) and Burp evidence.
- Loay Hany: re-captured screenshots and the Burp/ZAP self-test evidence.
- Ahmed (Red): the access-control/logic findings and their write-ups.

Do not commit under someone else's name: graders may ask each person about their commits.

## 5. Live demo setup (do this 10 minutes before)

```powershell
python run.py
```

```powershell
python naive_shop/app.py
```

- Browser tab 1: http://127.0.0.1:5000 (SecureShop), tab 2: http://127.0.0.1:5001 (NaiveShop), tab 3: the deployed site.
- A terminal ready with `python demo/attack_demo.py` (takes about 30 seconds).
- Test accounts: admin / `Admin@SecureShop2026!`, alice / `Alice@SecureShop2026!`, bob / `Bob@SecureShop2026!`.
- If anything fails live, the slides already contain the screenshots: say "here is the recorded run" and continue.

## 6. Presentation script (about 14 minutes)

Slide numbers match `docs/SecureShop-Phase2-Presentation.pptx`. The same text is in each slide's speaker notes.

### Abdelrahman Essam (Blue lead), slides 1-3, about 2 min

**Slide 1, Title.** "Good morning. We are the SecureShop team. I'm Abdelrahman Essam, Blue Team lead. With me on the Blue Team are Youssef Nagy and Ahmed Ehab, and on the Red Team Mohamed Abass, Loay Hany and Ahmed. Today we'll show you a working e-commerce site, then prove that the attacks from this course work against a naive build and fail against ours."

**Slide 2, Team and roles.** "We split the attack surface into three areas. For each area one Red member attacks and one Blue member owns the defence. I own authentication and sessions, Youssef owns injection and input handling, and Ahmed Ehab owns access control and business logic. Each pair will present their own area."

**Slide 3, The website.** "SecureShop is a Flask application with every required feature: registration with email confirmation and optional 2FA, a catalogue with search and filters, a session cart, coupons and a newsletter coupon, checkout with store credit, order history, an account page, and an admin panel for users, products and coupons. It works on desktop and mobile." *(Live option: open the deployed site, search, add to cart, check out, show the admin panel.)* "Now Mohamed will explain how we attacked it."

### Mohamed Abass (Red lead), slides 4-8, about 2 min 30 s

**Slide 4, How we tested.** "The brief asks us to show each attack working on a naive implementation and failing on ours. So we built NaiveShop: a deliberately vulnerable copy with the same URLs and forms. Our script sends exactly the same request to both apps on fresh databases. 21 attacks: all 21 succeed on NaiveShop, all 21 are blocked by SecureShop. Every screenshot you'll see was taken in a real browser, and the banner shows the request and what actually happened." *(Live option: run `python demo/attack_demo.py`.)*

**Slide 5, Section: authentication and sessions.** "I attacked authentication and sessions."

**Slide 6, Brute force.** "I tried 10 wrong passwords for alice, then the right one. On NaiveShop the 11th attempt just logs in: there is no limit, so a password list will eventually win. On SecureShop the account is locked after 5 failures and the server answers 429."

**Slide 7, 2FA bypass.** "Bob has two-factor authentication. I logged in with only his password and then went straight to /account, skipping the code page. NaiveShop already treated him as logged in. SecureShop refused: until the code is verified he is not logged in."

**Slide 8, Forged session cookie.** "NaiveShop signs its session cookie with the secret key 'dev', which is in the source code. I signed my own cookie saying user_id = 1 and became admin without a password. SecureShop's key is random per installation and never in the code, so the forged cookie is rejected. Abdelrahman will show the fixes."

### Abdelrahman Essam, slide 9, about 1 min 30 s

**Slide 9, Authentication fixes.** "Four defences. One: passwords are hashed with bcrypt plus a server-side pepper, so a stolen database gives no passwords. Two: failed logins are counted per account and per IP; after 5 failures the account is locked for 15 minutes. Three: the login always shows the same message and always runs a bcrypt check, even for unknown users, so you can't tell which usernames exist. Four, shown here: when 2FA is on, the password step only stores a 'pending' user id. The real session is created only after the TOTP code is checked, and the session is regenerated at that point. The session key comes from the environment or a random file, and the cookie is HttpOnly and SameSite=Lax. Our second sweep showed the code step itself could be brute-forced, so now 5 wrong codes or 5 minutes end the attempt, and turning 2FA off needs a current code."

### Loay Hany (Red), slides 10-14, about 2 min

**Slide 10, Section: injection and input.** "I attacked every place the site accepts input."

**Slide 11, SQL injection.** "Username `admin'--`, any password. On NaiveShop the quote closes the string, the dashes comment out the password check, and I'm in the admin panel. The same input on SecureShop is just an unknown username."

**Slide 12, Stored XSS.** "I saved a script as my profile name. On NaiveShop it runs for everyone who opens the page and can read the session cookie. On SecureShop it is displayed as plain text."

**Slide 13, CSRF.** "Alice is logged in and visits my page, which silently submits a form to /cart/add. On NaiveShop five items appear in her cart. SecureShop rejects it with 400 because the request has no CSRF token."

**Slide 14, Finding F21: open redirect.** "This is a real finding in SecureShop. Add-to-cart accepted a `next` parameter and redirected anywhere, including a phishing page. It was low severity, because the request needs a CSRF token, but it was real. Youssef fixed it."

### Youssef Nagy (Blue), slide 15, about 1 min 30 s

**Slide 15, Input-handling fixes.** "Every SQL statement uses placeholders: user input is sent as data, never pasted into SQL, so `admin'--` can't change the query. All output goes through Jinja autoescaping, and a strict Content-Security-Policy blocks inline scripts as a second layer. Every POST route has our `csrf_protect` decorator: a random token per session, compared in constant time. For F21 I added `safe_next`, which only follows relative paths on our own site, with three regression tests. Errors show generic pages, never stack traces."

### Ahmed (Red), slides 16-19, about 2 min

**Slide 16, Section: access control and logic.** "I attacked who can do what, and the shop's business rules."

**Slide 17, IDOR.** "The admin placed an order. Logged in as alice, I opened the admin's order URL. NaiveShop showed it, and its order numbers are sequential, so I could read every order. SecureShop returns 404 because the order isn't alice's."

**Slide 18, Price tampering.** "The product page sends the price in a hidden field. I changed 129.99 to 0.01, and NaiveShop charged one cent. SecureShop ignores the field and charges 129.99 from the database."

**Slide 19, Negative quantity.** "I ordered minus five headphones. NaiveShop calculated a negative total and *added* 649.95 to alice's store credit. SecureShop clamps the quantity to between 1 and the stock level, so it is a normal purchase. I also reused a one-use coupon and registered with role=admin; both work on NaiveShop and both fail on SecureShop."

### Ahmed Ehab (Blue), slide 20, about 1 min 30 s

**Slide 20, Access-control and logic fixes.** "Every admin route has `admin_required`, which checks the role on the server for each request; hiding the link is not security. Every order lookup includes `user_id = the logged-in user`, and order references are random. Registration never reads a role from the form. Prices always come from the database and quantities are clamped between 1 and the stock level. Our second sweep also found race conditions: three checkouts at the same instant could spend the same 130 credits three times. Now each check and its change are one atomic SQL statement, like `UPDATE users SET credit = credit - total WHERE credit >= total`, so only one can win."

### Youssef Nagy, slides 21-22, about 1 min 15 s

**Slide 21, Results.** "In total: 21 of 21 attacks succeed on the naive build and are blocked by ours, 25 security self-tests and 21 lab tests pass. Our Red Team found eight real issues in SecureShop itself: the open redirect F21, then F22 to F28 in a second sweep, including 2FA code brute force and the race conditions. All eight are fixed and re-tested."

**Slide 22, Deliverables.** "Everything is in the repository: the Security Design Report with the architecture, threat model, DREAD ratings and the full Coverage Matrix; the Attack Evidence Report with all 63 screenshots; and the Red Team penetration test report with findings F1 to F28. Every result can be regenerated with one command."

### Ahmed Ehab, slide 23, about 15 s

**Slide 23, Questions.** "Thank you. Each of us can answer questions about our own area."

## 7. Q&A preparation (each person answers about their own part)

**Abdelrahman Essam**
- *Why bcrypt and not SHA-256?* bcrypt is slow by design and salted, so cracking a stolen hash takes years instead of seconds; the pepper means a database leak alone isn't enough.
- *What stops someone locking out every account?* Lockout is per account for 15 minutes, plus a per-IP limit; a real system would add CAPTCHA or step-up, which we list as residual risk.
- *How does TOTP work?* HMAC-SHA1 of the 30-second time counter with a shared secret, RFC 6238; we accept +-1 step and refuse a reused code (`last_totp_counter`).

**Youssef Nagy**
- *Why is a parameterised query safe?* The SQL text and the values are sent separately; the database never parses the values as SQL.
- *If autoescaping already stops XSS, why CSP?* Defence in depth: if one template ever used `|safe`, the CSP still blocks inline script.
- *Why is SameSite not enough for CSRF?* Older browsers, same-site subdomains and GET-based actions; the token works everywhere.

**Ahmed Ehab**
- *Where is the authorization check?* `security.py::admin_required` on every admin route, and `user_id = ?` in `order_confirmation`.
- *What is IDOR?* Using an ID from the request to fetch an object without checking that the user may access it.
- *What do Labs 4 and 5 add?* A typing-rhythm z-score anomaly detector, a Haversine location check, a login time window, and an Ed25519 passkey check (`tests/test_labs.py`).

**Mohamed Abass**
- *How did you choose what to attack?* We listed every entry point (forms, URLs, parameters, cookies, admin pages) and mapped the course topics to each one.
- *How do you rate severity?* Impact and ease: auth bypass and data theft are Critical/High; issues needing a valid token or extra conditions are Low/Medium.

**Loay Hany**
- *Why was F21 only Low?* The endpoint needs the victim's CSRF token, so an outside site can't trigger it; it would still help phishing if combined with another bug.
- *What did the UNION attack need?* The same number of columns (6) as the original query, then `password` in a visible column.

**Ahmed (Red)**
- *Why does a negative quantity give money?* The naive total is quantity x price; -5 x 129.99 is negative, and "subtract the total from credit" then adds money.
- *Couldn't you just guess SecureShop order numbers?* They are 10 random hex characters, and even a correct one returns 404 if it isn't yours.
