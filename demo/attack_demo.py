"""Naive-vs-SecureShop attack demo.

The project brief asks us to show that each attack "works against a naive
implementation and fails against our own". This script sends the SAME attack
request to two apps:

  * NaiveShop   (naive_shop/app.py) - deliberately vulnerable copy, same URLs
  * SecureShop  (secure_shop/)      - the real application

and prints, for every attack, whether it succeeded. Each attack runs on fresh
temporary databases, so one attack cannot affect another and the real
instance/ database is never touched.

Run:
    python demo/attack_demo.py                 # print the results table
    python demo/attack_demo.py --report        # also write docs/evidence/naive_vs_secure.md
    python demo/attack_demo.py --only idor     # run one attack (name from the table)

Exit code is 0 only if every attack SUCCEEDS on NaiveShop and is BLOCKED on SecureShop.
"""
import argparse
import datetime
import os
import re
import sqlite3
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.pop("DATABASE_URL", None)  # always use throwaway SQLite files

from flask import Flask  # noqa: E402
from flask.sessions import SecureCookieSessionInterface  # noqa: E402

from naive_shop.app import HARDCODED_SECRET  # noqa: E402
from naive_shop.app import create_app as create_naive  # noqa: E402
from secure_shop import create_app as create_secure  # noqa: E402
from secure_shop import seed_demo_data  # noqa: E402

CSRF_RE = re.compile(r'name="_csrf_token" value="([^"]+)"')
ALICE = ("alice", "Alice@SecureShop2026!")
ADMIN = ("admin", "Admin@SecureShop2026!")
BOB = ("bob", "Bob@SecureShop2026!")


# --------------------------------------------------------------------------- #
# Targets
# --------------------------------------------------------------------------- #
class Target:
    def __init__(self, kind):
        self.kind = kind
        tmp = tempfile.mkdtemp(prefix=f"demo_{kind}_")
        self.db_path = os.path.join(tmp, "demo.db")
        if kind == "naive":
            self.app = create_naive(self.db_path)
        else:
            self.app = create_secure({"TESTING": True, "DATABASE": self.db_path})
            seed_demo_data(self.app)

    def client(self):
        return self.app.test_client()

    def sql(self, statement, params=(), commit=False):
        con = sqlite3.connect(self.db_path)
        con.row_factory = sqlite3.Row
        try:
            cur = con.execute(statement, params)
            rows = cur.fetchall()
            if commit:
                con.commit()
            return rows
        finally:
            con.close()


def token(client, url="/"):
    """Return the page's CSRF token, or None when the app has none (NaiveShop)."""
    m = CSRF_RE.search(client.get(url).get_data(as_text=True))
    return m.group(1) if m else None


def post(client, url, data, token_url="/", with_token=True):
    data = dict(data)
    if with_token:
        t = token(client, token_url)
        if t:
            data["_csrf_token"] = t
    return client.post(url, data=data)


def login(client, creds):
    return post(client, "/login", {"username": creds[0], "password": creds[1]}, token_url="/login")


def buy(client, product_id, quantity=1, coupon="", extra=None):
    data = {"product_id": str(product_id), "quantity": str(quantity)}
    data.update(extra or {})
    post(client, "/cart/add", data)
    return post(client, "/checkout", {"coupon_code": coupon}, token_url="/checkout")


def credit(t, username):
    return t.sql("SELECT store_credit FROM users WHERE username = ?", (username,))[0][0]


# --------------------------------------------------------------------------- #
# Attacks: each returns (succeeded: bool, evidence: str)
# --------------------------------------------------------------------------- #
ATTACKS = []


def attack(name, topic, request_desc, defence):
    def wrap(fn):
        ATTACKS.append({"name": name, "topic": topic, "request": request_desc,
                        "defence": defence, "fn": fn})
        return fn
    return wrap


@attack("sqli_login", "SQL injection: authentication bypass",
        "POST /login username=admin'-- password=x, then GET /admin/",
        "Parameterised queries (secure_shop/db.py, auth.py login)")
def a_sqli_login(t):
    c = t.client()
    r = login(c, ("admin'--", "x"))
    a = c.get("/admin/")
    return a.status_code == 200, f"login -> {r.status_code}, /admin/ -> {a.status_code}"


@attack("sqli_union", "SQL injection: UNION data exfiltration",
        "GET /?q=' UNION SELECT id,username,password,role,0,0 FROM users--",
        "Parameterised queries (secure_shop/shop.py index)")
def a_sqli_union(t):
    q = "' UNION SELECT id, username, password, role, 0, 0 FROM users--"
    body = t.client().get("/", query_string={"q": q}).get_data(as_text=True)
    leaked = "Admin@SecureShop2026!" in body
    return leaked, "admin password present in page" if leaked else "no credentials in page"


@attack("xss_reflected", "Reflected XSS",
        "GET /?q=<script>alert(1)</script>",
        "Jinja2 autoescaping + CSP (secure_shop/templates, security.py headers)")
def a_xss_reflected(t):
    body = t.client().get("/", query_string={"q": "<script>alert(1)</script>"}).get_data(as_text=True)
    raw = "<script>alert(1)</script>" in body
    return raw, "raw <script> reflected" if raw else "payload HTML-encoded"


@attack("xss_stored", "Stored XSS",
        "POST /account full_name=<script>alert('stored')</script>, then GET /account",
        "Jinja2 autoescaping (templates/account.html) + CSP")
def a_xss_stored(t):
    c = t.client()
    login(c, ALICE)
    payload = "<script>alert('stored')</script>"
    post(c, "/account", {"full_name": payload, "email": "alice@example.com"}, token_url="/account")
    raw = payload in c.get("/account").get_data(as_text=True)
    return raw, "script stored and rendered" if raw else "payload rendered as text"


@attack("csrf", "Cross-Site Request Forgery",
        "Logged-in victim's browser sends POST /cart/add product_id=1 with no CSRF token",
        "Per-session CSRF token on every POST (security.py csrf_protect)")
def a_csrf(t):
    c = t.client()
    login(c, ALICE)
    r = post(c, "/cart/add", {"product_id": "1", "quantity": "1"}, with_token=False)
    return r.status_code in (200, 302), f"forged POST -> {r.status_code}"


@attack("access_control", "Broken access control: user reaches admin panel",
        "Log in as alice (role=user), GET /admin/",
        "@admin_required server-side role check (secure_shop/admin.py)")
def a_access_control(t):
    c = t.client()
    login(c, ALICE)
    r = c.get("/admin/")
    return r.status_code == 200, f"/admin/ as alice -> {r.status_code}"


@attack("idor", "IDOR: read another user's order",
        "admin places an order; alice requests GET /orders/<admin's order_ref>",
        "Ownership check user_id = session user (shop.py order_confirmation)")
def a_idor(t):
    admin = t.client()
    login(admin, ADMIN)
    buy(admin, 1)
    ref = t.sql("SELECT order_ref FROM orders ORDER BY id DESC LIMIT 1")[0][0]
    alice = t.client()
    login(alice, ALICE)
    r = alice.get(f"/orders/{ref}")
    return r.status_code == 200, f"alice GET /orders/{ref} -> {r.status_code}"


@attack("mass_assignment", "Mass assignment: self-registration as admin",
        "POST /register ... role=admin",
        "Role never read from input; defaults to 'user' (auth.py register)")
def a_mass_assignment(t):
    c = t.client()
    post(c, "/register", {"username": "mallory", "email": "mallory@evil.test",
                          "full_name": "Mallory", "password": "Mallory@Pass2026!",
                          "role": "admin"}, token_url="/register")
    rows = t.sql("SELECT role FROM users WHERE username = 'mallory'")
    role = rows[0][0] if rows else "(not created)"
    return role == "admin", f"mallory role = {role}"


@attack("plaintext_passwords", "Cryptographic failure: plaintext password storage",
        "Read the users table (e.g. after a SQLi dump or a stolen DB file)",
        "Peppered bcrypt (security.py hash_password)")
def a_plaintext(t):
    row = t.sql("SELECT * FROM users WHERE username = 'alice'")[0]
    exposed = ALICE[1] in [str(v) for v in tuple(row)]
    return exposed, "password readable in DB" if exposed else "only a bcrypt hash stored"


@attack("brute_force", "Brute force / credential stuffing",
        "10 wrong passwords for alice, then the right one",
        "Account lockout + per-IP throttle (auth.py, security.py is_throttled)")
def a_brute_force(t):
    c = t.client()
    for i in range(10):
        login(c, ("alice", f"guess-{i}"))
    r = login(c, ALICE)
    return r.status_code == 302, f"11th attempt (correct password) -> {r.status_code}"


@attack("enumeration", "Username enumeration",
        "POST /login with unknown user vs. known user + wrong password; compare errors",
        "One generic error + constant-time dummy hash (auth.py login)")
def a_enumeration(t):
    a = login(t.client(), ("nobody_here", "x")).get_data(as_text=True)
    b = login(t.client(), ("alice", "wrong")).get_data(as_text=True)
    leak = re.compile(r"no such user|wrong password|does not exist", re.I)
    found = bool(leak.search(a) or leak.search(b))
    return found, "errors reveal whether the user exists" if found else "same generic error"


@attack("twofa_bypass", "Broken 2FA logic (Lab 3)",
        "bob has 2FA; POST /login with his password, skip /login/2fa, GET /account",
        "Only _pending_2fa_user set until the code is verified (auth.py verify_2fa)")
def a_twofa(t):
    t.sql("UPDATE users SET totp_secret = 'JBSWY3DPEHPK3PXP' WHERE username = 'bob'", commit=True)
    c = t.client()
    login(c, BOB)
    r = c.get("/account")
    ok = r.status_code == 200 and "bob" in r.get_data(as_text=True)
    return ok, f"/account without code -> {r.status_code}"


@attack("price_tampering", "Excessive trust in client-side controls: price",
        "POST /cart/add product_id=1 quantity=1 price=0.01, then checkout",
        "Price always re-read from DB (shop.py _cart_lines/checkout)")
def a_price(t):
    c = t.client()
    login(c, ALICE)
    buy(c, 1, extra={"price": "0.01"})
    total = t.sql("SELECT total FROM orders ORDER BY id DESC LIMIT 1")[0][0]
    return total < 1, f"$129.99 headphones charged ${total}"


@attack("negative_quantity", "Business logic (Lab 1): negative quantity",
        "POST /cart/add product_id=1 quantity=-5, then checkout",
        "clean_int(min=1, max=99) + stock clamp (security.py, shop.py cart_add)")
def a_negative(t):
    c = t.client()
    login(c, ALICE)
    before = credit(t, "alice")
    buy(c, 1, quantity=-5)
    after = credit(t, "alice")
    return after > before, f"alice credit ${before:.2f} -> ${after:.2f}"


@attack("coupon_reuse", "Business logic (Lab 2): one-use coupon reused",
        "Check out twice with coupon ONCE10 (max_uses=1)",
        "times_used >= max_uses check (shop.py checkout)")
def a_coupon(t):
    t.sql("INSERT INTO coupons (code, discount_percent, max_uses) VALUES ('ONCE10', 10, 1)", commit=True)
    c = t.client()
    login(c, ALICE)
    buy(c, 11, coupon="ONCE10")
    buy(c, 11, coupon="ONCE10")
    n = t.sql("SELECT COUNT(*) FROM orders WHERE coupon_code = 'ONCE10'")[0][0]
    return n >= 2, f"orders using ONCE10: {n}"


@attack("empty_cart_checkout", "Business logic (Lab 2): checkout with empty cart",
        "POST /checkout with nothing in the cart",
        "Empty cart redirected to /cart (shop.py checkout)")
def a_empty(t):
    c = t.client()
    login(c, ALICE)
    post(c, "/checkout", {"coupon_code": ""})
    n = t.sql("SELECT COUNT(*) FROM orders")[0][0]
    return n > 0, f"orders created: {n}"


@attack("open_redirect", "Open redirect",
        "POST /cart/add product_id=1 next=https://evil.example/phish",
        "Only same-site relative paths followed (security.py safe_next)")
def a_open_redirect(t):
    c = t.client()
    login(c, ALICE)
    r = post(c, "/cart/add", {"product_id": "1", "quantity": "1", "next": "https://evil.example/phish"})
    loc = r.headers.get("Location", "")
    return loc.startswith("https://evil.example"), f"Location: {loc or '(none)'}"


@attack("session_forgery", "Hard-coded secret: forged session cookie",
        f"Sign {{'user_id': 1}} with the guessable key '{HARDCODED_SECRET}', GET /account",
        "Random per-install SECRET_KEY, never in source (config.py)")
def a_forgery(t):
    forger = Flask("forger")
    forger.secret_key = HARDCODED_SECRET
    cookie = SecureCookieSessionInterface().get_signing_serializer(forger).dumps({"user_id": 1})
    c = t.client()
    c.set_cookie(t.app.config.get("SESSION_COOKIE_NAME", "session"), cookie, domain="localhost")
    r = c.get("/account")
    ok = r.status_code == 200 and "admin" in r.get_data(as_text=True)
    return ok, f"/account with forged cookie -> {r.status_code}"


@attack("verbose_errors", "Information disclosure: stack traces",
        "GET /product/99999 (non-existent product)",
        "Generic error pages (templates/errors/, __init__.py handlers)")
def a_errors(t):
    r = t.client().get("/product/99999")
    leaked = "Traceback" in r.get_data(as_text=True)
    return leaked, f"-> {r.status_code}, traceback {'shown' if leaked else 'hidden'}"


@attack("security_headers", "Security misconfiguration: missing headers",
        "GET / and inspect CSP / X-Frame-Options / nosniff",
        "set_security_headers after_request (security.py)")
def a_headers(t):
    h = t.client().get("/").headers
    missing = [n for n in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options")
               if n not in h]
    return bool(missing), "missing: " + ", ".join(missing) if missing else "all present"


@attack("cookie_httponly", "Session management: cookie readable by JavaScript",
        "Log in and inspect the Set-Cookie header",
        "SESSION_COOKIE_HTTPONLY / SameSite (config.py)")
def a_cookie(t):
    r = login(t.client(), ALICE)
    cookies = r.headers.getlist("Set-Cookie")
    weak = not any("HttpOnly" in ck for ck in cookies)
    return weak, "HttpOnly missing" if weak else "HttpOnly set"


# --------------------------------------------------------------------------- #
def run(selected):
    results = []
    for a in selected:
        row = dict(a)
        for kind in ("naive", "secure"):
            try:
                ok, ev = a["fn"](Target(kind))
            except Exception as exc:  # an attack crashing the app is itself evidence
                ok, ev = False, f"error: {type(exc).__name__}: {exc}"
            row[kind] = (ok, ev)
        row["expected"] = row["naive"][0] and not row["secure"][0]
        results.append(row)
        n = "SUCCEEDS" if row["naive"][0] else "fails"
        s = "BLOCKED" if not row["secure"][0] else "SUCCEEDS (!)"
        mark = "OK " if row["expected"] else "!! "
        print(f"{mark}{a['name']:<20} naive: {n:<9} secure: {s:<13} | {row['secure'][1]}")
    return results


def write_report(results):
    out_dir = os.path.join(ROOT, "docs", "evidence")
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "naive_vs_secure.md")
    ok = sum(r["expected"] for r in results)
    lines = [
        "# Attack evidence: NaiveShop vs SecureShop",
        "",
        f"Generated by `python demo/attack_demo.py --report` on "
        f"{datetime.datetime.now():%Y-%m-%d %H:%M}.",
        "",
        "Each attack sends the same request to the deliberately vulnerable NaiveShop "
        "(`naive_shop/app.py`) and to SecureShop, each on a fresh temporary database.",
        "",
        f"**{ok}/{len(results)} attacks succeed on NaiveShop and are blocked by SecureShop.**",
        "",
        "| # | Attack | NaiveShop | SecureShop | Defence |",
        "|---|--------|-----------|------------|---------|",
    ]
    for i, r in enumerate(results, 1):
        n = ("**Succeeds**: " if r["naive"][0] else "Fails: ") + r["naive"][1]
        s = ("**Succeeds (!)**: " if r["secure"][0] else "Blocked: ") + r["secure"][1]
        n, s = (x.replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|") for x in (n, s))
        lines.append(f"| {i} | {r['topic']} | {n} | {s} | {r['defence']} |")
    lines += ["", "## Requests used", ""]
    for i, r in enumerate(results, 1):
        lines.append(f"{i}. **{r['topic']}** (`--only {r['name']}`): `{r['request']}`")
    lines += ["", "Lab 4 (behavioural anomaly) and Lab 5 (location, time window, passkey) "
              "are algorithm-level controls; their evidence is in `python tests/test_labs.py`.", ""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"\nReport written to {os.path.relpath(path, ROOT)}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", action="store_true", help="write docs/evidence/naive_vs_secure.md")
    ap.add_argument("--only", help="run a single attack by name")
    args = ap.parse_args()
    selected = [a for a in ATTACKS if not args.only or a["name"] == args.only]
    if not selected:
        print("Unknown attack. Choose from: " + ", ".join(a["name"] for a in ATTACKS))
        return 2
    print("== Same attack, two apps: NaiveShop vs SecureShop ==\n")
    results = run(selected)
    good = sum(r["expected"] for r in results)
    print(f"\n{good}/{len(results)} attacks succeed on NaiveShop and are blocked by SecureShop.")
    if args.report:
        write_report(results)
    return 0 if good == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
