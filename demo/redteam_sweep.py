"""Second Red Team sweep (findings F22+): attacks NOT covered by attack_demo.py.

Each probe attacks SecureShop (fresh temporary database) and reports
VULNERABLE or OK. Run before and after fixes; the output is the evidence for
the F22+ rows of docs/Red_Team_Penetration_Test_Report.md.

Run:  python demo/redteam_sweep.py
"""
import os
import re
import sqlite3
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.pop("DATABASE_URL", None)

import requests  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from secure_shop import create_app, seed_demo_data  # noqa: E402
from secure_shop.totp import current_code  # noqa: E402

CSRF_RE = re.compile(r'name="_csrf_token" value="([^"]+)"')
SECRET = "JBSWY3DPEHPK3PXP"
RESULTS = []


def fresh():
    path = os.path.join(tempfile.mkdtemp(prefix="sweep_"), "s.db")
    app = create_app({"TESTING": True, "DATABASE": path})
    seed_demo_data(app)
    return app, path


def sql(path, statement, params=(), commit=False):
    con = sqlite3.connect(path)
    try:
        rows = con.execute(statement, params).fetchall()
        if commit:
            con.commit()
        return rows
    finally:
        con.close()


def token(c, url="/"):
    m = CSRF_RE.search(c.get(url).get_data(as_text=True))
    return m.group(1) if m else ""


def login(c, u, p):
    return c.post("/login", data={"username": u, "password": p, "_csrf_token": token(c, "/login")})


def report(fid, name, vulnerable, evidence):
    RESULTS.append((fid, name, vulnerable))
    print(f"  {'VULNERABLE' if vulnerable else 'OK        '} {fid} {name}: {evidence}")


# --------------------------------------------------------------------------- #
def p_2fa_bruteforce():
    """Unlimited guesses at the 6-digit code once the password is known."""
    app, path = fresh()
    sql(path, "UPDATE users SET totp_secret = ? WHERE username = 'bob'", (SECRET,), commit=True)
    c = app.test_client()
    login(c, "bob", "Bob@SecureShop2026!")
    statuses = []
    for i in range(25):
        r = c.post("/login/2fa", data={"code": f"{i:06d}", "_csrf_token": token(c, "/login/2fa")})
        statuses.append(r.status_code)
    r = c.post("/login/2fa", data={"code": current_code(SECRET), "_csrf_token": token(c, "/login/2fa")})
    still_open = r.status_code == 302 and "/login/2fa" not in r.headers.get("Location", "") \
        and "/login" not in r.headers.get("Location", "")
    report("F22", "2FA code brute force", still_open,
           f"25 wrong codes -> {sorted(set(statuses))}; correct code afterwards -> "
           f"{'logged in' if still_open else 'refused'}")


def p_newsletter_farming():
    """Newsletter issues a coupon per request, with no limit per email or per client."""
    app, path = fresh()
    c = app.test_client()
    before = sql(path, "SELECT COUNT(*) FROM coupons")[0][0]
    for i in range(3):
        c.post("/newsletter", data={"email": "farm@evil.test", "_csrf_token": token(c)})
    for i in range(5):
        c.post("/newsletter", data={"email": f"farm{i}@evil.test", "_csrf_token": token(c)})
    a = app.test_client()
    login(a, "alice", "Alice@SecureShop2026!")
    for i in range(3):
        a.post("/newsletter", data={"email": "alice@example.com", "_csrf_token": token(a)})
    issued = sql(path, "SELECT COUNT(*) FROM coupons")[0][0] - before
    report("F23", "Newsletter coupon farming", issued > 1,
           f"anonymous: same email x3 + 5 new emails, then alice x3 -> {issued} coupons issued")


def p_2fa_disable():
    """A hijacked session can switch 2FA off without the password or a code."""
    app, path = fresh()
    sql(path, "UPDATE users SET totp_secret = ? WHERE username = 'bob'", (SECRET,), commit=True)
    c = app.test_client()
    login(c, "bob", "Bob@SecureShop2026!")
    c.post("/login/2fa", data={"code": current_code(SECRET), "_csrf_token": token(c, "/login/2fa")})
    c.post("/account/2fa", data={"action": "disable", "_csrf_token": token(c, "/account/2fa")})
    off = sql(path, "SELECT totp_secret FROM users WHERE username='bob'")[0][0] is None
    report("F24", "Disable 2FA without re-authentication", off,
           "POST /account/2fa action=disable with only the session -> "
           + ("2FA turned off" if off else "refused"))


def _race(path, app, jobs):
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    base = f"http://127.0.0.1:{srv.server_port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        sessions = []
        for user, pw, product, coupon in jobs:
            s = requests.Session()
            t = CSRF_RE.search(s.get(base + "/login").text).group(1)
            s.post(base + "/login", data={"username": user, "password": pw, "_csrf_token": t})
            t = CSRF_RE.search(s.get(base + "/").text).group(1)
            s.post(base + "/cart/add", data={"product_id": product, "quantity": "1", "_csrf_token": t})
            t = CSRF_RE.search(s.get(base + "/checkout").text).group(1)
            sessions.append((s, t, coupon))
        barrier = threading.Barrier(len(sessions))

        def go(s, t, coupon):
            barrier.wait()
            s.post(base + "/checkout", data={"coupon_code": coupon, "_csrf_token": t})
        threads = [threading.Thread(target=go, args=x) for x in sessions]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
    finally:
        srv.shutdown()


def p_coupon_race():
    """Two checkouts at the same instant both use a one-use coupon."""
    worst = 0
    for _ in range(8):
        app, path = fresh()
        sql(path, "INSERT INTO coupons (code, discount_percent, max_uses) VALUES ('RACE50', 50, 1)", commit=True)
        sql(path, "UPDATE users SET store_credit = 5000", commit=True)
        _race(path, app, [("alice", "Alice@SecureShop2026!", "11", "RACE50"),
                          ("bob", "Bob@SecureShop2026!", "11", "RACE50"),
                          ("admin", "Admin@SecureShop2026!", "11", "RACE50")])
        worst = max(worst, sql(path, "SELECT COUNT(*) FROM orders WHERE coupon_code='RACE50'")[0][0])
    report("F25", "Race condition: one-use coupon", worst > 1,
           f"3 simultaneous checkouts x 8 rounds -> max {worst} orders used RACE50")


def p_credit_race():
    """Two simultaneous checkouts both pass the store-credit check (double spend)."""
    lowest = None
    for _ in range(8):
        app, path = fresh()
        sql(path, "UPDATE users SET store_credit = 130 WHERE username='alice'", commit=True)
        _race(path, app, [("alice", "Alice@SecureShop2026!", "1", ""),
                          ("alice", "Alice@SecureShop2026!", "1", ""),
                          ("alice", "Alice@SecureShop2026!", "1", "")])
        bal = sql(path, "SELECT store_credit FROM users WHERE username='alice'")[0][0]
        lowest = bal if lowest is None else min(lowest, bal)
    report("F26", "Race condition: store-credit double spend", lowest < 0,
           f"credit 130.00, 3 simultaneous 129.99 orders x 8 rounds -> lowest balance {lowest:.2f}")


def p_register_enumeration():
    """Registration says whether a username or email is already taken."""
    app, _ = fresh()
    c = app.test_client()
    body = c.post("/register", data={"username": "brand_new_user", "email": "alice@example.com",
                                     "full_name": "x", "password": "Something@Long2026",
                                     "_csrf_token": token(c, "/register")}).get_data(as_text=True)
    leak = "already registered" in body or "already in use" in body
    report("F27", "Account enumeration via registration (email)", leak,
           "register a new username with alice's email -> "
           + ("'email already registered' shown" if leak else "same 'check your email' response as a new account"))


def p_pending_2fa_expiry():
    """A half-finished 2FA login stays valid forever."""
    app, path = fresh()
    sql(path, "UPDATE users SET totp_secret = ? WHERE username = 'bob'", (SECRET,), commit=True)
    c = app.test_client()
    login(c, "bob", "Bob@SecureShop2026!")
    with c.session_transaction() as s:
        s["_2fa_ts"] = s.get("_2fa_ts", 0) - 3600  # pretend the password step was an hour ago
    r = c.post("/login/2fa", data={"code": current_code(SECRET), "_csrf_token": token(c, "/login/2fa")})
    loc = r.headers.get("Location", "")
    accepted = r.status_code == 302 and "/login" not in loc
    report("F28", "Stale 2FA step never expires", accepted,
           "code submitted 1 hour after the password step -> " + ("accepted" if accepted else "refused"))


def main():
    print("== Red Team sweep 2 (F22+) against SecureShop ==\n")
    for probe in (p_2fa_bruteforce, p_newsletter_farming, p_2fa_disable, p_coupon_race,
                  p_credit_race, p_register_enumeration, p_pending_2fa_expiry):
        try:
            probe()
        except Exception as exc:
            report("F??", probe.__name__, True, f"probe error {type(exc).__name__}: {exc}")
    vuln = [r for r in RESULTS if r[2]]
    print(f"\n{len(vuln)} of {len(RESULTS)} probes found a weakness.")
    return 1 if vuln else 0


if __name__ == "__main__":
    sys.exit(main())
