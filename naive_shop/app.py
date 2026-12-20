"""NaiveShop: a DELIBERATELY VULNERABLE copy of SecureShop, for the demo only.

!!! NEVER DEPLOY THIS FILE. It exists so the team can show each attack taught in
!!! CET431 *working* against a naive implementation, then failing against the
!!! real SecureShop (secure_shop/). It refuses to listen on anything but
!!! 127.0.0.1.

It mirrors SecureShop's URLs and form field names so the *same* attack request
can be sent to both apps (see demo/attack_demo.py). Every flaw is marked with a
`# VULN:` comment naming the course topic and the SecureShop defence that fixes it.

Run it on its own for a live browser demo:
    python naive_shop/app.py          ->  http://127.0.0.1:5001
"""
import os
import sqlite3
import tempfile
import traceback

from flask import Flask, g, redirect, request, session
from markupsafe import Markup

# VULN (Cryptographic failures / hard-coded secret): anyone who reads the
# source can forge session cookies. SecureShop: per-install random key (config.py).
HARDCODED_SECRET = "dev"

SCHEMA = """
CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT,
    full_name TEXT, password TEXT, role TEXT DEFAULT 'user',
    store_credit REAL DEFAULT 0, totp_secret TEXT);
CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT,
    price REAL, category TEXT, stock INTEGER);
CREATE TABLE orders (id INTEGER PRIMARY KEY, order_ref TEXT, user_id INTEGER,
    total REAL, coupon_code TEXT);
CREATE TABLE order_items (id INTEGER PRIMARY KEY, order_id INTEGER,
    product_id INTEGER, name TEXT, price REAL, quantity INTEGER);
CREATE TABLE coupons (id INTEGER PRIMARY KEY, code TEXT, discount_percent INTEGER,
    max_uses INTEGER, times_used INTEGER DEFAULT 0);
"""

PRODUCTS = [
    ("Aurora Wireless Headphones", "Over-ear Bluetooth headphones.", 129.99, "electronics", 25),
    ("Nimbus Mechanical Keyboard", "RGB mechanical keyboard.", 89.50, "electronics", 40),
    ("PocketBook e-Reader", "6-inch e-ink reader.", 119.00, "electronics", 15),
    ("Clean Code", "Agile software craftsmanship.", 34.99, "books", 60),
    ("Designing Secure Software", "Patterns for trustworthy software.", 42.00, "books", 30),
    ("The Web Application Hacker's Handbook", "Finding security flaws.", 45.00, "books", 20),
    ("Everyday Cotton T-Shirt", "100% cotton t-shirt.", 18.00, "clothing", 120),
    ("Trail Running Jacket", "Waterproof jacket.", 74.95, "clothing", 35),
    ("Ceramic Pour-Over Set", "Ceramic dripper and server.", 39.50, "home", 18),
    ("Scented Soy Candle Trio", "Three soy candles.", 24.00, "home", 50),
    ("Wooden Puzzle Cube", "Classic 3x3 puzzle cube.", 9.99, "toys", 200),
    ("Robot Coding Kit", "Build and program a robot.", 99.00, "toys", 10),
]


def seed(db_path):
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA)
    # VULN (Cryptographic failures): passwords stored in plaintext.
    # SecureShop: peppered bcrypt (security.py hash_password).
    con.executemany(
        "INSERT INTO users (username, email, full_name, password, role, store_credit) VALUES (?,?,?,?,?,?)",
        [("admin", "admin@secureshop.test", "Shop Administrator", "Admin@SecureShop2026!", "admin", 9999.0),
         ("alice", "alice@example.com", "Alice Customer", "Alice@SecureShop2026!", "user", 500.0),
         ("bob", "bob@example.com", "Bob Customer", "Bob@SecureShop2026!", "user", 250.0)],
    )
    con.executemany(
        "INSERT INTO products (name, description, price, category, stock) VALUES (?,?,?,?,?)", PRODUCTS)
    con.execute("INSERT INTO coupons (code, discount_percent, max_uses) VALUES ('STUDENT20', 20, 100)")
    con.commit()
    con.close()


def page(body, title="NaiveShop"):
    # VULN (Security misconfiguration): no CSP / X-Frame-Options / nosniff headers.
    nav = ('<p style="background:#b00;color:#fff;padding:6px">NaiveShop: deliberately '
           'vulnerable demo build. Do not deploy.</p>'
           '<nav><a href="/">Shop</a> | <a href="/cart">Cart</a> | <a href="/account">Account</a> | '
           '<a href="/login">Login</a> | <a href="/register">Register</a></nav><hr>')
    return f"<!doctype html><title>{title}</title>{nav}{body}"


def create_app(db_path=None):
    app = Flask(__name__)
    app.secret_key = HARDCODED_SECRET
    # VULN (Session management): session cookie readable from JavaScript.
    # SecureShop: SESSION_COOKIE_HTTPONLY = True.
    app.config["SESSION_COOKIE_HTTPONLY"] = False
    if db_path is None:
        db_path = os.path.join(tempfile.mkdtemp(prefix="naiveshop_"), "naive.db")
    app.config["DATABASE"] = db_path
    if not os.path.exists(db_path):
        seed(db_path)

    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def _close(_exc):
        d = g.pop("db", None)
        if d is not None:
            d.close()

    def me():
        uid = session.get("user_id")
        return db().execute(f"SELECT * FROM users WHERE id = {uid}").fetchone() if uid else None

    app.naive_db = db  # used by the attack demo to inspect state

    # VULN (Fail-open errors / information disclosure): full traceback to the client.
    # SecureShop: generic error pages (templates/errors/*.html).
    @app.errorhandler(Exception)
    def _err(exc):
        return "<h1>Internal error</h1><pre>Traceback (most recent call last):\n" + \
               traceback.format_exc() + "</pre>", 500

    # ------------------------------------------------------------------ catalogue
    @app.route("/")
    def index():
        q = request.args.get("q", "")
        # VULN (SQL injection): user input concatenated into SQL.
        # SecureShop: parameterised queries (db.py query()).
        rows = db().execute(
            f"SELECT id, name, description, price, category, stock FROM products "
            f"WHERE name LIKE '%{q}%' OR description LIKE '%{q}%'").fetchall()
        # VULN (Reflected XSS): search term echoed without HTML encoding.
        # SecureShop: Jinja2 autoescaping.
        out = f'<form><input name="q" value=""><button>Search</button></form><p>Results for: {q}</p><ul>'
        for r in rows:
            out += f'<li><a href="/product/{r[0]}">{r[1]}</a> | {r[2]} | ${r[3]}</li>'
        return page(out + "</ul>")

    @app.route("/product/<int:pid>")
    def product(pid):
        p = db().execute(f"SELECT * FROM products WHERE id = {pid}").fetchone()
        # VULN: no None check -> crash -> traceback leaked by the error handler.
        return page(f"<h2>{p['name']}</h2><p>{p['description']}</p><p>${p['price']}</p>"
                    f'<form method="post" action="/cart/add"><input type="hidden" name="product_id" value="{pid}">'
                    f'<input type="hidden" name="price" value="{p["price"]}">'
                    f'<input name="quantity" value="1"><button>Add to cart</button></form>')

    # ------------------------------------------------------------------ auth
    @app.route("/register", methods=("GET", "POST"))
    def register():
        if request.method == "POST":
            f = request.form
            # VULN (Mass assignment / broken access control): role taken from the form.
            # SecureShop: role is never read from user input.
            db().execute(
                "INSERT INTO users (username, email, full_name, password, role, store_credit) VALUES (?,?,?,?,?,0)",
                (f.get("username"), f.get("email"), f.get("full_name"), f.get("password"),
                 f.get("role", "user")))
            db().commit()
            return redirect("/login")
        return page('<form method="post"><input name="username" placeholder="username">'
                    '<input name="email" placeholder="email"><input name="full_name" placeholder="name">'
                    '<input name="password" type="password"><button>Register</button></form>')

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if request.method == "POST":
            u = request.form.get("username", "")
            p = request.form.get("password", "")
            # VULN (SQL injection / authentication bypass): username "admin'--" logs in as admin.
            # VULN (Brute force): no lockout, no rate limit.
            row = db().execute(
                f"SELECT * FROM users WHERE username = '{u}' AND password = '{p}'").fetchone()
            if row is None:
                # VULN (Username enumeration): different error per failure reason.
                exists = db().execute("SELECT 1 FROM users WHERE username = ?", (u,)).fetchone()
                msg = "Wrong password for this user." if exists else "No such user."
                return page(f"<p>{msg}</p>"), 401
            # VULN (Broken 2FA logic, Lab 3): user is fully logged in BEFORE the code step.
            # SecureShop: only _pending_2fa_user is set until the code is verified.
            session["user_id"] = row["id"]
            if row["totp_secret"]:
                return redirect("/login/2fa")
            return redirect("/")
        return page('<form method="post"><input name="username"><input name="password" type="password">'
                    '<button>Login</button></form>')

    @app.route("/login/2fa", methods=("GET", "POST"))
    def verify_2fa():
        return page('<form method="post"><input name="code"><button>Verify</button></form>')

    @app.route("/logout", methods=("POST", "GET"))
    def logout():
        session.clear()
        return redirect("/")

    # ------------------------------------------------------------------ cart
    @app.route("/cart")
    def cart_view():
        cart = session.get("cart", {})
        out = "<h2>Cart</h2><ul>"
        for pid, line in cart.items():
            out += f"<li>#{pid} x {line['qty']} @ ${line['price']}</li>"
        return page(out + '</ul><a href="/checkout">Checkout</a>')

    # VULN (CSRF): no anti-CSRF token on any state-changing POST.
    # SecureShop: @csrf_protect on every POST route.
    @app.route("/cart/add", methods=("POST",))
    def cart_add():
        pid = request.form.get("product_id")
        # VULN (Business logic, Lab 1): quantity unchecked; negative values accepted.
        qty = int(request.form.get("quantity", 1))
        p = db().execute("SELECT price FROM products WHERE id = ?", (pid,)).fetchone()
        # VULN (Excessive trust in client-side controls): price taken from a hidden field.
        price = float(request.form.get("price", p["price"] if p else 0))
        cart = session.get("cart", {})
        cart[str(pid)] = {"qty": qty, "price": price}
        session["cart"] = cart
        # VULN (Open redirect): "next" followed to any URL.
        return redirect(request.form.get("next") or "/cart")

    @app.route("/cart/update", methods=("POST",))
    def cart_update():
        cart = session.get("cart", {})
        pid = request.form.get("product_id")
        qty = int(request.form.get("quantity", 0))
        if qty == 0:
            cart.pop(str(pid), None)
        elif str(pid) in cart:
            cart[str(pid)]["qty"] = qty
        session["cart"] = cart
        return redirect("/cart")

    # ------------------------------------------------------------------ coupons / checkout
    @app.route("/newsletter", methods=("POST",))
    def newsletter():
        return page("<p>Subscribed! Use coupon WELCOME10.</p>")

    @app.route("/checkout", methods=("GET", "POST"))
    def checkout():
        u = me()
        if u is None:
            return redirect("/login")
        cart = session.get("cart", {})
        # VULN (Business logic, Lab 2): an empty cart is not rejected.
        if request.method == "POST":
            total = sum(line["qty"] * line["price"] for line in cart.values())
            code = (request.form.get("coupon_code") or "").strip().upper()
            if code:
                c = db().execute("SELECT * FROM coupons WHERE code = ?", (code,)).fetchone()
                # VULN (Business logic, Lab 2): max_uses never checked -> unlimited reuse.
                if c:
                    total = total * (100 - c["discount_percent"]) / 100
                    db().execute("UPDATE coupons SET times_used = times_used + 1 WHERE id = ?", (c["id"],))
            # VULN: no stock or credit check; a negative total *adds* store credit.
            n = db().execute("SELECT COUNT(*) FROM orders").fetchone()[0] + 1
            ref = f"ORD-{n}"  # VULN: predictable, sequential order references.
            cur = db().execute("INSERT INTO orders (order_ref, user_id, total, coupon_code) VALUES (?,?,?,?)",
                               (ref, u["id"], round(total, 2), code or None))
            for pid, line in cart.items():
                db().execute("INSERT INTO order_items (order_id, product_id, name, price, quantity) "
                             "VALUES (?,?,?,?,?)", (cur.lastrowid, pid, f"#{pid}", line["price"], line["qty"]))
            db().execute("UPDATE users SET store_credit = store_credit - ? WHERE id = ?", (total, u["id"]))
            db().commit()
            session.pop("cart", None)
            return redirect(f"/orders/{ref}")
        return page('<form method="post"><input name="coupon_code" placeholder="coupon">'
                    '<button>Pay with store credit</button></form>')

    @app.route("/orders/<ref>")
    def order_confirmation(ref):
        if me() is None:
            return redirect("/login")
        # VULN (IDOR): no check that the order belongs to the logged-in user.
        # SecureShop: "... WHERE order_ref = ? AND user_id = ?".
        o = db().execute("SELECT * FROM orders WHERE order_ref = ?", (ref,)).fetchone()
        if o is None:
            return page("<p>Not found</p>"), 404
        return page(f"<h2>Order {o['order_ref']}</h2><p>Total: ${o['total']}</p><p>Owner id: {o['user_id']}</p>")

    # ------------------------------------------------------------------ account
    @app.route("/account", methods=("GET", "POST"))
    def account():
        u = me()
        if u is None:
            return redirect("/login")
        if request.method == "POST":
            db().execute("UPDATE users SET full_name = ?, email = ? WHERE id = ?",
                         (request.form.get("full_name"), request.form.get("email"), u["id"]))
            db().commit()
            return redirect("/account")
        # VULN (Stored XSS): profile name rendered as trusted HTML.
        return page(f"<h2>Account: {u['username']}</h2><p>Name: {Markup(u['full_name'])}</p>"
                    f"<p>Store credit: ${u['store_credit']:.2f}</p>")

    # ------------------------------------------------------------------ admin
    @app.route("/admin/")
    def admin():
        # VULN (Broken access control / security through obscurity): the admin link is
        # hidden from normal users, but the page itself checks nothing.
        # SecureShop: @admin_required re-checks the role on every admin route.
        users = db().execute("SELECT username, role, store_credit FROM users").fetchall()
        return page("<h2>Admin panel</h2><ul>" +
                    "".join(f"<li>{r[0]} ({r[1]}) ${r[2]}</li>" for r in users) + "</ul>")

    return app


if __name__ == "__main__":
    # Loopback only: this app must never be reachable from another machine.
    create_app().run(host="127.0.0.1", port=5001, debug=False)
