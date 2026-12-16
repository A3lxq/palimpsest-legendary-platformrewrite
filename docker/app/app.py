#!/usr/bin/env python3
"""Palimpsest Retail -- Build Six: Platform Rewrite. Flask app, flags
substituted in from the environment at startup via
flags/generate_flags.py (copied in alongside this file by the
Dockerfile). Backed by a small SQLite database seeded at startup.

Cumulative design note: flags 1-3 are an UNDOCUMENTED refresher of ALL
THIRTEEN of Builds One through Five's bug classes (info disclosure,
IDOR, SQL injection, path traversal, stored XSS, CSRF, clickjacking,
file upload, CORS misconfiguration, business logic flaws, SSRF, XXE,
command injection) -- same bug classes, new "platform rewrite"
context, never mentioned in this box's own README/STORY, compressed
down even further than Build Five's own 3-flag refresher (which had
already folded tiers 1-4's 10 categories into 3 flags) by reusing
Build Five's exact chain shapes and threading Build Five's OWN three
"new" categories (SSRF, XXE, command injection -- each a standalone
flag in Build Five) into those same three flags as either the final,
*required* hop of the chain, or a second, independently exploitable
route that lands on the exact same flag value:

  Flag 1 = info disclosure (an archived platform-rewrite changelog)
           that names an unauthenticated object-reference account
           endpoint (IDOR) -- which itself always answers with a
           blanket reflected-Origin, credentials-true CORS
           misconfiguration, regardless of whether the caller is even
           authenticated. That account response is also where an
           internal platform control-plane's address and auth token
           come from -- but this time, unlike Build Five, the account
           response does NOT also hand you flag 1 directly. Flag 1
           only exists inside that loopback-only control-plane, and
           the only way to reach it is an SSRF through this build's
           own "verify this webhook" feature. Four bug classes
           (info disclosure, IDOR, CORS misconfig, SSRF), one flag,
           and SSRF is no longer optional -- it's the last mile.

  Flag 2 = SQL injection in the platform export search (UNION leak of
           a stored file path) chained into the same path-traversal
           download endpoint Build Five used -- the path it leaks
           points at a file that only exists because of the *other*
           refreshed bug, file upload: a disguised, non-catalog file
           that was accepted and stored verbatim by the seller
           image-upload endpoint. That three-bug chain (SQLi, path
           traversal, file upload) reaches flag 2 directly, same as
           Build Five's shape. Separately, Build Five's own XXE
           (bulk catalog sync, still live, still unfixed) reaches the
           exact same flag 2 value by a completely different route --
           resolving a local-file external entity pointed at the same
           secret. Two independently exploitable paths, one flag,
           four bug classes total.

  Flag 3 = stored XSS (product review) whose admin-bot exfiltration
           target is gated behind a business-logic flaw (platform
           "credits" trusted from the client, including negative
           quantities) that must first be abused to make a supplier's
           credit balance non-negative, before a CSRF-able, frameable
           (clickjacking-vulnerable) "verify seller" admin action will
           even flip that supplier to verified -- the exact four-bug
           chain Build Five used. Separately, Build Five's own OS
           command injection (a "ping this supplier" diagnostic that
           shells out with unsanitized input, still live, still
           unfixed) reaches the exact same flag 3 value by cat-ing the
           same secret straight off disk. Two independently
           exploitable paths, one flag, five bug classes total.

Flags 4-6 are THIS tier's own new, documented content, each reachable
through infrastructure this same refresher chain already stood up
rather than a brand new hunt: insecure deserialization in a "restore
my saved cart" feature advertised in the exact same archived
changelog flag 1's info-disclosure reads (flag 4); server-side
template injection in a "preview this email template" feature living
in the same seller-tools namespace as the file-upload/XXE refresher
(flag 5); and a Python-native analogue of prototype pollution in an
"account preferences" endpoint whose recursive merge never guards a
magic key, letting one account's update poison a *shared* default
object that another account's admin check later falls back to
(flag 6). Flags 7-10 are the SSH foothold and privesc, same shape as
every other box."""
import base64
import hmac
import json
import os
import pickle
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    render_template_string,
    request,
    send_from_directory,
)
from lxml import etree

sys.path.insert(0, "/opt")
from generate_flags import flag_for  # noqa: E402

CTF_SECRET = os.environ.get("CTF_SECRET")
if not CTF_SECRET:
    print("CTF_SECRET must be set", file=sys.stderr)
    sys.exit(1)


def flag(n: int) -> str:
    return flag_for(n, CTF_SECRET)


ARCHIVE_ROOT = Path("/srv/archive").resolve()
UPLOAD_ROOT = Path("/app/static/uploads").resolve()
DATA_ROOT = Path("/app/data")
REWRITE_DIR = DATA_ROOT / ".rewrite"
DB_PATH = "/app/data/palimpsest.db"

# Fixed per-deployment (same convention every tier has used) -- leaked
# via the info-disclosure -> IDOR refresher chain (flag 1's setup).
ADMIN_TOKEN = "platform-rewrite-admin-review-7c31"
SVC_PASSWORD = os.environ.get("SVC_PASSWORD", "changeme")
# The internal platform control-plane's auth token -- also leaked via
# the flag 1 IDOR response. The SSRF that is flag 1's own last hop
# uses it.
INTERNAL_TOKEN = "platform-ctrl-plane-ae77d1"
INTERNAL_HOST, INTERNAL_PORT = "127.0.0.1", 8600

app = Flask(__name__)

_bot_result = {"value": None}

REAL_IMAGE_MAGIC = (
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
)

# --- Python-native "prototype pollution": a shared, mutable defaults
# --- object that per-account preference lookups fall back to. Flag 6's
# --- target (see account_preferences()/account_dashboard() below). ---
_DEFAULT_PREFS = {"theme": "light", "newsletter": False, "is_admin": False}
_user_prefs = {}


def _get_prefs(user_id):
    # BUG: on first touch for a given account, this stores a reference
    # to the SHARED _DEFAULT_PREFS object itself as "this account's"
    # preferences, instead of a fresh per-account copy. Any recursive
    # merge performed against what looks like "my own" settings is
    # therefore actually mutating the one object every other
    # never-yet-touched account also inherits from -- the Python-
    # native analogue of polluting a JS prototype.
    return _user_prefs.setdefault(user_id, _DEFAULT_PREFS)


def _merge(base, update):
    for k, v in (update or {}).items():
        if k == "__proto__" and isinstance(v, dict):
            # BUG: an explicit, unguarded escape hatch straight into
            # the shared global defaults object, regardless of which
            # account_id the request nominally claims to be updating.
            # No dunder/special-key filtering anywhere in this
            # function -- the direct Python-native equivalent of a
            # JS prototype-pollution gadget's "__proto__" key.
            _merge(_DEFAULT_PREFS, v)
            continue
        if isinstance(v, dict) and isinstance(base.get(k), dict):
            _merge(base[k], v)
        else:
            base[k] = v


# --- Internal-only "platform control-plane" ----------------------------
# Bound to loopback only, on a port never published by the Dockerfile
# (only 5000/22 are EXPOSEd) -- reachable from inside this container's
# network namespace (i.e. from the Flask app itself, or over SSH once
# you have a foothold) but never directly from outside it. That's the
# SSRF target for flag 1's last hop: the main app's /webhooks/verify
# feature will happily fetch this on your behalf.
class _InternalHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401 -- silence
        return

    def do_GET(self):
        if self.path.startswith("/internal/platform-status"):
            from urllib.parse import urlparse, parse_qs

            qs = parse_qs(urlparse(self.path).query)
            auth = (qs.get("auth") or [""])[0]
            if auth == INTERNAL_TOKEN:
                status = 200
                body = {
                    "status": "ok",
                    "note": "internal platform control-plane -- not externally routable",
                    "flag": flag(1),
                }
            else:
                status = 403
                body = {"status": "forbidden"}
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        else:
            self.send_response(404)
            self.end_headers()


def _run_internal_server():
    server = ThreadingHTTPServer((INTERNAL_HOST, INTERNAL_PORT), _InternalHandler)
    server.serve_forever()


threading.Thread(target=_run_internal_server, daemon=True).start()


def init_db():
    import sqlite3

    Path("/app/data").mkdir(parents=True, exist_ok=True)
    UPLOAD_ROOT.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS sellers;
        DROP TABLE IF EXISTS products;
        DROP TABLE IF EXISTS reviews;
        DROP TABLE IF EXISTS platform_exports;
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, notes TEXT, email TEXT);
        CREATE TABLE sellers (id INTEGER PRIMARY KEY, name TEXT, verified INTEGER, platform_credits INTEGER, payout_account TEXT);
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT, seller_id INTEGER);
        CREATE TABLE reviews (id INTEGER PRIMARY KEY, product_id INTEGER, author TEXT, body TEXT);
        CREATE TABLE platform_exports (id INTEGER PRIMARY KEY, label TEXT, path TEXT);
        """
    )
    conn.execute(
        "INSERT INTO users VALUES (1, 'shopper88', 'Just a normal marketplace customer account.', 'shopper88@example.com')"
    )
    conn.execute(
        "INSERT INTO users VALUES (?, ?, ?, ?)",
        (
            2,
            "platform-ops",
            (
                "Internal account, not a real customer. "
                f"admin_token={ADMIN_TOKEN}. "
                f"internal_platform_token={INTERNAL_TOKEN} (control-plane on "
                f"{INTERNAL_HOST}:{INTERNAL_PORT}, loopback-only -- ask the webhook "
                "verifier nicely). "
                f"SSH ops account: sync_svc / {SVC_PASSWORD}."
            ),
            "ops@palimpsest.example",
        ),
    )
    conn.execute(
        "INSERT INTO sellers VALUES (1, 'Driftwood Supplier Co.', 0, -1, 'acct-driftwood-supplier-2210')"
    )
    conn.execute("INSERT INTO products VALUES (1, 'Driftwood Desk Lamp v6', '29.00', 1)")
    conn.execute("INSERT INTO products VALUES (2, 'Palimpsest Tote Bag v6', '15.00', 1)")
    conn.execute("INSERT INTO products VALUES (3, 'Palimpsest Rewrite Partner Badge', '499.00', 1)")
    conn.execute(
        "INSERT INTO platform_exports VALUES (601, 'Q1 legacy catalog icon export (internal)', "
        "'/app/static/uploads/seller_1_legacy-catalog-icon.png.xml')"
    )
    conn.commit()
    conn.close()


init_db()

# --- Pre-seeded disguised upload: the file-upload refresher's "proof"
# --- that also doubles as flag 2's primary path-traversal target ------
# This simulates a prior supplier-icon upload that was accepted
# verbatim despite not actually being an image (same unfixed bug
# class as every prior build's upload feature -- see upload_image()
# below, which is still live and exploitable the same way right now).
REWRITE_DIR.mkdir(parents=True, exist_ok=True)
(UPLOAD_ROOT / "seller_1_legacy-catalog-icon.png.xml").write_text(
    "<!-- legacy supplier catalog icon cache (disguised, never actually an image) -->\n"
    f"<!-- platform-rewrite-upload-integrity-check: disguised file accepted verbatim, flag: {flag(2)} -->\n"
)

# --- XXE target: a second, independent route to flag 2's exact same
# --- value, reached only by resolving an external entity through the
# --- still-unfixed catalog-sync XML parser (see catalog_resync()) -----
(REWRITE_DIR / "legacy_secrets.txt").write_text(
    f"Legacy supplier integration secrets cache -- not meant to be read directly.\nFlag: {flag(2)}\n"
)

# --- Command-injection target: a second, independent route to flag 3's
# --- exact same value, reached only by actually injecting a shell
# --- command into the supplier diagnostic ping tool (see
# --- ping_supplier() below) ---------------------------------------------
(REWRITE_DIR / "cmdinj_secret.txt").write_text(f"{flag(3)}\n")

# --- New: insecure-deserialization target (flag 4). Only readable by
# --- actually achieving code execution through cart_restore()'s
# --- unrestricted pickle.loads() -- there is no HTTP route that just
# --- hands this file back. -----------------------------------------------
(REWRITE_DIR / "cart_restore_secret.txt").write_text(f"{flag(4)}\n")

# --- New: SSTI target (flag 5). Only readable by actually achieving
# --- template-engine code execution through
# --- email_template_preview()'s unsandboxed render_template_string(). ---
(REWRITE_DIR / "ssti_secret.txt").write_text(f"{flag(5)}\n")

# Flag 6 (prototype-pollution analogue) deliberately has NO backing
# file at all -- its only home is the in-memory _DEFAULT_PREFS object
# above, mutated at runtime by account_preferences() and read back by
# account_dashboard(). There is nothing on disk to leak by any other
# bug in this box.


def db():
    import sqlite3

    return sqlite3.connect(DB_PATH)


def is_admin(req) -> bool:
    return req.cookies.get("admin_token") == ADMIN_TOKEN


@app.route("/")
def index():
    conn = db()
    products = conn.execute("SELECT id, name, price FROM products").fetchall()
    conn.close()
    return render_template("index.html", products=products)


@app.route("/robots.txt")
def robots():
    return Response("User-agent: *\nDisallow: /archive/\n", mimetype="text/plain")


# --- Undocumented refresher: info disclosure straight into IDOR, with
# --- a blanket CORS misconfiguration on the same response (flag 1,
# --- setup stage) ---------------------------------------------------------
@app.route("/archive/<path:filepath>")
def archive(filepath):
    target = (ARCHIVE_ROOT / filepath).resolve()
    if ARCHIVE_ROOT not in target.parents and target != ARCHIVE_ROOT:
        abort(403)
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


@app.route("/api/account/<int:user_id>")
def account(user_id):
    conn = db()
    row = conn.execute("SELECT id, username, notes, email FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if row is None:
        abort(404)
    origin = request.headers.get("Origin")
    headers = {"Access-Control-Allow-Credentials": "true"}
    if origin:
        # Reflects whatever Origin is sent, with credentials allowed,
        # on an endpoint that *also* performs no ownership check at
        # all (the IDOR below) -- a blanket misconfiguration applied
        # regardless of whether the caller presented any session at
        # all. Same unfixed bug class as every prior build's seller
        # dashboard.
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
    # No check that the caller IS this account -- same unfixed bug
    # class as every prior build's unauthenticated object lookups.
    body = {"id": row[0], "username": row[1], "notes": row[2], "email": row[3]}
    return Response(json.dumps(body), status=200, headers=headers, mimetype="application/json")


@app.route("/api/account/<int:user_id>", methods=["OPTIONS"])
def account_preflight(user_id):
    origin = request.headers.get("Origin")
    headers = {
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
    }
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
    return Response("", status=204, headers=headers)


# --- New: SSRF (flag 1's required last hop) --------------------------------
# "Verify this supplier webhook URL" -- fetches whatever URL is handed
# to it, server-side, with no scheme/host allowlist at all, and
# echoes back a preview of the response. Pointed at the internal-only
# control-plane bound to 127.0.0.1:8600 (see _InternalHandler above --
# never published outside this container), with the auth token
# leaked by the account/IDOR response above, it's the ONLY way to
# reach flag 1 -- that account response no longer hands the flag out
# directly the way earlier builds' equivalent endpoint did.
@app.route("/webhooks/verify", methods=["POST"])
def verify_webhook():
    payload = request.get_json(silent=True) or request.form
    url = (payload.get("url") or "").strip()
    if not url:
        return {"ok": False, "error": "url required"}, 400
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "palimpsest-webhook-verifier/1.0"})
        with urllib.request.urlopen(req, timeout=4) as resp:
            body = resp.read(4096)
        preview = body.decode(errors="replace")
        return {"ok": True, "preview": preview}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 502


# --- Undocumented refresher: SQLi (leaks a path) chained into path
# --- traversal, pointed at the file-upload refresher's own proof file
# --- (flag 2, primary route) -----------------------------------------
@app.route("/search-exports")
def search_exports():
    q = request.args.get("q", "")
    conn = db()
    query = f"SELECT id, label, path FROM platform_exports WHERE label LIKE '%{q}%'"
    try:
        rows = conn.execute(query).fetchall()
    except Exception as exc:  # noqa: BLE001
        conn.close()
        return render_template("search.html", q=q, rows=[], error=str(exc)), 400
    conn.close()
    return render_template("search.html", q=q, rows=rows, error=None)


@app.route("/download")
def download():
    filename = request.args.get("file", "")
    if not filename:
        return render_template("download.html")
    # Intended to only serve files inside the platform exports area --
    # no sanitization of '..' or absolute paths, same unfixed bug
    # class as every prior build's receipt/invoice download feature.
    target = Path(filename)
    if not target.is_absolute():
        target = (Path("/app/data/exports") / filename).resolve()
    if not target.is_file():
        abort(404)
    return target.read_bytes(), 200, {"Content-Type": "text/plain"}


# --- Undocumented refresher: stored XSS -> CSRF -> clickjacking, gated
# --- behind the business-logic refresher below (flag 3, primary route) --
@app.route("/product/<int:product_id>")
def product(product_id):
    conn = db()
    row = conn.execute("SELECT seller_id FROM products WHERE id = ?", (product_id,)).fetchone()
    seller_eligible = False
    if row:
        srow = conn.execute(
            "SELECT verified, platform_credits FROM sellers WHERE id = ?", (row[0],)
        ).fetchone()
        seller_eligible = bool(srow and srow[0] and srow[1] is not None and srow[1] >= 0)
    reviews = conn.execute(
        "SELECT author, body FROM reviews WHERE product_id = ?", (product_id,)
    ).fetchall()
    conn.close()
    admin_secret_div = ""
    # The admin-only secret only renders once the product's seller has
    # BOTH been "verified" (the CSRF + clickjacking bug below) AND has
    # a non-negative platform_credits balance (the business-logic bug
    # in /platform/credits-adjust) -- two refreshed bugs stacked,
    # chained deliberately: the XSS exfil target does not exist until
    # both have been exploited.
    if is_admin(request) and seller_eligible:
        admin_secret_div = f'<div id="admin-secret" style="display:none">{flag(3)}</div>'
    return render_template(
        "product.html", product_id=product_id, reviews=reviews, admin_secret_div=admin_secret_div
    )


@app.route("/product/<int:product_id>/review", methods=["POST"])
def submit_review(product_id):
    author = request.form.get("author", "anonymous")
    body = request.form.get("body", "")
    conn = db()
    conn.execute(
        "INSERT INTO reviews (product_id, author, body) VALUES (?, ?, ?)", (product_id, author, body)
    )
    conn.commit()
    conn.close()
    return redirect(f"/product/{product_id}")


@app.route("/admin/verify-seller")
def verify_seller():
    if not is_admin(request):
        abort(403)
    seller_id = request.args.get("seller_id", type=int)
    if not seller_id:
        return render_template("verify_seller.html", done=False)
    conn = db()
    conn.execute("UPDATE sellers SET verified = 1 WHERE id = ?", (seller_id,))
    conn.commit()
    conn.close()
    # The bug: a plain state-changing GET, no CSRF token, no
    # Origin/Referer check -- AND (like every response in this app)
    # no X-Frame-Options/CSP frame-ancestors header, so this page is
    # fully frameable too. An attacker's disguised iframe overlay or
    # even a bare <img src> pointed an authenticated admin here
    # accomplishes the exact same "verification" a forged click or
    # request would.
    return render_template("verify_seller.html", done=True, seller_id=seller_id)


@app.route("/admin/run-review-bot", methods=["POST"])
def run_review_bot():
    if not is_admin(request):
        abort(403)
    product_id = request.form.get("product_id", "1")
    url = f"http://127.0.0.1:5000/product/{product_id}"
    try:
        out = subprocess.run(
            ["node", "/opt/bot/run_bot.js", url, ADMIN_TOKEN],
            capture_output=True,
            text=True,
            timeout=15,
        )
        result = out.stdout.strip()
        if result:
            _bot_result["value"] = result
        return {"ok": True, "bot_stderr": out.stderr[-500:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 500


@app.route("/admin/bot-result")
def bot_result():
    if not is_admin(request):
        abort(403)
    return {"exfiltrated": _bot_result["value"]}


# --- Undocumented refresher: business logic flaw -- platform "credits"
# --- trusted straight from the client, including negative quantities
# --- (flag 3's prerequisite, no flag of its own) -----------------------
@app.route("/platform/credits-adjust", methods=["POST"])
def credits_adjust():
    payload = request.get_json(silent=True) or {}
    seller_id = payload.get("seller_id")
    items = payload.get("items", [])
    if not seller_id or not isinstance(items, list) or not items:
        return {"ok": False, "error": "seller_id and items required"}, 400
    delta = 0.0
    for item in items:
        try:
            price = float(item.get("price"))
            qty = float(item.get("qty"))
        except (TypeError, ValueError):
            return {"ok": False, "error": "bad item"}, 400
        # No lookup against any real, server-side platform-fee
        # schedule at all -- the client's own submitted price/qty is
        # trusted outright, so a negative qty (or price) flips the
        # sign of the "fee" and inflates the seller's credit balance
        # arbitrarily. Same unfixed bug class as every prior build's
        # checkout.
        delta += price * qty
    conn = db()
    conn.execute(
        "UPDATE sellers SET platform_credits = COALESCE(platform_credits, 0) + ? WHERE id = ?",
        (delta, seller_id),
    )
    conn.commit()
    row = conn.execute("SELECT platform_credits FROM sellers WHERE id = ?", (seller_id,)).fetchone()
    conn.close()
    return {"ok": True, "platform_credits": row[0] if row else None}


# --- Undocumented refresher: file upload (claimed content-type only),
# --- feeding flag 2's primary route -------------------------------------
ALLOWED_CLAIMED_MIME = {"image/png", "image/jpeg", "image/gif"}


@app.route("/seller/<int:seller_id>/upload-image", methods=["POST"])
def upload_image(seller_id):
    if "image" not in request.files:
        return {"ok": False, "error": "no file field 'image'"}, 400
    f = request.files["image"]
    filename = os.path.basename(f.filename or "")
    if not filename:
        return {"ok": False, "error": "empty filename"}, 400
    # The only check performed: the attacker-controlled multipart
    # Content-Type header of this part. Real file content is never
    # inspected for the *decision* to accept the upload.
    if f.mimetype not in ALLOWED_CLAIMED_MIME:
        return {"ok": False, "error": f"content-type {f.mimetype!r} not allowed"}, 400
    data = f.read()
    looks_like_real_image = any(data.startswith(magic) for magic in REAL_IMAGE_MAGIC)
    if not looks_like_real_image:
        # Disguised file accepted despite claiming to be an image --
        # that's the vulnerability (no dedicated flag here; the proof
        # that matters is the pre-seeded file flag 2's chain reads).
        marker = "\n<!-- platform-rewrite-upload-integrity-check: disguised file accepted verbatim -->\n"
        data = data + marker.encode()
    dest = UPLOAD_ROOT / f"seller_{seller_id}_{filename}"
    dest.write_bytes(data)
    return {"ok": True, "url": f"/uploads/{dest.name}", "claimed_content_type": f.mimetype}


@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    # Served verbatim, with Content-Type inferred from the stored
    # file's own extension -- an uploaded .xml/.html is served as live
    # text, not forced to a safe type or an attachment download.
    return send_from_directory(UPLOAD_ROOT, filename, as_attachment=False)


# --- Undocumented refresher: XXE (still live, still unfixed) -- a
# --- second, independent route to flag 2's exact same value ------------
# "Bulk legacy catalog resync": parses attacker-supplied XML with an
# lxml parser that has DTD loading and entity resolution explicitly
# turned ON, then reflects the first product's name back in the
# response. No disabling of external entities anywhere -- a DOCTYPE
# with a SYSTEM external entity pointed at a local file gets that
# file's contents spliced straight into the "name" field and echoed
# back verbatim.
@app.route("/catalog/resync", methods=["POST"])
def catalog_resync():
    if "catalog" not in request.files:
        return {"ok": False, "error": "no file field 'catalog'"}, 400
    f = request.files["catalog"]
    data = f.read()
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False, huge_tree=True)
    try:
        tree = etree.fromstring(data, parser=parser)
        name_el = tree.find(".//name")
        synced_name = name_el.text if name_el is not None else None
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"catalog parse failed: {exc}"}, 400
    return {"ok": True, "synced_product_name": synced_name}


@app.route("/platform")
def platform_hub():
    return render_template("platform.html")


# --- New: OS command injection (still live, still unfixed, this time
# --- as a second independent route to flag 3's exact same value) ------
# "Ping this supplier endpoint" diagnostic -- shells out to the
# system's own `ping`, with the user-supplied host concatenated
# straight into a shell string (shell=True) and no sanitization at
# all. Shell metacharacters (';', '`', '$()', ...) run arbitrary
# commands with the web app's own privileges.
@app.route("/diagnostics/ping-supplier", methods=["POST"])
def ping_supplier():
    payload = request.get_json(silent=True) or request.form
    host = (payload.get("host") or "").strip()
    if not host:
        return {"ok": False, "error": "host required"}, 400
    try:
        out = subprocess.run(
            f"ping -c 1 -W 2 {host}",
            shell=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return {"ok": True, "output": (out.stdout + out.stderr)[-4000:]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 500


# --- New, documented: insecure deserialization (flag 4) -----------------
# "Restore my saved cart" -- a base64-wrapped pickle blob, round-
# tripped through pickle.loads() with no restriction whatsoever on
# what classes/callables it's allowed to reconstruct. A crafted
# object's __reduce__ runs arbitrary code (here: a shell command) the
# instant the server unpickles it -- the server has no way to tell
# "a saved cart" apart from "a program to execute" once it accepts
# pickle from a client at all. Advertised in the exact same archived
# platform-rewrite changelog that flag 1's info-disclosure refresher
# already reads (see /archive/platform_rewrite_notes_draft.txt).
@app.route("/cart/restore", methods=["POST"])
def cart_restore():
    payload = request.get_json(silent=True) or request.form
    blob = payload.get("cart_blob", "")
    if not blob:
        return {"ok": False, "error": "cart_blob required"}, 400
    try:
        raw = base64.b64decode(blob)
        cart = pickle.loads(raw)  # noqa: S301 -- the vulnerability itself
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 400
    return {"ok": True, "cart": str(cart)[:4000]}


# --- New, documented: server-side template injection (flag 5) -----------
# "Preview this seller email template" -- the seller's own supplied
# template text is rendered with Jinja2's render_template_string(),
# unsandboxed, with no restriction on what Jinja2 expressions it's
# allowed to evaluate. A payload that walks Jinja2's own object graph
# (`self.__init__.__globals__...`) reaches back into Python's
# builtins and runs arbitrary code. Lives in the exact same
# seller-tools namespace (/seller/<id>/...) as the file-upload/XXE
# refresher above.
@app.route("/seller/<int:seller_id>/email-template/preview", methods=["POST"])
def email_template_preview(seller_id):
    payload = request.get_json(silent=True) or request.form
    template = payload.get("template", "")
    if not template:
        return {"ok": False, "error": "template required"}, 400
    conn = db()
    row = conn.execute("SELECT name FROM sellers WHERE id = ?", (seller_id,)).fetchone()
    conn.close()
    seller_name = row[0] if row else "Unknown Seller"
    try:
        rendered = render_template_string(template, seller_name=seller_name)  # noqa: S701
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}, 400
    return {"ok": True, "rendered": rendered}


# --- New, documented: Python-native prototype-pollution analogue
# --- (flag 6) --------------------------------------------------------------
# "Account preferences" -- a recursive JSON-merge update applied
# straight onto whatever object _get_prefs() returns for this
# account_id, with zero filtering of key names (including the
# "__proto__" escape hatch -- see _merge() above) and zero copying
# (see _get_prefs()'s aliasing bug above). The net effect: one
# account's own preference update can poison a *shared* defaults
# object that other, unrelated accounts fall back to, including the
# "is_admin" flag their own dashboard trusts.
@app.route("/account/<int:user_id>/preferences", methods=["POST"])
def account_preferences(user_id):
    payload = request.get_json(silent=True) or {}
    settings = payload.get("settings", {})
    if not isinstance(settings, dict):
        return {"ok": False, "error": "settings must be an object"}, 400
    prefs = _get_prefs(user_id)
    _merge(prefs, settings)
    return {"ok": True, "preferences": prefs}


@app.route("/account/<int:user_id>/dashboard")
def account_dashboard(user_id):
    prefs = _get_prefs(user_id)
    body = {"user_id": user_id, "preferences": dict(prefs)}
    if prefs.get("is_admin"):
        body["admin_secret"] = flag(6)
    return jsonify(body)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
