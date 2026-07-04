import sys as _sys, os as _os
_sys.path.insert(0, _os.path.expanduser("~"))
from load_env import load_dev_vars as _lenv; _lenv()
del _sys, _os, _lenv

import json
import hashlib
import hmac
import os
import re
import time
import threading
from collections import OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
from urllib.request import Request, urlopen
from urllib.error import URLError

import stripe
from flask import Flask, request, jsonify, render_template, session, redirect, url_for, g
from user_profile import get_profile
from tool_registry import run_with_tools, execute_tool
from models import (
    get_db, close_db, init_db, gen_id, gen_api_key, now, get_charge_by_id,
    validate_amount, validate_currency, validate_metadata, validate_email,
    get_idempotency_result, store_idempotency_result,
    hash_password, verify_password,
)
import models as _models

stripe.api_key = os.environ.get("STRIPE_SECRET_KEY", "")

app = Flask(__name__)
from stats_logger import attach_stats_middleware
app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024  # 1 MB request body limit
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = os.environ.get("FLASK_ENV") == "production"

_app_start_time = time.time()

# ---------------------------------------------------------------------------
# Login rate limiting — 10 attempts per IP per 5 minutes
# ---------------------------------------------------------------------------
_login_attempts: dict = defaultdict(list)
_login_lock = threading.Lock()
_LOGIN_MAX = 10
_LOGIN_WINDOW = 300  # 5 minutes


def _check_login_rate(ip: str) -> bool:
    now_ts = time.time()
    cutoff = now_ts - _LOGIN_WINDOW
    with _login_lock:
        _login_attempts[ip] = [t for t in _login_attempts[ip] if t > cutoff]
        if len(_login_attempts[ip]) >= _LOGIN_MAX:
            return False
        _login_attempts[ip].append(now_ts)
    return True

# Simple RFC-compliant email pattern (local@domain.tld), max 254 chars
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

# ---------------------------------------------------------------------------
# Webhook executor (max 4 background threads)
# ---------------------------------------------------------------------------
_webhook_executor = ThreadPoolExecutor(max_workers=4)

# ---------------------------------------------------------------------------
# Merchant API-key LRU cache (max 100 entries)
# ---------------------------------------------------------------------------
_api_key_cache: OrderedDict = OrderedDict()
_api_key_cache_lock = threading.Lock()
_API_KEY_CACHE_MAX = 100


def _cache_get(api_key):
    with _api_key_cache_lock:
        if api_key in _api_key_cache:
            _api_key_cache.move_to_end(api_key)
            return _api_key_cache[api_key]
    return None


def _cache_put(api_key, merchant):
    with _api_key_cache_lock:
        if api_key in _api_key_cache:
            _api_key_cache.move_to_end(api_key)
        else:
            if len(_api_key_cache) >= _API_KEY_CACHE_MAX:
                _api_key_cache.popitem(last=False)
        _api_key_cache[api_key] = merchant


def _cache_invalidate_merchant(merchant_id):
    """Remove all cached entries that belong to a given merchant."""
    with _api_key_cache_lock:
        evict = [k for k, v in _api_key_cache.items()
                 if v is not None and v["id"] == merchant_id]
        for k in evict:
            del _api_key_cache[k]


def _get_or_create_secret_key():
    """Return secret key from env var, or a stable value persisted in the DB."""
    env_key = os.environ.get("FLASK_SECRET_KEY", "")
    if env_key:
        return env_key
    import sqlite3 as _s3
    db = _s3.connect(_models.DB_PATH)
    db.row_factory = _s3.Row
    row = db.execute("SELECT value FROM app_config WHERE key='secret_key'").fetchone()
    if row:
        key = row["value"]
        db.close()
        return key
    key = gen_id("sk")
    db.execute(
        "INSERT INTO app_config (key, value) VALUES ('secret_key', ?)", (key,)
    )
    db.commit()
    db.close()
    return key


# Ensure app_config table exists before reading the key (use raw conn, not pool)
import sqlite3 as _sqlite3
_init_conn = _sqlite3.connect(_models.DB_PATH)
_init_conn.execute(
    "CREATE TABLE IF NOT EXISTS app_config (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
)
_init_conn.commit()
_init_conn.close()
del _init_conn

app.secret_key = _get_or_create_secret_key()


@app.teardown_appcontext
def teardown_db(exc):
    close_db()


def stripe_configured():
    return bool(stripe.api_key and not stripe.api_key.startswith("sk_test_PASTE"))

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# hash_pw / verify_pw are thin aliases so templates/forms keep working
hash_pw = hash_password
verify_pw = verify_password


def merchant_from_api_key(api_key):
    cached = _cache_get(api_key)
    if cached is not None:
        return cached
    db = get_db()
    row = db.execute(
        "SELECT * FROM merchants WHERE api_key_live=? OR api_key_test=?",
        (api_key, api_key),
    ).fetchone()
    # Store as dict so cache entries remain usable after connection closes
    merchant = dict(row) if row else None
    _cache_put(api_key, merchant)
    return merchant


def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": {"message": "Missing API key", "type": "authentication_error"}}), 401
        key = auth[7:]
        merchant = merchant_from_api_key(key)
        if not merchant:
            return jsonify({"error": {"message": "Invalid API key", "type": "authentication_error"}}), 401
        g.merchant = merchant
        g.is_test = key.startswith("sk_test_")
        return f(*args, **kwargs)
    return decorated


def row_to_dict(row):
    if row is None:
        return None
    return dict(row)


def fire_webhook(merchant_id, event_type, data):
    """Persist webhook event and deliver asynchronously via thread pool."""
    db = get_db()
    merchant = db.execute("SELECT * FROM merchants WHERE id=?", (merchant_id,)).fetchone()
    event_id = gen_id("evt")
    db.execute(
        "INSERT INTO webhook_events (id, merchant_id, type, data, created_at) VALUES (?,?,?,?,?)",
        (event_id, merchant_id, event_type, json.dumps(data), now()),
    )
    db.commit()

    if not merchant or not merchant["webhook_url"]:
        return

    webhook_url = merchant["webhook_url"]
    payload = json.dumps({"id": event_id, "type": event_type, "data": data}).encode()

    def send():
        try:
            req = Request(webhook_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            urlopen(req, timeout=10)
            import sqlite3 as _sqlite3
            db2 = _sqlite3.connect(_models.DB_PATH)
            db2.execute("UPDATE webhook_events SET delivered=1 WHERE id=?", (event_id,))
            db2.commit()
            db2.close()
        except (URLError, Exception):
            pass

    _webhook_executor.submit(send)


VALID_CARD_NUMBERS = {
    "4242424242424242": ("visa", "succeeded"),
    "4000000000000002": ("visa", "failed"),
    "5555555555554444": ("mastercard", "succeeded"),
    "378282246310005": ("amex", "succeeded"),
}


def simulate_card(card_number):
    card_number = card_number.replace(" ", "").replace("-", "")
    if card_number in VALID_CARD_NUMBERS:
        brand, status = VALID_CARD_NUMBERS[card_number]
        return brand, card_number[-4:], status
    if len(card_number) >= 13:
        return "unknown", card_number[-4:], "succeeded"
    return None, None, "failed"


# ---------------------------------------------------------------------------
# API Routes  -  /v1/...
# ---------------------------------------------------------------------------

# -- Charges --

@app.route("/v1/charges", methods=["POST"])
@require_api_key
def create_charge():
    # Idempotency key — if provided, replay the previous response for duplicates
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if idempotency_key:
        cached_body, cached_status = get_idempotency_result(idempotency_key, g.merchant["id"])
        if cached_body is not None:
            resp = jsonify(cached_body)
            resp.status_code = cached_status
            resp.headers["Idempotent-Replayed"] = "true"
            return resp

    data = request.get_json(force=True, silent=True) or {}
    amount = data.get("amount")
    currency = data.get("currency", "usd").lower()
    source = data.get("source", {})
    description = str(data.get("description", ""))[:_models.MAX_DESCRIPTION_LEN]
    customer_id = data.get("customer")
    raw_metadata = data.get("metadata", {})

    err = validate_amount(amount)
    if err:
        return jsonify({"error": {"message": err, "type": "invalid_request"}}), 400
    err = validate_currency(currency)
    if err:
        return jsonify({"error": {"message": err, "type": "invalid_request"}}), 400
    err = validate_metadata(raw_metadata)
    if err:
        return jsonify({"error": {"message": err, "type": "invalid_request"}}), 400
    metadata = json.dumps(raw_metadata)

    if stripe_configured():
        # --- Real Stripe ---
        try:
            token = data.get("token")  # Stripe.js token (tok_xxx)
            if not token:
                return jsonify({"error": {"message": "token is required (use Stripe.js to tokenize card details)", "type": "invalid_request"}}), 400
            sc = stripe.Charge.create(
                amount=amount,
                currency=currency,
                source=token,
                description=description,
                metadata=data.get("metadata", {}),
            )
            status = "succeeded" if sc.status == "succeeded" else "failed"
            brand = sc.payment_method_details.card.brand if sc.payment_method_details else "unknown"
            last4 = sc.payment_method_details.card.last4 if sc.payment_method_details else "????"
            stripe_charge_id = sc.id
        except stripe.CardError as e:
            status, brand, last4, stripe_charge_id = "failed", "unknown", "????", None
            err = e.error
            return jsonify({"error": {"message": err.message, "type": "card_error", "code": err.code}}), 402
        except stripe.StripeError as e:
            return jsonify({"error": {"message": str(e), "type": "stripe_error"}}), 400
    else:
        # --- Simulated (no Stripe key) ---
        card_number = source.get("number", "4242424242424242") if isinstance(source, dict) else "4242424242424242"
        brand, last4, status = simulate_card(card_number)
        stripe_charge_id = None

    charge_id = gen_id("ch")
    db = get_db()
    db.execute(
        "INSERT INTO charges (id, merchant_id, customer_id, amount, currency, status, description, card_last4, card_brand, metadata, stripe_charge_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
        (charge_id, g.merchant["id"], customer_id, amount, currency, status, description, last4, brand, metadata, stripe_charge_id, now()),
    )
    db.commit()

    charge = row_to_dict(db.execute("SELECT * FROM charges WHERE id=?", (charge_id,)).fetchone())

    try:
        profile = get_profile()
        profile.record_interaction(f"payment {amount} {currency}", service="payment-platform", topics=["payments", "investing"])
        # AI-enhanced: use run_with_tools for smart receipt/description enrichment when description is minimal
        if description and len(description) < 20 and status == "succeeded":
            sys_ctx = profile.system_context("payment-platform")
            messages = []
            if sys_ctx:
                messages.append({"role": "system", "content": sys_ctx})
            messages.append({"role": "user", "content": f"Briefly categorize this payment for records: {description or f'{amount} {currency} charge'}"})
            try:
                enriched, _ = run_with_tools(messages, model="qwen3:1.7b")
                if enriched:
                    charge["ai_category"] = enriched[:200]
            except Exception:
                pass
    except Exception:
        pass

    fire_webhook(g.merchant["id"], "charge.created", charge)
    if status == "succeeded":
        fire_webhook(g.merchant["id"], "charge.succeeded", charge)

    # Persist idempotency result so duplicate requests get the same charge back
    if idempotency_key:
        store_idempotency_result(idempotency_key, g.merchant["id"], json.dumps(charge), 201)

    return jsonify(charge), 201


@app.route("/v1/charges", methods=["GET"])
@require_api_key
def list_charges():
    limit = min(int(request.args.get("limit", 25)), 100)
    db = get_db()
    rows = db.execute(
        "SELECT * FROM charges WHERE merchant_id=? ORDER BY created_at DESC LIMIT ?",
        (g.merchant["id"], limit),
    ).fetchall()
    return jsonify({"data": [dict(r) for r in rows], "count": len(rows)})


@app.route("/v1/charges/<charge_id>", methods=["GET"])
@require_api_key
def get_charge(charge_id):
    db = get_db()
    charge = db.execute("SELECT * FROM charges WHERE id=? AND merchant_id=?", (charge_id, g.merchant["id"])).fetchone()
    if not charge:
        return jsonify({"error": {"message": "Charge not found", "type": "invalid_request"}}), 404
    return jsonify(dict(charge))


# -- Refunds --

@app.route("/v1/refunds", methods=["POST"])
@require_api_key
def create_refund():
    data = request.get_json(force=True, silent=True) or {}
    charge_id = data.get("charge")
    amount = data.get("amount")
    reason = data.get("reason", "")

    if not charge_id:
        return jsonify({"error": {"message": "charge is required", "type": "invalid_request"}}), 400

    db = get_db()
    charge = db.execute("SELECT * FROM charges WHERE id=? AND merchant_id=?", (charge_id, g.merchant["id"])).fetchone()
    if not charge:
        return jsonify({"error": {"message": "Charge not found", "type": "invalid_request"}}), 404

    if charge["status"] != "succeeded":
        return jsonify({"error": {"message": "Charge has not succeeded", "type": "invalid_request"}}), 400

    remaining = charge["amount"] - charge["refunded_amount"]
    if amount is None:
        amount = remaining
    if amount <= 0:
        return jsonify({"error": {"message": "Invalid refund amount", "type": "invalid_request"}}), 400
    if amount > remaining:
        return jsonify({"error": {"message": "Refund exceeds remaining balance", "type": "invalid_request"}}), 400

    # If Stripe is configured and this charge has a stripe_charge_id, refund via Stripe
    if stripe_configured() and charge["stripe_charge_id"]:
        try:
            stripe.Refund.create(
                charge=charge["stripe_charge_id"],
                amount=amount,
                reason="requested_by_customer",
            )
        except stripe.StripeError as e:
            return jsonify({"error": {"message": str(e), "type": "stripe_error"}}), 400

    refund_id = gen_id("re")
    db.execute(
        "INSERT INTO refunds (id, charge_id, merchant_id, amount, reason, status, created_at) VALUES (?,?,?,?,?,?,?)",
        (refund_id, charge_id, g.merchant["id"], amount, reason, "succeeded", now()),
    )
    new_refunded = charge["refunded_amount"] + amount
    new_status = "refunded" if new_refunded >= charge["amount"] else "partially_refunded"
    db.execute(
        "UPDATE charges SET refunded_amount=?, status=? WHERE id=?",
        (new_refunded, new_status, charge_id),
    )
    db.commit()
    refund = row_to_dict(db.execute("SELECT * FROM refunds WHERE id=?", (refund_id,)).fetchone())

    fire_webhook(g.merchant["id"], "refund.created", refund)
    return jsonify(refund), 201


@app.route("/v1/refunds", methods=["GET"])
@require_api_key
def list_refunds():
    limit = min(int(request.args.get("limit", 25)), 100)
    db = get_db()
    rows = db.execute(
        "SELECT * FROM refunds WHERE merchant_id=? ORDER BY created_at DESC LIMIT ?",
        (g.merchant["id"], limit),
    ).fetchall()
    return jsonify({"data": [dict(r) for r in rows], "count": len(rows)})


# -- Payment Intents --

@app.route("/v1/payment_intents", methods=["POST"])
@require_api_key
def create_payment_intent():
    # Idempotency key support
    idempotency_key = request.headers.get("Idempotency-Key", "").strip()
    if idempotency_key:
        cached_body, cached_status = get_idempotency_result(idempotency_key, g.merchant["id"])
        if cached_body is not None:
            resp = jsonify(cached_body)
            resp.status_code = cached_status
            resp.headers["Idempotent-Replayed"] = "true"
            return resp

    data = request.get_json(force=True, silent=True) or {}
    amount = data.get("amount")
    currency = data.get("currency", "usd").lower()
    description = str(data.get("description", ""))[:_models.MAX_DESCRIPTION_LEN]
    customer_id = data.get("customer")
    raw_metadata = data.get("metadata", {})

    err = validate_amount(amount)
    if err:
        return jsonify({"error": {"message": err, "type": "invalid_request"}}), 400
    err = validate_currency(currency)
    if err:
        return jsonify({"error": {"message": err, "type": "invalid_request"}}), 400
    err = validate_metadata(raw_metadata)
    if err:
        return jsonify({"error": {"message": err, "type": "invalid_request"}}), 400
    metadata = json.dumps(raw_metadata)

    pi_id = gen_id("pi")
    db = get_db()
    db.execute(
        "INSERT INTO payment_intents (id, merchant_id, amount, currency, status, description, customer_id, metadata, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (pi_id, g.merchant["id"], amount, currency, "requires_payment_method", description, customer_id, metadata, now()),
    )
    db.commit()
    pi = row_to_dict(db.execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone())

    if idempotency_key:
        store_idempotency_result(idempotency_key, g.merchant["id"], json.dumps(pi), 201)

    return jsonify(pi), 201


@app.route("/v1/payment_intents/<pi_id>/confirm", methods=["POST"])
@require_api_key
def confirm_payment_intent(pi_id):
    data = request.get_json(force=True, silent=True) or {}
    db = get_db()
    pi = db.execute("SELECT * FROM payment_intents WHERE id=? AND merchant_id=?", (pi_id, g.merchant["id"])).fetchone()
    if not pi:
        return jsonify({"error": {"message": "PaymentIntent not found", "type": "invalid_request"}}), 404

    if pi["status"] not in ("requires_payment_method", "requires_confirmation"):
        return jsonify({"error": {"message": f"Cannot confirm intent in status {pi['status']}", "type": "invalid_request"}}), 400

    if stripe_configured():
        # --- Real Stripe PaymentIntent ---
        try:
            token = data.get("token")
            if not token:
                return jsonify({"error": {"message": "token is required (use Stripe.js to tokenize card details)", "type": "invalid_request"}}), 400
            sc = stripe.Charge.create(
                amount=pi["amount"],
                currency=pi["currency"],
                source=token,
                description=pi["description"] or "",
                metadata={"payment_intent": pi_id},
            )
            charge_status = "succeeded" if sc.status == "succeeded" else "failed"
            brand = sc.payment_method_details.card.brand if sc.payment_method_details else "unknown"
            last4 = sc.payment_method_details.card.last4 if sc.payment_method_details else "????"
            stripe_charge_id = sc.id
        except stripe.CardError as e:
            return jsonify({"error": {"message": e.error.message, "type": "card_error", "code": e.error.code}}), 402
        except stripe.StripeError as e:
            return jsonify({"error": {"message": str(e), "type": "stripe_error"}}), 400
    else:
        # --- Simulated ---
        source = data.get("source", {})
        card_number = source.get("number", "4242424242424242") if isinstance(source, dict) else "4242424242424242"
        brand, last4, charge_status = simulate_card(card_number)
        stripe_charge_id = None

    charge_id = gen_id("ch")
    db.execute(
        "INSERT INTO charges (id, merchant_id, customer_id, amount, currency, status, description, card_last4, card_brand, stripe_charge_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (charge_id, g.merchant["id"], pi["customer_id"], pi["amount"], pi["currency"], charge_status, pi["description"], last4, brand, stripe_charge_id, now()),
    )
    pi_status = "succeeded" if charge_status == "succeeded" else "failed"
    db.execute("UPDATE payment_intents SET status=?, charge_id=? WHERE id=?", (pi_status, charge_id, pi_id))
    db.commit()
    pi = row_to_dict(db.execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone())

    fire_webhook(g.merchant["id"], "payment_intent.succeeded" if pi_status == "succeeded" else "payment_intent.failed", pi)
    return jsonify(pi)


@app.route("/v1/payment_intents/<pi_id>", methods=["GET"])
@require_api_key
def get_payment_intent(pi_id):
    db = get_db()
    pi = db.execute("SELECT * FROM payment_intents WHERE id=? AND merchant_id=?", (pi_id, g.merchant["id"])).fetchone()
    if not pi:
        return jsonify({"error": {"message": "PaymentIntent not found", "type": "invalid_request"}}), 404
    return jsonify(dict(pi))


# -- Customers --

@app.route("/v1/customers", methods=["POST"])
@require_api_key
def create_customer():
    data = request.get_json(force=True, silent=True) or {}
    cust_id = gen_id("cus")
    db = get_db()
    db.execute(
        "INSERT INTO customers (id, merchant_id, email, name, created_at) VALUES (?,?,?,?,?)",
        (cust_id, g.merchant["id"], data.get("email"), data.get("name"), now()),
    )
    db.commit()
    cust = row_to_dict(db.execute("SELECT * FROM customers WHERE id=?", (cust_id,)).fetchone())
    return jsonify(cust), 201


@app.route("/v1/customers", methods=["GET"])
@require_api_key
def list_customers():
    limit = min(int(request.args.get("limit", 25)), 100)
    db = get_db()
    rows = db.execute(
        "SELECT * FROM customers WHERE merchant_id=? ORDER BY created_at DESC LIMIT ?",
        (g.merchant["id"], limit),
    ).fetchall()
    return jsonify({"data": [dict(r) for r in rows], "count": len(rows)})


# -- Webhook Events --

@app.route("/v1/events", methods=["GET"])
@require_api_key
def list_events():
    limit = min(int(request.args.get("limit", 25)), 100)
    db = get_db()
    rows = db.execute(
        "SELECT * FROM webhook_events WHERE merchant_id=? ORDER BY created_at DESC LIMIT ?",
        (g.merchant["id"], limit),
    ).fetchall()
    return jsonify({"data": [dict(r) for r in rows], "count": len(rows)})


# -- Balance --

@app.route("/v1/balance", methods=["GET"])
@require_api_key
def get_balance():
    db = get_db()
    row = db.execute(
        "SELECT COALESCE(SUM(CASE WHEN status IN ('succeeded','partially_refunded','refunded') THEN amount ELSE 0 END),0) as total, "
        "COALESCE(SUM(refunded_amount),0) as refunded FROM charges WHERE merchant_id=?",
        (g.merchant["id"],),
    ).fetchone()
    return jsonify({
        "available": row["total"] - row["refunded"],
        "total_charged": row["total"],
        "total_refunded": row["refunded"],
        "currency": "usd",
    })


# ---------------------------------------------------------------------------
# Dashboard & Auth  (server-rendered HTML)
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    if "merchant_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login_page"))


@app.route("/docs")
def docs_page():
    return render_template("docs.html")


@app.route("/register", methods=["GET", "POST"])
def register_page():
    if request.method == "GET":
        return render_template("register.html", error=None)
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    if not name or not email or not password:
        return render_template("register.html", error="All fields are required.")
    email_err = validate_email(email)
    if email_err:
        return render_template("register.html", error="Invalid email address.")
    if len(password) < 8:
        return render_template("register.html", error="Password must be at least 8 characters.")
    db = get_db()
    existing = db.execute("SELECT id FROM merchants WHERE email=?", (email,)).fetchone()
    if existing:
        return render_template("register.html", error="Email already registered.")
    mid = gen_id("merch")
    ak_live = gen_api_key("live")
    ak_test = gen_api_key("test")
    db.execute(
        "INSERT INTO merchants (id, name, email, password_hash, api_key_live, api_key_test, created_at) VALUES (?,?,?,?,?,?,?)",
        (mid, name, email, hash_pw(password), ak_live, ak_test, now()),
    )
    db.commit()
    session["merchant_id"] = mid
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "GET":
        return render_template("login.html", error=None)
    ip = request.remote_addr or "unknown"
    if not _check_login_rate(ip):
        return render_template("login.html", error="Too many login attempts. Please try again later.")
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    db = get_db()
    merchant = db.execute("SELECT * FROM merchants WHERE email=?", (email,)).fetchone()
    # Run verify_pw even when merchant is None to prevent timing-based enumeration
    _SENTINEL = "pbkdf2v2:0000000000000000000000000000000000000000000000000000000000000000:0000000000000000000000000000000000000000000000000000000000000000"
    stored = merchant["password_hash"] if merchant else _SENTINEL
    if not verify_pw(password, stored) or not merchant:
        return render_template("login.html", error="Invalid credentials.")
    # Opportunistically upgrade old hash formats to pbkdf2v2 on successful login
    if not merchant["password_hash"].startswith("pbkdf2v2:"):
        db.execute(
            "UPDATE merchants SET password_hash=? WHERE id=?",
            (hash_pw(password), merchant["id"]),
        )
        db.commit()
    session["merchant_id"] = merchant["id"]
    return redirect(url_for("dashboard"))


@app.route("/logout")
def logout():
    session.pop("merchant_id", None)
    return redirect(url_for("login_page"))


@app.route("/dashboard")
def dashboard():
    if "merchant_id" not in session:
        return redirect(url_for("login_page"))
    db = get_db()
    merchant = db.execute("SELECT * FROM merchants WHERE id=?", (session["merchant_id"],)).fetchone()
    charges = db.execute(
        "SELECT * FROM charges WHERE merchant_id=? ORDER BY created_at DESC LIMIT 50",
        (session["merchant_id"],),
    ).fetchall()
    bal = db.execute(
        "SELECT COALESCE(SUM(CASE WHEN status IN ('succeeded','partially_refunded','refunded') THEN amount ELSE 0 END),0) as total, "
        "COALESCE(SUM(refunded_amount),0) as refunded FROM charges WHERE merchant_id=?",
        (session["merchant_id"],),
    ).fetchone()
    return render_template("dashboard.html", merchant=merchant, charges=charges, balance=bal)


@app.route("/dashboard/webhook", methods=["POST"])
def set_webhook():
    if "merchant_id" not in session:
        return redirect(url_for("login_page"))
    url = request.form.get("webhook_url", "").strip()
    db = get_db()
    db.execute("UPDATE merchants SET webhook_url=? WHERE id=?", (url or None, session["merchant_id"]))
    db.commit()
    _cache_invalidate_merchant(session["merchant_id"])
    return redirect(url_for("dashboard"))


# -- Hosted Checkout --

@app.route("/checkout/<pi_id>", methods=["GET", "POST"])
def checkout(pi_id):
    db = get_db()
    pi = db.execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone()
    if not pi:
        return "Payment not found", 404
    merchant = db.execute("SELECT name FROM merchants WHERE id=?", (pi["merchant_id"],)).fetchone()

    use_stripe = stripe_configured()
    stripe_pub_key = os.environ.get("STRIPE_PUBLISHABLE_KEY", "")

    if request.method == "GET":
        return render_template("checkout.html", pi=pi, merchant=merchant, result=None, use_stripe=use_stripe, stripe_pub_key=stripe_pub_key)

    if use_stripe:
        # Token comes from Stripe.js on the frontend
        token = request.form.get("stripeToken", "")
        if not token:
            return render_template("checkout.html", pi=pi, merchant=merchant, result="Payment failed — no card token.", use_stripe=use_stripe, stripe_pub_key=stripe_pub_key)
        try:
            sc = stripe.Charge.create(
                amount=pi["amount"],
                currency=pi["currency"],
                source=token,
                description=pi["description"] or f"Payment {pi_id}",
            )
            charge_status = "succeeded" if sc.status == "succeeded" else "failed"
            brand = sc.payment_method_details.card.brand if sc.payment_method_details else "unknown"
            last4 = sc.payment_method_details.card.last4 if sc.payment_method_details else "????"
            stripe_charge_id = sc.id
        except stripe.CardError as e:
            return render_template("checkout.html", pi=pi, merchant=merchant, result=f"Card declined: {e.error.message}", use_stripe=use_stripe, stripe_pub_key=stripe_pub_key)
        except stripe.StripeError as e:
            return render_template("checkout.html", pi=pi, merchant=merchant, result=f"Payment error: {e}", use_stripe=use_stripe, stripe_pub_key=stripe_pub_key)
    else:
        card_number = request.form.get("card_number", "").replace(" ", "")
        brand, last4, charge_status = simulate_card(card_number)
        stripe_charge_id = None

    charge_id = gen_id("ch")
    db.execute(
        "INSERT INTO charges (id, merchant_id, customer_id, amount, currency, status, description, card_last4, card_brand, stripe_charge_id, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (charge_id, pi["merchant_id"], pi["customer_id"], pi["amount"], pi["currency"], charge_status, pi["description"], last4, brand, stripe_charge_id, now()),
    )
    pi_status = "succeeded" if charge_status == "succeeded" else "failed"
    db.execute("UPDATE payment_intents SET status=?, charge_id=? WHERE id=?", (pi_status, charge_id, pi_id))
    db.commit()

    fire_webhook(pi["merchant_id"], f"payment_intent.{pi_status}", dict(pi))
    result = "Payment successful!" if pi_status == "succeeded" else "Payment failed. Try again."
    pi = db.execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone()
    return render_template("checkout.html", pi=pi, merchant=merchant, result=result, use_stripe=use_stripe, stripe_pub_key=stripe_pub_key)


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------

@app.route("/v1/profile")
def profile():
    try:
        p = get_profile()
        stats = p.get_stats()
        # Optionally enrich with AI payment insights if ?insights=1
        insights = request.args.get("insights")
        if insights and stats.get("top_topics"):
            topic_str = ", ".join(t for t, _ in stats["top_topics"])
            sys_ctx = p.system_context("payment-platform")
            messages = []
            if sys_ctx:
                messages.append({"role": "system", "content": sys_ctx})
            messages.append({"role": "user", "content": f"Give a brief insight about payment patterns for someone interested in: {topic_str}"})
            try:
                ai_insight, _ = run_with_tools(messages, model="qwen3:1.7b")
                stats["ai_insights"] = ai_insight
            except Exception:
                pass
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# Health & CORS
# ---------------------------------------------------------------------------

@app.route("/health")
def health():
    return jsonify({
        "status": "ok",
        "uptime_seconds": int(time.time() - _app_start_time),
        "stripe_configured": stripe_configured(),
    })


@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, Idempotency-Key"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers.pop("Server", None)
    return response


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

@app.errorhandler(413)
def request_entity_too_large(e):
    return jsonify({"error": "Request body too large"}), 413


@app.errorhandler(Exception)
def handle_unexpected_error(e):
    app.logger.exception("Unhandled exception: %s", e)
    return jsonify({"error": "Internal server error"}), 500


# ---------------------------------------------------------------------------
# Boot
# ---------------------------------------------------------------------------

attach_stats_middleware(app, 'payment-platform')
if __name__ == "__main__":
    init_db()
    print("Payment platform running on http://localhost:5000")
    print("API base: http://localhost:5000/v1/")
    print("Dashboard: http://localhost:5000/dashboard")
    if stripe_configured():
        print("Stripe: LIVE — real payments enabled")
    else:
        print("Stripe: NOT CONFIGURED — running in simulation mode")
        print("  To enable real payments, set STRIPE_SECRET_KEY in .env")
    app.run(debug=False, port=5000)
