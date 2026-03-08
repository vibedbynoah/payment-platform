import json
import hashlib
import threading
from functools import wraps
from urllib.request import Request, urlopen
from urllib.error import URLError

from flask import Flask, request, jsonify, render_template, session, redirect, url_for, g
from models import get_db, init_db, gen_id, gen_api_key, now

app = Flask(__name__)
app.secret_key = "change-me-in-production-" + gen_id("sk")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()


def merchant_from_api_key(api_key):
    db = get_db()
    row = db.execute(
        "SELECT * FROM merchants WHERE api_key_live=? OR api_key_test=?",
        (api_key, api_key),
    ).fetchone()
    db.close()
    return row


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
    """Send webhook in background thread."""
    db = get_db()
    merchant = db.execute("SELECT * FROM merchants WHERE id=?", (merchant_id,)).fetchone()
    event_id = gen_id("evt")
    db.execute(
        "INSERT INTO webhook_events (id, merchant_id, type, data, created_at) VALUES (?,?,?,?,?)",
        (event_id, merchant_id, event_type, json.dumps(data), now()),
    )
    db.commit()

    if not merchant or not merchant["webhook_url"]:
        db.close()
        return

    webhook_url = merchant["webhook_url"]
    db.close()

    payload = json.dumps({"id": event_id, "type": event_type, "data": data}).encode()

    def send():
        try:
            req = Request(webhook_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
            urlopen(req, timeout=10)
            db2 = get_db()
            db2.execute("UPDATE webhook_events SET delivered=1 WHERE id=?", (event_id,))
            db2.commit()
            db2.close()
        except (URLError, Exception):
            pass

    threading.Thread(target=send, daemon=True).start()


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
    data = request.get_json(force=True, silent=True) or {}
    amount = data.get("amount")
    currency = data.get("currency", "usd").lower()
    source = data.get("source", {})
    description = data.get("description", "")
    customer_id = data.get("customer")
    metadata = json.dumps(data.get("metadata", {}))

    if not amount or not isinstance(amount, int) or amount <= 0:
        return jsonify({"error": {"message": "amount must be a positive integer (cents)", "type": "invalid_request"}}), 400

    card_number = source.get("number", "4242424242424242") if isinstance(source, dict) else "4242424242424242"
    brand, last4, status = simulate_card(card_number)

    charge_id = gen_id("ch")
    db = get_db()
    db.execute(
        "INSERT INTO charges (id, merchant_id, customer_id, amount, currency, status, description, card_last4, card_brand, metadata, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (charge_id, g.merchant["id"], customer_id, amount, currency, status, description, last4, brand, metadata, now()),
    )
    db.commit()

    charge = row_to_dict(db.execute("SELECT * FROM charges WHERE id=?", (charge_id,)).fetchone())
    db.close()

    fire_webhook(g.merchant["id"], "charge.created", charge)
    if status == "succeeded":
        fire_webhook(g.merchant["id"], "charge.succeeded", charge)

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
    db.close()
    return jsonify({"data": [dict(r) for r in rows], "count": len(rows)})


@app.route("/v1/charges/<charge_id>", methods=["GET"])
@require_api_key
def get_charge(charge_id):
    db = get_db()
    charge = db.execute("SELECT * FROM charges WHERE id=? AND merchant_id=?", (charge_id, g.merchant["id"])).fetchone()
    db.close()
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
        db.close()
        return jsonify({"error": {"message": "Charge not found", "type": "invalid_request"}}), 404

    if charge["status"] != "succeeded":
        db.close()
        return jsonify({"error": {"message": "Charge has not succeeded", "type": "invalid_request"}}), 400

    if amount is None:
        amount = charge["amount"] - charge["refunded_amount"]
    if amount <= 0 or amount > (charge["amount"] - charge["refunded_amount"]):
        db.close()
        return jsonify({"error": {"message": "Invalid refund amount", "type": "invalid_request"}}), 400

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
    db.close()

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
    db.close()
    return jsonify({"data": [dict(r) for r in rows], "count": len(rows)})


# -- Payment Intents --

@app.route("/v1/payment_intents", methods=["POST"])
@require_api_key
def create_payment_intent():
    data = request.get_json(force=True, silent=True) or {}
    amount = data.get("amount")
    currency = data.get("currency", "usd").lower()
    description = data.get("description", "")
    customer_id = data.get("customer")
    metadata = json.dumps(data.get("metadata", {}))

    if not amount or not isinstance(amount, int) or amount <= 0:
        return jsonify({"error": {"message": "amount must be a positive integer (cents)", "type": "invalid_request"}}), 400

    pi_id = gen_id("pi")
    db = get_db()
    db.execute(
        "INSERT INTO payment_intents (id, merchant_id, amount, currency, status, description, customer_id, metadata, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (pi_id, g.merchant["id"], amount, currency, "requires_payment_method", description, customer_id, metadata, now()),
    )
    db.commit()
    pi = row_to_dict(db.execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone())
    db.close()
    return jsonify(pi), 201


@app.route("/v1/payment_intents/<pi_id>/confirm", methods=["POST"])
@require_api_key
def confirm_payment_intent(pi_id):
    data = request.get_json(force=True, silent=True) or {}
    db = get_db()
    pi = db.execute("SELECT * FROM payment_intents WHERE id=? AND merchant_id=?", (pi_id, g.merchant["id"])).fetchone()
    if not pi:
        db.close()
        return jsonify({"error": {"message": "PaymentIntent not found", "type": "invalid_request"}}), 404

    if pi["status"] not in ("requires_payment_method", "requires_confirmation"):
        db.close()
        return jsonify({"error": {"message": f"Cannot confirm intent in status {pi['status']}", "type": "invalid_request"}}), 400

    source = data.get("source", {})
    card_number = source.get("number", "4242424242424242") if isinstance(source, dict) else "4242424242424242"
    brand, last4, charge_status = simulate_card(card_number)

    charge_id = gen_id("ch")
    db.execute(
        "INSERT INTO charges (id, merchant_id, customer_id, amount, currency, status, description, card_last4, card_brand, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (charge_id, g.merchant["id"], pi["customer_id"], pi["amount"], pi["currency"], charge_status, pi["description"], last4, brand, now()),
    )
    pi_status = "succeeded" if charge_status == "succeeded" else "failed"
    db.execute("UPDATE payment_intents SET status=?, charge_id=? WHERE id=?", (pi_status, charge_id, pi_id))
    db.commit()
    pi = row_to_dict(db.execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone())
    db.close()

    fire_webhook(g.merchant["id"], "payment_intent.succeeded" if pi_status == "succeeded" else "payment_intent.failed", pi)
    return jsonify(pi)


@app.route("/v1/payment_intents/<pi_id>", methods=["GET"])
@require_api_key
def get_payment_intent(pi_id):
    db = get_db()
    pi = db.execute("SELECT * FROM payment_intents WHERE id=? AND merchant_id=?", (pi_id, g.merchant["id"])).fetchone()
    db.close()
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
    db.close()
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
    db.close()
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
    db.close()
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
    db.close()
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
    db = get_db()
    existing = db.execute("SELECT id FROM merchants WHERE email=?", (email,)).fetchone()
    if existing:
        db.close()
        return render_template("register.html", error="Email already registered.")
    mid = gen_id("merch")
    ak_live = gen_api_key("live")
    ak_test = gen_api_key("test")
    db.execute(
        "INSERT INTO merchants (id, name, email, password_hash, api_key_live, api_key_test, created_at) VALUES (?,?,?,?,?,?,?)",
        (mid, name, email, hash_pw(password), ak_live, ak_test, now()),
    )
    db.commit()
    db.close()
    session["merchant_id"] = mid
    return redirect(url_for("dashboard"))


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "GET":
        return render_template("login.html", error=None)
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")
    db = get_db()
    merchant = db.execute("SELECT * FROM merchants WHERE email=? AND password_hash=?", (email, hash_pw(password))).fetchone()
    db.close()
    if not merchant:
        return render_template("login.html", error="Invalid credentials.")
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
    db.close()
    return render_template("dashboard.html", merchant=merchant, charges=charges, balance=bal)


@app.route("/dashboard/webhook", methods=["POST"])
def set_webhook():
    if "merchant_id" not in session:
        return redirect(url_for("login_page"))
    url = request.form.get("webhook_url", "").strip()
    db = get_db()
    db.execute("UPDATE merchants SET webhook_url=? WHERE id=?", (url or None, session["merchant_id"]))
    db.commit()
    db.close()
    return redirect(url_for("dashboard"))


# -- Hosted Checkout --

@app.route("/checkout/<pi_id>", methods=["GET", "POST"])
def checkout(pi_id):
    db = get_db()
    pi = db.execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone()
    if not pi:
        db.close()
        return "Payment not found", 404
    merchant = db.execute("SELECT name FROM merchants WHERE id=?", (pi["merchant_id"],)).fetchone()

    if request.method == "GET":
        db.close()
        return render_template("checkout.html", pi=pi, merchant=merchant, result=None)

    card_number = request.form.get("card_number", "").replace(" ", "")
    brand, last4, charge_status = simulate_card(card_number)

    charge_id = gen_id("ch")
    db.execute(
        "INSERT INTO charges (id, merchant_id, customer_id, amount, currency, status, description, card_last4, card_brand, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (charge_id, pi["merchant_id"], pi["customer_id"], pi["amount"], pi["currency"], charge_status, pi["description"], last4, brand, now()),
    )
    pi_status = "succeeded" if charge_status == "succeeded" else "failed"
    db.execute("UPDATE payment_intents SET status=?, charge_id=? WHERE id=?", (pi_status, charge_id, pi_id))
    db.commit()
    db.close()

    fire_webhook(pi["merchant_id"], f"payment_intent.{pi_status}", dict(pi))
    result = "Payment successful!" if pi_status == "succeeded" else "Payment failed. Try again."
    pi = get_db().execute("SELECT * FROM payment_intents WHERE id=?", (pi_id,)).fetchone()
    return render_template("checkout.html", pi=pi, merchant=merchant, result=result)


# ---------------------------------------------------------------------------
# Boot
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    print("Payment platform running on http://localhost:5000")
    print("API base: http://localhost:5000/v1/")
    print("Dashboard: http://localhost:5000/dashboard")
    app.run(debug=True, port=5000)
