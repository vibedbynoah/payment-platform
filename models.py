import hashlib
import hmac
import re
import sqlite3
import os
import secrets
import threading
import time

DB_PATH = os.path.join(os.path.dirname(__file__), "payments.db")

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

SUPPORTED_CURRENCIES = {
    "usd", "eur", "gbp", "cad", "aud", "jpy", "chf", "sek", "nok", "dkk",
}

MAX_CHARGE_AMOUNT = 99_999_999  # ~$1M in cents
MAX_DESCRIPTION_LEN = 500
MAX_METADATA_KEYS = 20
MAX_METADATA_VALUE_LEN = 500


def validate_amount(amount) -> str | None:
    """Return an error string if amount is invalid, else None."""
    if not isinstance(amount, int):
        return "amount must be an integer (cents)"
    if amount <= 0:
        return "amount must be positive"
    if amount > MAX_CHARGE_AMOUNT:
        return f"amount exceeds maximum allowed ({MAX_CHARGE_AMOUNT} cents)"
    return None


def validate_currency(currency: str) -> str | None:
    """Return an error string if currency is unsupported, else None."""
    if not isinstance(currency, str) or currency.lower() not in SUPPORTED_CURRENCIES:
        return f"unsupported currency '{currency}'; supported: {', '.join(sorted(SUPPORTED_CURRENCIES))}"
    return None


def validate_email(email: str) -> str | None:
    """Return an error string if email format is invalid, else None."""
    if not email:
        return "email is required"
    if len(email) > 254:
        return "email too long"
    if not _EMAIL_RE.match(email):
        return "invalid email format"
    return None


def validate_metadata(metadata: dict) -> str | None:
    """Return an error string if metadata structure is invalid, else None."""
    if not isinstance(metadata, dict):
        return "metadata must be a JSON object"
    if len(metadata) > MAX_METADATA_KEYS:
        return f"metadata may not have more than {MAX_METADATA_KEYS} keys"
    for k, v in metadata.items():
        if len(str(k)) > 40:
            return "metadata key too long (max 40 chars)"
        if len(str(v)) > MAX_METADATA_VALUE_LEN:
            return f"metadata value for '{k}' too long (max {MAX_METADATA_VALUE_LEN} chars)"
    return None


# ---------------------------------------------------------------------------
# Idempotency key store (in-memory + DB-backed)
# ---------------------------------------------------------------------------

def get_idempotency_result(idempotency_key: str, merchant_id: str):
    """Look up a previously stored idempotency result. Returns dict or None."""
    conn = get_db()
    row = conn.execute(
        "SELECT response_json, status_code FROM idempotency_keys WHERE key=? AND merchant_id=?",
        (idempotency_key, merchant_id),
    ).fetchone()
    if row:
        import json as _json
        return _json.loads(row["response_json"]), row["status_code"]
    return None, None


def store_idempotency_result(idempotency_key: str, merchant_id: str, response_body: str, status_code: int):
    """Persist an idempotency result so duplicate requests get the same response."""
    conn = get_db()
    conn.execute(
        "INSERT OR IGNORE INTO idempotency_keys (key, merchant_id, response_json, status_code, created_at) VALUES (?,?,?,?,?)",
        (idempotency_key, merchant_id, response_body, status_code, time.time()),
    )
    conn.commit()


# ---------------------------------------------------------------------------
# Password hashing — OWASP 2024 minimum: 260k PBKDF2-HMAC-SHA256 iterations
# ---------------------------------------------------------------------------

_PBKDF2_ITERATIONS = 260_000


def hash_password(pw: str) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 (260k iterations).
    Format: 'pbkdf2v2:{salt_hex}:{dk_hex}'
    """
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), _PBKDF2_ITERATIONS)
    return f"pbkdf2v2:{salt}:{dk.hex()}"


def verify_password(pw: str, stored_hash: str) -> bool:
    """Verify a password.  Supports pbkdf2v2 (260k), pbkdf2 (100k), and legacy SHA256."""
    if stored_hash.startswith("pbkdf2v2:"):
        _, salt, dk_hex = stored_hash.split(":", 2)
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), _PBKDF2_ITERATIONS)
        return hmac.compare_digest(dk.hex(), dk_hex)
    if stored_hash.startswith("pbkdf2:"):
        _, salt, dk_hex = stored_hash.split(":", 2)
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 100_000)
        return hmac.compare_digest(dk.hex(), dk_hex)
    # Legacy SHA256 path
    return hmac.compare_digest(
        hashlib.sha256(pw.encode()).hexdigest(), stored_hash
    )

_thread_local = threading.local()


def get_db():
    """Return a thread-local SQLite connection, creating one if needed."""
    conn = getattr(_thread_local, "conn", None)
    if conn is None:
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        _thread_local.conn = conn
    return conn


def close_db():
    """Close the thread-local connection, if open."""
    conn = getattr(_thread_local, "conn", None)
    if conn is not None:
        conn.close()
        _thread_local.conn = None


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS merchants (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            api_key_live TEXT NOT NULL UNIQUE,
            api_key_test TEXT NOT NULL UNIQUE,
            webhook_url TEXT,
            created_at REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS customers (
            id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL,
            email TEXT,
            name TEXT,
            created_at REAL NOT NULL,
            FOREIGN KEY (merchant_id) REFERENCES merchants(id)
        );

        CREATE TABLE IF NOT EXISTS charges (
            id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL,
            customer_id TEXT,
            amount INTEGER NOT NULL,
            currency TEXT NOT NULL DEFAULT 'usd',
            status TEXT NOT NULL DEFAULT 'pending',
            description TEXT,
            card_last4 TEXT,
            card_brand TEXT,
            refunded_amount INTEGER NOT NULL DEFAULT 0,
            metadata TEXT,
            stripe_charge_id TEXT,
            created_at REAL NOT NULL,
            FOREIGN KEY (merchant_id) REFERENCES merchants(id)
        );

        CREATE TABLE IF NOT EXISTS refunds (
            id TEXT PRIMARY KEY,
            charge_id TEXT NOT NULL,
            merchant_id TEXT NOT NULL,
            amount INTEGER NOT NULL,
            reason TEXT,
            status TEXT NOT NULL DEFAULT 'succeeded',
            created_at REAL NOT NULL,
            FOREIGN KEY (charge_id) REFERENCES charges(id),
            FOREIGN KEY (merchant_id) REFERENCES merchants(id)
        );

        CREATE TABLE IF NOT EXISTS payment_intents (
            id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL,
            amount INTEGER NOT NULL,
            currency TEXT NOT NULL DEFAULT 'usd',
            status TEXT NOT NULL DEFAULT 'requires_payment_method',
            description TEXT,
            customer_id TEXT,
            charge_id TEXT,
            metadata TEXT,
            created_at REAL NOT NULL,
            FOREIGN KEY (merchant_id) REFERENCES merchants(id)
        );

        CREATE TABLE IF NOT EXISTS webhook_events (
            id TEXT PRIMARY KEY,
            merchant_id TEXT NOT NULL,
            type TEXT NOT NULL,
            data TEXT NOT NULL,
            delivered INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            FOREIGN KEY (merchant_id) REFERENCES merchants(id)
        );

        CREATE TABLE IF NOT EXISTS idempotency_keys (
            key TEXT NOT NULL,
            merchant_id TEXT NOT NULL,
            response_json TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            created_at REAL NOT NULL,
            PRIMARY KEY (key, merchant_id)
        );
        CREATE INDEX IF NOT EXISTS idx_idempotency_created ON idempotency_keys(created_at);

        -- Indexes on merchant_id speed up all list/balance queries scoped to a merchant
        CREATE INDEX IF NOT EXISTS idx_charges_merchant ON charges(merchant_id);
        CREATE INDEX IF NOT EXISTS idx_charges_merchant_created ON charges(merchant_id, created_at);
        CREATE INDEX IF NOT EXISTS idx_refunds_merchant ON refunds(merchant_id);
        CREATE INDEX IF NOT EXISTS idx_payment_intents_merchant ON payment_intents(merchant_id);
        CREATE INDEX IF NOT EXISTS idx_webhook_events_merchant ON webhook_events(merchant_id);
        CREATE INDEX IF NOT EXISTS idx_customers_merchant ON customers(merchant_id);
    """)
    # Migrate: add stripe_charge_id column if missing
    cols = [r[1] for r in conn.execute("PRAGMA table_info(charges)").fetchall()]
    if "stripe_charge_id" not in cols:
        conn.execute("ALTER TABLE charges ADD COLUMN stripe_charge_id TEXT")

    conn.commit()
    conn.close()


def gen_id(prefix):
    return f"{prefix}_{secrets.token_hex(12)}"


def gen_api_key(mode):
    return f"sk_{mode}_{secrets.token_hex(24)}"


def now():
    return time.time()


def get_charge_by_id(charge_id, merchant_id):
    """Fetch a charge by ID, scoped to the owning merchant (ownership check)."""
    conn = get_db()
    return conn.execute(
        "SELECT * FROM charges WHERE id=? AND merchant_id=?",
        (charge_id, merchant_id),
    ).fetchone()
