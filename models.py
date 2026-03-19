import sqlite3
import os
import secrets
import threading
import time

DB_PATH = os.path.join(os.path.dirname(__file__), "payments.db")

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
