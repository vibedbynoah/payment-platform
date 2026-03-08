import sqlite3
import os
import secrets
import time

DB_PATH = os.path.join(os.path.dirname(__file__), "payments.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    conn = get_db()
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
    conn.commit()
    conn.close()


def gen_id(prefix):
    return f"{prefix}_{secrets.token_hex(12)}"


def gen_api_key(mode):
    return f"sk_{mode}_{secrets.token_hex(24)}"


def now():
    return time.time()
