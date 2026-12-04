"""Base de données SQLite de Mercure VPN."""
import os
import sqlite3
import threading
import time

DB_PATH = os.environ.get("MERCURE_DB", "/opt/mercure/data/mercure.db")
_lock = threading.RLock()
_conn = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (            -- administrateurs et revendeurs
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin','reseller')),
    credits INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS plans (            -- forfaits vendus (tokens DATA)
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    quota_gb REAL NOT NULL,
    days INTEGER NOT NULL,
    price TEXT NOT NULL DEFAULT '',
    credit_cost INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS accounts (         -- un client = un token USER
    id INTEGER PRIMARY KEY,
    token TEXT UNIQUE,
    name TEXT NOT NULL DEFAULT 'Client Mercure',
    max_devices INTEGER NOT NULL DEFAULT 1,
    expires_at INTEGER NOT NULL,              -- fin de validité de l'activation
    plan_name TEXT NOT NULL DEFAULT '',
    quota_bytes INTEGER NOT NULL DEFAULT 0,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    plan_expires_at INTEGER NOT NULL DEFAULT 0,
    created_by INTEGER REFERENCES users(id),
    active INTEGER NOT NULL DEFAULT 1,
    note TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS data_tokens (      -- tokens DATA (forfaits)
    id INTEGER PRIMARY KEY,
    token TEXT UNIQUE NOT NULL,
    plan_id INTEGER NOT NULL REFERENCES plans(id),
    created_by INTEGER REFERENCES users(id),
    used_by INTEGER REFERENCES accounts(id),
    used_at INTEGER,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY,
    device_id TEXT UNIQUE NOT NULL,           -- DEMS + 16 caractères
    account_id INTEGER REFERENCES accounts(id),
    wg_private TEXT,
    wg_public TEXT,
    ip TEXT UNIQUE,
    rx_last INTEGER NOT NULL DEFAULT 0,       -- compteurs WireGuard déjà comptés
    tx_last INTEGER NOT NULL DEFAULT 0,
    used_bytes INTEGER NOT NULL DEFAULT 0,
    last_handshake INTEGER NOT NULL DEFAULT 0,
    last_seen INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (           -- historique (affiché dans l'app et le panneau)
    id INTEGER PRIMARY KEY,
    account_id INTEGER,
    device_id TEXT,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS credit_log (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    delta INTEGER NOT NULL,
    reason TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_account ON devices(account_id);
CREATE INDEX IF NOT EXISTS idx_events_account ON events(account_id, created_at);
"""

DEFAULT_PLANS = [
    ("Découverte 5 Go", 5, 7, "", 1),
    ("Standard 20 Go", 20, 30, "", 3),
    ("Premium 50 Go", 50, 30, "", 6),
    ("Illimité 30 jours", 1000, 30, "", 10),
]

DEFAULT_SETTINGS = {
    "user_token_credits": "1",      # coût d'un token USER pour un revendeur
    "default_validity_days": "30",  # validité d'une activation
    "support_url": "",
}


def now() -> int:
    return int(time.time())


def conn():
    global _conn
    if _conn is None:
        os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
        _conn = sqlite3.connect(DB_PATH, check_same_thread=False, isolation_level=None)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL")
        _conn.execute("PRAGMA foreign_keys=ON")
    return _conn


def init():
    with _lock:
        c = conn()
        c.executescript(SCHEMA)
        if c.execute("SELECT COUNT(*) FROM plans").fetchone()[0] == 0:
            c.executemany("INSERT INTO plans(name, quota_gb, days, price, credit_cost) VALUES (?,?,?,?,?)", DEFAULT_PLANS)
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO settings(key, value) VALUES (?,?)", (k, v))


def q(sql, args=()):
    with _lock:
        return conn().execute(sql, args).fetchall()


def one(sql, args=()):
    with _lock:
        return conn().execute(sql, args).fetchone()


def run(sql, args=()):
    with _lock:
        cur = conn().execute(sql, args)
        return cur.lastrowid


class transaction:
    def __enter__(self):
        _lock.acquire()
        conn().execute("BEGIN IMMEDIATE")
        return conn()

    def __exit__(self, exc_type, exc, tb):
        try:
            conn().execute("ROLLBACK" if exc_type else "COMMIT")
        finally:
            _lock.release()
        return False


def setting(key, default=""):
    r = one("SELECT value FROM settings WHERE key=?", (key,))
    return r["value"] if r else default


def set_setting(key, value):
    run("INSERT INTO settings(key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def log_event(account_id, device_id, type_, title):
    run("INSERT INTO events(account_id, device_id, type, title, created_at) VALUES (?,?,?,?,?)",
        (account_id, device_id, type_, title, now()))
