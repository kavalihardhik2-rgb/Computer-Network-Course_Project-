"""
db.py - SQLite storage for the web version.

Only public keys are stored. Private keys stay in the user's browser.
"""

import sqlite3
import time

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY,
    username    TEXT UNIQUE NOT NULL,
    role        TEXT NOT NULL CHECK (role IN ('sender', 'receiver', 'attacker')),
    created_at  REAL NOT NULL
);

-- Every public key a user has ever registered. Exactly one is 'active'.
CREATE TABLE IF NOT EXISTS public_keys (
    id              INTEGER PRIMARY KEY,
    user_id         INTEGER NOT NULL REFERENCES users(id),
    public_key_pem  TEXT NOT NULL,
    fingerprint     TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'replaced', 'revoked')),
    created_at      REAL NOT NULL,
    ended_at        REAL
);

-- One-time challenges (the nonce of the original protocol).
CREATE TABLE IF NOT EXISTS challenges (
    nonce           TEXT PRIMARY KEY,
    purpose         TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'rotate')),
    username        TEXT NOT NULL,
    role            TEXT,
    public_key_pem  TEXT,
    expires_at      REAL NOT NULL,
    used            INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash  TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    expires_at  REAL NOT NULL
);

-- Every packet that travelled over the simulated network. A replay by
-- Mallory is a new packet row pointing at the original.
CREATE TABLE IF NOT EXISTS packets (
    id                INTEGER PRIMARY KEY,
    msg_id            TEXT NOT NULL,
    sender            TEXT NOT NULL,
    receiver          TEXT NOT NULL,
    message           TEXT NOT NULL,
    signature         TEXT NOT NULL,
    sent_at           REAL NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('held', 'delivered')),
    captured          INTEGER NOT NULL DEFAULT 0,
    attack            TEXT NOT NULL DEFAULT 'none'
                      CHECK (attack IN ('none', 'tamper', 'replay')),
    original_message  TEXT,
    replay_of         INTEGER REFERENCES packets(id),
    delivered_at      REAL,
    status            TEXT CHECK (status IN ('ACCEPTED', 'REJECTED')),
    reason            TEXT,
    received_hash     TEXT,
    key_fingerprint   TEXT
);

-- Message IDs Bob has already accepted (replay protection).
CREATE TABLE IF NOT EXISTS accepted_ids (
    msg_id     TEXT PRIMARY KEY,
    packet_id  INTEGER NOT NULL REFERENCES packets(id)
);

-- Security event log. Never holds message text or key material.
CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY,
    created_at  REAL NOT NULL,
    type        TEXT NOT NULL,
    actor       TEXT,
    target      TEXT,
    packet_id   INTEGER,
    detail      TEXT
);

-- The simulated network between Alice and Bob. One row.
CREATE TABLE IF NOT EXISTS network (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    mode        TEXT NOT NULL CHECK (mode IN ('off', 'passive', 'intercept')),
    set_by      TEXT,
    updated_at  REAL NOT NULL
);
"""


def now():
    """Current time. Tests replace this to check challenge expiry."""
    return time.time()


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path):
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.execute("INSERT OR IGNORE INTO network (id, mode, updated_at) VALUES (1, 'off', ?)",
                (now(),))
    con.commit()
    con.close()


def log_event(db, type_, actor=None, target=None, packet_id=None, detail=None):
    db.execute("INSERT INTO events (created_at, type, actor, target, packet_id, detail) "
               "VALUES (?, ?, ?, ?, ?, ?)", (now(), type_, actor, target, packet_id, detail))
