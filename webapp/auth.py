"""
auth.py - registration, challenge-response login and key management.

There are no passwords. As in server.py, the server sends a fresh random
nonce and the user proves who they are by signing it with their private key,
which never leaves their browser.
"""

import hashlib
import re
import secrets
from functools import wraps

from flask import Blueprint, g, jsonify, request

from . import signatures as sig
from .db import get_db, log_event, now

bp = Blueprint("auth", __name__, url_prefix="/api")

CHALLENGE_SECONDS = 60
SESSION_SECONDS = 2 * 60 * 60
ROLES = ("sender", "receiver", "attacker")
USERNAME_RE = re.compile(r"^[a-z0-9_]{3,20}$")


# ---------------------------------------------------------------- helpers --
def error(status, message):
    return jsonify({"error": message}), status


def body():
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def _hash_token(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def session_user():
    """The logged-in user for this request, or None."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        return None
    token = header[len("Bearer "):].strip()
    if not token or len(token) > 100 or not token.isascii():
        return None
    return get_db().execute(
        "SELECT u.* FROM sessions s JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires_at > ?", (_hash_token(token), now())).fetchone()


def login_required(*roles):
    """Allow only logged-in users, and only the given roles if any are listed."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            user = session_user()
            if user is None:
                return error(401, "login required")
            if roles and user["role"] not in roles:
                return error(403, "this page is not available for your role")
            g.user = user
            return view(*args, **kwargs)
        return wrapper
    return decorator


def active_key(db, username):
    return db.execute(
        "SELECT k.* FROM public_keys k JOIN users u ON u.id = k.user_id "
        "WHERE u.username = ? AND k.status = 'active'", (username,)).fetchone()


def _new_session(db, user_id):
    token = secrets.token_urlsafe(32)
    db.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
               (_hash_token(token), user_id, now() + SESSION_SECONDS))
    return token


def _take_challenge(db, nonce, purpose, username):
    """Return (challenge row, None) or (None, reason). A challenge works once."""
    if not isinstance(nonce, str):
        return None, "challenge missing"
    row = db.execute("SELECT * FROM challenges WHERE nonce = ? AND purpose = ? AND username = ?",
                     (nonce, purpose, username)).fetchone()
    if row is None:
        return None, "unknown challenge"
    if row["used"]:
        return None, "challenge already used"
    db.execute("UPDATE challenges SET used = 1 WHERE nonce = ?", (nonce,))
    if row["expires_at"] < now():
        return None, "challenge expired"
    return row, None


def _user_json(user, key):
    return {"username": user["username"], "role": user["role"],
            "key": {"fingerprint": key["fingerprint"], "created_at": key["created_at"]} if key else None}


# ------------------------------------------------------------- challenge --
@bp.post("/auth/challenge")
def challenge():
    """Step 1 of register, login and key replacement: get a fresh nonce."""
    data = body()
    purpose = data.get("purpose")
    username = str(data.get("username", "")).strip().lower()
    db = get_db()
    role = public_key_pem = None

    if purpose == "register":
        role = data.get("role")
        public_key_pem = data.get("public_key")
        if not USERNAME_RE.match(username):
            return error(400, "username must be 3-20 characters: a-z, 0-9 or _")
        if role not in ROLES:
            return error(400, "role must be sender, receiver or attacker")
        if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
            return error(409, "that username is taken")
        try:
            sig.load_public_key(str(public_key_pem))
        except ValueError as exc:
            return error(400, str(exc))
    elif purpose == "login":
        if not USERNAME_RE.match(username):
            return error(400, "invalid username")
        # A challenge is issued even for unknown names, so this endpoint
        # does not reveal which accounts exist.
    elif purpose == "rotate":
        user = session_user()
        if user is None:
            return error(401, "login required")
        username = user["username"]
        public_key_pem = data.get("public_key")
        try:
            sig.load_public_key(str(public_key_pem))
        except ValueError as exc:
            return error(400, str(exc))
    else:
        return error(400, "purpose must be register, login or rotate")

    nonce = secrets.token_hex(16)                    # fresh for every attempt
    expires_at = now() + CHALLENGE_SECONDS
    db.execute("INSERT INTO challenges (nonce, purpose, username, role, public_key_pem, expires_at) "
               "VALUES (?, ?, ?, ?, ?, ?)", (nonce, purpose, username, role, public_key_pem, expires_at))
    db.commit()
    return jsonify({"nonce": nonce, "username": username, "expires_at": expires_at,
                    "expires_in": CHALLENGE_SECONDS})


# -------------------------------------------------------------- register --
@bp.post("/auth/register")
def register():
    """Create the account once the new key has signed REGISTER|user|nonce."""
    data = body()
    username = str(data.get("username", "")).strip().lower()
    db = get_db()
    ch, reason = _take_challenge(db, data.get("nonce"), "register", username)
    if ch is None:
        db.commit()
        return error(401, reason)
    if not sig.verify(sig.register_payload(username, ch["nonce"]), data.get("signature"),
                      ch["public_key_pem"]):
        db.commit()
        return error(401, "signature does not match the submitted public key")
    if db.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
        db.commit()
        return error(409, "that username is taken")

    t = now()
    cur = db.execute("INSERT INTO users (username, role, created_at) VALUES (?, ?, ?)",
                     (username, ch["role"], t))
    db.execute("INSERT INTO public_keys (user_id, public_key_pem, fingerprint, status, created_at) "
               "VALUES (?, ?, ?, 'active', ?)",
               (cur.lastrowid, ch["public_key_pem"], sig.fingerprint(ch["public_key_pem"]), t))
    token = _new_session(db, cur.lastrowid)
    log_event(db, "key_registered", actor=username, detail=ch["role"])
    db.commit()
    user = db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
    return jsonify({"token": token, "user": _user_json(user, active_key(db, username))})


# ----------------------------------------------------------------- login --
@bp.post("/auth/login")
def login():
    """Verify AUTH|user|nonce against the user's registered public key."""
    data = body()
    username = str(data.get("username", "")).strip().lower()
    db = get_db()
    caller = session_user()               # set when Mallory tries this from her dashboard
    actor = caller["username"] if caller else None

    ch, reason = _take_challenge(db, data.get("nonce"), "login", username)
    if ch is None:
        log_event(db, "login_failed", actor=actor, target=username, detail=reason)
        db.commit()
        return error(401, reason)

    key = active_key(db, username)
    if key is None or not sig.verify(sig.auth_payload(username, ch["nonce"]),
                                     data.get("signature"), key["public_key_pem"]):
        reason = (f"signature does not match {username}'s registered public key"
                  if key else "no active key for this user")
        # Someone without the private key tried to log in as an existing user.
        log_event(db, "impersonation" if key else "login_failed",
                  actor=actor, target=username, detail=reason)
        db.commit()
        return error(401, reason)

    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    token = _new_session(db, user["id"])
    log_event(db, "login", actor=username)
    db.commit()
    return jsonify({"token": token, "user": _user_json(user, key)})


@bp.post("/auth/logout")
@login_required()
def logout():
    token = request.headers["Authorization"][len("Bearer "):].strip()
    db = get_db()
    db.execute("DELETE FROM sessions WHERE token_hash = ?", (_hash_token(token),))
    db.commit()
    return jsonify({"ok": True})


@bp.get("/auth/me")
@login_required()
def me():
    return jsonify({"user": _user_json(g.user, active_key(get_db(), g.user["username"]))})


# ------------------------------------------------------------------- keys --
@bp.get("/keys")
@login_required()
def my_keys():
    rows = get_db().execute(
        "SELECT fingerprint, status, created_at, ended_at FROM public_keys "
        "WHERE user_id = ? ORDER BY id DESC", (g.user["id"],)).fetchall()
    return jsonify({"keys": [dict(r) for r in rows]})


@bp.get("/keys/<username>")
@login_required()
def public_key(username):
    """Any logged-in user can look up a registered public key (Bob does this)."""
    key = active_key(get_db(), username.lower())
    if key is None:
        return error(404, "no active key for this user")
    return jsonify({"username": username.lower(), "public_key": key["public_key_pem"],
                    "fingerprint": key["fingerprint"], "created_at": key["created_at"]})


@bp.post("/keys/rotate")
@login_required()
def rotate():
    """Replace the active key. The new key must sign ROTATE|user|nonce."""
    data = body()
    db = get_db()
    username = g.user["username"]
    ch, reason = _take_challenge(db, data.get("nonce"), "rotate", username)
    if ch is None:
        db.commit()
        return error(401, reason)
    if not sig.verify(sig.rotate_payload(username, ch["nonce"]), data.get("signature"),
                      ch["public_key_pem"]):
        db.commit()
        return error(401, "signature does not match the submitted public key")
    t = now()
    db.execute("UPDATE public_keys SET status = 'replaced', ended_at = ? "
               "WHERE user_id = ? AND status = 'active'", (t, g.user["id"]))
    db.execute("INSERT INTO public_keys (user_id, public_key_pem, fingerprint, status, created_at) "
               "VALUES (?, ?, ?, 'active', ?)",
               (g.user["id"], ch["public_key_pem"], sig.fingerprint(ch["public_key_pem"]), t))
    log_event(db, "key_replaced", actor=username)
    db.commit()
    return jsonify({"user": _user_json(g.user, active_key(db, username))})


@bp.post("/keys/revoke")
@login_required()
def revoke():
    """Revoke the active key (for a lost or stolen key). Ends all sessions."""
    db = get_db()
    db.execute("UPDATE public_keys SET status = 'revoked', ended_at = ? "
               "WHERE user_id = ? AND status = 'active'", (now(), g.user["id"]))
    db.execute("DELETE FROM sessions WHERE user_id = ?", (g.user["id"],))
    log_event(db, "key_revoked", actor=g.user["username"])
    db.commit()
    return jsonify({"ok": True})
