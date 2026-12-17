"""
api.py - messages, the simulated network, Mallory's attacks and monitoring.

    Alice (browser)  --signed packet-->  network  --(Mallory?)-->  Bob verifies

Bob's checks are the same as in server.py, in the same order:
    1. signature valid for the sender's registered public key?
    2. message ID not already accepted?   (replay protection)
"""

import re

from flask import Blueprint, g, jsonify, request

from . import signatures as sig
from .auth import active_key, body, error, login_required
from .db import get_db, log_event, now

bp = Blueprint("api", __name__, url_prefix="/api")

MSG_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_MESSAGE = 1000
MODES = ("off", "passive", "intercept")


# ------------------------------------------------------------ Bob verifies --
def deliver(db, packet_id):
    """Bob receives the packet and verifies it. Returns the updated row."""
    p = db.execute("SELECT * FROM packets WHERE id = ?", (packet_id,)).fetchone()
    payload = sig.data_payload(p["sender"], p["receiver"], p["msg_id"], p["message"])
    key = active_key(db, p["sender"])

    if key is None:
        status, reason = "REJECTED", "sender has no active public key"
    elif not sig.verify(payload, p["signature"], key["public_key_pem"]):
        status, reason = "REJECTED", "invalid signature (message altered or forged)"
    elif db.execute("SELECT 1 FROM accepted_ids WHERE msg_id = ?", (p["msg_id"],)).fetchone():
        status, reason = "REJECTED", "replay detected (message ID already used)"
    else:
        status, reason = "ACCEPTED", "signature valid"
        db.execute("INSERT INTO accepted_ids (msg_id, packet_id) VALUES (?, ?)",
                   (p["msg_id"], packet_id))

    db.execute("UPDATE packets SET state = 'delivered', delivered_at = ?, status = ?, reason = ?, "
               "received_hash = ?, key_fingerprint = ? WHERE id = ?",
               (now(), status, reason, sig.sha256_hex(payload),
                key["fingerprint"] if key else None, packet_id))
    log_event(db, "message_accepted" if status == "ACCEPTED" else "message_rejected",
              actor=p["receiver"], target=p["sender"], packet_id=packet_id, detail=reason)
    return db.execute("SELECT * FROM packets WHERE id = ?", (packet_id,)).fetchone()


def network_state(db):
    return db.execute("SELECT mode, set_by, updated_at FROM network WHERE id = 1").fetchone()


# ------------------------------------------------------------------ Alice --
@bp.get("/receivers")
@login_required("sender")
def receivers():
    rows = get_db().execute(
        "SELECT u.username, k.fingerprint FROM users u "
        "LEFT JOIN public_keys k ON k.user_id = u.id AND k.status = 'active' "
        "WHERE u.role = 'receiver' ORDER BY u.username").fetchall()
    return jsonify({"receivers": [dict(r) for r in rows]})


@bp.post("/messages")
@login_required("sender")
def send():
    """Alice hands a signed packet to the network."""
    data = body()
    db = get_db()
    receiver = str(data.get("receiver", "")).lower()
    msg_id = data.get("msg_id")
    message = data.get("message")
    signature = data.get("signature")

    if not db.execute("SELECT 1 FROM users WHERE username = ? AND role = 'receiver'",
                      (receiver,)).fetchone():
        return error(400, "unknown receiver")
    if not isinstance(msg_id, str) or not MSG_ID_RE.match(msg_id):
        return error(400, "msg_id must be 32 lowercase hex characters")
    if not isinstance(message, str) or not 1 <= len(message) <= MAX_MESSAGE:
        return error(400, f"message must be 1-{MAX_MESSAGE} characters")
    if not isinstance(signature, str) or not 1 <= len(signature) <= 2048:
        return error(400, "signature missing")

    net = network_state(db)
    captured = net["mode"] != "off"
    cur = db.execute(
        "INSERT INTO packets (msg_id, sender, receiver, message, signature, sent_at, state, captured) "
        "VALUES (?, ?, ?, ?, ?, ?, 'held', ?)",
        (msg_id, g.user["username"], receiver, message, signature, now(), int(captured)))
    packet_id = cur.lastrowid
    log_event(db, "message_sent", actor=g.user["username"], target=receiver, packet_id=packet_id)
    if captured:
        # Mallory reads the plaintext as it passes (signatures do not hide it).
        log_event(db, "eavesdrop", actor=net["set_by"], target=g.user["username"],
                  packet_id=packet_id)
    if net["mode"] != "intercept":
        deliver(db, packet_id)
    db.commit()
    return jsonify({"packet": _sent_json(_packet(db, packet_id))}), 201


def _packet(db, packet_id):
    return db.execute("SELECT * FROM packets WHERE id = ?", (packet_id,)).fetchone()


def _sent_json(p):
    # Alice sees her own text and Bob's answer, as with the ACK in client.py.
    # She is not told what happened on the network.
    text = p["original_message"] if p["original_message"] is not None else p["message"]
    return {"id": p["id"], "msg_id": p["msg_id"], "receiver": p["receiver"], "message": text,
            "hash": sig.sha256_hex(sig.data_payload(p["sender"], p["receiver"], p["msg_id"], text)),
            "signature": p["signature"], "sent_at": p["sent_at"], "state": p["state"],
            "status": p["status"], "reason": p["reason"]}


@bp.get("/messages/sent")
@login_required("sender")
def sent():
    rows = get_db().execute("SELECT * FROM packets WHERE sender = ? AND attack != 'replay' "
                            "ORDER BY id DESC LIMIT 200", (g.user["username"],)).fetchall()
    return jsonify({"messages": [_sent_json(r) for r in rows]})


# -------------------------------------------------------------------- Bob --
@bp.get("/messages/inbox")
@login_required("receiver")
def inbox():
    rows = get_db().execute(
        "SELECT id, msg_id, sender, receiver, message, signature, sent_at, delivered_at, status, "
        "reason, received_hash, key_fingerprint FROM packets "
        "WHERE receiver = ? AND state = 'delivered' ORDER BY delivered_at DESC LIMIT 200",
        (g.user["username"],)).fetchall()
    return jsonify({"messages": [dict(r) for r in rows]})


# ---------------------------------------------------------------- Mallory --
@bp.get("/network")
@login_required()
def get_network():
    return jsonify(dict(network_state(get_db())))


@bp.put("/network")
@login_required("attacker")
def set_network():
    mode = body().get("mode")
    if mode not in MODES:
        return error(400, "mode must be off, passive or intercept")
    db = get_db()
    db.execute("UPDATE network SET mode = ?, set_by = ?, updated_at = ? WHERE id = 1",
               (mode, g.user["username"], now()))
    log_event(db, "network_mode", actor=g.user["username"], detail=mode)
    # Packets still held when interception stops are passed on to Bob.
    if mode != "intercept":
        for row in db.execute("SELECT id FROM packets WHERE state = 'held'").fetchall():
            deliver(db, row["id"])
    db.commit()
    return jsonify(dict(network_state(db)))


@bp.get("/attacks/traffic")
@login_required("attacker")
def traffic():
    """Everything Mallory captured: plaintext, signature and Bob's verdict."""
    rows = get_db().execute("SELECT * FROM packets WHERE captured = 1 ORDER BY id DESC LIMIT 200").fetchall()
    return jsonify({"packets": [dict(r) for r in rows]})


def _held_packet(db, packet_id):
    p = _packet(db, packet_id)
    if p is None or not p["captured"]:
        return None, error(404, "packet not captured")
    if p["state"] != "held":
        return None, error(409, "packet was already delivered")
    return p, None


@bp.post("/attacks/<int:packet_id>/forward")
@login_required("attacker")
def forward(packet_id):
    db = get_db()
    p, err = _held_packet(db, packet_id)
    if err:
        return err
    p = deliver(db, packet_id)
    db.commit()
    return jsonify({"packet": dict(p)})


@bp.post("/attacks/<int:packet_id>/tamper")
@login_required("attacker")
def tamper(packet_id):
    """Change the text and pass it on with the original signature."""
    db = get_db()
    p, err = _held_packet(db, packet_id)
    if err:
        return err
    new_text = body().get("message")
    if not isinstance(new_text, str) or not 1 <= len(new_text) <= MAX_MESSAGE:
        return error(400, f"message must be 1-{MAX_MESSAGE} characters")
    if new_text == p["message"]:
        return error(400, "the new text is the same as the original")
    db.execute("UPDATE packets SET original_message = message, message = ?, attack = 'tamper' "
               "WHERE id = ?", (new_text, packet_id))
    log_event(db, "tamper", actor=g.user["username"], target=p["sender"], packet_id=packet_id)
    p = deliver(db, packet_id)
    db.commit()
    return jsonify({"packet": dict(p)})


@bp.post("/attacks/<int:packet_id>/replay")
@login_required("attacker")
def replay(packet_id):
    """Send a copy of a captured, already delivered packet to Bob again."""
    db = get_db()
    p = _packet(db, packet_id)
    if p is None or not p["captured"]:
        return error(404, "packet not captured")
    if p["state"] != "delivered":
        return error(409, "forward the packet before replaying it")
    cur = db.execute(
        "INSERT INTO packets (msg_id, sender, receiver, message, signature, sent_at, state, captured, "
        "attack, replay_of) VALUES (?, ?, ?, ?, ?, ?, 'held', 1, 'replay', ?)",
        (p["msg_id"], p["sender"], p["receiver"], p["message"], p["signature"], now(), packet_id))
    log_event(db, "replay", actor=g.user["username"], target=p["sender"], packet_id=cur.lastrowid)
    new = deliver(db, cur.lastrowid)
    db.commit()
    return jsonify({"packet": dict(new)})


# ------------------------------------------------------------- monitoring --
@bp.get("/stats")
@login_required()
def stats():
    """Counts computed from the packets and event tables. Nothing is made up."""
    db = get_db()
    one = lambda sql: db.execute(sql).fetchone()[0]
    counts = {
        "transmitted": one("SELECT COUNT(*) FROM packets"),
        "accepted": one("SELECT COUNT(*) FROM packets WHERE status = 'ACCEPTED'"),
        "rejected": one("SELECT COUNT(*) FROM packets WHERE status = 'REJECTED'"),
        "held": one("SELECT COUNT(*) FROM packets WHERE state = 'held'"),
        "tamper": one("SELECT COUNT(*) FROM packets WHERE attack = 'tamper'"),
        "tamper_detected": one("SELECT COUNT(*) FROM packets WHERE attack = 'tamper' AND status = 'REJECTED'"),
        "replay": one("SELECT COUNT(*) FROM packets WHERE attack = 'replay'"),
        "replay_detected": one("SELECT COUNT(*) FROM packets WHERE attack = 'replay' AND status = 'REJECTED'"),
        "impersonation": one("SELECT COUNT(*) FROM events WHERE type = 'impersonation'"),
        "eavesdrop": one("SELECT COUNT(*) FROM events WHERE type = 'eavesdrop'"),
        "users": one("SELECT COUNT(*) FROM users"),
    }
    # Activity per minute over the last 30 minutes, for the chart.
    end = int(now() // 60) * 60 + 60
    start = end - 30 * 60
    buckets = {m: {"accepted": 0, "rejected": 0, "attacks": 0} for m in range(start, end, 60)}
    rows = db.execute("SELECT created_at, type FROM events WHERE created_at >= ?", (start,)).fetchall()
    kinds = {"message_accepted": "accepted", "message_rejected": "rejected",
             "tamper": "attacks", "replay": "attacks", "impersonation": "attacks", "eavesdrop": "attacks"}
    for r in rows:
        kind = kinds.get(r["type"])
        minute = int(r["created_at"] // 60) * 60
        if kind and minute in buckets:
            buckets[minute][kind] += 1
    timeline = [{"minute": m, **v} for m, v in sorted(buckets.items())]
    return jsonify({"counts": counts, "timeline": timeline})


@bp.get("/events")
@login_required()
def events():
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    rows = get_db().execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return jsonify({"events": [dict(r) for r in rows]})


@bp.get("/history")
@login_required()
def history():
    """Communication history. Holds hashes and verdicts, never message text or keys."""
    db = get_db()
    rows = db.execute("SELECT * FROM packets ORDER BY id DESC LIMIT 300").fetchall()
    out = []
    for p in rows:
        out.append({
            "id": p["id"], "msg_id": p["msg_id"], "sender": p["sender"], "receiver": p["receiver"],
            "sent_at": p["sent_at"], "delivered_at": p["delivered_at"], "state": p["state"],
            "hash": p["received_hash"] or sig.sha256_hex(
                sig.data_payload(p["sender"], p["receiver"], p["msg_id"], p["message"])),
            "status": p["status"], "reason": p["reason"], "attack": p["attack"],
            "captured": bool(p["captured"]), "replay_of": p["replay_of"],
        })
    return jsonify({"history": out})

