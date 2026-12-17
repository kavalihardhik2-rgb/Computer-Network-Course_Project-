"""
The ten mandatory test cases, plus a few checks of key management.
Run:  python -m pytest -v
"""

import sqlite3

from cryptography.hazmat.primitives import serialization

from conftest import Browser, new_key, pss_sign
from webapp import auth, signatures


def inbox(bob):
    return bob.call("get", "/api/messages/inbox").json["messages"]


# 1 ------------------------------------------------------------------------
def test_1_alice_signs_and_bob_verifies(users):
    alice, bob, _ = users
    r = alice.send("bob", "Transfer Rs.500 to Bob")
    assert r.status_code == 201
    assert r.json["packet"]["status"] == "ACCEPTED"
    [m] = inbox(bob)
    assert (m["status"], m["reason"], m["message"]) == ("ACCEPTED", "signature valid", "Transfer Rs.500 to Bob")
    assert m["received_hash"] == signatures.sha256_hex(
        signatures.data_payload("alice", "bob", m["msg_id"], m["message"]))


# 2 ------------------------------------------------------------------------
def test_2_bob_rejects_message_tampered_by_mallory(users):
    alice, bob, mallory = users
    assert mallory.call("put", "/api/network", {"mode": "intercept"}).json["mode"] == "intercept"
    packet = alice.send("bob", "Transfer Rs.500 to Bob").json["packet"]
    assert packet["state"] == "held" and packet["status"] is None

    r = mallory.call("post", f"/api/attacks/{packet['id']}/tamper", {"message": "Transfer Rs.90000 to Mallory"})
    assert r.json["packet"]["status"] == "REJECTED"
    assert r.json["packet"]["reason"] == "invalid signature (message altered or forged)"
    [m] = inbox(bob)
    assert m["message"] == "Transfer Rs.90000 to Mallory" and m["status"] == "REJECTED"
    # Alice is told the message was rejected, and still sees her own text.
    [s] = alice.call("get", "/api/messages/sent").json["messages"]
    assert s["message"] == "Transfer Rs.500 to Bob" and s["status"] == "REJECTED"


# 3 ------------------------------------------------------------------------
def test_3_bob_rejects_replayed_message(users):
    alice, bob, mallory = users
    mallory.call("put", "/api/network", {"mode": "passive"})
    packet = alice.send("bob", "Transfer Rs.500 to Bob").json["packet"]
    assert packet["status"] == "ACCEPTED"

    r = mallory.call("post", f"/api/attacks/{packet['id']}/replay")
    assert r.json["packet"]["status"] == "REJECTED"
    assert r.json["packet"]["reason"] == "replay detected (message ID already used)"
    statuses = sorted(m["status"] for m in inbox(bob))
    assert statuses == ["ACCEPTED", "REJECTED"]      # only one copy accepted


# 4 ------------------------------------------------------------------------
def test_4_bob_rejects_mallory_impersonating_alice(users, client):
    _, _, mallory = users
    r = mallory.login_as("alice")                   # signed with Mallory's own key
    assert r.status_code == 401
    assert r.json["error"] == "signature does not match alice's registered public key"
    assert "token" not in r.json
    events = mallory.call("get", "/api/events").json["events"]
    imp = [e for e in events if e["type"] == "impersonation"]
    assert imp and imp[0]["actor"] == "mallory" and imp[0]["target"] == "alice"


# 5 ------------------------------------------------------------------------
def test_5_mallory_reads_plaintext_without_encryption(users):
    alice, _, mallory = users
    mallory.call("put", "/api/network", {"mode": "passive"})
    alice.send("bob", "Meeting at 5 pm")
    [p] = mallory.call("get", "/api/attacks/traffic").json["packets"]
    assert p["message"] == "Meeting at 5 pm"
    assert mallory.call("get", "/api/stats").json["counts"]["eavesdrop"] == 1


def test_5b_nothing_captured_when_mallory_is_off(users):
    alice, _, mallory = users
    alice.send("bob", "private")
    assert mallory.call("get", "/api/attacks/traffic").json["packets"] == []


# 6 ------------------------------------------------------------------------
def test_6_invalid_signatures_are_rejected(users):
    alice, bob, _ = users
    msg_id = "ab" * 16
    other = pss_sign(alice.key, signatures.data_payload("alice", "bob", msg_id, "something else"))
    assert alice.send("bob", "hello", msg_id=msg_id, signature=other).json["packet"]["status"] == "REJECTED"
    assert alice.send("bob", "hello", signature="bm90IGEgc2lnbmF0dXJl").json["packet"]["status"] == "REJECTED"
    assert alice.send("bob", "hello", signature="%%%not base64%%%").json["packet"]["status"] == "REJECTED"
    # Signed for a different receiver: cannot be re-addressed to bob.
    sig_for_carol = pss_sign(alice.key, signatures.data_payload("alice", "carol", "cd" * 16, "hi"))
    assert alice.send("bob", "hi", msg_id="cd" * 16, signature=sig_for_carol).json["packet"]["status"] == "REJECTED"
    assert all(m["status"] == "REJECTED" for m in inbox(bob))


# 7 ------------------------------------------------------------------------
def test_7_expired_challenge_is_rejected(users, monkeypatch):
    alice = users[0]
    r = alice.call("post", "/api/auth/challenge", {"purpose": "login", "username": "alice"})
    nonce = r.json["nonce"]
    real_now = auth.now
    monkeypatch.setattr(auth, "now", lambda: real_now() + auth.CHALLENGE_SECONDS + 1)
    r = alice.call("post", "/api/auth/login", {
        "username": "alice", "nonce": nonce,
        "signature": pss_sign(alice.key, signatures.auth_payload("alice", nonce))})
    assert r.status_code == 401 and r.json["error"] == "challenge expired"


def test_7b_challenge_cannot_be_reused(users):
    alice = users[0]
    nonce = alice.call("post", "/api/auth/challenge", {"purpose": "login", "username": "alice"}).json["nonce"]
    body = {"username": "alice", "nonce": nonce,
            "signature": pss_sign(alice.key, signatures.auth_payload("alice", nonce))}
    assert alice.call("post", "/api/auth/login", body).status_code == 200
    r = alice.call("post", "/api/auth/login", body)          # captured and replayed
    assert r.status_code == 401 and r.json["error"] == "challenge already used"


# 8 ------------------------------------------------------------------------
def test_8_duplicate_message_ids_are_rejected(users):
    alice, bob, _ = users
    msg_id = "0f" * 16
    assert alice.send("bob", "pay 100", msg_id=msg_id).json["packet"]["status"] == "ACCEPTED"
    second = alice.send("bob", "pay 100", msg_id=msg_id).json["packet"]
    assert second["status"] == "REJECTED"
    assert second["reason"] == "replay detected (message ID already used)"


# 9 ------------------------------------------------------------------------
def test_9_unauthorized_users_cannot_reach_dashboards(users, client):
    alice, bob, mallory = users
    for url in ("/api/messages/inbox", "/api/messages/sent", "/api/attacks/traffic",
                "/api/stats", "/api/history", "/api/events", "/api/auth/me"):
        assert client.get(url).status_code == 401, url
    assert client.get("/api/stats", headers={"Authorization": "Bearer forged"}).status_code == 401
    # Wrong role
    assert alice.call("get", "/api/messages/inbox").status_code == 403
    assert alice.call("get", "/api/attacks/traffic").status_code == 403
    assert bob.call("put", "/api/network", {"mode": "intercept"}).status_code == 403
    assert bob.call("post", "/api/messages", {"receiver": "bob"}).status_code == 403
    assert mallory.call("get", "/api/messages/inbox").status_code == 403
    assert mallory.send("bob", "forged").status_code == 403
    # Logged out token stops working
    assert alice.call("post", "/api/auth/logout").status_code == 200
    assert alice.call("get", "/api/messages/sent").status_code == 401


# 10 -----------------------------------------------------------------------
def test_10_private_keys_never_leave_the_browser(users, app, client):
    alice, bob, mallory = users
    mallory.call("put", "/api/network", {"mode": "intercept"})
    pid = alice.send("bob", "secret plan").json["packet"]["id"]
    mallory.call("post", f"/api/attacks/{pid}/tamper", {"message": "changed"})
    mallory.login_as("alice")

    secrets_ = []
    for b in users:
        nums = b.key.private_numbers()
        secrets_ += [str(nums.d), format(nums.d, "x"), str(nums.p), str(nums.q)]
        secrets_.append(b.key.private_bytes(serialization.Encoding.PEM,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()).decode())
    # What the browsers sent
    sent = repr([b.requests for b in users])
    assert "PRIVATE" not in sent
    assert not any(s in sent for s in secrets_)
    # What the server stored
    dump = "\n".join(sqlite3.connect(app.config["DATABASE"]).iterdump())
    assert "PRIVATE" not in dump
    assert not any(s in dump for s in secrets_)
    # The event log and history hold no message text
    events = repr(alice.call("get", "/api/events").json)
    history = repr(alice.call("get", "/api/history").json)
    for text in ("secret plan", "changed"):
        assert text not in events and text not in history


# key management -----------------------------------------------------------
def test_registration_needs_proof_of_key_ownership(client):
    eve = Browser(client, "eve", "sender")
    pem = eve.key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    nonce = eve.call("post", "/api/auth/challenge", {"purpose": "register", "username": "eve",
                                                     "role": "sender", "public_key": pem}).json["nonce"]
    other = new_key()
    while other is eve.key:
        other = new_key()
    r = eve.call("post", "/api/auth/register", {
        "username": "eve", "nonce": nonce,
        "signature": pss_sign(other, signatures.register_payload("eve", nonce))})
    assert r.status_code == 401


def test_small_keys_are_refused(client):
    from cryptography.hazmat.primitives.asymmetric import rsa
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = small.public_key().public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    r = client.post("/api/auth/challenge", json={"purpose": "register", "username": "old",
                                                 "role": "sender", "public_key": pem})
    assert r.status_code == 400 and "2048" in r.json["error"]


def test_key_replacement_and_revocation(users):
    alice, bob, _ = users
    old_key = alice.key
    new = new_key()
    while new is old_key:
        new = new_key()
    pem = new.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    nonce = alice.call("post", "/api/auth/challenge", {"purpose": "rotate", "public_key": pem}).json["nonce"]
    r = alice.call("post", "/api/keys/rotate", {"nonce": nonce,
                                                "signature": pss_sign(new, signatures.rotate_payload("alice", nonce))})
    assert r.status_code == 200
    assert r.json["user"]["key"]["fingerprint"] == signatures.fingerprint(pem)
    assert alice.login_as("alice", key=old_key).status_code == 401       # old key no longer works
    alice.key = new
    assert alice.send("bob", "with new key").json["packet"]["status"] == "ACCEPTED"
    assert [k["status"] for k in alice.call("get", "/api/keys").json["keys"]] == ["active", "replaced"]

    assert alice.call("post", "/api/keys/revoke").status_code == 200
    assert alice.call("get", "/api/messages/sent").status_code == 401    # sessions ended
    assert alice.login_as("alice").status_code == 401                    # account locked


def test_stats_come_from_real_events(users):
    alice, _, mallory = users
    c = alice.call("get", "/api/stats").json["counts"]
    assert c["transmitted"] == c["accepted"] == c["rejected"] == 0
    alice.send("bob", "one")
    mallory.call("put", "/api/network", {"mode": "intercept"})
    pid = alice.send("bob", "two").json["packet"]["id"]
    mallory.call("post", f"/api/attacks/{pid}/tamper", {"message": "TWO"})
    mallory.call("post", f"/api/attacks/{pid}/replay")
    c = alice.call("get", "/api/stats").json["counts"]
    assert (c["transmitted"], c["accepted"], c["rejected"]) == (3, 1, 2)
    assert (c["tamper"], c["tamper_detected"], c["replay"], c["replay_detected"]) == (1, 1, 1, 1)
    assert c["eavesdrop"] == 1
