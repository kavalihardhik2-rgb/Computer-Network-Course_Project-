"""
Test helpers. A `Browser` holds a private key and signs exactly the way the
React frontend does (RSA-PSS, SHA-256, 32-byte salt), so the tests drive the
real API with real signatures.
"""

import base64
import os
import secrets
import sys

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from webapp import create_app, signatures  # noqa: E402

_KEYS = []          # key generation is slow, so the tests share a small pool
_next = [0]


def new_key():
    """Keys are handed out in turn, so any 6 calls in a row get 6 different keys."""
    i = _next[0] % 6
    _next[0] += 1
    if i == len(_KEYS):
        _KEYS.append(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    return _KEYS[i]


def pss_sign(private_key, payload: bytes) -> str:
    raw = private_key.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                                salt_length=signatures.SALT_LENGTH), hashes.SHA256())
    return base64.b64encode(raw).decode("ascii")


def public_pem(private_key) -> str:
    return private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")


class Browser:
    """One user in one browser tab."""

    def __init__(self, client, username, role, key=None):
        self.client, self.username, self.role = client, username, role
        self.key = key or new_key()
        self.token = None
        self.requests = []            # every JSON body this browser sent

    def call(self, method, url, json=None, token=True):
        headers = {"Authorization": f"Bearer {self.token}"} if token and self.token else {}
        if json is not None:
            self.requests.append(json)
        return getattr(self.client, method)(url, json=json, headers=headers)

    def register(self):
        r = self.call("post", "/api/auth/challenge", {"purpose": "register", "username": self.username,
                                                      "role": self.role, "public_key": public_pem(self.key)})
        assert r.status_code == 200, r.json
        nonce = r.json["nonce"]
        r = self.call("post", "/api/auth/register", {
            "username": self.username, "nonce": nonce,
            "signature": pss_sign(self.key, signatures.register_payload(self.username, nonce))})
        assert r.status_code == 200, r.json
        self.token = r.json["token"]
        return self

    def login_as(self, username, key=None):
        """Try to log in as `username`, signing with `key` (default: own key)."""
        r = self.call("post", "/api/auth/challenge", {"purpose": "login", "username": username})
        nonce = r.json["nonce"]
        return self.call("post", "/api/auth/login", {
            "username": username, "nonce": nonce,
            "signature": pss_sign(key or self.key, signatures.auth_payload(username, nonce))})

    def send(self, receiver, message, msg_id=None, signature=None):
        msg_id = msg_id or secrets.token_hex(16)
        signature = signature or pss_sign(
            self.key, signatures.data_payload(self.username, receiver, msg_id, message))
        return self.call("post", "/api/messages", {"receiver": receiver, "msg_id": msg_id,
                                                   "message": message, "signature": signature})


@pytest.fixture
def app(tmp_path):
    return create_app({"DATABASE": str(tmp_path / "test.db"), "TESTING": True})


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def users(client):
    """Alice, Bob and Mallory, registered and logged in."""
    return (Browser(client, "alice", "sender").register(),
            Browser(client, "bob", "receiver").register(),
            Browser(client, "mallory", "attacker").register())
