"""
signatures.py - RSA-PSS verification for the web version.

The original crypto_utils.py uses textbook RSA (h^d mod n) so every step can
be followed by hand. The browser signs with RSA-PSS instead, the padded form
of RSA used in practice. The idea is the same: SHA-256 hash, signed with the
private key, checked with the public key.

What gets signed mirrors protocol.py:

    REGISTER|user|nonce              proof that a new key's owner holds it
    AUTH|user|nonce                  challenge-response login (unchanged)
    DATA|sender|receiver|msg_id|text a message
"""

import base64
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

MIN_KEY_BITS = 2048
SALT_LENGTH = 32          # must match saltLength in the browser


def register_payload(user, nonce) -> bytes:
    return f"REGISTER|{user}|{nonce}".encode("utf-8")


def auth_payload(user, nonce) -> bytes:
    return f"AUTH|{user}|{nonce}".encode("utf-8")


def rotate_payload(user, nonce) -> bytes:
    return f"ROTATE|{user}|{nonce}".encode("utf-8")


def data_payload(sender, receiver, msg_id, message) -> bytes:
    # Sender and receiver are signed too, so Mallory cannot re-address a
    # message. msg_id is a fresh random value; Bob refuses any he has
    # already accepted (replay protection).
    return f"DATA|{sender}|{receiver}|{msg_id}|{message}".encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_public_key(pem: str):
    """Parse a PEM public key. Raises ValueError if it is not RSA >= 2048 bits."""
    try:
        key = serialization.load_pem_public_key(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("not a valid PEM public key") from exc
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("only RSA public keys are accepted")
    if key.key_size < MIN_KEY_BITS:
        raise ValueError(f"RSA key must be at least {MIN_KEY_BITS} bits")
    return key


def fingerprint(pem: str) -> str:
    """SHA-256 of the key's DER (SPKI) form, as shown in the browser too."""
    der = load_public_key(pem).public_bytes(serialization.Encoding.DER,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def verify(payload: bytes, signature_b64: str, public_key_pem: str) -> bool:
    """True only if signature_b64 is a valid RSA-PSS/SHA-256 signature."""
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError):
        return False
    try:
        load_public_key(public_key_pem).verify(
            signature, payload,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=SALT_LENGTH),
            hashes.SHA256())
        return True
    except (InvalidSignature, ValueError):
        return False
