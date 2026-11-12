"""
crypto_utils.py - RSA digital signatures written from scratch.

Only the Python standard library is used, so every step of the maths is
visible and can be explained:

    Key generation : pick primes p, q  ->  n = p*q,  phi = (p-1)(q-1)
                     public exponent e = 65537
                     private exponent d = e^-1 mod phi
    Sign           : h = SHA-256(message);  signature = h^d mod n
    Verify         : h' = signature^e mod n;  valid if h' == SHA-256(message)

NOTE: this is "textbook" RSA, meant for learning. Real systems add a padding
scheme (RSA-PSS) and use 2048-bit or larger keys.
"""

import hashlib
import json
import math
import os
import secrets

_SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]


# ---------------------------------------------------------------- primes ----
def _is_probable_prime(n, rounds=20):
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p

    # write n-1 as d * 2^r with d odd
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # definitely composite
    return True


def _generate_prime(bits):
    while True:
        # force the top bit (full size) and the bottom bit (odd)
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(candidate):
            return candidate


# ------------------------------------------------------------------ keys ----
def generate_keypair(bits=1024):
    """Return (public_key, private_key) as dictionaries."""
    e = 65537
    while True:
        p = _generate_prime(bits // 2)
        q = _generate_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) != 1:
            continue
        n = p * q
        d = pow(e, -1, phi)  # modular inverse (Python 3.8+)
        return {"n": n, "e": e}, {"n": n, "d": d}


def save_key(key, path):
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(path, "w") as f:
        json.dump({k: hex(v) for k, v in key.items()}, f, indent=2)


def load_key(path):
    with open(path) as f:
        return {k: int(v, 16) for k, v in json.load(f).items()}


# ------------------------------------------------------- sign and verify ----
def sha256_hex(message: bytes) -> str:
    return hashlib.sha256(message).hexdigest()


def _hash_to_int(message: bytes) -> int:
    return int.from_bytes(hashlib.sha256(message).digest(), "big")


def sign(message: bytes, private_key) -> str:
    """Sign with the PRIVATE key. Returns the signature as a hex string."""
    h = _hash_to_int(message)
    signature = pow(h, private_key["d"], private_key["n"])
    return hex(signature)


def verify(message: bytes, signature_hex: str, public_key) -> bool:
    """Verify with the PUBLIC key. True only if the signature matches."""
    try:
        signature = int(signature_hex, 16)
    except (TypeError, ValueError):
        return False
    recovered_hash = pow(signature, public_key["e"], public_key["n"])
    return recovered_hash == _hash_to_int(message)


if __name__ == "__main__":
    # tiny self-test
    pub, priv = generate_keypair()
    msg = b"hello"
    sig = sign(msg, priv)
    print("SHA-256      :", sha256_hex(msg))
    print("Signature    :", sig[:40] + "...")
    print("Valid?       :", verify(msg, sig, pub))
    print("Tampered ok? :", verify(b"hellO", sig, pub))
