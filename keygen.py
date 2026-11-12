"""
keygen.py - create an RSA key pair for a user.

    python keygen.py alice

writes  keys/alice_private.json  (stays with the client, never shared)
        keys/alice_public.json   (registered with the server)
"""

import os
import sys

from crypto_utils import generate_keypair, save_key

if __name__ == "__main__":
    user = sys.argv[1] if len(sys.argv) > 1 else "alice"
    print(f"Generating 1024-bit RSA key pair for '{user}' ...")
    public_key, private_key = generate_keypair(1024)
    save_key(private_key, os.path.join("keys", f"{user}_private.json"))
    save_key(public_key, os.path.join("keys", f"{user}_public.json"))
    print(f"Saved keys/{user}_private.json and keys/{user}_public.json")
