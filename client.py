"""
client.py - the signer ("Alice").

1. Proves its identity by signing the server's challenge nonce.
2. Signs every message with its PRIVATE key before sending it.

Run on its own:
    python client.py --user alice "Transfer Rs.500 to Bob"
    python client.py --user alice              (type messages interactively)
    python client.py --user alice --port 9001  (send through the attacker)
"""

import argparse
import os
import socket

from crypto_utils import load_key, sha256_hex, sign
from protocol import auth_payload, data_payload, log, recv_msg, send_msg


def run_client(user, private_key, messages, host="127.0.0.1", port=9000,
               label="CLIENT"):
    """
    Connect, authenticate as `user`, send each message signed.
    Returns {"authenticated": bool, "results": [(message, status, reason), ...]}
    """
    outcome = {"authenticated": False, "results": []}

    with socket.create_connection((host, port)) as sock:
        # ---- Phase 1: authentication ----
        send_msg(sock, {"type": "HELLO", "user": user})
        challenge = recv_msg(sock)
        if not challenge or challenge.get("type") != "CHALLENGE":
            log(label, "no challenge received")
            return outcome
        nonce = challenge["nonce"]
        log(label, f"got challenge nonce {nonce}, signing it with private key")

        send_msg(sock, {"type": "AUTH",
                        "signature": sign(auth_payload(user, nonce), private_key)})
        reply = recv_msg(sock)
        if not reply or reply.get("type") != "AUTH_OK":
            log(label, "server REFUSED authentication")
            return outcome
        outcome["authenticated"] = True
        log(label, f"authenticated as '{user}'")

        # ---- Phase 2: signed messages ----
        for seq, message in enumerate(messages, start=1):
            signed_bytes = data_payload(nonce, seq, message)
            signature = sign(signed_bytes, private_key)
            log(label, f"sending seq={seq} \"{message}\"")
            log(label, f"   SHA-256   = {sha256_hex(signed_bytes)[:32]}...")
            log(label, f"   signature = {signature[:34]}...")
            send_msg(sock, {"type": "DATA", "seq": seq,
                            "message": message, "signature": signature})

            ack = recv_msg(sock)
            if ack is None:
                log(label, "connection lost")
                break
            log(label, f"server says: {ack['status']} ({ack['reason']})")
            outcome["results"].append((message, ack["status"], ack["reason"]))

        send_msg(sock, {"type": "BYE"})
    return outcome


def _typed_messages():
    print("Type a message and press Enter (empty line to quit).")
    while True:
        try:
            line = input("> ").strip()
        except EOFError:
            return
        if not line:
            return
        yield line


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Signing client")
    parser.add_argument("--user", default="alice")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--key", help="private key file "
                        "(default: keys/<user>_private.json)")
    parser.add_argument("messages", nargs="*")
    args = parser.parse_args()

    key_path = args.key or os.path.join("keys", f"{args.user}_private.json")
    if not os.path.exists(key_path):
        raise SystemExit(f"{key_path} not found. Run:  python keygen.py {args.user}")

    run_client(args.user, load_key(key_path),
               args.messages or _typed_messages(),
               host=args.host, port=args.port)
