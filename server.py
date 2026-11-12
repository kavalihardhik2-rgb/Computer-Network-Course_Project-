"""
server.py - the verifier ("Bob").

1. Authenticates each client with a challenge-response:
   sends a fresh random nonce, the client must sign it with its private key.
2. Verifies the digital signature on every data message and rejects
   anything that was altered, forged or replayed.

The server only ever holds PUBLIC keys.

Run on its own:   python server.py            (after python keygen.py alice)
"""

import argparse
import glob
import os
import secrets
import socket
import threading

from crypto_utils import load_key, verify
from protocol import auth_payload, data_payload, log, recv_msg, send_msg


class Server:
    def __init__(self, public_keys, host="127.0.0.1", port=9000):
        self.public_keys = public_keys      # {"alice": {"n":..., "e":...}}
        self.host = host
        self.port = port
        self._sock = None
        self._running = False

    # ------------------------------------------------------------ control --
    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self.port = self._sock.getsockname()[1]   # real port if 0 was given
        self._sock.listen()
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        log("SERVER", f"listening on {self.host}:{self.port}, "
                      f"registered users: {sorted(self.public_keys)}")

    def stop(self):
        self._running = False
        if self._sock:
            self._sock.close()

    def _accept_loop(self):
        while self._running:
            try:
                conn, addr = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr),
                             daemon=True).start()

    # ----------------------------------------------------- one connection --
    def _handle(self, conn, addr):
        with conn:
            # ---- Phase 1: authentication (challenge-response) ----
            hello = recv_msg(conn)
            if not hello or hello.get("type") != "HELLO":
                return
            user = str(hello.get("user"))
            log("SERVER", f"HELLO from {addr[0]}:{addr[1]} claiming to be '{user}'")

            nonce = secrets.token_hex(16)          # fresh for every session
            send_msg(conn, {"type": "CHALLENGE", "nonce": nonce})
            log("SERVER", f"sent challenge nonce {nonce}")

            auth = recv_msg(conn)
            public_key = self.public_keys.get(user)
            authenticated = (
                public_key is not None
                and auth is not None
                and auth.get("type") == "AUTH"
                and verify(auth_payload(user, nonce), auth.get("signature"), public_key)
            )
            if not authenticated:
                log("SERVER", f"AUTHENTICATION FAILED for '{user}' - closing connection")
                send_msg(conn, {"type": "AUTH_FAIL"})
                return
            log("SERVER", f"'{user}' authenticated (signature on nonce is valid)")
            send_msg(conn, {"type": "AUTH_OK"})

            # ---- Phase 2: signed messages ----
            last_seq = 0
            while True:
                pkt = recv_msg(conn)
                if pkt is None or pkt.get("type") == "BYE":
                    break
                if pkt.get("type") != "DATA":
                    continue

                seq = pkt.get("seq")
                message = pkt.get("message")
                signed_bytes = data_payload(nonce, seq, message)

                if not verify(signed_bytes, pkt.get("signature"), public_key):
                    status, reason = "REJECTED", "invalid signature (message altered or forged)"
                elif not isinstance(seq, int) or seq <= last_seq:
                    status, reason = "REJECTED", "replay detected (sequence number already used)"
                else:
                    status, reason = "ACCEPTED", "signature valid"
                    last_seq = seq

                log("SERVER", f"DATA seq={seq} \"{message}\" -> {status}: {reason}")
                send_msg(conn, {"type": "ACK", "seq": seq,
                                "status": status, "reason": reason})
            log("SERVER", f"session with '{user}' closed")


def load_public_keys(folder="keys"):
    keys = {}
    for path in glob.glob(os.path.join(folder, "*_public.json")):
        user = os.path.basename(path)[: -len("_public.json")]
        keys[user] = load_key(path)
    return keys


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Signature-verifying server")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--keys", default="keys", help="folder with *_public.json")
    args = parser.parse_args()

    registry = load_public_keys(args.keys)
    if not registry:
        raise SystemExit("No public keys found. Run:  python keygen.py alice")

    server = Server(registry, port=args.port)
    server.start()
    try:
        threading.Event().wait()      # run until Ctrl+C
    except KeyboardInterrupt:
        server.stop()
        print("\nserver stopped")
