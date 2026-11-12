"""
protocol.py - the message format shared by the server, client and attacker.

TCP is a byte stream, so every message is "framed":

    +----------------------+---------------------------+
    | 4-byte length (big-  | JSON body (UTF-8)         |
    | endian, unsigned)    | e.g. {"type": "HELLO"...} |
    +----------------------+---------------------------+

Message types
    HELLO      client -> server   {"user"}
    CHALLENGE  server -> client   {"nonce"}
    AUTH       client -> server   {"signature"}       signature over AUTH|user|nonce
    AUTH_OK / AUTH_FAIL   server -> client
    DATA       client -> server   {"seq", "message", "signature"}
                                  signature over DATA|nonce|seq|message
    ACK        server -> client   {"seq", "status", "reason"}
    BYE        client -> server
"""

import json
import struct
import threading

_print_lock = threading.Lock()


def log(who, text):
    """Thread-safe print with a role label, e.g. [SERVER  ] ..."""
    with _print_lock:
        print(f"[{who:<8}] {text}", flush=True)


def send_msg(sock, obj):
    body = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack("!I", len(body)) + body)


def _recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return None  # connection closed
        data += chunk
    return data


def recv_msg(sock):
    """Return the next message as a dict, or None if the peer disconnected."""
    try:
        header = _recv_exact(sock, 4)
        if header is None:
            return None
        (length,) = struct.unpack("!I", header)
        body = _recv_exact(sock, length)
        if body is None:
            return None
        return json.loads(body.decode("utf-8"))
    except (OSError, ValueError):
        return None


# What exactly gets signed. Both sides must build these byte strings the same
# way, otherwise verification fails.
def auth_payload(user, nonce) -> bytes:
    return f"AUTH|{user}|{nonce}".encode("utf-8")


def data_payload(nonce, seq, message) -> bytes:
    # The session nonce and sequence number are signed together with the
    # message, so an old signed packet cannot be reused (replay protection).
    return f"DATA|{nonce}|{seq}|{message}".encode("utf-8")
