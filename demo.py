"""
demo.py - runs the whole simulation in one go.

    python demo.py

Starts the server, then plays five scenarios on localhost and prints a
summary table at the end.
"""

import time

from attacker import Attacker
from client import run_client
from crypto_utils import generate_keypair
from server import Server

MESSAGE = "Transfer Rs.500 to Bob"


def banner(title):
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def settle():
    time.sleep(0.3)   # let background threads finish printing


def main():
    banner("SETUP: generating RSA key pairs")
    alice_public, alice_private = generate_keypair(1024)
    _, mallory_private = generate_keypair(1024)
    print("Alice   : key pair created, public key registered with the server")
    print("Mallory : has her own key pair, but NOT Alice's private key")

    server = Server({"alice": alice_public}, port=0)   # port 0 = any free port
    server.start()
    summary = []

    # 1 ------------------------------------------------------------------
    banner("SCENARIO 1: normal communication (no attacker)")
    out = run_client("alice", alice_private, [MESSAGE, "Meeting at 5 pm"],
                     port=server.port)
    ok = out["authenticated"] and all(s == "ACCEPTED" for _, s, _ in out["results"])
    summary.append(("1. Normal communication", "messages accepted",
                    "accepted" if ok else "NOT accepted", ok))
    settle()

    # 2 ------------------------------------------------------------------
    banner("SCENARIO 2: eavesdropping (attacker only listens)")
    mitm = Attacker(server.port, mode="passive", listen_port=0)
    mitm.start()
    out = run_client("alice", alice_private, [MESSAGE], port=mitm.port)
    ok = (out["results"] and out["results"][0][1] == "ACCEPTED"
          and MESSAGE in mitm.captured)
    summary.append(("2. Eavesdropping", "accepted, but attacker can read it",
                    "accepted, attacker read it" if ok else "unexpected", ok))
    print("   NOTE: a signature gives integrity and authenticity, not secrecy.")
    mitm.stop()
    settle()

    # 3 ------------------------------------------------------------------
    banner("SCENARIO 3: tampering (attacker changes the message)")
    mitm = Attacker(server.port, mode="tamper", listen_port=0)
    mitm.start()
    out = run_client("alice", alice_private, [MESSAGE], port=mitm.port)
    ok = bool(out["results"]) and out["results"][0][1] == "REJECTED"
    summary.append(("3. Message tampering", "rejected",
                    "rejected" if ok else "ACCEPTED (bad!)", ok))
    mitm.stop()
    settle()

    # 4 ------------------------------------------------------------------
    banner("SCENARIO 4: replay (attacker re-sends a captured signed message)")
    mitm = Attacker(server.port, mode="replay", listen_port=0)
    mitm.start()
    out = run_client("alice", alice_private, [MESSAGE], port=mitm.port)
    ok = (bool(out["results"]) and out["results"][0][1] == "ACCEPTED"
          and mitm.replay_result is not None
          and mitm.replay_result["status"] == "REJECTED")
    summary.append(("4. Replay attack", "original accepted, copy rejected",
                    "copy rejected" if ok else "copy ACCEPTED (bad!)", ok))
    mitm.stop()
    settle()

    # 5 ------------------------------------------------------------------
    banner("SCENARIO 5: impersonation (Mallory claims to be Alice)")
    out = run_client("alice", mallory_private, ["Give Mallory admin access"],
                     port=server.port, label="MALLORY")
    ok = not out["authenticated"]
    summary.append(("5. Impersonation", "authentication fails",
                    "authentication failed" if ok else "LOGGED IN (bad!)", ok))
    settle()

    server.stop()

    # summary ------------------------------------------------------------
    banner("SUMMARY")
    print(f"{'Scenario':<26}{'Expected':<36}{'Observed':<28}Result")
    print("-" * 96)
    for name, expected, observed, passed in summary:
        print(f"{name:<26}{expected:<36}{observed:<28}{'PASS' if passed else 'FAIL'}")
    print()


if __name__ == "__main__":
    main()
