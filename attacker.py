"""
attacker.py - a man-in-the-middle ("Mallory") for the simulation.

It sits between the client and the server as a TCP proxy:

    client  --->  attacker (port 9001)  --->  server (port 9000)

Modes
    passive : only reads the traffic (eavesdropping)
    tamper  : changes the text of DATA messages on the way through
    replay  : captures a signed DATA message and sends it a second time

The attacker does NOT have Alice's private key, so it cannot produce a
valid signature for anything it changes.

Run on its own:   python attacker.py --mode tamper
"""

import argparse
import socket
import threading

from protocol import log, recv_msg, send_msg

FORGED_TEXT = "Transfer Rs.90000 to Mallory"


class Attacker:
    def __init__(self, server_port, mode="passive", host="127.0.0.1",
                 listen_port=9001, server_host="127.0.0.1"):
        self.mode = mode
        self.host = host
        self.port = listen_port
        self.server_addr = (server_host, server_port)
        self.captured = []          # plaintext messages the attacker saw
        self.replay_result = None   # server's ACK to the replayed packet
        self._sock = None
        self._running = False

    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self.port = self._sock.getsockname()[1]
        self._sock.listen()
        self._running = True
        threading.Thread(target=self._accept_loop, daemon=True).start()
        log("ATTACKER", f"in the middle on port {self.port} "
                        f"-> server port {self.server_addr[1]}, mode={self.mode}")

    def stop(self):
        self._running = False
        if self._sock:
            self._sock.close()

    def _accept_loop(self):
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                break
            threading.Thread(target=self._relay, args=(conn,), daemon=True).start()

    def _relay(self, client):
        """The protocol is strict request/response, so relay one pair at a time."""
        replayed = False
        try:
            server = socket.create_connection(self.server_addr)
        except OSError:
            log("ATTACKER", "cannot reach the server")
            client.close()
            return

        with client, server:
            while True:
                pkt = recv_msg(client)
                if pkt is None:
                    break

                is_data = pkt.get("type") == "DATA"
                if is_data:
                    self.captured.append(pkt["message"])
                    log("ATTACKER", f"intercepted: \"{pkt['message']}\"")
                    if self.mode == "tamper":
                        pkt["message"] = FORGED_TEXT
                        log("ATTACKER", f"changed it to: \"{FORGED_TEXT}\" "
                                        "(cannot re-sign: no private key)")

                send_msg(server, pkt)
                if pkt.get("type") == "BYE":
                    break
                reply = recv_msg(server)
                if reply is None:
                    break

                if is_data and self.mode == "replay" and not replayed:
                    replayed = True
                    log("ATTACKER", "replaying the same signed packet again")
                    send_msg(server, pkt)
                    self.replay_result = recv_msg(server)
                    if self.replay_result:
                        log("ATTACKER", "server answered the replay: "
                                        f"{self.replay_result['status']} "
                                        f"({self.replay_result['reason']})")

                send_msg(client, reply)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Man-in-the-middle proxy")
    parser.add_argument("--mode", choices=["passive", "tamper", "replay"],
                        default="tamper")
    parser.add_argument("--listen", type=int, default=9001)
    parser.add_argument("--server-port", type=int, default=9000)
    args = parser.parse_args()

    attacker = Attacker(args.server_port, mode=args.mode, listen_port=args.listen)
    attacker.start()
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        attacker.stop()
        print("\nattacker stopped")
