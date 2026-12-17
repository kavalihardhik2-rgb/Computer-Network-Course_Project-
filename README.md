# Digital Signature and Authentication - Network Simulation

Computer Networks project, written in Python 3 (standard library only, nothing to install).

A client ("Alice") and a server ("Bob") talk over real TCP sockets on localhost.
Alice proves who she is with a challenge-response login and signs every message
with RSA. An attacker ("Mallory") sits in the middle and tries to read, change,
replay and forge messages. The simulation shows which attacks the signature stops.

## Two versions in this repository

| | Command-line simulation (original) | Web application (new) |
|---|---|---|
| Where | `*.py` in the root folder, unchanged | `webapp/` (Flask) and `frontend/` (React + Astryx) |
| Signatures | Textbook RSA written from scratch, 1024-bit | RSA-PSS, 2048-bit, signed in the browser with WebCrypto |
| Login | Signed nonce over TCP | Signed one-time challenge (60 s expiry), no passwords |
| Mallory | TCP proxy: passive, tamper, replay | Simulated network: off, passive, intercept; tamper, replay, impersonation from a dashboard |
| Run | `python demo.py` | `pip install -r requirements.txt` then `python -m webapp`, open http://localhost:5000 |

### Run the web application

```
pip install -r requirements.txt
python -m webapp
```

Open **http://localhost:5000** (use `localhost`, not the IP address: browsers only allow
WebCrypto signing on `https://` pages or on `localhost`). The built frontend is already in
`webapp/static`, so Node.js is only needed if you change the frontend
(`cd frontend && npm install && npm run build`).

For the demo, open three tabs. Each tab keeps its own login, so register a Sender (Alice),
a Receiver (Bob) and an Attacker (Mallory), one per tab.

### Run the tests

```
pip install -r requirements-dev.txt
python -m playwright install chromium      # only for the browser test
python -m pytest -v
```

More documentation is in [`docs/`](docs): project overview, system architecture, security
design, API reference, development guide and the testing report.

The sections below describe the original command-line simulation.

## 1. Objectives

1. Implement a digital signature scheme (RSA + SHA-256) from first principles.
2. Authenticate a client over a network without sending any password.
3. Show that signatures give integrity, authentication and non-repudiation.
4. Simulate attacks (eavesdropping, tampering, replay, impersonation) and record the result.

## 2. Project plan

| Phase | Work | Output |
|-------|------|--------|
| 1. Study | Public-key cryptography, hashing, RSA, challenge-response | Theory section of report |
| 2. Design | Message format, handshake, threat model | Sections 4 and 5 below |
| 3. Crypto module | Prime generation, key generation, sign, verify | `crypto_utils.py` |
| 4. Network module | TCP framing, server, client | `protocol.py`, `server.py`, `client.py` |
| 5. Attack module | Man-in-the-middle proxy with 3 modes | `attacker.py` |
| 6. Simulation | Five scenarios run automatically | `demo.py` |
| 7. Testing | Compare expected and observed result per scenario | Results table (section 7) |
| 8. Report | Screenshots of the demo output, conclusion, future work | Final report / viva |

## 3. Files

| File | Role |
|------|------|
| `crypto_utils.py` | RSA key generation (Miller-Rabin primes), SHA-256, sign, verify |
| `protocol.py` | Length-prefixed JSON messages over TCP; what bytes get signed |
| `server.py` | Verifier: issues the challenge, checks signatures, detects replays |
| `client.py` | Signer: answers the challenge, signs and sends messages |
| `attacker.py` | Man-in-the-middle proxy: `passive`, `tamper`, `replay` |
| `keygen.py` | Creates a key pair on disk for the multi-terminal demo |
| `demo.py` | Runs all five scenarios and prints the summary table |

## 4. How it works

### Digital signature

```
Key generation   p, q random primes      n = p*q      phi = (p-1)(q-1)
                 e = 65537               d = e^-1 mod phi
                 public key (n, e)       private key (n, d)

Sign    (Alice, private key)    h = SHA-256(message)     s = h^d mod n
Verify  (Bob, public key)       h' = s^e mod n           valid if h' == SHA-256(message)
```

Only the private key can produce `s`, and anyone with the public key can check it.
Changing even one character of the message changes the hash, so the check fails.

### Protocol

```
Client (Alice)                                   Server (Bob)
     | ---- HELLO {user: "alice"} ------------------> |
     | <--- CHALLENGE {nonce} ----------------------- |   fresh random nonce
     | ---- AUTH {sign("AUTH|alice|nonce")} --------> |   verify with Alice's public key
     | <--- AUTH_OK / AUTH_FAIL --------------------- |
     |                                                |
     | ---- DATA {seq, message,                       |
     |           sign("DATA|nonce|seq|message")} ---> |   verify signature, check seq
     | <--- ACK {ACCEPTED / REJECTED, reason} ------- |
     | ---- BYE ------------------------------------> |
```

Each message on the wire is a 4-byte length followed by a JSON body.

- **Authentication**: the server sends a new random nonce every session, so an old
  login signature is useless. No password or private key ever crosses the network.
- **Integrity**: the signature covers the message text.
- **Replay protection**: the signature also covers the session nonce and a sequence
  number. The server rejects any sequence number it has already accepted, and a packet
  from an old session fails because the nonce is different.

## 5. Threat model

The attacker controls the network path (can read, modify, drop, and re-send packets)
and knows all public keys. The attacker does not have Alice's private key.

## 6. How to run

Needs Python 3.8 or newer.

### One command (recommended for the demo)

```
python demo.py
```

### Separate terminals (shows it as a real network application)

```
Terminal 1:   python keygen.py alice
              python server.py

Terminal 2:   python attacker.py --mode tamper        (or passive / replay)

Terminal 3:   python client.py --user alice --port 9001 "Transfer Rs.500 to Bob"
```

Port 9000 is the server, port 9001 is the attacker. Use `--port 9000` in the client
to talk to the server directly. Run the client with no message to type messages
interactively. To try impersonation, run `python keygen.py mallory` and then
`python client.py --user alice --key keys/mallory_private.json "hello"`.

To run across two computers, start the server with the host changed to `0.0.0.0`
in `server.py` and pass `--host <server IP>` to the client.

## 7. Results

| # | Scenario | What the attacker does | Result | Security property shown |
|---|----------|------------------------|--------|-------------------------|
| 1 | Normal | nothing | Messages accepted | Authentication, integrity |
| 2 | Eavesdropping | reads the traffic | Accepted, attacker can read the text | Signatures do not give confidentiality |
| 3 | Tampering | changes the message text | Rejected: invalid signature | Integrity |
| 4 | Replay | sends a captured packet again | Copy rejected: sequence number already used | Freshness |
| 5 | Impersonation | signs the challenge with her own key | Authentication fails | Authentication |

## 8. Limitations and future work

- **Textbook RSA, 1024-bit keys.** Fine for learning, not for real use. Real systems
  use RSA-PSS padding with 2048-bit or larger keys, or ECDSA / Ed25519.
- **No encryption.** Scenario 2 shows messages are readable. Adding AES or TLS would
  give confidentiality.
- **Public keys are pre-registered.** The server is assumed to already hold Alice's
  genuine public key. Real networks solve this with digital certificates signed by a
  Certificate Authority (PKI).
- **One-way authentication.** Only the client proves its identity. Mutual
  authentication would have the server sign a client nonce too.

## 9. Likely viva questions

**Why sign the hash and not the message?** The hash is a fixed 256 bits, so signing is
fast for any message length, and RSA can only sign numbers smaller than `n`.

**Why does the server need a nonce?** Without it, an attacker could record Alice's
login signature once and replay it forever.

**Difference between a digital signature and encryption?** Encryption hides the
content (confidentiality). A signature proves who sent it and that it was not changed
(authentication, integrity, non-repudiation). Signing uses the sender's private key;
encrypting uses the receiver's public key.

**What is non-repudiation?** Only Alice's private key can produce her signature, so
she cannot later deny sending a message the server accepted.

**Difference from a MAC (HMAC)?** A MAC uses one shared secret key, so either side
could have created it. A signature uses a key pair, so only the signer could have.

**Where is this used?** TLS/HTTPS certificates, SSH key login, signed software
updates, Aadhaar eSign and DSC tokens, email signing (DKIM, S/MIME).
