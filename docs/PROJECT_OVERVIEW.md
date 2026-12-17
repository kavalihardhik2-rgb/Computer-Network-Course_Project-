# Project overview

## What the project shows

When two computers talk over a network, the receiver cannot tell from the network alone
who sent a message or whether it was changed on the way. This project shows how digital
signatures answer both questions, and what they do not do.

Three roles are kept from the original project:

| Role | Original program | Web application |
|---|---|---|
| Alice, sender | `client.py` | Sender dashboard (`/app/send`) |
| Bob, receiver and verifier | `server.py` | Receiver dashboard (`/app/inbox`), verification in `webapp/api.py` |
| Mallory, attacker | `attacker.py` | Attack lab (`/app/attack`) and the simulated network |

The five scenarios are the same in both versions:

| # | Scenario | Result | Property shown |
|---|---|---|---|
| 1 | Normal | Accepted | Authentication, integrity |
| 2 | Eavesdropping | Accepted, but Mallory reads the text | Signatures do not give confidentiality |
| 3 | Tampering | Rejected: invalid signature | Integrity |
| 4 | Replay | Rejected: message ID (or sequence number) already used | Freshness |
| 5 | Impersonation | Login refused | Authentication |

## The original implementation (unchanged)

The command-line version in the root folder uses only the Python standard library.
`crypto_utils.py` generates 1024-bit RSA keys with Miller-Rabin primes and signs with
textbook RSA (`s = SHA-256(m)^d mod n`). `server.py` sends a random nonce, the client signs
it, and every data message is signed together with the nonce and a sequence number.
`attacker.py` is a TCP proxy, and `demo.py` runs all five scenarios. All of this still
works: `tests/test_original_demo.py` runs `demo.py` and checks that all five pass.

## What the upgrade adds

Implemented and tested:

- A Flask backend with SQLite storage (`webapp/`) and a React frontend built with the
  Astryx design system (`frontend/`), with light and dark themes and layouts for phone,
  tablet and desktop.
- Registration and login with no passwords: the browser makes an RSA-PSS 2048-bit key
  pair, proves it owns the key by signing a challenge, and logs in by signing a one-time
  challenge that expires after 60 seconds.
- Private keys that never leave the browser: they are generated as non-exportable
  WebCrypto keys and stored in IndexedDB on that device. The server stores public keys only.
- Key fingerprints, creation times, key replacement and key revocation.
- Sender, receiver and attacker dashboards. Bob can also re-run the verification in his own
  browser with the sender's registered public key.
- A simulated network that Mallory can switch between off, passive (eavesdrop) and
  intercept, with tampering, replay and impersonation attacks that run against the real
  verification code.
- A packet journey visualization (Alice, network, Mallory, Bob) driven by each packet's
  real state.
- A security overview with counts and a chart computed from stored packets and events,
  a recent events log, a live network page and a communication history.
- Automated tests: 16 API tests (including the 10 mandatory cases), the original demo,
  and an end-to-end test in a real browser with three tabs.

Not implemented (possible future work):

- Message encryption. On purpose, scenario 2 still shows that signatures do not hide text.
- Certificates from a Certificate Authority. Public keys are trusted because the owner
  proved possession at registration, not because a third party vouched for them.
- Key backup or recovery. A key lost from the browser cannot be recovered; the account
  must be registered again.
- PostgreSQL. The app uses SQLite, which is enough for a single-server demo.
- Push updates. Dashboards poll the server every 2 to 3 seconds.
- Rate limiting of login attempts.
