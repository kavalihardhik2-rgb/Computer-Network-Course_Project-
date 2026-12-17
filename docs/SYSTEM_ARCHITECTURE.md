# System architecture

## Overview

```
 Browser tab: Alice           Browser tab: Mallory          Browser tab: Bob
 (React + WebCrypto)          (React + WebCrypto)           (React + WebCrypto)
   private key in IndexedDB     private key in IndexedDB      private key in IndexedDB
        |                              |                             |
        |  HTTPS / localhost: JSON API, bearer token per tab        |
        v                              v                             v
 +---------------------------------------------------------------------------+
 |  Flask (webapp/)                                                          |
 |   auth.py     register, challenge-response login, sessions, keys          |
 |   api.py      messages, simulated network, attacks, Bob's verification,   |
 |               statistics, events, history                                 |
 |   signatures.py  RSA-PSS verify, payload formats, fingerprints            |
 |   db.py       SQLite schema                                               |
 +---------------------------------------------------------------------------+
                                       |
                                 SQLite database
                    (users, public keys, challenges, sessions,
                     packets, accepted message IDs, events, network)
```

The original command-line programs (`client.py`, `server.py`, `attacker.py`, `demo.py`,
`crypto_utils.py`, `protocol.py`, `keygen.py`) sit beside this and are not used by it.

## Mapping from the original components

| Original | Web application | Notes |
|---|---|---|
| `crypto_utils.generate_keypair` | `frontend/src/lib/crypto.ts` `generateKeyPair` | Key made in the browser, RSA-PSS 2048-bit, not exportable |
| `crypto_utils.sign` | `crypto.ts` `sign` (WebCrypto) | Signing happens in the browser only |
| `crypto_utils.verify` | `webapp/signatures.py` `verify` | Server side; Bob's browser can also verify (`crypto.ts` `verify`) |
| `protocol.auth_payload` `AUTH\|user\|nonce` | Same string in `signatures.py` and `crypto.ts` | Unchanged format |
| `protocol.data_payload` `DATA\|nonce\|seq\|message` | `DATA\|sender\|receiver\|msg_id\|message` | Sender and receiver added; random message ID replaces session nonce + sequence number |
| `server.py` challenge | `POST /api/auth/challenge` | Nonce is now one-time and expires after 60 s |
| `server.py` verification order | `api.deliver()` | Same order: signature first, then replay check |
| `attacker.py` modes passive, tamper, replay | Network modes off, passive, intercept + actions forward, tamper, replay | Tamper and replay are separate actions on held or captured packets |
| Scenario 5 (wrong key) | Mallory's impersonation card calls the real login endpoint | Logged as an impersonation event |
| `keygen.py` key files | IndexedDB in each browser | No private key file on disk |

## Message flow

1. Alice's browser builds `DATA|alice|bob|<msg_id>|<text>`, where `msg_id` is 16 random bytes
   in hex, shows its SHA-256 hash, and signs it with RSA-PSS.
2. `POST /api/messages` stores the packet. What happens next depends on the network mode:
   - `off`: Bob verifies at once.
   - `passive`: the packet is marked as captured (an eavesdrop event), then Bob verifies.
   - `intercept`: the packet is captured and held until Mallory forwards or tampers with it.
     Switching interception off delivers anything still held.
3. `deliver()` (Bob) rebuilds the payload from what arrived, looks up the sender's active
   public key, verifies the signature and checks that the message ID was not accepted
   before. It records the verdict, the hash of what arrived and the key fingerprint used.
4. Every step writes an event (`message_sent`, `eavesdrop`, `tamper`, `replay`,
   `message_accepted`, `message_rejected`, ...). The statistics are counted from the
   packets and events tables.

## Frontend structure

```
frontend/src/
  main.tsx              theme (light/dark), link provider, session provider
  App.tsx               routes, role checks, side navigation (Astryx AppShell + SideNav)
  lib/crypto.ts         WebCrypto keys, sign, verify, hashes, IndexedDB key store
  lib/api.ts            fetch wrapper, per-tab session token, response types
  lib/session.tsx       register, login, logout, key replacement and revocation
  lib/router.tsx        minimal client-side router
  lib/usePoll.ts        polling hook
  components/NetworkView.tsx   Alice -> network -> Bob diagram and step list
  components/common.tsx        page frame, badges, monospace blocks
  pages/                Landing, Auth, Alice, Bob, Mallory, Monitor, LiveNetwork, History, Keys
```

Pages started from Astryx templates: `centered-hero` (landing), `login-card` (sign in),
`shell-side-nav` (app frame) and `dashboard` (security overview). The theme is Astryx
`neutral`. `npm run build` writes the site to `webapp/static`, which Flask serves.

## Why these choices

- **Flask and SQLite**: the original project is Python, and Flask plus the `cryptography`
  package are the only two dependencies. SQLite needs no server.
- **Signing in the browser**: the prompt required that private keys never reach the server.
  WebCrypto can create keys that even the page's own JavaScript cannot export.
- **RSA-PSS**: it is the padded, secure form of RSA. The original textbook RSA stays in the
  command-line version, where its maths is meant to be read.
- **A random message ID instead of a session sequence number**: messages in the web version
  can be held by Mallory and delivered out of order, which a sequence number would reject.
  Bob keeps every accepted message ID, so a copy is refused at any time.
- **Per-tab sessions**: the token is in `sessionStorage`, so Alice, Bob and Mallory can be
  demonstrated in three tabs of one browser.
