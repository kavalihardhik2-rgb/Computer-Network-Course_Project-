# Security design

## Threat model

Same as the original project: Mallory controls the network path. She can read, hold, change,
drop and re-send packets, and she knows every public key. She does not have anyone else's
private key. In the web version she is also a registered user with her own key pair.

Out of scope: an attacker who controls a user's browser or device, or the server itself.

## Weaknesses found in the original code

The command-line version is kept unchanged because it is a readable teaching implementation.
These are its weaknesses, and how the web version handles each one.

| # | Weakness in the original | Effect | Web version |
|---|---|---|---|
| 1 | Textbook RSA with no padding (`s = h^d mod n`) | Signatures are malleable and the scheme has no security proof | RSA-PSS with SHA-256 and a 32-byte salt |
| 2 | 1024-bit keys | Below the current 2048-bit minimum | 2048-bit keys; the server refuses anything smaller |
| 3 | `verify()` does not check that the signature is below n | `s + n` also verifies (confirmed by running it). The sequence-number check still rejects a replay, but the signature check alone does not | The `cryptography` library's PSS verification does the range checks |
| 4 | The challenge never expires and the socket has no timeout | A connection can wait forever holding a nonce | Challenges are one-time and expire after 60 seconds |
| 5 | `recv_msg` accepts a length field up to 4 GB | One client can make the server allocate unbounded memory | Flask rejects request bodies over 64 KB |
| 6 | Public keys are copied to the server by hand | Nothing proves the key belongs to the named user | Registration requires a signature by the new private key over `REGISTER\|user\|nonce` |
| 7 | Private keys are stored as plain JSON files | Anyone who can read the file can sign | Private keys are non-exportable WebCrypto keys in the browser's IndexedDB |

Suggested compatible fixes for the command-line version, if it is ever changed: add
`if not 0 < signature < public_key["n"]: return False` to `verify()`, cap the frame length in
`recv_msg`, set a socket timeout, and use 2048-bit keys in `keygen.py` and `demo.py`.

## Mechanisms in the web version

### Keys

- Generated in the browser: `crypto.subtle.generateKey` with RSA-PSS, modulus 2048,
  exponent 65537, SHA-256, and `extractable: false`. The browser refuses to export the
  private key, even to the page's own code (checked by the browser test).
- Stored in IndexedDB on that device. The server stores only the public key (PEM), its
  fingerprint (SHA-256 of the DER form) and timestamps.
- Replacement: the new key signs `ROTATE|user|nonce` while the user is logged in with the
  old one. The old key is marked `replaced` and no longer verifies anything.
- Revocation: the active key is marked `revoked` and all sessions end. The account is locked.

### Login (challenge-response)

1. `POST /api/auth/challenge` returns a 128-bit nonce from `secrets.token_hex`, bound to the
   username and purpose, valid for 60 seconds.
2. The browser signs `AUTH|user|nonce` with the private key.
3. `POST /api/auth/login` marks the challenge used (whatever the outcome), checks expiry,
   and verifies the signature against the user's active public key.
4. A failed signature for an existing user is logged as an impersonation attempt.
   Challenges are issued for unknown usernames too, so the endpoint does not reveal which
   accounts exist.

### Sessions

- 256-bit random token, sent as `Authorization: Bearer`, stored only as a SHA-256 hash on the
  server, valid for 2 hours, deleted on logout or key revocation.
- Kept in `sessionStorage`, so each tab has its own login. Because the token is not a cookie,
  cross-site request forgery does not apply. The trade-off is that script running in the page
  could read it, which is why the strict Content Security Policy below matters.

### Messages

- Signed payload: `DATA|sender|receiver|msg_id|message`. Including sender and receiver stops
  Mallory from re-addressing a message; `msg_id` is 16 random bytes.
- Bob's checks (`webapp/api.py`, `deliver()`), in the same order as `server.py`:
  1. the sender has an active public key,
  2. the RSA-PSS signature is valid for exactly the bytes that arrived,
  3. the message ID has not been accepted before.
- Accepted message IDs are stored permanently (a primary key), so a replay is refused at any
  time, not just within one session.

### Web protections

- Content Security Policy: scripts only from the site itself (`script-src 'self'`), no
  framing (`frame-ancestors 'none'`), no plugins. React escapes all text, and no page uses
  raw HTML insertion.
- `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
  `Cross-Origin-Opener-Policy: same-origin`, `Cache-Control: no-store` on API responses.
- SQL uses parameters everywhere. Inputs are validated: usernames `[a-z0-9_]{3,20}`, message
  IDs 32 hex characters, messages up to 1000 characters, request bodies up to 64 KB.
- Role checks on every protected endpoint: sender, receiver and attacker endpoints refuse the
  other roles with 403, and everything except registration and login needs a session (401).
- The event log and the history endpoint never contain message text or key material.

### Attack simulator boundary

Mallory's actions only operate on packets stored in this app's own database. The simulator
has no way to send traffic to other hosts.

## Deployment

- Use HTTPS. Browsers only allow WebCrypto on `https://` pages or `localhost`, and bearer
  tokens must not cross the network in plaintext.
- Run behind a production WSGI server (for example `gunicorn "webapp:create_app()"`) and a
  reverse proxy that terminates TLS, instead of Flask's development server.
- Add rate limiting on `/api/auth/*` at the proxy.

## Known limitations

- Messages are not encrypted (scenario 2 shows this on purpose).
- No PKI: a public key is trusted because its owner proved possession when registering.
- Losing the browser's key data locks the account; there is no recovery.
- The simulated network has one global mode shared by all attackers.
- A message signed just before a key replacement is rejected once the new key is active,
  because Bob verifies with the current key.
