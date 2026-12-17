# API documentation

All endpoints take and return JSON. Protected endpoints need
`Authorization: Bearer <token>`. Errors return `{"error": "<reason>"}` with status 400
(bad input), 401 (not logged in, or a failed signature check), 403 (wrong role),
404, 409 (conflict) or 413 (body over 64 KB).

Times are Unix timestamps in seconds. Signatures are base64 RSA-PSS (SHA-256, salt 32 bytes).

## Authentication

### `POST /api/auth/challenge`
Get a one-time nonce (valid 60 seconds).

| purpose | Body | Notes |
|---|---|---|
| `register` | `username`, `role` (`sender`, `receiver`, `attacker`), `public_key` (PEM, RSA ≥ 2048) | 409 if the name is taken |
| `login` | `username` | Issued for any valid name |
| `rotate` | `public_key` | Needs a session |

Response: `{"nonce", "username", "expires_at", "expires_in"}`

### `POST /api/auth/register`
Body: `username`, `nonce`, `signature` over `REGISTER|username|nonce` made with the new key.
Response: `{"token", "user"}` where `user` is `{"username", "role", "key": {"fingerprint", "created_at"}}`.

### `POST /api/auth/login`
Body: `username`, `nonce`, `signature` over `AUTH|username|nonce`.
Response: `{"token", "user"}`. On failure 401 with one of: `unknown challenge`,
`challenge already used`, `challenge expired`,
`signature does not match <user>'s registered public key`, `no active key for this user`.
If the request carries an attacker's session, the failed attempt is logged with that attacker
as the actor.

### `POST /api/auth/logout` (session)
Ends the current session.

### `GET /api/auth/me` (session)
Response: `{"user"}`.

## Keys

### `GET /api/keys` (session)
The caller's key history: `{"keys": [{"fingerprint", "status", "created_at", "ended_at"}]}`.

### `GET /api/keys/<username>` (session)
A user's active public key: `{"username", "public_key", "fingerprint", "created_at"}`.

### `POST /api/keys/rotate` (session)
Body: `nonce` (from a `rotate` challenge), `signature` over `ROTATE|username|nonce` by the new key.
Response: `{"user"}` with the new fingerprint.

### `POST /api/keys/revoke` (session)
Revokes the active key and ends all of the user's sessions.

## Messages

### `GET /api/receivers` (sender)
`{"receivers": [{"username", "fingerprint"}]}`

### `POST /api/messages` (sender)
Body: `receiver`, `msg_id` (32 lowercase hex), `message` (1–1000 characters),
`signature` over `DATA|sender|receiver|msg_id|message`.
Response 201: `{"packet": {"id", "msg_id", "receiver", "message", "hash", "signature",
"sent_at", "state", "status", "reason"}}`. `state` is `held` if Mallory is intercepting,
otherwise `delivered` with Bob's `status` (`ACCEPTED` or `REJECTED`) and `reason`.

### `GET /api/messages/sent` (sender)
The caller's messages with Bob's answer. Shows the text the sender wrote, even if it was
changed in transit.

### `GET /api/messages/inbox` (receiver)
Delivered packets for the caller: `id, msg_id, sender, receiver, message, signature, sent_at,
delivered_at, status, reason, received_hash, key_fingerprint`.

Rejection reasons: `sender has no active public key`,
`invalid signature (message altered or forged)`, `replay detected (message ID already used)`.

## Network and attacks

### `GET /api/network` (session)
`{"mode": "off" | "passive" | "intercept", "set_by", "updated_at"}`

### `PUT /api/network` (attacker)
Body: `{"mode"}`. Leaving `intercept` delivers every held packet.

### `GET /api/attacks/traffic` (attacker)
Captured packets, including plaintext, signature, `original_message` for tampered ones,
`attack` (`none`, `tamper`, `replay`), `replay_of` and Bob's verdict.

### `POST /api/attacks/<id>/forward` (attacker)
Deliver a held packet unchanged.

### `POST /api/attacks/<id>/tamper` (attacker)
Body: `{"message"}`. Replaces the text of a held packet, keeps the original signature, delivers it.

### `POST /api/attacks/<id>/replay` (attacker)
Sends a copy of a captured, delivered packet to Bob as a new packet.

Each returns `{"packet"}` with Bob's verdict. 404 if the packet was not captured, 409 if it is
in the wrong state.

## Monitoring

### `GET /api/stats` (session)
```
{"counts": {"transmitted", "accepted", "rejected", "held", "tamper", "tamper_detected",
            "replay", "replay_detected", "impersonation", "eavesdrop", "users"},
 "timeline": [{"minute", "accepted", "rejected", "attacks"}]}   // last 30 minutes
```

### `GET /api/events?limit=50` (session)
`{"events": [{"id", "created_at", "type", "actor", "target", "packet_id", "detail"}]}`.
Types: `key_registered`, `login`, `login_failed`, `impersonation`, `message_sent`,
`eavesdrop`, `tamper`, `replay`, `message_accepted`, `message_rejected`, `network_mode`,
`key_replaced`, `key_revoked`. No message text is stored in events.

### `GET /api/history` (session)
`{"history": [{"id", "msg_id", "sender", "receiver", "sent_at", "delivered_at", "state",
"hash", "status", "reason", "attack", "captured", "replay_of"}]}`. No message text, no signature.
