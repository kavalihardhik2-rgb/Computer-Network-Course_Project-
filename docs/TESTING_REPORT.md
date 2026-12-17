# Testing report

Run on 17 December 2026: Python 3.13, Flask 3.1, cryptography 50.0, Chrome via Playwright 1.63,
Node 22, Astryx 0.7.27.

```
python -m pytest -v
18 passed in 34.28s        (from a clean copy of the delivered zip)
```

One fault was found and fixed in the test helpers during this run: the shared key pool
picked keys at random, so two users in one test could occasionally get the same key and
test 4 could fail. Keys are now handed out in turn, so users in the same test always have
different keys. The API tests then passed six runs in a row.

## Mandatory test cases

| # | Requirement | Test | Result |
|---|---|---|---|
| 1 | Alice signs a message and Bob verifies it | `test_1_alice_signs_and_bob_verifies` | Pass |
| 2 | Bob rejects a message modified by Mallory | `test_2_bob_rejects_message_tampered_by_mallory` | Pass |
| 3 | Bob rejects a replayed message | `test_3_bob_rejects_replayed_message` | Pass |
| 4 | Bob rejects Mallory's impersonation attempt | `test_4_bob_rejects_mallory_impersonating_alice` | Pass |
| 5 | Mallory can read plaintext without encryption | `test_5_mallory_reads_plaintext_without_encryption`, `test_5b_nothing_captured_when_mallory_is_off` | Pass |
| 6 | Invalid signatures are rejected | `test_6_invalid_signatures_are_rejected` (wrong text, garbage, bad base64, signed for another receiver) | Pass |
| 7 | Expired challenges are rejected | `test_7_expired_challenge_is_rejected`, `test_7b_challenge_cannot_be_reused` | Pass |
| 8 | Duplicate message IDs are rejected | `test_8_duplicate_message_ids_are_rejected` | Pass |
| 9 | Unauthorized users cannot reach dashboards | `test_9_unauthorized_users_cannot_reach_dashboards` (no token, forged token, wrong role, after logout) | Pass |
| 10 | Private keys never appear in requests or logs | `test_10_private_keys_never_leave_the_browser` (API) and the browser test | Pass |

## Other tests

| Test | What it checks | Result |
|---|---|---|
| `test_registration_needs_proof_of_key_ownership` | A key cannot be registered without a signature from its private key | Pass |
| `test_small_keys_are_refused` | 1024-bit keys are refused | Pass |
| `test_key_replacement_and_revocation` | Old key stops working after replacement; revocation ends sessions and locks the account | Pass |
| `test_stats_come_from_real_events` | Dashboard counts match the actions taken, starting from zero | Pass |
| `test_original_demo_all_scenarios_pass` | The unchanged `demo.py` still passes all five scenarios | Pass |
| `test_three_tabs_full_scenario` | Full run in a real browser (below) | Pass |

## How the API tests sign

The tests use a `Browser` helper (`tests/conftest.py`) that holds a real RSA private key and
signs with RSA-PSS, SHA-256 and a 32-byte salt, exactly like the frontend. Nothing is mocked:
requests go through the Flask app and the real verification code.

## Checking that the tests can fail

Two deliberate faults were introduced and then removed:

- `verify()` changed to always return true: 6 tests failed (tampering, impersonation,
  invalid signatures, proof of key ownership, key replacement, statistics).
- The replay check disabled: tests 3 and 8 failed.

## End-to-end browser test

`tests/test_e2e_browser.py` starts the real server and one Chrome browser with three tabs:

1. Registers `bob` (Receiver), `mallory` (Attacker) and `alice` (Sender) through the UI.
2. Reloads Bob's tab to confirm each tab keeps its own login.
3. Opens Alice's stored private key from IndexedDB: `extractable` is false and
   `crypto.subtle.exportKey` is refused.
4. Scenario 1: Alice sends a message, Bob's inbox shows it accepted.
5. Scenario 2: Mallory switches to Passive, Alice sends, Mallory sees the plaintext.
6. Scenario 4: Mallory replays that packet, the page reports it rejected as already used.
7. Scenario 3: Mallory switches to Intercept, edits the held packet, the page reports it
   rejected with an invalid signature.
8. Scenario 5: Mallory tries to log in as alice, the server refuses.
9. Bob re-verifies in his browser: the tampered message fails, the genuine one passes.
10. The security overview shows exactly: 4 transmitted, 2 accepted, 2 rejected, tampering
    1 / 1, replays 1 / 1, 1 impersonation attempt, 2 eavesdropped packets.
11. Live network, history (including "copy of #2") and key pages load; a sender opening the
    attacker's page is sent back to their own dashboard.
12. Every request body the browser sent is checked: no private key material, exactly three
    public keys (one per registration), and no Content Security Policy errors.

Screenshots of every page were reviewed at 1366×900 and 390×844 (phone), in light and dark mode.

## Frontend checks

- `npm run build` (TypeScript type check and Vite build): no errors.
- `npx astryx doctor --built ../webapp/static`: 26 passed, 0 warnings, 0 failures.
- `npx astryx doctor --built .` (source): one warning with 4 deliberate exceptions, listed in
  `DEVELOPMENT_GUIDE.md`.

## Not tested

- Browsers other than Chrome/Chromium (WebCrypto RSA-PSS and storing CryptoKeys in IndexedDB
  are standard, but Firefox and Safari were not run).
- Load or concurrency beyond a few users.
- Deployment behind HTTPS and a production WSGI server.
