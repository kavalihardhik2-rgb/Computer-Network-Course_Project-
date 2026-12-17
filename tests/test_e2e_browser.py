"""
End-to-end test in a real browser (Chromium via Playwright).

Alice, Bob and Mallory each get their own tab in ONE browser, register through
the UI, and play all five scenarios. Every request body the browser sends is
recorded and checked for private key material.

Needs:  pip install playwright && python -m playwright install chromium
        (or a Chrome at /usr/bin/google-chrome), and a built frontend
        (cd frontend && npm run build). Skipped otherwise.

Set E2E_SCREENSHOTS=<folder> to save screenshots of every page.
"""

import os
import re
import threading

import pytest
from werkzeug.serving import make_server

from webapp import STATIC, create_app

playwright_api = pytest.importorskip("playwright.sync_api")
CHROME = "/usr/bin/google-chrome"
SHOTS = os.environ.get("E2E_SCREENSHOTS")

pytestmark = pytest.mark.skipif(not os.path.isfile(os.path.join(STATIC, "index.html")),
                                reason="frontend not built")


@pytest.fixture
def server(tmp_path):
    app = create_app({"DATABASE": str(tmp_path / "e2e.db")})
    srv = make_server("127.0.0.1", 0, app, threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://localhost:{srv.server_port}", app
    srv.shutdown()


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, f"{name}.png"), full_page=True)


def register(page, base, username, role_label):
    page.goto(f"{base}/register")
    page.get_by_label("Username").fill(username)
    page.get_by_role("combobox", name="Role").click()
    page.get_by_role("option", name=role_label).click()
    page.get_by_role("button", name="Generate key and register").click()


def test_three_tabs_full_scenario(server):
    base, app = server
    sent_bodies = []
    console_errors = []
    with playwright_api.sync_playwright() as p:
        launch = {"executable_path": CHROME} if os.path.exists(CHROME) else {}
        browser = p.chromium.launch(**launch)
        ctx = browser.new_context(viewport={"width": 1366, "height": 900})
        ctx.on("request", lambda r: sent_bodies.append(r.post_data or ""))
        alice, bob, mallory = ctx.new_page(), ctx.new_page(), ctx.new_page()
        for pg in (alice, bob, mallory):
            pg.on("console", lambda m: m.type == "error" and console_errors.append(m.text))
            pg.on("pageerror", lambda e: console_errors.append(str(e)))

        # Landing page
        alice.goto(base + "/")
        expect = playwright_api.expect
        expect(alice.get_by_role("heading", name="See how digital signatures stop network attacks")).to_be_visible()
        shot(alice, "01-landing")

        # Register one account per role, each in its own tab
        register(bob, base, "bob", "Receiver (Bob)")
        expect(bob.get_by_role("heading", name="Inbox")).to_be_visible()
        register(mallory, base, "mallory", "Attacker (Mallory)")
        expect(mallory.get_by_role("heading", name="Attack lab")).to_be_visible()
        register(alice, base, "alice", "Sender (Alice)")
        expect(alice.get_by_role("heading", name="Send messages")).to_be_visible()

        # Each tab kept its own login
        bob.reload()
        expect(bob.get_by_role("heading", name="Inbox")).to_be_visible()

        # The private key in IndexedDB cannot be exported, even by the page itself
        result = alice.evaluate("""async () => {
          const db = await new Promise((ok, no) => { const r = indexedDB.open('digital-signature-keys', 1);
            r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
          const k = await new Promise(ok => { const q = db.transaction('keys').objectStore('keys').get('alice');
            q.onsuccess = () => ok(q.result); });
          let exported = 'yes';
          try { await crypto.subtle.exportKey('pkcs8', k.privateKey); } catch (e) { exported = 'refused'; }
          return {extractable: k.privateKey.extractable, exported, type: k.privateKey.type};
        }""")
        assert result == {"extractable": False, "exported": "refused", "type": "private"}

        def alice_send(text):
            alice.get_by_label("Message").fill(text)
            alice.get_by_role("button", name="Sign and send").click()
            expect(alice.get_by_label("Message")).to_have_value("")

        # 1. Normal
        alice_send("Transfer Rs.500 to Bob")
        bob.bring_to_front()
        expect(bob.get_by_role("cell", name="Transfer Rs.500 to Bob")).to_be_visible(timeout=6000)
        expect(bob.get_by_text("signature valid").first).to_be_visible()
        shot(alice, "02-alice")

        # 2. Eavesdropping
        mallory.get_by_role("radio", name="Passive (eavesdrop)").click()
        expect(mallory.get_by_text("Mallory copies every packet")).to_be_visible()
        alice_send("Meeting at 5 pm")
        expect(mallory.get_by_role("cell", name="Meeting at 5 pm")).to_be_visible(timeout=6000)

        # 4. Replay of the captured, accepted packet
        mallory.get_by_role("button", name="Replay to Bob").click()
        expect(mallory.get_by_text("Replay: Bob rejected the packet")).to_be_visible()
        expect(mallory.get_by_text("its message ID was already accepted once")).to_be_visible()

        # 3. Tampering
        mallory.get_by_role("radio", name="Intercept").click()
        expect(mallory.get_by_text("Mallory holds every packet")).to_be_visible()
        alice_send("Transfer Rs.500 to Bob")
        held_row = mallory.get_by_role("row").filter(has_text="Held")
        expect(held_row).to_have_count(1, timeout=6000)
        held_row.get_by_role("button", name="Select").click()
        mallory.get_by_label("Change the text to").fill("Transfer Rs.90000 to Mallory")
        mallory.get_by_role("button", name="Tamper and forward").click()
        expect(mallory.get_by_text("Tampering: Bob rejected the packet")).to_be_visible()
        shot(mallory, "03-mallory")

        # 5. Impersonation
        mallory.get_by_role("button", name="Try to log in").click()
        expect(mallory.get_by_text("Login as alice refused")).to_be_visible()
        expect(mallory.get_by_text("signature does not match alice's registered public key").first).to_be_visible()

        # Bob re-verifies in his own browser
        bob.reload()
        tampered = bob.get_by_role("row").filter(has_text="Transfer Rs.90000 to Mallory")
        expect(tampered).to_have_count(1, timeout=6000)
        tampered.get_by_role("button", name="View").click()
        bob.get_by_role("button", name="Verify again in this browser").click()
        expect(bob.get_by_text("Signature does NOT match this text")).to_be_visible()
        bob.get_by_role("row").filter(has_text="Meeting at 5 pm").filter(has_text="Accepted").get_by_role("button", name="View").click()
        bob.get_by_role("button", name="Verify again in this browser").click()
        expect(bob.get_by_text("Signature is valid for this text")).to_be_visible()
        shot(bob, "04-bob")

        # Monitoring shows the real counts
        alice.goto(base + "/app/monitor")
        for label, value in (("Messages transmitted", "4"), ("Verified and accepted", "2"), ("Rejected", "2"),
                             ("Tampering detected", "1 / 1"), ("Replays detected", "1 / 1"),
                             ("Impersonation attempts", "1"), ("Eavesdropped packets", "2")):
            card = alice.get_by_role("heading", name=label, exact=True).locator("xpath=..")
            expect(card.get_by_role("heading", name=value, exact=True)).to_be_visible(timeout=6000)
        shot(alice, "05-monitor")

        alice.goto(base + "/app/network")
        expect(alice.get_by_role("heading", name=re.compile(r"Packet #\d+"))).to_be_visible()
        shot(alice, "06-network")
        alice.goto(base + "/app/history")
        expect(alice.get_by_role("cell", name="copy of #2")).to_be_visible()
        shot(alice, "07-history")
        alice.goto(base + "/app/keys")
        expect(alice.get_by_text("present, matches the registered key")).to_be_visible()
        expect(alice.get_by_text("no: the browser refuses to reveal it")).to_be_visible()
        shot(alice, "08-keys")

        # A sender cannot open the attacker's dashboard: it is sent home instead
        alice.goto(base + "/app/attack")
        expect(alice.get_by_role("heading", name="Send messages")).to_be_visible()

        if SHOTS:
            alice.goto(base + "/login")
            alice.evaluate("sessionStorage.clear()")
            alice.goto(base + "/login")
            shot(alice, "09-login")
            mobile = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True, has_touch=True)
            m = mobile.new_page()
            m.goto(base + "/")
            shot(m, "10-landing-mobile")
            mallory.emulate_media(color_scheme="dark")
            mallory.evaluate("localStorage.setItem('color-mode', 'dark')")
            mallory.reload()
            expect(mallory.get_by_role("heading", name="Attack lab")).to_be_visible()
            shot(mallory, "11-mallory-dark")
            mobile.close()

        browser.close()

    everything = "\n".join(sent_bodies)
    assert "PRIVATE KEY" not in everything
    assert '"d"' not in everything and "pkcs8" not in everything.lower()
    assert sum('"public_key"' in b for b in sent_bodies) == 3      # one per registration
    assert not [e for e in console_errors if "Content Security Policy" in e], console_errors
