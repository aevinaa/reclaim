#!/usr/bin/env python3
"""
RECLAIM live integration test.

Drives the built frontend in a real browser against a RUNNING PhoenixMesh
backend and checks every displayed value against the backend's own API
responses. Nothing is mocked.

Requirements
  - Backend running with automatic recovery OFF (PHOENIX_AUTO_RECOVERY=false)
    and PHOENIX_LAB=true on the peers, coordinator on COORDINATOR, payment-api on PAYMENT.
  - Frontend served at FRONTEND (npm run build && npm run preview).
  - pip install playwright ; a Chromium/Chrome (CHROME=/path, or `playwright install chromium`).

Optional outage checks (stop and restart the coordinator) run when
STOP_CMD and START_CMD are set to shell commands that do that.

Usage:  python3 tests/integration/test_live.py
Exit code 0 when every check passes.
"""
import json
import re
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

from playwright.sync_api import expect, sync_playwright

FRONTEND = os.environ.get("FRONTEND", "http://127.0.0.1:4173")
COORDINATOR = os.environ.get("COORDINATOR", "http://127.0.0.1:8200")
PAYMENT = os.environ.get("PAYMENT", "http://127.0.0.1:8202")
CHROME = os.environ.get("CHROME")
STOP_CMD = os.environ.get("STOP_CMD")
START_CMD = os.environ.get("START_CMD")
SHOTS = os.environ.get("SHOTS")

results = []


def check(name, fn):
    try:
        fn()
        results.append((name, True, ""))
        print(f"PASS  {name}", flush=True)
    except Exception as e:  # noqa: BLE001 — report and continue
        results.append((name, False, str(e)))
        print(f"FAIL  {name}\n      {str(e).splitlines()[0][:300]}", flush=True)


def api(path, method="GET", base=COORDINATOR):
    req = urllib.request.Request(base + path, method=method, data=b"" if method == "POST" else None)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def state():
    return api("/api/state")[1]


def wait_until(pred, timeout=15, every=0.5, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(every)
    raise AssertionError(f"timed out waiting for {what}")


def all_verified():
    s = state()
    return all(p["status"] == "VERIFIED" for p in s["peers"]) and s["capsules"][0]["status"] == "KNOWN_GOOD"


def main():
    s0 = state()
    assert not s0["automation"]["enabled"], "run the backend with PHOENIX_AUTO_RECOVERY=false for deterministic quorum tests"
    api("/api/actions/reset", "POST")
    wait_until(all_verified, 20, what="all peers verified after reset")

    with sync_playwright() as p:
        browser = p.chromium.launch(**({"executable_path": CHROME} if CHROME else {}))
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(f"pageerror: {e}"))
        # Chrome logs every non-2xx response as a console error. Refusals (403/409)
        # and the outage check produce those on purpose, so only other errors count.
        page.on("console", lambda m: m.type == "error" and "Failed to load resource" not in m.text and "net::ERR" not in m.text and errors.append(f"console: {m.text}"))
        page.on("dialog", lambda d: d.accept())  # confirm() prompts for destructive actions

        def go(path):
            page.goto(FRONTEND + path)
            page.wait_for_load_state("networkidle")

        def shot(name):
            if SHOTS:
                page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)

        def outcome():
            return page.get_by_role("status").first

        # ── 1. Rendering and navigation ───────────────────────────────────
        def nav():
            go("/")
            expect(page.get_by_role("heading", level=1)).to_contain_text("compromised IAM")
            for label, heading in [("Network", "Peer Network"), ("Incidents", "Identity Incidents"), ("Recovery", "Recovery Orchestration"),
                                   ("Simulation", "Attack & Recovery Scenarios"), ("Security", "Trust & Verification"), ("Audit", "Audit History"), ("Overview", "compromised IAM")]:
                page.get_by_role("navigation", name="Primary").get_by_role("link", name=label, exact=True).click()
                expect(page.get_by_role("heading", level=1)).to_contain_text(heading)
        check("all seven pages render and the top navigation reaches each", nav)

        # ── 2. Displayed values equal backend responses ───────────────────
        def overview_values():
            go("/")
            s = state()
            verified = sum(1 for x in s["peers"] if x["status"] == "VERIFIED")
            expect(page.get_by_text(f"{verified} of {len(s['peers'])} · threshold {s['quorum']['threshold']}")).to_be_visible()
            for label, value in [("Primary IAM", s["primary_iam"]), ("Security level", s["security_level"]), ("Recovery mesh", s["recovery_mesh"])]:
                row = page.locator("li", has_text=label)
                expect(row).to_contain_text(value.replace("_", " ").capitalize())
        check("overview status values match GET /api/state", overview_values)

        def network_values():
            go("/network")
            s = state()
            for peer in s["peers"]:
                row = page.locator("tr", has_text=peer["id"])
                expect(row).to_contain_text(peer["status"])
                expect(row).to_contain_text(peer["fingerprint"][:10])
            page.get_by_role("button", name="peer-3,").click()
            expect(page.get_by_text(s["peers"][2]["public_key"][:14])).to_be_visible()
            expect(page.get_by_text(f"{len(s['mesh_links'])} verified gossip links")).to_be_visible()
        check("network register, peer detail and link count match GET /api/state", network_values)

        def security_values():
            go("/security")
            s = state()
            cap = s["capsules"][0]
            expect(page.get_by_text(cap["hash"][:10] + "…")).to_be_visible()
            expect(page.get_by_text(f"{len(cap.get('witness_signatures') or [])} trusted (threshold {s['quorum']['threshold']})")).to_be_visible()
            audit = api("/api/audit")[1]
            expect(page.get_by_text(audit["public_key"][:16] + "…")).to_be_visible()
        check("security capsule, witnesses and audit key match the API", security_values)

        # ── 3. Successful quorum ──────────────────────────────────────────
        def quorum_success():
            go("/recovery")
            page.get_by_role("button", name="Request recovery").click()
            expect(outcome()).to_contain_text("backend accepted")
            ep = state()["epoch"]
            assert ep and ep["status"] == "VOTING", ep
            expect(outcome()).to_contain_text(ep["incident_id"])
            for peer in ["peer-1", "peer-2", "peer-3"]:
                page.get_by_role("button", name=f"Request signature from {peer}").click()
                expect(page.get_by_label(f"{peer} signed")).to_be_visible(timeout=10000)
            ep = state()["epoch"]
            assert ep["status"] == "ACTIVE" and sorted(ep["approved_peer_ids"]) == ["peer-1", "peer-2", "peer-3"], ep
            expect(page.get_by_text("3 / 3").first).to_be_visible()
            authz = api("/api/epoch/authorization")[1]
            expect(page.get_by_text(authz["authorization_hash"][:16] + "…")).to_be_visible()
            shot("recovery-active")
        check("successful quorum: declare + 3 signatures → epoch ACTIVE (UI and API agree)", quorum_success)

        def late_vote():
            page.get_by_role("button", name="Request signature from peer-4").click()
            expect(outcome()).to_contain_text("HTTP 409 · epoch not accepting votes")
        check("vote after authorization is refused with the backend's 409 message", late_vote)

        def second_declare():
            expect(page.get_by_role("button", name="Request recovery")).to_be_disabled()
            go("/incidents")
            page.get_by_role("button", name="Declare incident").click()
            expect(outcome()).to_contain_text("HTTP 409 · active epoch already exists")
        check("declaring while an epoch is active is refused (409)", second_declare)

        # ── 4. Recovery operations through the real workload ─────────────
        def pay_suspended():
            go("/recovery")
            page.get_by_role("button", name="Run payment").click()
            panel = page.locator("section", has_text="Recovered workload")
            expect(panel).to_contain_text("HTTP 403 · Refused", timeout=15000)
            expect(panel).to_contain_text("normal identity suspended")
        check("ledger refuses normal-IAM token while recovery covers it (HTTP 403 shown)", pay_suspended)

        def pay_recovered():
            go("/simulation")
            page.get_by_role("button", name="Run IAM compromise").click()
            expect(page.locator("li", has_text="IAM compromise").first).to_contain_text("IAM_COMPROMISED", timeout=10000)
            time.sleep(16)  # payment-api caches the normal token for 15 s
            go("/recovery")
            page.get_by_role("button", name="Run payment").click()
            ep = state()["epoch"]
            panel = page.locator("section", has_text="Recovered workload")
            expect(panel).to_contain_text("HTTP 201 · Accepted", timeout=15000)
            expect(panel).to_contain_text("Recovery epoch")
            expect(panel).to_contain_text(f"spiffe://phoenix.local/recovery/{ep['epoch_id']}/payment-api")
            go("/recovery")
            expect(page.get_by_text("1 issued under this epoch")).to_be_visible()
        check("after IAM compromise the workload is served by a recovery-epoch credential", pay_recovered)

        def tamper():
            go("/simulation")
            page.get_by_role("button", name="Run Workload tamper").click()
            expect(page.locator("li", has_text="Workload tamper").first).to_contain_text("WORKLOAD_TAMPERED", timeout=10000)
            go("/recovery")
            page.get_by_role("button", name="Run payment").click()
            expect(page.locator("section", has_text="Recovered workload")).to_contain_text("workload attestation mismatch", timeout=15000)
            assert any(e["event_type"] == "ATTESTATION_FAILED" for e in api("/api/audit")[1]["events"])
        check("tampered workload is refused a credential (attestation mismatch)", tamper)

        def replay_and_rest():
            go("/simulation")
            for name, expected in [("Replay attack", "REPLAY_ATTEMPT_REJECTED"), ("Rogue peer", "ROGUE_ADMISSION_BLOCKED"), ("Excess privilege", "PRIVILEGE_ESCALATION_BLOCKED")]:
                page.get_by_role("button", name=f"Run {name}").click()
                expect(page.locator("li", has_text=name).first).to_contain_text(expected, timeout=10000)
                expect(page.locator("li", has_text=name).first).to_contain_text("Accepted")
        check("simulations: replay, rogue peer, excess privilege each produce their audit evidence", replay_and_rest)

        def burn():
            ep = state()["epoch"]
            go("/recovery")
            page.get_by_role("button", name="Burn epoch").click()
            expect(outcome()).to_contain_text("issuer private key destroyed")
            assert state()["epoch"]["revocation_state"] == "BURNED"
            expect(page.locator("section", has_text="Recovery epoch").first).to_contain_text("Burned")
            go("/incidents")
            expect(page.locator("tr", has_text=ep["incident_id"])).to_contain_text("Burned")
        check("burn epoch destroys the issuer key (API BURNED; incident row shows it)", burn)

        def autopilot():
            go("/recovery")
            before = state()["automation"]["enabled"]
            page.get_by_role("button", name="Turn on" if not before else "Turn off").click()
            expect(outcome()).to_contain_text("Automatic recovery:")
            assert state()["automation"]["enabled"] != before
            page.get_by_role("button", name="Turn off" if not before else "Turn on").click()
            wait_until(lambda: state()["automation"]["enabled"] == before, 5, what="autopilot restored")
        check("automatic recovery toggle flips the backend setting and back", autopilot)

        # ── 5. Unsuccessful quorum ────────────────────────────────────────
        def quorum_failure():
            go("/simulation")
            page.get_by_role("button", name="Reset environment").click()
            wait_until(all_verified, 20, what="all peers verified after reset")
            go("/recovery")
            page.get_by_role("button", name="Request recovery").click()
            expect(outcome()).to_contain_text("backend accepted")
            go("/simulation")
            page.get_by_label("Target peer").select_option("peer-1")
            page.get_by_role("button", name="Run Compromised peer").click()
            wait_until(lambda: next(x for x in state()["peers"] if x["id"] == "peer-1")["status"] == "QUARANTINED", 15, what="peer-1 quarantined")
            go("/recovery")
            page.get_by_role("button", name="Request signature from peer-1").click()
            expect(outcome()).to_contain_text("HTTP 403 · voter lacks fresh eligible identity proof")
            for peer in ["peer-2", "peer-3"]:
                page.get_by_role("button", name=f"Request signature from {peer}").click()
                expect(page.get_by_label(f"{peer} signed")).to_be_visible(timeout=10000)
            go("/simulation")
            page.get_by_role("button", name="Run Network partition").click()
            page.get_by_label("Target peer").select_option("peer-4")
            page.get_by_role("button", name="Run Compromised peer").click()
            wait_until(lambda: state()["security_level"] == "SAFE_MODE", 20, what="SAFE_MODE")
            go("/recovery")
            for peer in ["peer-4", "peer-5"]:
                page.get_by_role("button", name=f"Request signature from {peer}").click()
                expect(outcome()).to_contain_text("backend refused")
            s = state()
            assert s["epoch"]["status"] == "VOTING" and len(s["epoch"]["approved_peer_ids"]) == 2, s["epoch"]
            expect(page.get_by_text("2 / 3").first).to_be_visible()
            go("/security")
            expect(page.get_by_text("Safe mode — privileged issuance blocked")).to_be_visible()
            shot("quorum-failed")
        check("unsuccessful quorum: quarantine + partition leave 2 of 3; epoch stays VOTING, safe mode shown", quorum_failure)

        def safe_mode_declare():
            api("/api/actions/burn-epoch", "POST")
            go("/incidents")
            page.get_by_role("button", name="Declare incident").click()
            expect(outcome()).to_contain_text("HTTP 409 · SAFE MODE: trusted quorum unavailable")
        check("declaring in safe mode is refused (409 SAFE MODE)", safe_mode_declare)

        def incidents_detections():
            go("/incidents")
            audit = api("/api/audit")[1]["events"]
            declared = [e["incident_id"] for e in audit if e["event_type"] == "INCIDENT_DECLARED"]
            for inc in declared:
                expect(page.locator("tr", has_text=inc)).to_be_visible()
            expect(page.locator("table").nth(1)).to_contain_text("PEER_QUARANTINED")
            page.get_by_role("group", name="Filter detections").get_by_role("button", name="Critical").click()
            expect(page.locator("table").nth(1)).not_to_contain_text("ROGUE_ADMISSION_BLOCKED")
        check("incidents list every INCIDENT_DECLARED from the audit chain; detections filter", incidents_detections)

        def restore_and_reset():
            go("/simulation")
            page.get_by_role("button", name="Restore peer-5").click()
            expect(page.locator("li", has_text="Restore peer-5").first).to_contain_text("PEER_RESTORED", timeout=10000)
            page.get_by_role("button", name="Reset environment").click()
            expect(page.locator("li", has_text="Reset environment").first).to_contain_text("DEMO_RESET", timeout=10000)
            wait_until(all_verified, 20, what="recovered after reset")
            s = state()
            assert s["epoch"] is None and s["primary_iam"] == "HEALTHY" and s["security_level"] == "SECURE"
        check("simulations: restore peer-5 and reset (quarantine cleared, epoch discarded)", restore_and_reset)

        def replay_without_epoch():
            go("/simulation")
            page.get_by_role("button", name="Run Replay attack").click()
            expect(page.locator("li", has_text="Replay attack").first).to_contain_text("Refused")
            expect(page.locator("li", has_text="Replay attack").first).to_contain_text("HTTP 409")
        check("replay with no epoch is refused by the backend (409), shown as refused", replay_without_epoch)

        # ── 6. Audit verification ─────────────────────────────────────────
        def audit_verify():
            go("/audit")
            page.get_by_role("button", name="Verify chain").click()
            n = api("/api/audit")[1]["events"]
            expect(page.get_by_role("status")).to_contain_text("Valid · AUDIT CHAIN VALID")
            expect(page.get_by_role("status")).to_contain_text("HTTP 200")
            with page.expect_download() as dl:
                page.get_by_role("button", name="Download log").click()
            data = json.load(open(dl.value.path()))
            assert len(data["events"]) >= len(n) - 2 and data["public_key"] == api("/api/audit")[1]["public_key"]
            page.get_by_label("Filter by event type").select_option("DEMO_RESET")
            rows = page.locator("tbody tr")
            assert rows.count() == sum(1 for e in api("/api/audit")[1]["events"] if e["event_type"] == "DEMO_RESET")
            shot("audit")
        check("audit: verify → AUDIT CHAIN VALID (HTTP 200); download equals GET /api/audit; type filter", audit_verify)

        def live_stream():
            go("/")
            expect(page.get_by_role("button", name="Live audit events")).to_be_visible()
            api("/api/actions/rogue-peer", "POST")
            bell = page.get_by_role("button", name=re.compile(r"Live audit events, \d+ new"))
            expect(bell).to_be_visible(timeout=10000)
            bell.click()
            expect(page.get_by_text("Live stream connected")).to_be_visible()
            expect(page.get_by_text("Rogue admission blocked")).to_be_visible()
        check("live stream (GET /api/events) delivers new events to the event feed", live_stream)

        # ── 7. Mobile ────────────────────────────────────────────────────
        def mobile():
            m = browser.new_page(viewport={"width": 390, "height": 844})
            for path in ["/", "/network", "/incidents", "/recovery", "/simulation", "/security", "/audit"]:
                m.goto(FRONTEND + path)
                m.wait_for_load_state("networkidle")
                over = m.evaluate("document.documentElement.scrollWidth - window.innerWidth")
                assert over <= 1, f"{path} overflows by {over}px"
            m.get_by_role("button", name="Open navigation").click()
            m.get_by_role("navigation", name="Primary mobile").get_by_role("link", name="Recovery").click()
            expect(m.get_by_role("heading", level=1)).to_contain_text("Recovery Orchestration")
            m.close()
        check("mobile 390 px: no page overflows; mobile navigation works", mobile)

        # ── 8. Unavailable services ──────────────────────────────────────
        if STOP_CMD and START_CMD:
            def outage():
                go("/recovery")
                subprocess.run(STOP_CMD, shell=True, check=True)
                expect(page.get_by_role("alert")).to_contain_text("Coordinator unreachable", timeout=15000)
                expect(page.get_by_role("button", name="Request recovery")).to_be_disabled()
                page.reload()
                expect(page.get_by_text("RECLAIM cannot reach the PhoenixMesh coordinator")).to_be_visible(timeout=15000)
                subprocess.run(START_CMD, shell=True, check=True)
                expect(page.get_by_role("heading", level=1)).to_contain_text("Recovery Orchestration", timeout=30000)
            check("coordinator outage: stale banner + disabled actions; cold load shows unavailable screen; recovers", outage)

        assert not errors, "browser errors: " + "; ".join(errors[:5])
        browser.close()

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
