"""Browser end-to-end tests (Playwright + Chromium) against the real server and the real frontend. No mocks except one
deliberately injected HTTP 500 to exercise the error state. Skipped with a reason if Chromium cannot launch."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

pytest.importorskip("playwright.sync_api", reason="playwright not installed")
from e2e_support import go, rows, upload, wait_until  # noqa: E402

A = "/api/v1"


def test_empty_state_is_informative_and_clean(pg):
    """A fresh install shows an explanatory empty state, no invented statistics and no browser errors."""
    go(pg, "overview")
    pg.shot("Overview on a fresh install", "No tiles, no numbers: only an explanation and a link to the Capture Manager.")
    assert "No analyzed captures yet" in pg.inner_text("main")
    assert pg.locator("main a:has-text('Go to Capture Manager')").count() == 1
    assert pg.locator(".tile").count() == 0  # no invented numbers
    assert not pg.problems


def test_every_page_renders_empty_without_errors(pg):
    """Every page and its tabs render with no data and without error states, JS exceptions or CSP violations."""
    for route in ("overview", "capture", "traffic", "map", "detection", "studio", "behaviour", "assets", "case", "triage", "integrations", "regression", "evidence", "evaluation", "security", "audit", "incidents", "reports", "settings", "setup", "detection?tab=rules", "detection?tab=baselines", "traffic?tab=devices", "traffic?tab=stats"):
        go(pg, route)
        assert pg.locator("main .state-error").count() == 0, route
        pg.shot(f"Empty page: {route}", "Renders an explanatory empty state, no error box.")
    assert not pg.problems, pg.problems
    pg.goto(f"{pg.base}/#/nope")
    assert "Page not found" in pg.inner_text("main")
    pg.shot("Unknown route", "An unknown address shows a clear 404 page with a way back.")


def test_upload_through_ui_then_dashboard_matches_api(pg, scenario_dir):
    """Upload a PCAP through the browser; the dashboard tiles must equal what the API reports for the same capture."""
    upload(pg, scenario_dir / "10_mixed.pcap")
    pg.shot("Capture analyzed after upload", "The file was chosen in the browser, uploaded, and analyzed by the real pipeline.")
    cap = pg.srv.get(f"{A}/captures")[1]["items"][0]
    go(pg, "overview")
    pg.shot("Dashboard after analysis", "Every tile is read from the server; the test compares them with /overview and /captures.")
    txt = pg.inner_text("main")
    tiles = {pg.inner_text(f".tile:nth-child({i}) .lbl"): pg.inner_text(f".tile:nth-child({i}) .num") for i in range(1, 7)}
    ov = pg.srv.get(f"{A}/overview")[1]
    assert tiles["Packets analyzed"].replace(",", "") == str(ov["packets_analyzed"]) == str(cap["packets_parsed"])
    assert tiles["Flows processed"].replace(",", "") == str(cap["stats"]["flows"])
    assert tiles["Open incidents"] == "4"
    # scoped to the incidents table: the page has a second table now (sensor health), and this assertion is about incidents
    assert "Recent incidents" in txt and pg.locator("main section:has(h2:text-is('Recent incidents')) tbody tr").count() == 4
    assert pg.locator("svg.svg-chart").count() == 1 and pg.locator("svg.svg-donut").count() == 1
    assert not pg.problems, pg.problems


def test_rejected_upload_shows_error_and_nothing_is_added(pg, tmp_path):
    """A file that is not a capture (wrong magic bytes) is rejected with a visible error and stores nothing."""
    bad = tmp_path / "evil.pcap"
    bad.write_bytes(b"MZ" + b"\0" * 400)
    go(pg, "capture")
    pg.set_input_files("#file", str(bad))
    pg.wait_for_selector(".toast-error", timeout=10000)
    assert "Upload rejected" in pg.inner_text(".toast-error")
    pg.shot("Rejected upload", "An executable renamed to .pcap is refused by content, not by file name.")
    assert pg.srv.get(f"{A}/captures")[1]["total"] == 0


def test_traffic_explorer_filters_sort_and_detail(pg, scenario_dir):
    """Traffic Explorer: IP filter, empty result, server-side sort and the flow detail drawer all agree with the API."""
    upload(pg, scenario_dir / "10_mixed.pcap")
    go(pg, "traffic")
    total_rows = pg.locator("main tbody tr").count()
    assert total_rows == 50  # first page
    pg.shot("Traffic Explorer, first page", "50 flows per page, newest first.")
    pg.fill("input[aria-label='192.168.1.14']", "192.168.1.14")
    wait_until(lambda: rows(pg) and all("192.168.1.14" in r for r in rows(pg)), what="rows filtered to the IP")
    expected = pg.srv.get(f"{A}/flows?ip=192.168.1.14")[1]["total"]
    assert re.search(rf"{expected:,} results", pg.inner_text(".pager"))
    pg.shot("Filtered by IP 192.168.1.14", f"Every visible row involves the IP; the pager shows {expected:,} results, equal to the API total.")
    pg.fill("input[aria-label='192.168.1.14']", "203.0.113.250")
    pg.wait_for_selector("text=No flows match")
    pg.shot("Filter with no matches", "An IP that never appears gives an explicit empty state.")
    pg.fill("input[aria-label='192.168.1.14']", "")
    wait_until(lambda: len(rows(pg)) == 50, what="unfiltered first page")
    pg.click("th:has-text('Bytes') button")
    pg.wait_for_selector("th[aria-sort='descending']:has-text('Bytes')")
    top = pg.srv.get(f"{A}/flows?sort=bytes&order=desc&page_size=1")[1]["items"][0]
    first_row = pg.inner_text("main tbody tr:first-child")
    assert top["dst_ip"] in first_row and str(top["dst_port"]) in first_row  # the UI's first row is the API's largest flow
    pg.shot("Sorted by bytes, descending", "The first row is the same flow the API returns as the largest.")
    pg.click("main tbody tr:first-child")
    pg.wait_for_selector(".drawer h3:has-text('Flow #')")
    wait_until(lambda: "Payloads are never stored" in pg.inner_text(".drawer"), what="flow detail to load")
    pg.shot("Flow detail drawer", "Metadata only; the drawer states that payloads are never stored.")
    pg.keyboard.press("Escape")
    assert pg.locator(".drawer").count() == 0
    assert not pg.problems, pg.problems


def test_network_map_matches_topology_api_and_node_panel(pg, scenario_dir):
    """The network map draws exactly the nodes the topology API returns, marks the 4 suspicious devices, and the node panel and filter work."""
    upload(pg, scenario_dir / "10_mixed.pcap")
    go(pg, "map")
    topo = pg.srv.get(f"{A}/topology")[1]
    pg.wait_for_selector("svg.topo g.node")
    assert pg.locator("svg.topo g.node").count() == len(topo["nodes"])
    assert pg.locator("svg.topo g.node.suspicious").count() == sum(n["suspicious"] for n in topo["nodes"]) == 4
    pg.shot("Network map", "Node count equals the API; the 4 devices with findings are highlighted.")
    pg.locator("svg.topo g.node.suspicious").first.dispatch_event("click")
    pg.wait_for_selector("aside.card:has-text('Related incidents')")
    assert pg.locator("aside a:has-text('View flows')").count() == 1
    pg.shot("Node panel", "Clicking a suspicious device shows its related incidents and a link to its flows.")
    pg.check("text=Only devices with findings")
    assert pg.locator("svg.topo g.node").count() < len(topo["nodes"])
    pg.shot("Only devices with findings", "The filter reduces the graph to devices involved in findings.")
    assert not pg.problems, pg.problems


def test_incident_workflow_status_note_xss_and_report(pg, scenario_dir):
    """Open an incident, change its status, add a hostile note (must render as text), and generate a report whose HTML escapes it."""
    upload(pg, scenario_dir / "10_mixed.pcap")
    go(pg, "incidents")
    assert pg.locator("main tbody tr").count() == 4
    pg.shot("Incident list", "4 incidents, ordered by risk, each with a heuristic risk and confidence score.")
    pg.click("main tbody tr:first-child")
    pg.wait_for_selector("h2:has-text('Investigation notes')")
    pg.shot("Incident detail", "Scores with their breakdown, timeline, evidence and recommended manual next steps.")
    assert "not calibrated" in pg.inner_text("main").lower() or "heuristic" in pg.inner_text("main").lower()
    assert pg.locator(".timeline li").count() > 0 and pg.locator("details").count() >= 1
    iid = int(re.search(r"incidents/(\d+)", pg.url).group(1))
    pg.select_option("select[aria-label='Incident status']", "investigating")
    pg.wait_for_selector(".toast-success:has-text('investigating')")
    assert pg.srv.get(f"{A}/incidents/{iid}")[1]["status"] == "investigating"
    pg.shot("Status changed", "The change is persisted and appears in the status history.")
    dialogs = []
    pg.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    payload = "<img src=x onerror=alert(1)><script>alert(2)</script>"
    pg.fill("textarea[aria-label='Investigation note']", payload)
    pg.click("button:has-text('Add note')")
    pg.wait_for_selector(".note .pre")
    assert pg.inner_text(".note .pre") == payload  # shown as literal text
    assert pg.locator(".note img, .note script").count() == 0 and not dialogs
    pg.shot("Hostile note shown as text", "An <img onerror> and <script> payload is displayed literally; nothing executes.")
    pg.fill("textarea[aria-label='Investigation note']", "")
    pg.click("button:has-text('Add note')")
    assert "Write a note first" in pg.inner_text("#toasts")
    pg.shot("Empty note refused", "The UI refuses an empty note with a message.")
    with pg.context.expect_page() as popup:
        pg.click("button:has-text('HTML report')")
    rp = popup.value
    rp.wait_for_load_state()
    assert "NetShield" in rp.title() or rp.locator("h1").count() >= 1
    assert rp.locator("script").count() == 0 and rp.locator("img").count() == 0  # analyst note was escaped, not parsed
    assert "<img src=x onerror=alert(1)>" in rp.inner_text("body")  # ...and is shown literally
    pg.shot("Generated HTML report", "Opened in its own tab: the hostile note is escaped text, and the page has no scripts.", target=rp)
    assert pg.srv.get(f"{A}/reports")[1]["total"] == 1
    assert not pg.problems, pg.problems


def test_findings_drawer_explains_scores(pg, scenario_dir):
    """The finding drawer lists every indicator with its threshold, and explains how risk and confidence were computed."""
    upload(pg, scenario_dir / "02_port_scan.pcap")
    go(pg, "detection")
    pg.click("main tbody tr:has-text('NS-R001')")
    pg.wait_for_selector(".drawer h3:has-text('How the scores were computed')")
    d = pg.inner_text(".drawer")
    assert "Indicators" in d and "threshold" in d and "Confidence" in d and "Risk" in d and "not calibrated" in d
    assert pg.locator(".drawer .meter").count() == 2
    pg.shot("Finding explanation drawer", "Indicators with observed value vs threshold, plus the exact weights behind risk and confidence.")
    assert not pg.problems, pg.problems


def test_rule_settings_save_and_validation_error(pg):
    """Edit a detection rule threshold, see it persisted, see a server-side validation error for an invalid value, then reset."""
    go(pg, "detection?tab=rules")
    card = pg.locator("section.card:has(h2:has-text('NS-R001'))")
    card.locator("input[aria-label='min_unique_ports']").fill("40")
    card.locator("button:has-text('Save')").click()
    pg.wait_for_selector(".toast-success:has-text('NS-R001 saved')")
    pg.shot("Rule threshold saved", "min_unique_ports changed from 25 to 40 and confirmed by the API.")
    rule = lambda: next(r for r in pg.srv.get(f"{A}/detection-rules")[1]["items"] if r["id"] == "NS-R001")  # noqa: E731
    assert rule()["params"]["min_unique_ports"] == 40
    card.locator("input[aria-label='min_unique_ports']").fill("-3")
    card.locator("button:has-text('Save')").click()
    pg.wait_for_selector(".toast-error")  # server-side validation surfaced, not swallowed
    pg.shot("Invalid value rejected", "-3 is refused by the server and the reason is shown, not swallowed.")
    card.locator("button:has-text('Reset to defaults')").click()
    wait_until(lambda: card.locator("input[aria-label='min_unique_ports']").input_value() == "25", what="reset to default")
    assert rule()["params"]["min_unique_ports"] == 25


def test_settings_save_and_privacy_reflects_server(pg):
    """Settings shows the privacy posture read from the running server and persists a retention change."""
    go(pg, "settings")
    assert "Packet payloads stored" in pg.inner_text("main") and pg.locator("dd:has-text('no')").count() >= 3
    pg.shot("Settings", "Privacy values are read from the server, not hardcoded.")
    pg.fill("input[aria-label='Retention days']", "30")
    pg.locator("section:has(h2:has-text('Data retention')) button:has-text('Save')").click()
    pg.wait_for_selector(".toast-success:has-text('Retention saved')")
    pg.shot("Retention saved", "30 days persisted; confirmed through the API.")
    assert pg.srv.get(f"{A}/settings")[1]["retention_days"] == 30


def test_live_capture_controls_require_authorization(pg):
    """Live capture cannot start without the explicit authorization checkbox."""
    go(pg, "capture")
    pg.wait_for_selector("select[aria-label='Interface']")
    pg.shot("Live capture panel", "Shows whether raw capture is available here and requires an authorization tick.")
    start = pg.locator("button:has-text('Start capture')")
    if start.is_disabled():
        assert "unavailable" in pg.inner_text(".notice")
        return
    start.click()
    assert "authorized" in pg.inner_text("#toasts")
    pg.shot("Start refused without authorization", "No capture is created.")
    assert pg.srv.get(f"{A}/captures")[1]["total"] == 0


def test_api_failure_shows_error_state_with_retry(pg):
    """When the API fails (injected HTTP 500) the page shows the server's message and a working Retry."""
    state = {"fail": True}

    def handler(route):
        if state["fail"]:
            route.fulfill(status=500, content_type="application/json", body='{"error":{"code":"boom","message":"injected failure","details":null}}')
        else:
            route.continue_()

    pg.route("**/api/v1/overview*", handler)
    pg.goto(f"{pg.base}/#/overview")
    pg.wait_for_selector(".state-error")
    assert "injected failure" in pg.inner_text(".state-error")
    pg.shot("API failure", "The server's own error message is shown with a Retry button.")
    state["fail"] = False
    pg.click(".state-error button:has-text('Retry')")
    pg.wait_for_selector("text=No analyzed captures yet")
    pg.shot("Recovered after Retry", "Once the API works again, Retry loads the page.")


def test_theme_toggle_and_responsive_nav(pg):
    """Dark is the default, the theme toggle works, and a phone-width layout has a menu button and no horizontal scroll."""
    go(pg, "overview")
    assert pg.get_attribute("html", "data-theme") == "dark"  # dark first
    pg.click("#theme")
    assert pg.get_attribute("html", "data-theme") == "light"
    pg.shot("Light theme", "Dark is the default; the toggle switches to light.")
    pg.set_viewport_size({"width": 390, "height": 800})
    pg.reload()
    pg.wait_for_selector("#nav-toggle")
    assert not pg.locator("#nav").is_visible()
    pg.click("#nav-toggle")
    assert pg.locator("#nav").is_visible()
    assert pg.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")  # no horizontal page scroll
    pg.shot("Phone width (390 px)", "Navigation collapses to a menu; the page does not scroll sideways.")


def test_no_leaked_null_undefined_or_nan_on_any_page_with_data(pg, scenario_dir):
    """With data loaded, no page may show the text null, undefined, NaN or [object Object]."""
    upload(pg, scenario_dir / "10_mixed.pcap")
    iid = pg.srv.get(f"{A}/incidents")[1]["items"][0]["id"]
    for route in ("overview", "capture", "traffic", "traffic?tab=devices", "traffic?tab=stats", "map", "detection", "detection?tab=rules", "detection?tab=baselines", "incidents", f"incidents/{iid}", "reports", "settings"):
        go(pg, route)
        text = pg.inner_text("main")
        assert not re.search(r"\b(null|undefined|NaN|\[object Object\])\b", text), (route, re.findall(r".{20}\b(?:null|undefined|NaN|\[object Object\])\b.{20}", text)[:3])
        pg.shot(f"Populated page: {route}", "Scanned for null / undefined / NaN / [object Object].")
    assert not pg.problems, pg.problems


def test_security_model_page_shows_the_decisions_and_the_gaps(pg):
    """The page a reviewer reads: who may change what, whether it is audited, and what the product does not protect."""
    go(pg, "security")
    text = pg.inner_text("main")
    assert "Who may change a security-relevant decision" in text
    assert "Who may change it" in text and "Audited" in text
    assert "What is not protected" in text
    assert "independent security review" in text.lower()
    assert not pg.problems, pg.problems
    pg.shot("Security model page", "Decisions table with who may change each one and whether it is audited.")


def test_indicator_list_in_ui_drives_an_incident_end_to_end(pg, scenario_dir: Path):
    """Add one indicator and bulk-import another in the UI, analyze a capture that contacts them, and find the resulting incident; invalid lines are reported."""
    go(pg, "detection?tab=iocs")
    pg.wait_for_selector("h2:has-text('Add indicators')")
    pg.shot("Indicators tab, empty", "NS-R010 stays silent until something is listed.")
    pg.fill("#ioc-value", "203.0.113.66")
    pg.fill("#ioc-note", "known c2 (test)")
    pg.click("button:has-text('Add')")
    pg.wait_for_selector(".toast-success:has-text('Indicator added')")
    pg.fill("#ioc-value", "999.999.1.1")
    pg.click("button:has-text('Add')")
    pg.wait_for_selector(".toast-error")
    pg.shot("Invalid indicator refused", "A mistyped IP is rejected with the reason instead of being stored as a domain.")
    pg.click("summary:has-text('Bulk import')")
    pg.fill("#ioc-bulk", "# test list\nbadcdn.test,known bad zone\nthis is not valid\n203.0.113.66\n")
    pg.click("button:has-text('Import')")
    pg.wait_for_selector("text=Lines that were not imported")
    assert "this is not valid" in pg.inner_text("main")
    pg.shot("Bulk import report", "1 added, 1 duplicate skipped, 1 invalid line listed with its reason.")
    assert pg.srv.get(f"{A}/iocs")[1]["total"] == 2
    upload(pg, scenario_dir / "16_ioc_contact.pcap")
    go(pg, "incidents")
    wait_until(lambda: "Threat-intelligence match" in pg.inner_text("main"), what="the IOC incident row")
    pg.shot("Incident from the indicator list", "The host that contacted the listed IP and domain is reported, with a recommendation list.")
    pg.click("main tbody tr:first-child")
    pg.wait_for_selector("h2:has-text('Investigation notes')")
    pg.shot("IOC incident detail", "Evidence names which listed indicator matched and its note.")
    assert len(pg.problems) == 1 and "422" in pg.problems[0], pg.problems  # only the invalid indicator we submitted on purpose


def test_new_detection_rules_visible_and_editable_with_list_parameters(pg):
    """The Rules tab lists the 4 new rules with their limitations and thresholds, and list parameters (allow-lists) save and are validated server-side."""
    go(pg, "detection?tab=rules")
    pg.wait_for_selector("text=NS-R007")
    for rid in ("NS-R007", "NS-R008", "NS-R009", "NS-R010"):
        assert rid in pg.inner_text("main")
    pg.shot("Rules and thresholds with the new rules", "R007 exfiltration, R008 brute force, R009 lateral movement and R010 indicator match join the original seven.")
    # each rule is its own card whose heading is "<id> · <name>"; match the heading, not any mention of the id in a
    # description (later rules cite earlier ones in their limitations text)
    r7 = pg.locator("section.card").filter(has_text="NS-R007 ·").first
    r7.locator("input[aria-label='allow_destinations']").fill("203.0.113.0/24, 198.51.100.7")
    r7.locator("button:has-text('Save')").click()
    pg.wait_for_selector(".toast-success:has-text('NS-R007 saved')")
    assert pg.srv.get(f"{A}/detection-rules")[1]["items"][[r["id"] for r in pg.srv.get(f"{A}/detection-rules")[1]["items"]].index("NS-R007")]["params"]["allow_destinations"] == ["203.0.113.0/24", "198.51.100.7"]
    pg.shot("Allow-list saved", "A list parameter is parsed, validated by the server and persisted.")


def test_siem_export_download_matches_the_api(pg, scenario_dir: Path):
    """The Reports page offers a SIEM export; the file the browser downloads is a valid CEF/JSON-lines export that matches what the API holds."""
    upload(pg, scenario_dir / "10_mixed.pcap")
    go(pg, "reports")
    pg.wait_for_selector("h2:has-text('Export for a SIEM')")
    pg.shot("SIEM export card", "Format, event kinds and minimum risk; metadata only.")
    api_inc = pg.srv.get(f"{A}/incidents?page_size=200")[1]["total"]
    api_find = pg.srv.get(f"{A}/findings?page_size=200")[1]["total"]
    with pg.expect_download() as dl:
        pg.click("#siem-download")
    path = dl.value.path()
    assert dl.value.suggested_filename == "netshield-events.jsonl"
    docs = [json.loads(ln) for ln in Path(path).read_text().splitlines()]
    assert len(docs) == api_inc + api_find and all(d["event"]["kind"] == "alert" for d in docs)
    pg.select_option("#siem-format", "cef")
    pg.select_option("#siem-kind", "incidents")
    pg.fill("#siem-risk", "60")
    with pg.expect_download() as dl2:
        pg.click("#siem-download")
    lines = Path(dl2.value.path()).read_text().splitlines()
    assert dl2.value.suggested_filename == "netshield-events.cef" and lines and all(ln.startswith("CEF:0|NetShield|") and "|NS-INCIDENT|" in ln for ln in lines)
    expected = sum(1 for i in pg.srv.get(f"{A}/incidents?page_size=200")[1]["items"] if i["risk_score"] >= 60)
    assert len(lines) == expected >= 1  # exactly the incidents at or above the chosen risk
    pg.shot("After downloading CEF with minimum risk 60", "The link reflects the selection; the downloaded file was checked line by line.")


def test_import_suricata_alerts_in_ui_and_see_attack_mapping(pg, scenario_dir: Path, tmp_path: Path):
    """Import a Suricata eve.json for an analyzed capture in the UI; the alert becomes a finding in the scanner's incident, with MITRE ATT&CK chips; the ATT&CK tab lists the rule mapping."""
    from test_external_alerts import SCANNER, eve

    upload(pg, scenario_dir / "10_mixed.pcap")
    cap = pg.srv.get(f"{A}/captures?page_size=5")[1]["items"][0]
    scan_start = next(f for f in pg.srv.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-R001" and f["src_ip"] == SCANNER)["first_seen"]
    f = tmp_path / "eve.json"
    f.write_text("\n".join([eve(scan_start + 4, SCANNER, "192.168.1.20", mitre=["T1046"], sev=1), "this line is not json"]))
    pg.click("tbody tr:first-child button:has-text('Details')")
    pg.wait_for_selector("#ext-card")
    assert "Nothing imported" in pg.inner_text("#ext-card")
    pg.shot("Capture details: external alerts card", "Empty until a Suricata or Zeek file is imported.")
    pg.set_input_files("#ext-file", str(f))
    pg.click("#ext-import")
    pg.wait_for_selector("#ext-msg .notice")
    msg = pg.inner_text("#ext-msg")
    assert "Imported 1 suricata alert" in msg and "1 unreadable lines" in msg
    pg.shot("Import result", "One alert accepted, the malformed line is counted, re-analysis started.")
    wait_until(lambda: any(x["rule_id"] == "NS-X001" for x in pg.srv.get(f"{A}/findings?page_size=200")[1]["items"]), what="imported alert as a finding")
    go(pg, "incidents")
    inc = next(i for i in pg.srv.get(f"{A}/incidents?page_size=50")[1]["items"] if SCANNER in i["src_ips"])
    go(pg, f"incidents/{inc['id']}")
    pg.wait_for_selector("h2:has-text('Investigation notes')")
    assert "T1046" in pg.inner_text("main") and "Network Service Discovery" in pg.inner_text("main")
    pg.shot("Incident with ATT&CK technique and the imported alert", "The scanner's incident now has NetShield's own finding plus the Suricata alert, and shows T1046.")
    go(pg, "detection?tab=attack")
    pg.wait_for_selector("h2:has-text('MITRE ATT&CK mapping')")
    text = pg.inner_text("main")
    assert "T1110" in text and "T1557.002" in text and "Rules with no technique mapped" in text and "NS-R006" in text
    pg.shot("ATT&CK mapping tab", "Only techniques that a shipped rule is consistent with are listed; unmapped rules are named, not hidden.")
    assert len(pg.problems) == 0, pg.problems


def test_notification_channel_in_settings_ui_delivers_a_test_message(pg):
    """An admin adds a webhook channel in Settings, sends a test message to a real local listener, and sees the delivery in the log; a blocked address is refused with the reason."""
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    got: list[bytes] = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            got.append(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        go(pg, "settings")
        pg.wait_for_selector("#notif-card")
        assert "No channels yet" in pg.inner_text("#notif-card")
        pg.shot("Settings: notifications card, empty", "Nothing is sent anywhere until a channel exists.", target=pg.locator("#notif-card"))
        pg.fill("#nc-name", "metadata-attempt")
        pg.fill("#nc-url", "http://169.254.169.254/latest")
        pg.click("#nc-add")
        pg.wait_for_selector(".toast-error:has-text('not allowed')")
        pg.shot("Blocked destination refused", "A link-local (cloud metadata) address is rejected with the reason.")
        pg.fill("#nc-name", "local-siem")
        pg.fill("#nc-url", f"http://127.0.0.1:{srv.server_address[1]}/in")
        pg.fill("#nc-secret", "s3cret")
        pg.click("#nc-add")
        pg.wait_for_selector("#notif-card td:has-text('local-siem')")
        pg.click("#notif-card button:has-text('Send test')")
        pg.wait_for_selector(".toast-success:has-text('Test message delivered')")
        wait_until(lambda: "delivered" in pg.inner_text("#notif-card"), what="delivery row")
        assert got and b"netshield.test" in got[0]
        assert "s3cret" not in pg.inner_text("#notif-card")
        pg.shot("Channel added and test delivered", "The secret is never displayed again; the delivery log shows the result.", target=pg.locator("#notif-card"))
    finally:
        srv.shutdown()
    assert len(pg.problems) == 1 and "422" in pg.problems[0], pg.problems  # only the blocked address submitted on purpose


def test_threat_feed_import_in_ui_drives_an_incident(pg, scenario_dir: Path, tmp_path: Path):
    """Import a MISP-JSON feed file in the Indicators tab; its entries are listed with the feed as source; analysing a capture that contacts them yields an incident naming the feed."""
    feed = tmp_path / "misp.json"
    feed.write_text(json.dumps({"response": [{"Event": {"info": "Test campaign", "Attribute": [{"type": "ip-dst", "value": "203.0.113.66"}, {"type": "domain", "value": "update-check.badcdn.test"},
                                                                                       {"type": "sha256", "value": "00"}]}}]}))
    go(pg, "detection?tab=iocs")
    pg.wait_for_selector("#feed-card")
    assert "No feeds imported" in pg.inner_text("#feed-card")
    pg.shot("Indicators tab: feeds card, empty", "NetShield never downloads feeds; the operator imports files.", target=pg.locator("#feed-card"))
    pg.fill("#feed-name", "campaign-x")
    pg.set_input_files("#feed-file", str(feed))
    pg.click("#feed-import")
    pg.wait_for_selector("#feed-msg .notice")
    msg = pg.inner_text("#feed-msg")
    assert "2 added" in msg and "1 of other types ignored" in msg and "misp" in msg
    wait_until(lambda: "campaign-x" in pg.inner_text("#feed-card"), what="feed listed")
    pg.shot("Feed imported", "Two indicators added; the hash is reported as an ignored type, not silently dropped.", target=pg.locator("#feed-card"))
    wait_until(lambda: "campaign-x" in pg.inner_text("main tbody"), what="indicator rows with source")
    pg.shot("Indicators now list their source feed", "The Source column says which feed each entry came from.")
    upload(pg, scenario_dir / "16_ioc_contact.pcap")
    go(pg, "incidents")
    wait_until(lambda: "Threat-intelligence match" in pg.inner_text("main"), what="the feed-driven incident")
    pg.click("main tbody tr:first-child")
    pg.wait_for_selector("h2:has-text('Investigation notes')")
    api_inc = next(i for i in pg.srv.get(f"{A}/incidents?page_size=50")[1]["items"] if i["category"] == "Threat-intelligence match")
    assert "[campaign-x] Test campaign" in json.dumps(pg.srv.get(f"{A}/incidents/{api_inc['id']}")[1]["evidence"]["findings"])  # the evidence itself names the feed
    pg.shot("Incident from the imported feed", "The evidence names the feed that listed the indicator.")
    assert not pg.problems, pg.problems


def test_tls_clients_tab_shows_fingerprint_inventory(pg, scenario_dir: Path):
    """After analysing a capture with TLS handshakes, the Traffic Explorer 'TLS clients' tab lists each JA3 with its hosts and server names; the rare client's fingerprint has a single host."""
    upload(pg, scenario_dir / "19_tls_fingerprints.pcap")
    go(pg, "traffic?tab=tls")
    pg.wait_for_selector("table[aria-label='TLS client fingerprints'], table:has(th:has-text('JA3'))")
    rows_ = [r.split("\t") for r in rows(pg)]
    assert len(rows_) == 3, rows_
    hosts = sorted(int(r[1]) for r in rows_)
    assert hosts == [1, 2, 3], hosts
    assert any("192.168.1.15" in r[3] for r in rows_ if r[1].strip() == "1")
    assert "example.test" in pg.inner_text("main") and "api.example.test" in pg.inner_text("main")
    pg.shot("TLS clients tab", "Three fingerprints: two shared by several hosts and one used by a single host (the unusual client).")
    assert not pg.problems, pg.problems


def test_live_capture_panel_shows_interim_analysis_and_incident_link(pg, tmp_path: Path):
    """While a (simulated) capture is still running the Live capture panel reports the rolling analysis and links to the interim incidents."""
    from test_rolling_live import build_files, start_fake_live
    full, early_size, _ = build_files(tmp_path)
    live_file = tmp_path / "growing.pcap"
    live_file.write_bytes(full.read_bytes()[:early_size])
    cid = start_fake_live(pg.srv, live_file)
    assert pg.srv.app.state.svc.live.rolling_tick() == [cid]
    go(pg, "capture")
    pg.wait_for_selector("#roll-view", timeout=15000)
    txt = pg.inner_text("main")
    assert "Interim analysis" in txt and "run 1" in txt and "interim" in txt
    pg.shot("Live capture with interim analysis", "The capture is still running; the panel shows the rolling analysis (run count, incidents and findings so far) and a button to view the interim incidents.")
    pg.click("#roll-view")
    wait_until(lambda: len(rows(pg)) >= 1, 15, "the interim incident is listed")
    pg.shot("Interim incident while capturing", "The incident created by the rolling analysis is already in the Incidents list although the capture has not finished.")
    assert not pg.problems, pg.problems


def test_the_dashboard_says_which_feeds_are_watched_and_which_are_not(pg):
    """A fresh install has one feed and it is off: the dashboard says "not watching" rather than looking healthy."""
    go(pg, "overview")
    pg.shot("Sensor health on a fresh install", "The feed is listed as not watching: silence and never-started are different failures and the page says which one this is.")
    txt = pg.inner_text("#sensor-health")
    assert "netflow" in txt and "Not watching" in txt, txt
    assert "Nothing is being watched here" in txt or "nothing is being watched here" in txt, txt
    assert "Receiving" not in txt, "an off feed must not read as receiving"
    assert "All watched feeds are receiving" not in txt, "the headline must not contradict the row: nothing is watching"
    assert pg.locator("#sensor-health .notice").count() == 0, "an off feed is not an alert"
    assert not pg.problems, pg.problems


def test_a_feed_that_went_quiet_is_visible_on_the_dashboard(pg):
    """The failure this panel exists for: a counter that still looks healthy and a feed that has been silent for an hour."""
    import socket
    import time

    st, out, _ = pg.srv.request("PATCH", f"{A}/netflow/collector", {"enabled": True, "bind_host": "127.0.0.1", "port": 0})
    assert st == 200, out
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
        sk.sendto(b"\x00\x05" + b"\x00" * 22, ("127.0.0.1", out["bound_port"]))
    svc = pg.srv.app.state.svc
    wait_until(lambda: svc.netflow.last_datagram_at is not None)
    go(pg, "overview")
    healthy = pg.inner_text("#sensor-health")
    assert "Receiving" in healthy and "All watched feeds are receiving" in healthy, healthy
    assert pg.locator("#sensor-health .notice").count() == 0, "a receiving feed is not an alert"
    svc.netflow.last_datagram_at = time.time() - 3600  # an hour of silence, with the received counter still at 1
    svc.sweep_sensor_health()
    pg.reload()  # the same hash does not re-render: reload so the panel reads the state that just changed
    go(pg, "overview")
    pg.shot("Sensor health: a feed that went quiet", "The banner names the feed and the row reads Silent; the flows counted on this page cannot be trusted while that is true.")
    txt = pg.inner_text("#sensor-health")
    assert "No data received: netflow" in txt, txt
    assert "Silent" in txt and "1 h ago" in txt, txt
    assert pg.locator("#sensor-health .notice.bad").count() == 1
    assert pg.locator("#sensor-health [role=alert]").count() == 1, "the alert is announced, not only coloured"
    assert not pg.problems, pg.problems


def test_the_entity_timeline_shows_one_host_across_two_captures(pg, scenario_dir):
    """The item's whole claim: one address, every capture, one axis - driven through the page, not the API."""
    ip = None
    for _ in range(2):
        upload(pg, scenario_dir / "02_port_scan.pcap")
    # both uploads must be analysed before the timeline is read: upload() returns as soon as any row reads "analyzed",
    # which the first capture already satisfies, so a second capture can still be queued at that moment
    wait_until(lambda: [c["status"] for c in pg.srv.get(f"{A}/captures")[1]["items"]] == ["analyzed", "analyzed"],
               timeout=60, what="both captures to finish analysing")
    incs = pg.srv.get(f"{A}/incidents")[1]["items"]
    ip = incs[0]["src_ips"][0]
    go(pg, "timeline")
    pg.fill("#entity-ip", ip)
    pg.click("#entity-load")
    pg.wait_for_selector("#entity-timeline tbody tr", timeout=15000)
    pg.shot("Entity timeline", "One address across two captures: flows and incidents on one axis, each row naming its capture.")
    rows = pg.locator("#entity-timeline tbody tr")
    assert rows.count() > 0
    first = pg.inner_text("#entity-timeline tbody tr:first-child")
    assert ip in first or "flow" in first or "incident" in first, first
    # the page has to agree with the API for the same address: same capture count, same flow count
    api = pg.srv.get(f"{A}/timeline/{ip}?page_size=100")[1]
    assert pg.srv.get(f"{A}/captures")[1]["total"] == 2, "the two uploads must be two captures for this to mean anything"
    assert api["total"] > 0 and api["items"]
    summary = pg.inner_text("#entity-summary")
    assert ip in summary and f"{api['entity']['captures']} capture(s)" in summary, summary
    assert f"{api['counts']['flow']:,}" in summary or f"{api['counts']['flow']}" in summary, summary
    assert not pg.problems, pg.problems


def test_the_entity_timeline_refuses_a_name_and_says_why(pg):
    go(pg, "timeline")
    pg.fill("#entity-ip", "example.com")
    pg.click("#entity-load")
    pg.wait_for_selector("main .state-error, main .form-error, main .toast", timeout=10000)
    txt = pg.inner_text("main")
    assert "address" in txt.lower(), txt


def _wait_for_query(pg, param: str, present: bool = True, timeout: int = 15000) -> None:
    """Wait until the address bar carries (or has dropped) a query parameter.

    A pivot is applied by a click handler that pushes the new URL and re-renders: the click returns before either has
    happened, and any selector the old table already satisfies returns immediately. So the URL is the thing to wait for.
    """
    # the whole href, hash included: this app routes in the fragment, so location.search is empty for a pivot
    pg.wait_for_function("([p, want]) => location.href.includes(p + '=') === want",
                         arg=[param, present], timeout=timeout)


def test_clicking_a_flow_field_pivots_the_flow_list(pg, scenario_dir):
    """#32: a field in a flow is a way into every other flow that shares it, not a dead end."""
    upload(pg, scenario_dir / "10_mixed.pcap")
    go(pg, "traffic")
    pg.wait_for_selector("main tbody tr", timeout=15000)
    first_dst = pg.inner_text("main tbody tr:first-child td:nth-child(3)")
    addr = first_dst.split(":")[0]
    pg.click("main tbody tr:first-child a.pivot[data-pivot=dst_ip]")
    # Wait for the address bar, not for a row: the row this pivot came from is still in the old table, so a selector
    # wait is satisfied before the click's handler has run, and the URL assertion then races the re-render.
    _wait_for_query(pg, "dst_ip")
    pg.shot("Pivot from a flow field", "Clicking the destination address filters the flow list to that address; the URL carries the pivot.")
    assert "dst_ip=" in pg.url, pg.url
    # Wait for the rendered list to match the pivot, not just for rows to exist: the URL is pushed before the table is
    # re-rendered, so a snapshot taken then reads the old list or, between renders, an empty one.
    pg.wait_for_function(
        "([sel, needle]) => { const els = [...document.querySelectorAll(sel)];"
        " return els.length > 0 && els.every(e => e.innerText.includes(needle)); }",
        arg=["main tbody tr td:nth-child(3)", addr], timeout=15000)
    # one snapshot of the rendered cells: re-counting rows while the list re-renders can read a half-updated table
    cells = pg.eval_on_selector_all("main tbody tr td:nth-child(3)", "els => els.map(e => e.innerText)")
    assert cells, "the pivot left no rows at all"
    for text in cells:
        assert addr in text, f"a row survived the pivot that does not match it: {text!r}"
    # the pivot is visible and removable: a filter the reader cannot see is one they cannot undo
    chips = pg.inner_text("#pivot-chips")
    assert "dst_ip" in chips and addr in chips, chips
    pg.click("#pivot-chips button")
    _wait_for_query(pg, "dst_ip", present=False)
    # the chip is removed by the same re-render that drops the URL, so wait for the element to go rather than for a
    # count taken the instant the click returns
    pg.wait_for_selector("#pivot-chips", state="detached", timeout=15000)
    assert "dst_ip=" not in pg.url, pg.url
    pg.click("main tbody tr:first-child")
    pg.wait_for_selector(".drawer a.pivot", timeout=10000)
    kinds = {pg.get_attribute(f".drawer a.pivot >> nth={i}", "data-pivot") for i in range(pg.locator(".drawer a.pivot").count())}
    assert {"src_ip", "dst_ip", "proto", "state"} <= {k for k in kinds if k}, kinds
    assert not pg.problems, pg.problems
