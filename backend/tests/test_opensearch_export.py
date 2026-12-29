"""OpenSearch export: stable ids so a re-run does not duplicate, and a partial export that cannot look like success."""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest

from app.services import opensearch as os_svc

A = "/api/v1"


class Index(BaseHTTPRequestHandler):
    """A stand-in for an OpenSearch cluster: records the bulk payload and answers per item."""

    bodies: list[str] = []
    fail_ids: set[str] = set()   # item ids to reject
    http_status = 200

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n).decode()
        Index.bodies.append(body)
        lines = [x for x in body.split("\n") if x]
        items = []
        for i in range(0, len(lines), 2):
            action = json.loads(lines[i])["index"]
            ok = action["_id"] not in Index.fail_ids
            items.append({"index": {"_id": action["_id"], "status": 201 if ok else 400,
                                    **({} if ok else {"error": {"type": "mapper_parsing_exception", "reason": "bad field"}})}})
        payload = json.dumps({"took": 3, "errors": any(not x["index"]["status"] < 300 for x in items), "items": items}).encode()
        self.send_response(Index.http_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):  # noqa: D102
        pass


@pytest.fixture()
def index():
    Index.bodies, Index.fail_ids, Index.http_status = [], set(), 200
    srv = HTTPServer(("127.0.0.1", 0), Index)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", Index
    srv.shutdown()


def _analysed(server, scenario_dir) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    return int(cap["id"])


def _dry(server, **body) -> dict[str, Any]:
    st, out, _ = server.request("POST", f"{A}/export/opensearch", {"dry_run": True, **body})
    assert st == 200, out
    return out


def test_a_dry_run_shows_the_payload_and_the_mapping_without_any_network_call(server, scenario_dir):
    cid = _analysed(server, scenario_dir)
    out = _dry(server, capture_id=cid)
    assert out["dry_run"] is True and out["documents"] >= 1
    assert out["index"] == os_svc.INDEX
    assert out["mapping"]["mappings"]["properties"]["risk_score"]["type"] == "float"
    lines = [x for x in out["bulk_preview"].split("\n") if x]
    assert json.loads(lines[0])["index"]["_index"] == os_svc.INDEX


def test_document_ids_are_derived_from_what_the_document_is_so_a_re_run_does_not_duplicate(server, scenario_dir):
    """The whole point of the stable id: exporting twice must land the same documents, not two copies of each."""
    cid = _analysed(server, scenario_dir)
    first = _dry(server, capture_id=cid)
    second = _dry(server, capture_id=cid)
    assert first["bulk_preview"] == second["bulk_preview"], "the same data must produce the same ids and the same bytes"
    ids = [json.loads(x)["index"]["_id"] for x in first["bulk_preview"].split("\n") if x and "_index" in x]
    assert ids and all(i.startswith(("finding:", "incident:")) for i in ids), ids
    assert len(ids) == len(set(ids)), "no document id appears twice in one export"


def test_exporting_twice_writes_the_same_ids_rather_than_appending(server, scenario_dir, index):
    url, idx = index
    cid = _analysed(server, scenario_dir)
    for _ in range(2):
        st, out, _ = server.request("POST", f"{A}/export/opensearch", {"capture_id": cid, "dry_run": False, "url": url})
        assert st == 200, out
        assert out["ok"] is True and out["failed"] == 0 and out["written"] == out["sent"]
    assert len(idx.bodies) == 2
    ids = [[json.loads(x)["index"]["_id"] for x in b.split("\n") if x and "_index" in x] for b in idx.bodies]
    assert ids[0] == ids[1], "the second run must address the same documents, not new ones"


def test_a_partial_export_is_a_failure_that_says_what_landed(server, scenario_dir, index):
    """A bulk request answers 200 while individual items fail. That must not read as success."""
    url, idx = index
    cid = _analysed(server, scenario_dir)
    preview = _dry(server, capture_id=cid)
    first_id = json.loads([x for x in preview["bulk_preview"].split("\n") if x and "_index" in x][0])["index"]["_id"]
    idx.fail_ids = {first_id}
    st, out, _ = server.request("POST", f"{A}/export/opensearch", {"capture_id": cid, "dry_run": False, "url": url})
    assert st == 502, out
    err = out["error"]
    assert err["code"] == "export_partial"
    assert "1 failed" in err["message"] or "failed" in err["message"]
    row = server.app.state.svc.db.one("SELECT detail FROM audit_logs WHERE action='export.opensearch' ORDER BY id DESC LIMIT 1")
    detail = json.loads(row["detail"])
    assert detail["ok"] is False and detail["failed"] >= 1 and detail["written"] >= 1, detail


def test_nothing_landing_is_reported_as_a_failed_export_not_a_success(server, scenario_dir, index):
    url, idx = index
    idx.http_status = 503
    cid = _analysed(server, scenario_dir)
    st, out, _ = server.request("POST", f"{A}/export/opensearch", {"capture_id": cid, "dry_run": False, "url": url})
    assert st == 502 and out["error"]["code"] == "export_failed", out
    assert "0 of" in out["error"]["message"] or "exported 0" in out["error"]["message"]


def test_an_unreachable_index_does_not_raise_or_pretend(server, scenario_dir):
    cid = _analysed(server, scenario_dir)
    st, out, _ = server.request("POST", f"{A}/export/opensearch",
                                {"capture_id": cid, "dry_run": False, "url": "http://127.0.0.1:9"})
    assert st == 502 and out["error"]["code"] == "export_failed", out


def test_a_link_local_target_is_refused(server, scenario_dir):
    cid = _analysed(server, scenario_dir)
    st, out, _ = server.request("POST", f"{A}/export/opensearch",
                                {"capture_id": cid, "dry_run": False, "url": "http://169.254.169.254/_bulk"})
    assert st == 422 and out["error"]["code"] == "invalid_target", out
    st, out, _ = server.request("POST", f"{A}/export/opensearch", {"capture_id": cid, "dry_run": False})
    assert st == 422, "a live export without a target is refused rather than silently doing nothing"


def test_the_bulk_payload_is_ndjson_with_an_action_line_for_every_document(server, scenario_dir):
    cid = _analysed(server, scenario_dir)
    out = _dry(server, capture_id=cid)
    lines = [x for x in out["bulk_preview"].split("\n") if x]
    assert len(lines) % 2 == 0, "every document is an action line plus a document line"
    for i in range(0, len(lines), 2):
        action = json.loads(lines[i])["index"]
        doc = json.loads(lines[i + 1])
        assert action["_id"] == doc["doc_id"], "the action id and the document's own id agree"
        assert doc["netshield_version"], "each document says which build wrote it"
