"""Rolling analysis of a capture that is still running.

Real packet capture needs CAP_NET_RAW, which this environment does not have, so a *growing pcap file* is simulated: the same bytes a
capture helper would have written so far. Everything downstream (snapshot, pipeline, rules, persistence, API) is the real code."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from app.processing.pcapio import PcapWriter
from app.testdata import generator as g

A = "/api/v1"
T0 = g.T0


class FakeProc:
    """Stands in for the capture-helper process: 'running' until finish() is called."""
    returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def finish(self) -> None:
        self.returncode = 0

    def send_signal(self, *_: Any) -> None:
        self.finish()

    def wait(self, timeout: float | None = None) -> int:
        return 0


def build_files(tmp: Path) -> tuple[Path, int, int]:
    """A capture with a fast port scan at T0+100..105, returned as (full pcap, byte size after the scan, total size)."""
    b = g.Builder(77)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 600)
    for i, port in enumerate(range(1, 301)):
        b.ip_pkt(T0 + 100 + i * 0.02, g.host_mac(14), g.host_mac(20), g.host_ip(14), g.host_ip(20), 6, g.tcp(41000 + i, port, g.SYN))
        b.ip_pkt(T0 + 100.001 + i * 0.02, g.host_mac(20), g.host_mac(14), g.host_ip(20), g.host_ip(14), 6, g.tcp(port, 41000 + i, g.RST | g.ACK))
    recs = b.sorted()
    early = [r for r in recs if r[0] <= T0 + 200]
    for name, rr in (("early", early), ("full", recs)):
        with PcapWriter(str(tmp / f"{name}.pcap")) as w:
            for r in rr:
                w.write(r[0], r[1], r[2] if len(r) > 2 else None)
    return tmp / "full.pcap", (tmp / "early.pcap").stat().st_size, (tmp / "full.pcap").stat().st_size


def start_fake_live(server, live_file: Path) -> int:
    svc = server.app.state.svc
    pid = svc.db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    cid = svc.db.execute("INSERT INTO capture_sessions(project_id,source,name,file_path,interface,capture_filter,status,created_at) VALUES (?,?,?,?,?,?,?,?)",
                         (pid, "live", "simulated", str(live_file), "lo", "", "capturing", time.time()))
    svc.live._procs[cid] = (FakeProc(), Path(live_file).with_suffix(".status.json"))  # type: ignore[assignment]
    return cid


def test_rolling_tick_surfaces_incident_while_capture_is_still_running(server, tmp_path):
    full, early_size, total = build_files(tmp_path)
    svc = server.app.state.svc
    live_file = tmp_path / "growing.pcap"
    live_file.write_bytes(full.read_bytes()[:early_size + 7])  # ends in the middle of a record, like a file being written
    cid = start_fake_live(server, live_file)
    assert svc.live.rolling_interval() == 30

    assert svc.live.rolling_tick() == [cid]
    st, c, _ = server.get(f"{A}/captures/{cid}")
    assert c["status"] == "capturing"  # a rolling run must not finish the capture
    assert c["rolling"]["runs"] == 1 and c["rolling"]["interval_seconds"] == 30 and c["rolling"]["error"] is None
    st, inc, _ = server.get(f"{A}/incidents?capture_id={cid}")
    assert any("scan" in i["title"].lower() or i["category"] for i in inc["items"]) and inc["total"] >= 1
    st, fnd, _ = server.get(f"{A}/findings?capture_id={cid}")
    assert "NS-R001" in {f["rule_id"] for f in fnd["items"]}
    # no analysis job row and no baseline update from partial data
    assert svc.db.scalar("SELECT COUNT(*) FROM analysis_jobs WHERE capture_id=?", (cid,)) == 0
    assert svc.db.scalar("SELECT COUNT(*) FROM behavioral_baselines") == 0
    assert svc.db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='analysis.rolling'") == 1


def test_rolling_skips_when_file_has_not_grown_and_respects_interval(server, tmp_path):
    full, early_size, _ = build_files(tmp_path)
    svc = server.app.state.svc
    live_file = tmp_path / "growing.pcap"
    live_file.write_bytes(full.read_bytes()[:early_size])
    cid = start_fake_live(server, live_file)
    assert svc.live.rolling_tick() == [cid]
    assert svc.live.rolling_tick() == []  # interval has not elapsed
    svc.live._roll_last[cid] = 0.0
    assert svc.live.rolling_tick() == []  # interval elapsed but the file did not grow: nothing to analyse
    live_file.write_bytes(full.read_bytes())
    svc.live._roll_last[cid] = 0.0
    assert svc.live.rolling_tick() == [cid]
    assert server.get(f"{A}/captures/{cid}")[1]["rolling"]["runs"] == 2


def test_final_analysis_replaces_interim_results_and_keeps_incident_state(server, tmp_path):
    full, early_size, _ = build_files(tmp_path)
    svc = server.app.state.svc
    live_file = tmp_path / "growing.pcap"
    live_file.write_bytes(full.read_bytes()[:early_size])
    cid = start_fake_live(server, live_file)
    svc.live.rolling_tick()
    iid = server.get(f"{A}/incidents?capture_id={cid}")[1]["items"][0]["id"]
    assert server.request("PATCH", f"{A}/incidents/{iid}", {"status": "investigating"})[0] == 200
    live_file.write_bytes(full.read_bytes())
    proc, _ = svc.live._procs[cid]
    proc.finish()
    _, status_path = svc.live._procs[cid]
    status_path.write_text(json.dumps({"state": "stopped", "packets": 1234}))
    svc.live._reap()  # same code path as a real helper exit: marks 'captured' and submits the final analysis
    job = svc.db.one("SELECT id FROM analysis_jobs WHERE capture_id=?", (cid,))
    assert job is not None
    svc.analysis.wait(job["id"])
    st, c, _ = server.get(f"{A}/captures/{cid}")
    assert c["status"] == "analyzed" and "rolling" not in c["stats"]
    st, inc, _ = server.get(f"{A}/incidents?capture_id={cid}")
    assert iid in {i["id"] for i in inc["items"]}  # the same incident row was updated in place
    assert next(i for i in inc["items"] if i["id"] == iid)["status"] == "investigating"
    assert svc.db.scalar("SELECT COUNT(*) FROM behavioral_baselines") > 0  # the final analysis does update baselines


def test_rolling_failure_is_reported_not_swallowed(server, tmp_path):
    svc = server.app.state.svc
    live_file = tmp_path / "bad.pcap"
    live_file.write_bytes(b"this is not a pcap file at all, just bytes" * 5)
    cid = start_fake_live(server, live_file)
    assert svc.live.rolling_tick() == []
    assert svc.live.rolling_error(cid)
    assert server.get(f"{A}/captures/{cid}")[1]["rolling"]["error"]
    assert not list(svc.settings.live_dir.glob("*.rolling.pcap"))  # the snapshot copy is always cleaned up


def test_rolling_can_be_disabled(server, tmp_path, monkeypatch):
    full, early_size, _ = build_files(tmp_path)
    svc = server.app.state.svc
    monkeypatch.setattr(type(svc.live.settings), "live_rolling_seconds", 0, raising=False)
    object.__setattr__(svc.live.settings, "live_rolling_seconds", 0)
    live_file = tmp_path / "growing.pcap"
    live_file.write_bytes(full.read_bytes()[:early_size])
    cid = start_fake_live(server, live_file)
    assert svc.live.rolling_interval() == 0 and svc.live.rolling_tick() == []
    assert server.get(f"{A}/captures/{cid}")[1]["rolling"]["interval_seconds"] == 0
