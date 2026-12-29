"""A small, honest load test: real HTTP against a real uvicorn server, measuring what it measures.

It is deliberately modest - it reports the numbers it can defend on one machine, with the method written down, rather
than a headline throughput figure nobody can reproduce.

Two scenarios:

1. **Read latency.** One capture is uploaded and analysed, then the findings and incidents list endpoints are called
   sequentially N times. Reports mean, p50, p95, p99 and requests per second for each endpoint.
2. **Analysis throughput.** K small captures are queued and analysed by the configured number of workers. Reports the
   wall time, jobs per minute, and the per-job latency from the job rows themselves (created_at to finished_at).

Usage:
    python scripts/load_test.py --read-requests 200 --analysis-jobs 10 --workers 1
    python scripts/load_test.py --json-out docs/load-results.json
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import platform
import statistics
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, int(round((p / 100.0) * (len(ordered) - 1)))))
    return ordered[k]


class Server:
    """Runs the real app in-process on a free port with a temporary data directory and authentication off."""

    def __init__(self, data_dir: Path):
        import uvicorn

        from app.core.config import Settings
        from app.main import app_factory

        import os

        os.environ["NETSHIELD_DATA_DIR"] = str(data_dir)
        os.environ["NETSHIELD_AUTH"] = "off"  # a load test measures the product, not the sign-in flow
        self.settings = Settings()
        self.app = app_factory()  # reads the environment set above
        self.config = uvicorn.Config(self.app, host="127.0.0.1", port=0, log_level="warning", access_log=False)
        self.server = uvicorn.Server(self.config)
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "Server":
        self.thread.start()
        deadline = time.time() + 30
        while not self.server.started and time.time() < deadline:
            time.sleep(0.02)
        sock = self.server.servers[0].sockets[0]
        self.base = f"http://127.0.0.1:{sock.getsockname()[1]}"
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=15)

    def get(self, path: str) -> tuple[int, bytes]:
        with urllib.request.urlopen(self.base + path, timeout=60) as r:
            return r.status, r.read()

    def post_json(self, path: str, body: dict | None = None) -> tuple[int, bytes]:
        data = json.dumps(body or {}).encode()
        req = urllib.request.Request(self.base + path, data=data, headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, r.read()

    def upload(self, path: Path) -> dict:
        boundary = uuid.uuid4().hex
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{path.name}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
        req = urllib.request.Request(self.base + "/api/v1/captures/upload", data=body,
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read())

    def wait_job(self, job_id: int, timeout: float = 300) -> dict:
        end = time.time() + timeout
        while time.time() < end:
            _, body = self.get(f"/api/v1/analysis/{job_id}")
            job = json.loads(body)
            if job["status"] in ("completed", "failed", "cancelled"):
                return job
            time.sleep(0.05)
        raise TimeoutError(f"job {job_id} did not finish")


def scenario_reads(server: Server, n: int, concurrency: int = 1) -> dict:
    """Sequential when concurrency is 1; otherwise n requests spread over that many threads."""
    out = {}
    for name, path in (("findings", "/api/v1/findings?page_size=50"), ("incidents", "/api/v1/incidents?page_size=50")):
        server.get(path)  # warm

        def once() -> float:
            started = time.perf_counter()
            status, _ = server.get(path)
            assert status == 200
            return (time.perf_counter() - started) * 1000.0

        started_all = time.perf_counter()
        if concurrency <= 1:
            times = [once() for _ in range(n)]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                times = list(pool.map(lambda _: once(), range(n)))
        total = time.perf_counter() - started_all
        out[name] = {
            "requests": n,
            "concurrency": concurrency,
            "mean_ms": round(statistics.mean(times), 1),
            "p50_ms": round(_percentile(times, 50), 1),
            "p95_ms": round(_percentile(times, 95), 1),
            "p99_ms": round(_percentile(times, 99), 1),
            "requests_per_second": round(n / total, 1) if total else None,
        }
    return out


def scenario_analysis(server: Server, scenario_dir: Path, jobs: int, pcap_name: str = "02_port_scan.pcap") -> dict:
    pcap = scenario_dir / pcap_name
    started = time.perf_counter()
    ids = []
    for _ in range(jobs):
        cap = server.upload(pcap)
        ids.append(server.wait_job(cap["job_id"])["id"])
    wall = time.perf_counter() - started
    db = sqlite3.connect(server.settings.db_path)
    db.row_factory = sqlite3.Row
    durations = [r["finished_at"] - r["started_at"] for r in db.execute(
        "SELECT started_at, finished_at FROM analysis_jobs WHERE started_at IS NOT NULL AND finished_at IS NOT NULL")]
    db.close()
    return {
        "capture": pcap_name,
        "capture_bytes": pcap.stat().st_size,
        "jobs": jobs,
        "wall_seconds": round(wall, 2),
        "jobs_per_minute": round(jobs / wall * 60.0, 1) if wall else None,
        "job_mean_seconds": round(statistics.mean(durations), 3) if durations else None,
        "job_p95_seconds": round(_percentile(durations, 95), 3) if durations else None,
    }


def _generate_scenarios(target: Path) -> None:
    """The synthetic captures the tests use, written where the load test can upload them."""
    from app.testdata.generator import SCENARIOS, write_scenario

    target.mkdir(parents=True, exist_ok=True)
    for name, fn in SCENARIOS.items():
        path = target / f"{name}.pcap"
        if not path.exists():
            write_scenario(fn(101), str(path))


def _build_large(scenario_dir: Path, multiplier: int) -> Path:
    """One big capture: the mixed scenario repeated with advancing timestamps, so it is real traffic, not a copy."""
    from app.testdata.generator import PcapWriter, SCENARIOS

    base = SCENARIOS["10_mixed"](101)
    stamps = [float(rec[0]) for rec in base.packets]
    span = int(max(stamps) - min(stamps)) + 1 if stamps else 1  # a duration, not an absolute epoch
    out = scenario_dir / f"large_mixed_x{multiplier}.pcap"
    with PcapWriter(str(out)) as w:
        for i in range(multiplier):
            for rec in base.packets:
                w.write(float(rec[0]) + i * (span + 1), rec[1], rec[2] if len(rec) > 2 else None)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Load test the API and the analysis queue on this machine.")
    ap.add_argument("--read-requests", type=int, default=200)
    ap.add_argument("--analysis-jobs", type=int, default=10)
    ap.add_argument("--workers", type=int, default=1, help="NETSHIELD_WORKER_COUNT for the run")
    ap.add_argument("--concurrency", type=int, default=8, help="threads hitting each read endpoint")
    ap.add_argument("--rate-limit", type=int, default=0,
                    help="NETSHIELD_RATE_LIMIT_READ for the run; 0 keeps the product default (600/min) so the limit is visible")
    ap.add_argument("--large-multiplier", type=int, default=0,
                    help="also analyse one large capture built by repeating 10_mixed this many times")
    ap.add_argument("--scenario-dir", default=str(ROOT / "data" / "scenarios"))
    ap.add_argument("--json-out", default="")
    args = ap.parse_args(argv)

    import os

    os.environ["NETSHIELD_WORKER_COUNT"] = str(args.workers)
    if args.rate_limit:
        os.environ["NETSHIELD_RATE_LIMIT_READ"] = str(args.rate_limit)
        os.environ["NETSHIELD_RATE_LIMIT_WRITE"] = str(args.rate_limit)
    scenario_dir = Path(args.scenario_dir)
    if not (scenario_dir / "02_port_scan.pcap").exists():
        _generate_scenarios(scenario_dir)
    large = None
    if args.large_multiplier:
        large = _build_large(scenario_dir, args.large_multiplier)

    with tempfile.TemporaryDirectory() as tmp, Server(Path(tmp)) as server:
        first = server.upload(scenario_dir / "02_port_scan.pcap")
        server.wait_job(first["job_id"])
        reads = scenario_reads(server, args.read_requests, args.concurrency)
        analysis = scenario_analysis(server, scenario_dir, args.analysis_jobs)
        big = None
        if large is not None:
            cap = server.upload(large)
            job = server.wait_job(cap["job_id"], timeout=600)
            big = {"capture": large.name, "capture_bytes": large.stat().st_size, "status": job["status"],
                   "seconds": round((job.get("finished_at") or 0) - (job.get("started_at") or 0), 2),
                   "packets": job.get("packets_processed")}

    result = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "machine": {
            "platform": platform.platform(),
            "processor": platform.processor() or "unknown",
            "cpu_count": os.cpu_count(),
            "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version,
        },
        "method": {
            "server": "uvicorn, one process, in-process on 127.0.0.1, auth off, temporary SQLite database",
            "reads": f"{args.read_requests} requests per endpoint over {args.concurrency} threads after one warm request",
            "analysis": f"{args.analysis_jobs} sequential uploads of data/scenarios/02_port_scan.pcap, "
                        f"{args.workers} queue worker(s), each job waited to completion",
            "rate_limit_read": args.rate_limit or 600,
            "caveat": "one machine, one server process, one client process: this is latency and per-job cost at this "
                      "concurrency, not a saturation test and not a statement about any other hardware",
        },
        "reads": reads,
        "analysis": analysis,
        "large_capture": big,
    }
    print(json.dumps(result, indent=2))
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, indent=2) + "\n")
        print(f"\nwrote {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
