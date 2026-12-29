"""Deterministic fuzzing for the capture readers.

A malicious or corrupt pcap is in the threat model, so it gets a harness rather than a sentence in prose. This mutates
real captures and hand-built malformed headers, feeds them to the reader, and records what happened:

* **crash** - an exception other than the reader's own ``CaptureFormatError`` escaped. That is a bug: a bad file must be
  rejected, not take the process with it.
* **hang** - one file took longer than the budget. A file must not be able to stall a worker.
* **accepted** - the reader returned packets from a mutated file. Not automatically wrong (a mutation inside a payload
  is legitimate traffic), so it is counted rather than judged.

The run is seeded, so it is reproducible: same seed, same corpus, same result.

Usage:
    python scripts/fuzz_pcap.py --iterations 500 --seed 1234
    python scripts/fuzz_pcap.py --iterations 2000 --json-out docs/fuzz-results.json
"""
from __future__ import annotations

import argparse
import json
import random
import struct
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def _corpus() -> list[bytes]:
    """Real captures from the sample set plus hand-built malformed files."""
    out: list[bytes] = []
    for sample in sorted((ROOT / "data" / "samples").glob("*.pcap"))[:4]:
        out.append(sample.read_bytes())
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    out += [
        header,
        header + struct.pack("<IIII", 0, 0, 4, 4) + b"\x00\x01\x02\x03",
        header + struct.pack("<IIII", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF),
        header + struct.pack("<IIII", 0xFFFFFFFF, 0xFFFFFFFF, 16, 16) + b"\x00" * 16,
        header + struct.pack("<IIII", 1, 1, 60, 60) + b"\x00" * 10,
        struct.pack("<IHHiIII", 0x0A0D0D0A, 1, 0, -1, 0, 0, 1),
        b"",
        b"not a capture at all" * 100,
    ]
    return out


def _mutate(rng: random.Random, data: bytes) -> bytes:
    if not data:
        return b"\x00" * rng.randint(1, 64)
    kind = rng.choice(["flip", "truncate", "extend", "splice", "header"])
    buf = bytearray(data)
    if kind == "flip":
        for _ in range(rng.randint(1, 32)):
            i = rng.randrange(len(buf))
            buf[i] ^= 1 << rng.randrange(8)
    elif kind == "truncate":
        del buf[rng.randrange(len(buf)):]
    elif kind == "extend":
        buf += bytes(rng.randrange(256) for _ in range(rng.randint(1, 256)))
    elif kind == "splice":
        i = rng.randrange(len(buf))
        buf[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 64)))
    else:
        if len(buf) >= 24:
            buf[0:24] = struct.pack("<IHHiIII", rng.choice([0xA1B2C3D4, 0xA1B23C4D, 0x0A0D0D0A, 0]),
                                    rng.randint(0, 3), rng.randint(0, 3), rng.randint(-5, 5),
                                    rng.randint(0, 10), rng.randint(0, 65535), rng.randint(0, 3))
    return bytes(buf)


def run(iterations: int = 200, seed: int = 1234, budget_seconds: float = 5.0) -> dict:
    from app.processing import pcapio

    rng = random.Random(seed)
    corpus = _corpus()
    crashes: list[dict] = []
    hangs: list[dict] = []
    accepted = rejected = 0
    slowest = 0.0
    started = time.perf_counter()
    with tempfile.TemporaryDirectory() as tmp:
        for i in range(iterations):
            data = _mutate(rng, rng.choice(corpus))
            path = Path(tmp) / f"case-{i}.pcap"
            path.write_bytes(data)
            t0 = time.perf_counter()
            try:
                packets = list(pcapio.read_packets(str(path)))
                accepted += 1
                del packets
            except pcapio.CaptureFormatError:
                rejected += 1
            except Exception as exc:
                crashes.append({"case": i, "type": type(exc).__name__, "message": str(exc)[:200], "size": len(data)})
            took = time.perf_counter() - t0
            slowest = max(slowest, took)
            if took > budget_seconds:
                hangs.append({"case": i, "seconds": round(took, 2), "size": len(data)})
    return {
        "iterations": iterations, "seed": seed, "corpus": len(corpus),
        "accepted": accepted, "rejected": rejected, "crashes": crashes, "hangs": hangs,
        "slowest_case_seconds": round(slowest, 3), "wall_seconds": round(time.perf_counter() - started, 2),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Deterministic fuzz harness for the capture readers.")
    ap.add_argument("--iterations", type=int, default=200)
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--json-out", default="")
    args = ap.parse_args(argv)
    result = run(args.iterations, args.seed)
    print(json.dumps({k: v for k, v in result.items() if k not in ("crashes", "hangs")}, indent=2))
    print(f"crashes: {len(result['crashes'])}  hangs: {len(result['hangs'])}")
    for c in result["crashes"][:10]:
        print("  crash:", c)
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, indent=2) + "\n")
    return 1 if (result["crashes"] or result["hangs"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
