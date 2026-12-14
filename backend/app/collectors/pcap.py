"""Safe handling of uploaded capture files (validation and storage)."""
from __future__ import annotations

import hashlib
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from ..processing.pcapio import CaptureFormatError, sniff

_BAD = re.compile(r"[^A-Za-z0-9._ -]")


def sanitize_filename(name: str | None) -> str:
    """Display-only name: strips directories, control/special characters, caps length. Never used as a path."""
    base = (name or "capture").replace("\\", "/").split("/")[-1]
    base = _BAD.sub("_", base).strip(" .") or "capture"
    return base[:100]


@dataclass
class StoredUpload:
    path: str
    size: int
    sha256: str
    fmt: str


def store_upload(tmp_path: str, upload_dir: Path, max_bytes: int) -> StoredUpload:
    """Validate a spooled upload (size, non-empty, magic bytes) and move it to a server-generated name.

    Raises CaptureFormatError for invalid content. The caller must delete ``tmp_path`` on failure.
    """
    size = os.path.getsize(tmp_path)
    if size == 0:
        raise CaptureFormatError("file is empty")
    if size > max_bytes:
        raise CaptureFormatError(f"file exceeds the {max_bytes // (1024 * 1024)} MB limit")
    fmt = sniff(tmp_path)
    h = hashlib.sha256()
    with open(tmp_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = upload_dir / f"{uuid.uuid4().hex}.{'pcapng' if fmt == 'pcapng' else 'pcap'}"
    os.replace(tmp_path, dest) if os.stat(tmp_path).st_dev == os.stat(upload_dir).st_dev else _copy(tmp_path, dest)
    os.chmod(dest, 0o600)
    return StoredUpload(str(dest), size, h.hexdigest(), fmt)


def _copy(src: str, dst: Path) -> None:
    with open(src, "rb") as a, open(dst, "wb") as b:
        while chunk := a.read(1 << 20):
            b.write(chunk)
    os.unlink(src)
