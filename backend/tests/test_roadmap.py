"""The roadmap's markers: a closed item names the test that proves it, and the list is still the 200 it claims.

The proof is a test file rather than a commit id on purpose: a commit id means something only in the repository that
created it, and this document travels in a bundle that is committed again elsewhere. A path resolves in any clone.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROADMAP = ROOT / "docs" / "ROADMAP.md"
ITEM = re.compile(r"^(\d+)\. \*\*(.+?)\*\*")
MARK = re.compile(r"\*\*(done|partial)\*\* - ([^()]+?)(?: \(([^)]*)\))?\s*$")
TEST_FN = re.compile(r"^(async )?def test_", re.MULTILINE)
HEXLIKE = re.compile(r"\b[0-9a-f]{7,40}\b")


def _lines() -> list[str]:
    return ROADMAP.read_text().splitlines()


def _items() -> list[tuple[int, str, re.Match[str] | None]]:
    out = []
    for line in _lines():
        m = ITEM.match(line)
        if m:
            out.append((int(m.group(1)), line, MARK.search(line)))
    return out


def _proves(path: str) -> str:
    """Empty when the file exists and holds at least one test, otherwise the reason it does not prove anything."""
    if path == "no test":
        return "no test file"
    f = ROOT / path
    if not f.exists():
        return f"{path} does not exist"
    if not TEST_FN.search(f.read_text()):
        return f"{path} holds no test"
    return ""


def test_the_roadmap_is_two_hundred_numbered_items_with_no_gaps():
    numbers = [n for n, _, _ in _items()]
    missing = [n for n in range(1, 201) if n not in numbers]
    assert numbers == list(range(1, 201)), f"the numbering drifted: {missing}"


def test_every_done_item_names_a_test_file_that_exists_and_holds_a_test():
    done = [(n, m) for n, _, m in _items() if m and m.group(1) == "done"]
    assert done, "no item is marked done: either nothing is done or the markers were lost"
    problems = []
    for n, m in done:
        files = [f.strip() for f in m.group(2).split(",") if f.strip()]
        assert files, f"item {n} is done but names no test file"
        for f in files:
            why = _proves(f)
            if why:
                problems.append(f"item {n}: {why}")
        assert m.group(3) is None, f"item {n} is done but carries a note in parentheses: done items name proof, not caveats"
    assert not problems, problems


def test_every_partial_says_what_is_missing_and_what_does_cover_it():
    partial = [(n, m) for n, _, m in _items() if m and m.group(1) == "partial"]
    assert partial, "no item is partial: the markers were lost, or nothing is half-done"
    for n, m in partial:
        assert m.group(3) and len(m.group(3).strip()) >= 10, f"item {n} is partial but does not say what is missing"
        for f in [x.strip() for x in m.group(2).split(",") if x.strip()]:
            assert not _proves(f) or f == "no test", f"item {n}: {_proves(f)}"


def test_no_marker_names_a_commit_and_none_sits_outside_the_list():
    """A commit id here would be unverifiable in the reader's repository, and two items can share a commit."""
    on_items = 0
    for n, line, m in _items():
        if not m:
            continue
        on_items += 1
        assert not HEXLIKE.search(m.group(0)), f"item {n} still names a commit: {m.group(0)}"
        assert len(MARK.findall(line)) == 1, f"item {n} carries more than one marker"
    everywhere = sum(len(MARK.findall(line)) for line in _lines())
    assert everywhere == on_items, "a marker sits outside the numbered list, where nothing reads it"
