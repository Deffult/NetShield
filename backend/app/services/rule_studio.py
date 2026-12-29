"""Rule Studio: store, version, test and enable analyst-written NSL detections.

Every save is a version. A version is identified by the SHA-256 of its source, so re-saving an unchanged
rule does not create a new version, and every finding a custom rule produces records the hash of the exact
rule text that produced it (in ``evidence.rule_hash``) - which is what makes a detection reviewable later.

Only validated rules are stored, and a stored rule is compiled again before it is used by an analysis: a row
that was hand-edited in SQLite cannot make the engine execute something it never validated.
"""
from __future__ import annotations

import time
from typing import Any

from ..database.db import Database, dumps, loads
from ..detection.dsl import CompiledRule, DslError, compile_rule, parse_document, validate
from ..detection.harness import HarnessResult, resolve_capture, run_rule_source, scenario_names

MAX_RULES = 200


class StudioError(ValueError):
    def __init__(self, message: str, problems: list[str] | None = None):
        super().__init__(message)
        self.message = message
        self.problems = problems or []


def _row(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["mitre"] = loads(d.get("mitre"), [])
    d["enabled"] = bool(d["enabled"])
    return d


def list_rules(db: Database) -> list[dict[str, Any]]:
    out = []
    for r in db.query("SELECT * FROM custom_rules ORDER BY id"):
        d = _row(r)
        d["tests"] = db.scalar("SELECT COUNT(*) FROM custom_rule_tests WHERE rule_id=?", (r["id"],))
        last = db.one("SELECT ok, created_at, findings FROM custom_rule_runs WHERE rule_id=? ORDER BY created_at DESC LIMIT 1", (r["id"],))
        d["last_run"] = None if last is None else {"ok": bool(last["ok"]), "at": last["created_at"], "findings": last["findings"]}
        out.append(d)
    return out


def get_rule(db: Database, rule_id: str) -> dict[str, Any]:
    r = db.one("SELECT * FROM custom_rules WHERE id=?", (rule_id,))
    if r is None:
        raise StudioError(f"custom rule {rule_id!r} does not exist")
    d = _row(r)
    d["versions"] = [dict(x) for x in db.query("SELECT version, content_hash, created_at, created_by FROM custom_rule_revisions WHERE rule_id=? ORDER BY version DESC", (rule_id,))]
    d["tests"] = list_tests(db, rule_id)
    d["runs"] = [dict(x) | {"ok": bool(x["ok"]), "entities": loads(x["entities"], []), "problems": loads(x["problems"], [])}
                 for x in db.query("SELECT * FROM custom_rule_runs WHERE rule_id=? ORDER BY created_at DESC LIMIT 20", (rule_id,))]
    return d


def validate_source(source: str) -> dict[str, Any]:
    """Structural validation without storing anything: what the editor calls before a save."""
    try:
        doc = parse_document(source)
    except DslError as exc:
        return {"ok": False, "problems": [exc.message], "spec": None}
    problems = validate(doc)
    if problems:
        return {"ok": False, "problems": problems, "spec": doc}
    try:
        compiled = compile_rule(source)
    except DslError as exc:
        return {"ok": False, "problems": [exc.message], "spec": doc}
    return {"ok": True, "problems": [], "spec": compiled.spec.as_dict(), "hash": compiled.spec.content_hash}


def save_rule(db: Database, source: str, actor: str, *, rule_id: str | None = None, enabled: bool | None = None) -> dict[str, Any]:
    """Create or update a rule from its source text. Returns the stored row."""
    try:
        compiled = compile_rule(source)
    except DslError as exc:
        raise StudioError(f"the rule was not saved: {exc.message}", [exc.message]) from None
    spec = compiled.spec
    if rule_id is not None and rule_id != spec.id:
        raise StudioError(f"the document id ({spec.id}) does not match the rule being updated ({rule_id})")
    now = time.time()
    existing = db.one("SELECT * FROM custom_rules WHERE id=?", (spec.id,))
    if existing is None and db.scalar("SELECT COUNT(*) FROM custom_rules") >= MAX_RULES:
        raise StudioError(f"this installation already has {MAX_RULES} custom rules; delete one first")
    with db.transaction() as c:
        if existing is None:
            c.execute(
                """INSERT INTO custom_rules(id,name,severity,category,match_kind,source,version,content_hash,enabled,description,limitations,mitre,created_by,created_at,updated_at)
                   VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?,?,?)""",
                (spec.id, spec.name, spec.severity, spec.category, spec.match, source, spec.content_hash, 1 if (enabled is None or enabled) else 0,
                 spec.description, spec.limitations, dumps(spec.mitre), actor, now, now),
            )
            c.execute("INSERT INTO custom_rule_revisions(rule_id,version,source,content_hash,created_at,created_by) VALUES (?,?,?,?,?,?)",
                      (spec.id, 1, source, spec.content_hash, now, actor))
        else:
            new_version = int(existing["version"])
            if existing["content_hash"] != spec.content_hash:
                new_version += 1
                c.execute("INSERT INTO custom_rule_revisions(rule_id,version,source,content_hash,created_at,created_by) VALUES (?,?,?,?,?,?)",
                          (spec.id, new_version, source, spec.content_hash, now, actor))
            c.execute(
                """UPDATE custom_rules SET name=?,severity=?,category=?,match_kind=?,source=?,version=?,content_hash=?,enabled=?,description=?,limitations=?,mitre=?,updated_at=?
                   WHERE id=?""",
                (spec.name, spec.severity, spec.category, spec.match, source, new_version, spec.content_hash,
                 1 if (bool(existing["enabled"]) if enabled is None else enabled) else 0,
                 spec.description, spec.limitations, dumps(spec.mitre), now, spec.id),
            )
    db.audit(actor, "studio.rule.save", f"rule:{spec.id}", {"hash": spec.content_hash[:12]})
    return get_rule(db, spec.id)


def set_enabled(db: Database, rule_id: str, enabled: bool, actor: str) -> dict[str, Any]:
    if db.one("SELECT id FROM custom_rules WHERE id=?", (rule_id,)) is None:
        raise StudioError(f"custom rule {rule_id!r} does not exist")
    db.execute("UPDATE custom_rules SET enabled=?, updated_at=? WHERE id=?", (1 if enabled else 0, time.time(), rule_id))
    db.audit(actor, "studio.rule.enabled" if enabled else "studio.rule.disabled", f"rule:{rule_id}")
    return get_rule(db, rule_id)


def delete_rule(db: Database, rule_id: str, actor: str) -> None:
    if db.one("SELECT id FROM custom_rules WHERE id=?", (rule_id,)) is None:
        raise StudioError(f"custom rule {rule_id!r} does not exist")
    db.execute("DELETE FROM custom_rules WHERE id=?", (rule_id,))
    db.audit(actor, "studio.rule.delete", f"rule:{rule_id}")


# ---------------------------------------------------------------- tests
def add_test(db: Database, rule_id: str, name: str, capture_ref: str, min_findings: int, max_findings: int | None, expect_entity: str) -> dict[str, Any]:
    if db.one("SELECT id FROM custom_rules WHERE id=?", (rule_id,)) is None:
        raise StudioError(f"custom rule {rule_id!r} does not exist")
    name = (name or "").strip()[:120] or "test"
    if not capture_ref:
        raise StudioError("a test needs a capture reference (scenario:<name> or capture:<id>)")
    resolve_capture(db, capture_ref)  # fails early with a readable message if the reference cannot be resolved
    tid = db.execute("INSERT INTO custom_rule_tests(rule_id,name,capture_ref,min_findings,max_findings,expect_entity,created_at) VALUES (?,?,?,?,?,?,?)",
                     (rule_id, name, capture_ref, max(0, int(min_findings)), None if max_findings is None else int(max_findings), expect_entity or "", time.time()))
    return dict(db.one_required("SELECT * FROM custom_rule_tests WHERE id=?", (tid,)))


def list_tests(db: Database, rule_id: str) -> list[dict[str, Any]]:
    out = []
    for r in db.query("SELECT * FROM custom_rule_tests WHERE rule_id=? ORDER BY id", (rule_id,)):
        d = dict(r)
        last = db.one("SELECT ok, created_at, findings, problems FROM custom_rule_runs WHERE test_id=? ORDER BY created_at DESC LIMIT 1", (r["id"],))
        d["last_run"] = None if last is None else {"ok": bool(last["ok"]), "at": last["created_at"], "findings": last["findings"], "problems": loads(last["problems"], [])}
        out.append(d)
    return out


def delete_test(db: Database, test_id: int) -> None:
    if db.one("SELECT id FROM custom_rule_tests WHERE id=?", (test_id,)) is None:
        raise StudioError(f"test {test_id} does not exist")
    db.execute("DELETE FROM custom_rule_tests WHERE id=?", (test_id,))


def _record_run(db: Database, rule_id: str, version: int, test_id: int | None, res: HarnessResult) -> dict[str, Any]:
    rid = db.execute(
        "INSERT INTO custom_rule_runs(rule_id,rule_version,test_id,capture_ref,ok,findings,entities,problems,duration_ms,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (rule_id, version, test_id, res.capture_ref, 1 if res.ok else 0, len(res.findings),
         dumps(sorted({f.get("entity") or "" for f in res.findings})), dumps(res.problems), res.duration_ms, time.time()),
    )
    return dict(db.one_required("SELECT * FROM custom_rule_runs WHERE id=?", (rid,))) | {"findings_detail": res.findings, "events_considered": res.events_considered, "expectation": res.expectation}


def run_test(db: Database, test_id: int, settings: Any, actor: str) -> dict[str, Any]:
    t = db.one("SELECT * FROM custom_rule_tests WHERE id=?", (test_id,))
    if t is None:
        raise StudioError(f"test {test_id} does not exist")
    rule = db.one("SELECT source, version FROM custom_rules WHERE id=?", (t["rule_id"],))
    if rule is None:
        raise StudioError("the rule this test belongs to no longer exists")
    expectation = {"min_findings": t["min_findings"], "max_findings": t["max_findings"], "expect_entity": t["expect_entity"]}
    res = run_rule_source(rule["source"], db, settings, t["capture_ref"], expectation)
    out = _record_run(db, t["rule_id"], int(rule["version"]), test_id, res)
    db.audit(actor, "studio.test.run", f"test:{test_id}", {"ok": res.ok, "findings": len(res.findings)})
    return out


def run_all(db: Database, rule_id: str, settings: Any, actor: str) -> dict[str, Any]:
    tests = list_tests(db, rule_id)
    results = [run_test(db, int(t["id"]), settings, actor) for t in tests]
    return {"rule_id": rule_id, "tests": len(results), "passed": sum(1 for r in results if r["ok"]), "results": results}


def run_adhoc(db: Database, source: str, settings: Any, capture_ref: str, expectation: dict[str, Any], actor: str) -> dict[str, Any]:
    """Run unsaved source against a capture - the editor's 'test this now' path."""
    res = run_rule_source(source, db, settings, capture_ref, expectation)
    db.audit(actor, "studio.rule.adhoc_run", capture_ref, {"ok": res.ok, "findings": len(res.findings)})
    return res.as_dict()


# ---------------------------------------------------------------- engine integration
def load_enabled_rules(db: Database) -> list[CompiledRule]:
    """Compile every enabled custom rule for an analysis. A row that no longer compiles is skipped, not fatal."""
    out: list[CompiledRule] = []
    for r in db.query("SELECT id, source FROM custom_rules WHERE enabled=1 ORDER BY id"):
        try:
            compiled = compile_rule(r["source"])
        except DslError:
            continue
        if compiled.spec.id != r["id"]:
            continue  # a row whose text no longer matches its id is ignored rather than trusted
        out.append(compiled)
    return out


def scenarios() -> list[str]:
    return scenario_names()


def counts(db: Database) -> dict[str, int]:
    return {"rules": db.scalar("SELECT COUNT(*) FROM custom_rules") or 0,
            "enabled": db.scalar("SELECT COUNT(*) FROM custom_rules WHERE enabled=1") or 0,
            "tests": db.scalar("SELECT COUNT(*) FROM custom_rule_tests") or 0,
            "runs": db.scalar("SELECT COUNT(*) FROM custom_rule_runs") or 0,
            "revisions": db.scalar("SELECT COUNT(*) FROM custom_rule_revisions") or 0}


def export_rules(db: Database) -> dict[str, Any]:
    """A portable bundle of rule documents (source text only) for review or version control."""
    return {"format": "netshield-nsl-bundle/1", "exported_at": time.time(),
            "rules": [{"id": r["id"], "version": r["version"], "content_hash": r["content_hash"], "source": r["source"]} for r in db.query("SELECT id, version, content_hash, source FROM custom_rules ORDER BY id")]}


