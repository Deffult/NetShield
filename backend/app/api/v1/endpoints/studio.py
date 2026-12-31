"""Detection Studio API: the NSL rule language, its test harness and rule versioning."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....detection.dsl import DslError, compile_rule, grammar
from ....services import rule_studio as studio
from ..common import ApiError, require_object_project, route, services


class RuleSource(BaseModel):
    source: str = Field(min_length=1, max_length=32768, description="Rule document (JSON or the NSL YAML subset)")
    enabled: bool | None = None


class TestCaseIn(BaseModel):
    name: str = Field(default="test", max_length=120)
    capture_ref: str = Field(min_length=1, max_length=200, description="scenario:<name>[@seed] or capture:<id>")
    min_findings: int = Field(default=1, ge=0, le=1000)
    max_findings: int | None = Field(default=None, ge=0, le=1000)
    expect_entity: str = Field(default="", max_length=60)


class AdhocRun(BaseModel):
    source: str = Field(min_length=1, max_length=32768)
    capture_ref: str = Field(min_length=1, max_length=200)
    min_findings: int = Field(default=0, ge=0, le=1000)
    max_findings: int | None = Field(default=None, ge=0, le=1000)
    expect_entity: str = Field(default="", max_length=60)


class EnabledIn(BaseModel):
    enabled: bool


def _check_capture_ref(request: Request, ref: str) -> None:
    """A rule run reads a capture, so a capture reference may only name one in a project the caller may read.

    ``scenario:<name>`` names a bundled demo capture, not stored data, and needs no check.
    """
    text = (ref or "").strip()
    if not text.startswith("capture:"):
        return
    cid = text.split(":", 1)[1].strip()
    if not cid.isdigit():
        return  # the studio answers with its own error for a malformed reference
    cap = services(request).db.one("SELECT project_id FROM capture_sessions WHERE id=?", (int(cid),))
    require_object_project(request, cap["project_id"] if cap else None)


def _studio_error(exc: studio.StudioError) -> ApiError:
    return ApiError(422, "rule_invalid", exc.message, {"problems": exc.problems})


@route("GET", "/studio/grammar", "The NSL rule language: keys, streams, operators, functions, aggregates and an example", "Detection Studio")
def get_grammar(request: Request) -> dict[str, Any]:
    return grammar()


@route("GET", "/studio/scenarios", "Demo captures a rule can be tested against without uploading anything", "Detection Studio")
def get_scenarios(request: Request) -> dict[str, Any]:
    from ....testdata.generator import SCENARIOS

    return {"scenarios": [{"name": n, "ref": f"scenario:{n}", "description": SCENARIOS[n](101).description} for n in studio.scenarios()]}


@route("GET", "/studio/rules", "List custom detection rules with their version, test count and last harness result", "Detection Studio")
def list_rules(request: Request) -> dict[str, Any]:
    db = services(request).db
    return {"items": studio.list_rules(db), "counts": studio.counts(db)}


@route("POST", "/studio/rules", "Create a custom detection rule from its source document", "Detection Studio", body=RuleSource, status=201)
def create_rule(request: Request, body: RuleSource) -> dict[str, Any]:
    svc = services(request)
    try:
        rule = studio.save_rule(svc.db, body.source, request.state.user.username if request.state.user else "local", enabled=body.enabled)
    except studio.StudioError as exc:
        raise _studio_error(exc) from None
    return rule


@route("GET", "/studio/rules/{id}", "One custom rule with its versions, tests and recent harness runs", "Detection Studio")
def get_rule(request: Request) -> dict[str, Any]:
    try:
        return studio.get_rule(services(request).db, request.path_params["id"])
    except studio.StudioError as exc:
        raise ApiError(404, "not_found", exc.message) from None


@route("PUT", "/studio/rules/{id}", "Save a new version of a custom rule (unchanged text does not create a version)", "Detection Studio", body=RuleSource)
def update_rule(request: Request, body: RuleSource) -> dict[str, Any]:
    svc = services(request)
    try:
        return studio.save_rule(svc.db, body.source, request.state.user.username if request.state.user else "local", rule_id=request.path_params["id"], enabled=body.enabled)
    except studio.StudioError as exc:
        raise _studio_error(exc) from None


@route("PATCH", "/studio/rules/{id}", "Enable or disable a custom rule", "Detection Studio", body=EnabledIn)
def patch_rule(request: Request, body: EnabledIn) -> dict[str, Any]:
    try:
        return studio.set_enabled(services(request).db, request.path_params["id"], body.enabled, request.state.user.username if request.state.user else "local")
    except studio.StudioError as exc:
        raise ApiError(404, "not_found", exc.message) from None


@route("DELETE", "/studio/rules/{id}", "Delete a custom rule, its versions and its tests", "Detection Studio")
def delete_rule(request: Request) -> dict[str, Any]:
    try:
        studio.delete_rule(services(request).db, request.path_params["id"], request.state.user.username if request.state.user else "local")
    except studio.StudioError as exc:
        raise ApiError(404, "not_found", exc.message) from None
    return {"deleted": True}


@route("POST", "/studio/validate", "Validate a rule document without storing it", "Detection Studio", body=RuleSource)
def validate_rule(request: Request, body: RuleSource) -> dict[str, Any]:
    return studio.validate_source(body.source)


@route("POST", "/studio/run", "Run unsaved rule source against a capture and report what it would produce", "Detection Studio", body=AdhocRun)
def run_adhoc(request: Request, body: AdhocRun) -> dict[str, Any]:
    svc = services(request)
    _check_capture_ref(request, body.capture_ref)
    try:
        compile_rule(body.source)
    except DslError as exc:
        raise ApiError(422, "rule_invalid", exc.message, {"problems": [exc.message]}) from None
    try:
        return studio.run_adhoc(svc.db, body.source, svc.settings, body.capture_ref,
                                {"min_findings": body.min_findings, "max_findings": body.max_findings, "expect_entity": body.expect_entity},
                                request.state.user.username if request.state.user else "local")
    except DslError as exc:
        raise ApiError(422, "bad_capture_ref", exc.message) from None


@route("GET", "/studio/rules/{id}/tests", "List the harness test cases of a rule", "Detection Studio")
def list_tests(request: Request) -> dict[str, Any]:
    return {"items": studio.list_tests(services(request).db, request.path_params["id"])}


@route("POST", "/studio/rules/{id}/tests", "Add a harness test case (capture, expected finding count, expected source)", "Detection Studio", body=TestCaseIn, status=201)
def add_test(request: Request, body: TestCaseIn) -> dict[str, Any]:
    _check_capture_ref(request, body.capture_ref)
    try:
        return studio.add_test(services(request).db, request.path_params["id"], body.name, body.capture_ref, body.min_findings, body.max_findings, body.expect_entity)
    except studio.StudioError as exc:
        raise _studio_error(exc) from None
    except DslError as exc:
        raise ApiError(422, "bad_capture_ref", exc.message) from None


@route("DELETE", "/studio/tests/{id}", "Delete a harness test case", "Detection Studio")
def delete_test(request: Request) -> dict[str, Any]:
    try:
        studio.delete_test(services(request).db, int(request.path_params["id"]))
    except studio.StudioError as exc:
        raise ApiError(404, "not_found", exc.message) from None
    return {"deleted": True}


@route("POST", "/studio/tests/{id}/run", "Run one harness test case now and record the result", "Detection Studio")
def run_test(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        return studio.run_test(svc.db, int(request.path_params["id"]), svc.settings, request.state.user.username if request.state.user else "local")
    except studio.StudioError as exc:
        raise ApiError(404, "not_found", exc.message) from None


@route("POST", "/studio/rules/{id}/run", "Run every harness test case of a rule", "Detection Studio")
def run_all(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        return studio.run_all(svc.db, request.path_params["id"], svc.settings, request.state.user.username if request.state.user else "local")
    except studio.StudioError as exc:
        raise ApiError(404, "not_found", exc.message) from None


@route("GET", "/studio/export", "Export every custom rule as a portable bundle (source text, versions, hashes)", "Detection Studio")
def export_rules(request: Request) -> dict[str, Any]:
    return studio.export_rules(services(request).db)
