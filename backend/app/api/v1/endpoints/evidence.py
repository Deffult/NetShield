"""Signed evidence packs for a single finding."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel
from starlette.requests import Request
from starlette.responses import JSONResponse

from ....services import evidence
from ..common import ApiError, route, services


class VerifyBody(BaseModel):
    pack: dict[str, Any]


@route("GET", "/findings/{id:int}/evidence-pack", "Signed evidence pack for one finding: rule, parameters, flows, capture hash, HMAC", "Detection")
def evidence_pack(request: Request) -> JSONResponse:
    svc = services(request)
    fid = int(request.path_params["id"])
    try:
        pack = evidence.build(svc.db, svc.settings, fid, getattr(request.state, "actor", "user"))
    except evidence.EvidenceError as exc:
        raise ApiError(404, "not_found", str(exc)) from None
    redact = request.query_params.get("redact", "1") not in ("0", "false", "no")
    pseudonyms: dict[str, int] = {}
    if redact:
        from ....services.project_io import redact_obj

        # redacted before it is handed out; the signature covers what the pack actually contains
        pack, pseudonyms = redact_obj(pack)
        # the HMAC covered the original content, so a redacted pack cannot honestly claim to be signed
        signed = bool(pack.pop("signature", None))
        pack["redaction"] = {"applied": True, "pseudonyms": pseudonyms, "signed": False,
                             "note": ("Addresses and identifiers are pseudonyms. The original pack's signature covers the "
                                      "original content, so it is removed here: a redacted pack is not a signed evidence "
                                      "artifact. Request ?redact=0 for the signed, unredacted pack."),
                             "signature_removed": signed}
    svc.db.audit("user", "evidence.pack", f"finding:{fid}",
                 {"flows": len(pack["flows"]), "rule": pack["rule"]["rule_id"], "redacted": redact})
    if not redact:
        svc.db.audit("user", "evidence.pack.redaction_disabled", f"finding:{fid}", {"reason": "explicit ?redact=0"})
    return JSONResponse(pack, headers={"Content-Disposition": f'attachment; filename="netshield-evidence-finding-{fid}.json"'})


@route("POST", "/evidence/verify", "Verify an evidence pack's signature against this install's key", "Detection", body=VerifyBody)
def verify_pack(request: Request, body: VerifyBody) -> dict[str, Any]:
    svc = services(request)
    pack_in = body.pack if isinstance(body.pack, dict) else {}
    if "signature" not in pack_in and (pack_in.get("redaction") or {}).get("applied"):
        # not a failed verification: a redacted pack never claimed to be signed, and saying "invalid" would read as tampering
        return {"valid": False, "reason": "signature_removed_by_redaction",
                "finding_id": (pack_in.get("finding") or {}).get("id"),
                "explanation": ("This pack was redacted, so its signature was removed on purpose. That is not evidence of "
                                "tampering. Request the pack with ?redact=0 for the signed, unredacted artifact.")}
    try:
        return evidence.verify(svc.settings, body.pack)
    except evidence.EvidenceError as exc:
        raise ApiError(422, "unprocessable", str(exc)) from None
