"""Threshold profiles: named parameter sets per environment, selected per project."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import profiles as prof_svc
from ..common import ApiError, path_id, route, services


class ProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=60)
    description: str = ""
    params: dict[str, dict[str, Any]] = Field(default_factory=dict)


class ProfilePatch(BaseModel):
    description: str | None = None
    params: dict[str, dict[str, Any]] | None = None


class SelectIn(BaseModel):
    profile_id: int | None = None


def _err(exc: prof_svc.ProfileError) -> ApiError:
    return ApiError(exc.status, "validation_error" if exc.status == 422 else ("conflict" if exc.status == 409 else "not_found"), exc.message)


@route("GET", "/threshold-profiles", "List threshold profiles, the explicit default first, with the projects using each", "Detection", status=200)
def list_profiles(request: Request) -> dict[str, Any]:
    return {"items": prof_svc.list_all(services(request).db)}


@route("POST", "/threshold-profiles", "Create a named threshold profile of per-rule parameter overrides", "Detection", ProfileIn, 201, role="admin")
def create_profile(request: Request, body: ProfileIn) -> dict[str, Any]:
    try:
        return prof_svc.create(services(request).db, body.name, body.description, body.params, request.state.user.username)
    except prof_svc.ProfileError as exc:
        raise _err(exc) from None


@route("GET", "/threshold-profiles/{id:int}", "One profile, with the projects that use it", "Detection", status=200)
def get_profile(request: Request) -> dict[str, Any]:
    try:
        return prof_svc.get(services(request).db, path_id(request, "id"))
    except prof_svc.ProfileError as exc:
        raise _err(exc) from None


@route("PATCH", "/threshold-profiles/{id:int}", "Change a profile's overrides or description", "Detection", ProfilePatch, 200, role="admin")
def patch_profile(request: Request, body: ProfilePatch) -> dict[str, Any]:
    try:
        return prof_svc.update(services(request).db, path_id(request, "id"), body.params, body.description, request.state.user.username)
    except prof_svc.ProfileError as exc:
        raise _err(exc) from None


@route("DELETE", "/threshold-profiles/{id:int}", "Delete a profile no project uses", "Detection", status=200, role="admin")
def delete_profile(request: Request) -> dict[str, Any]:
    try:
        return prof_svc.delete(services(request).db, path_id(request, "id"), request.state.user.username)
    except prof_svc.ProfileError as exc:
        raise _err(exc) from None


@route("GET", "/projects/{id:int}/threshold-profile", "The threshold profile this project analyses with (the explicit default when none is chosen)", "Detection", status=200)
def project_profile(request: Request) -> dict[str, Any]:
    try:
        return prof_svc.for_project(services(request).db, path_id(request, "id"))
    except prof_svc.ProfileError as exc:
        raise _err(exc) from None


@route("PUT", "/projects/{id:int}/threshold-profile", "Choose the threshold profile for a project; null restores the default", "Detection", SelectIn, 200, role="admin")
def select_profile(request: Request, body: SelectIn) -> dict[str, Any]:
    try:
        return prof_svc.select_for_project(services(request).db, path_id(request, "id"), body.profile_id, request.state.user.username)
    except prof_svc.ProfileError as exc:
        raise _err(exc) from None
