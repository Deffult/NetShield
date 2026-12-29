"""Browser tests of sign-in, roles and user administration, against a real server with authentication ON."""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("playwright.sync_api", reason="playwright not installed")
from conftest import ADMIN_PASSWORD, Client  # noqa: E402
from e2e_support import go, wait_until  # noqa: E402
from test_auth import make_user  # noqa: E402

pytestmark = pytest.mark.auth
A = "/api/v1"


def sign_in(pg, user: str, password: str) -> None:
    pg.fill("#login-user", user)
    pg.fill("#login-pass", password)
    pg.click(".auth-form button[type=submit]")


def assert_only_boot_probe_401(pg) -> None:
    """The only tolerated console noise is the browser logging the single 401 of the pre-sign-in /auth/me probe."""
    assert len(pg.problems) <= 1 and all("401" in x for x in pg.problems), pg.problems


def open_app(pg) -> None:
    pg.goto(f"{pg.base}/")
    pg.wait_for_selector("#login-user")


@pytest.fixture()
def admin(server) -> Client:
    server.login("admin", ADMIN_PASSWORD)
    return server


def test_signed_out_visitor_only_sees_the_sign_in_screen(pg):
    """Without a session the app shows only the sign-in form; no data is requested or shown."""
    open_app(pg)
    pg.shot("Sign-in screen", "The first thing an unauthenticated visitor sees. The app behind it is not populated.")
    assert pg.locator("#nav a").count() == 0 or not pg.locator("#nav a").first.is_visible()
    assert "Overview" not in pg.inner_text(".auth-wrap")
    pg.goto(f"{pg.base}/#/incidents")
    pg.wait_for_selector("#login-user")  # deep links do not bypass it
    assert_only_boot_probe_401(pg)


def test_wrong_password_then_success_then_sign_out(pg):
    """A wrong password gives a generic error; the right one opens the app, shows the user and role, survives reload, and sign-out ends the session."""
    open_app(pg)
    sign_in(pg, "admin", "not-the-password")
    pg.wait_for_selector(".form-error:has-text('Invalid')")
    pg.shot("Wrong password", "A generic message that does not reveal whether the username exists.")
    sign_in(pg, "admin", ADMIN_PASSWORD)
    pg.wait_for_selector("#who-name:has-text('admin')")
    assert pg.text_content("#who-role") == "admin" and pg.locator(".auth-wrap").count() == 0
    pg.shot("Signed in as admin", "The top bar shows the user and role. The session is an HttpOnly cookie.")
    cookies = {c["name"]: c for c in pg.context.cookies()}
    assert cookies["ns_session"]["httpOnly"] and cookies["ns_session"]["sameSite"] == "Strict"
    assert pg.evaluate("document.cookie") == ""  # JavaScript cannot read the session
    pg.reload()
    pg.wait_for_selector("#who-name:has-text('admin')")  # still signed in after reload
    pg.click("#signout")
    pg.wait_for_selector("#login-user")
    pg.shot("After sign-out", "Back to the sign-in screen.")
    assert pg.srv.request("GET", f"{A}/incidents", headers={"Cookie": f"ns_session={cookies['ns_session']['value']}"})[0] == 401  # the old cookie is dead server-side


def test_lockout_after_repeated_failures_is_explained(pg):
    """After 5 failed attempts the UI explains the lockout instead of silently failing, even for the right password."""
    open_app(pg)
    for _ in range(5):
        sign_in(pg, "admin", "wrong-wrong-wrong")
        pg.wait_for_selector(".form-error:has-text('Invalid')")
    sign_in(pg, "admin", ADMIN_PASSWORD)
    pg.wait_for_selector(".form-error:has-text('locked after repeated failures')")
    pg.shot("Locked out", "Five failures lock the account and source address for a few minutes; the message says so.")
    assert pg.locator("#who-name").is_visible() is False


def test_expired_session_returns_to_sign_in_without_losing_the_page(pg, admin):
    """If the session disappears server-side, the next request shows a clear sign-in prompt instead of broken pages."""
    open_app(pg)
    sign_in(pg, "admin", ADMIN_PASSWORD)
    pg.wait_for_selector("#who-name")
    go(pg, "incidents")
    admin.app.state.svc.db.execute("DELETE FROM sessions")
    pg.click("#nav a:has-text('Reports')")
    pg.wait_for_selector(".form-error:has-text('session ended')")
    pg.shot("Session ended", "A revoked or expired session is detected on the next request and the user is asked to sign in again.")
    sign_in(pg, "admin", ADMIN_PASSWORD)
    pg.wait_for_selector("#who-name")
    wait_until(lambda: "Reports" in pg.inner_text("main"), what="the app to render after signing in again")


def test_admin_creates_user_who_must_change_password_first(pg, admin):
    """Admin adds an analyst in Settings; the analyst's first sign-in forces a new password (mismatch rejected) before the app opens."""
    open_app(pg)
    sign_in(pg, "admin", ADMIN_PASSWORD)
    pg.wait_for_selector("#who-name")
    go(pg, "settings")
    pg.wait_for_selector("h2:has-text('Users and roles')")
    pg.shot("Settings: users and roles", "Administrators manage accounts here.")
    pg.fill("#new-user", "amira")
    pg.fill("#new-user-pw", "Temporary-Passw0rd")
    pg.select_option("#new-user-role", "analyst")
    pg.click("button:has-text('Create user')")
    pg.wait_for_selector(".toast-success:has-text('amira')")
    pg.wait_for_selector("td:has-text('must change password')")
    pg.shot("User created", "The new account is marked 'must change password'.")
    users = {u["username"]: u for u in admin.get(f"{A}/users")[1]["items"]}
    assert users["amira"]["role"] == "analyst" and users["amira"]["must_change"] is True
    pg.click("#signout")
    pg.wait_for_selector("#login-user")
    sign_in(pg, "amira", "Temporary-Passw0rd")
    pg.wait_for_selector("#pw-new")
    pg.shot("Forced password change", "The app is not reachable until the temporary password is replaced.")
    assert pg.locator("#whoami").is_hidden()  # nothing of the previous user (admin) remains in the top bar
    pg.fill("#pw-current", "not-my-temporary-pw")
    pg.fill("#pw-new", "Amira-Own-Passw0rd!")
    pg.fill("#pw-new2", "Amira-Own-Passw0rd!")
    pg.click(".auth-form button[type=submit]")
    pg.wait_for_selector(".form-error:has-text('incorrect')")
    assert pg.locator("#pw-new").is_visible()  # a wrong current password is an error message, not a bounce to the sign-in page
    pg.shot("Wrong current password", "The form stays open and says the current password is incorrect.")
    pg.fill("#pw-current", "Temporary-Passw0rd")
    pg.fill("#pw-new", "Amira-Own-Passw0rd!")
    pg.fill("#pw-new2", "something-else-entirely")
    pg.click(".auth-form button[type=submit]")
    pg.wait_for_selector(".form-error:has-text('do not match')")
    pg.fill("#pw-new", "aaaaaaaaaaaa")
    pg.fill("#pw-new2", "aaaaaaaaaaaa")
    pg.click(".auth-form button[type=submit]")
    pg.wait_for_selector(".form-error:has-text('too simple')")
    pg.shot("Weak password refused", "The server's password policy message is shown.")
    pg.fill("#pw-new", "Amira-Own-Passw0rd!")
    pg.fill("#pw-new2", "Amira-Own-Passw0rd!")
    pg.click(".auth-form button[type=submit]")
    pg.wait_for_selector("#who-name:has-text('amira')")
    assert pg.text_content("#who-role") == "analyst"
    pg.shot("Analyst signed in", "After setting a real password the analyst reaches the app.")
    users = {u["username"]: u for u in admin.get(f"{A}/users")[1]["items"]}
    assert users["amira"]["must_change"] is False


def join_first_project(admin, username: str) -> None:
    """Membership scopes what a user sees, so a user the test browses as must belong to the project holding the data."""
    users = {u["username"]: u for u in admin.get(f"{A}/users")[1]["items"]}
    project = admin.get(f"{A}/projects")[1]["items"][0]
    st, body, _ = admin.request("POST", f"{A}/projects/{project['id']}/members", {"user_id": users[username]["id"], "role": "viewer" if username == "vera" else "analyst"})
    assert st in (200, 201), body


def test_a_user_who_belongs_to_no_project_is_told_why_the_app_is_empty(pg, admin, scenario_dir: Path):
    """A new account with no project membership sees an empty app; the page says so instead of implying the network is clean."""
    admin.analyze_file(scenario_dir / "10_mixed.pcap")
    make_user(admin, "nadia", "analyst")
    open_app(pg)
    sign_in(pg, "nadia", "Another-Passw0rd!-changed")
    pg.wait_for_selector("#who-name:has-text('nadia')")
    go(pg, "incidents")
    pg.wait_for_selector("main :text('not a member of any project')")
    assert "no rule fired" not in pg.inner_text("main")
    pg.shot("No project membership", "The empty state names the real reason: the account belongs to no project.")


def test_viewer_sees_read_only_ui(pg, admin, scenario_dir: Path):
    """A viewer can browse every page, but upload, live capture, status changes, notes, rule edits, settings and user admin are unavailable."""
    admin.analyze_file(scenario_dir / "10_mixed.pcap")
    make_user(admin, "vera", "viewer")
    join_first_project(admin, "vera")
    open_app(pg)
    sign_in(pg, "vera", "Another-Passw0rd!-changed")
    pg.wait_for_selector("#who-name:has-text('vera')")
    assert pg.text_content("#who-role") == "viewer"
    go(pg, "capture")
    assert "read-only" in pg.inner_text("main") and pg.locator("#file").count() == 0
    assert pg.locator("button:has-text('Start capture')").count() == 0 and pg.locator("button:has-text('Delete')").count() == 0
    pg.shot("Capture Manager as viewer", "No upload, no live capture, no delete or re-analyze buttons.")
    go(pg, "incidents")
    pg.click("main tbody tr:first-child")
    pg.wait_for_selector("h2:has-text('Investigation notes')")
    assert pg.locator("select[aria-label='Incident status']").is_disabled()
    assert pg.locator("textarea[aria-label='Investigation note']").count() == 0 and pg.locator("button:has-text('HTML report')").count() == 0
    pg.shot("Incident as viewer", "Evidence and scores are readable; status is locked and notes/reports are unavailable.")
    go(pg, "detection?tab=rules")
    assert pg.locator("input[aria-label='min_unique_ports']").first.is_disabled() and pg.locator("button:has-text('Save')").count() == 0
    pg.shot("Detection rules as viewer", "Thresholds are visible but cannot be edited.")
    go(pg, "detection?tab=iocs")
    assert "administrators only" in pg.inner_text("main") and pg.locator("#ioc-value").count() == 0 and pg.locator("button:has-text('Remove')").count() == 0
    pg.shot("Indicators as viewer", "The list is readable; adding, importing and removing are admin-only.")
    go(pg, "settings")
    assert pg.locator("h2:has-text('Users and roles')").count() == 0 and pg.locator("h2:has-text('Audit log')").count() == 0
    assert pg.locator("h2:has-text('Change my password')").count() == 1
    pg.shot("Settings as viewer", "No user management and no audit log; a viewer may only change their own password.")
    assert_only_boot_probe_401(pg)  # and the UI never fired a request the role is forbidden to make


def test_analyst_can_work_incidents_but_not_administer(pg, admin, scenario_dir: Path):
    """An analyst can change status and add a note under their own name, but cannot delete data or open admin features."""
    admin.analyze_file(scenario_dir / "10_mixed.pcap")
    make_user(admin, "alan", "analyst")
    join_first_project(admin, "alan")
    open_app(pg)
    sign_in(pg, "alan", "Another-Passw0rd!-changed")
    pg.wait_for_selector("#who-name:has-text('alan')")
    go(pg, "capture")
    assert pg.locator("#file").count() == 1 and pg.locator("button:has-text('Delete')").count() == 0
    assert "restricted to administrators" in pg.inner_text("main")
    pg.shot("Capture Manager as analyst", "Upload and analyze are available; live capture and delete are admin-only.")
    go(pg, "incidents")
    pg.click("main tbody tr:first-child")
    pg.wait_for_selector("h2:has-text('Investigation notes')")
    pg.select_option("select[aria-label='Incident status']", "investigating")
    pg.wait_for_selector(".toast-success:has-text('investigating')")
    assert pg.locator("input[aria-label='Author']").count() == 0  # the server records the real user
    pg.fill("textarea[aria-label='Investigation note']", "Checked the source host; owner confirmed.")
    pg.click("button:has-text('Add note')")
    pg.wait_for_selector(".note .meta:has-text('alan')")
    pg.shot("Note signed with the real user", "The note author is 'alan', taken from the session, not from a form field.")
    go(pg, "settings")
    assert "administrators only" in pg.inner_text("main")
    go(pg, "detection?tab=rules")
    assert pg.locator("button:has-text('Save')").count() == 0


def test_admin_can_disable_a_user_and_that_user_is_signed_out(pg, admin):
    """Disabling a user in the UI ends their live session and blocks new sign-ins."""
    make_user(admin, "bob", "viewer")
    victim = Client(admin.base)
    victim.login("bob", "Another-Passw0rd!-changed")
    open_app(pg)
    sign_in(pg, "admin", ADMIN_PASSWORD)
    pg.wait_for_selector("#who-name")
    go(pg, "settings")
    pg.wait_for_selector("h2:has-text('Users and roles')")
    pg.locator("tr:has-text('bob') button:has-text('Disable')").click()
    pg.wait_for_selector(".toast-success:has-text('bob disabled')")
    pg.shot("User disabled", "bob is shown as disabled.")
    assert victim.get(f"{A}/auth/me")[0] == 401
    assert Client(admin.base).request("POST", f"{A}/auth/login", {"username": "bob", "password": "Another-Passw0rd!-changed"})[0] == 401
    pg.locator("tr:has-text('admin') button:has-text('Disable')").click()  # the last admin cannot be disabled
    pg.wait_for_selector(".toast-error")
    pg.shot("Last administrator protected", "The server refuses to disable the only administrator, and the UI shows why.")


def test_user_enrols_two_step_verification_in_settings_and_must_use_it_to_sign_in(pg, admin):
    """Enrol from Settings with the shown key, save recovery codes, sign out, then sign in: the code field appears and a code is required."""
    import re
    import time

    from app.core import totp
    make_user(admin, "mfa_ui", "analyst")
    pw = "Another-Passw0rd!-changed"
    open_app(pg)
    sign_in(pg, "mfa_ui", pw)
    pg.wait_for_selector("#nav a")
    go(pg, "settings")
    pg.wait_for_selector("#mfa-start")
    pg.shot("Settings: two-step verification off", "Optional per user; nothing is required until the user turns it on.", target=pg.locator("#mfa-card"))
    pg.click("#mfa-start")
    pg.wait_for_selector("#mfa-secret")
    secret = pg.inner_text("#mfa-secret").strip()
    assert re.fullmatch(r"[A-Z2-7]{32}", secret), secret
    pg.shot("Enrolment: key shown as text", "The key is shown once as text and as an otpauth link; no QR image and no third-party code is used.", target=pg.locator("#mfa-card"))
    pg.fill("#mfa-code", "000000")
    pg.click("#mfa-confirm")
    wait_until(lambda: "not valid" in pg.inner_text("#mfa-card"), 10, "wrong code is rejected")
    pg.fill("#mfa-code", totp.code_at(secret, int(time.time() // 30)))
    pg.click("#mfa-confirm")
    pg.wait_for_selector("#mfa-codes")
    codes = pg.inner_text("#mfa-codes").split()
    assert len(codes) == 8 and all(re.fullmatch(r"[0-9a-f]{4}-[0-9a-f]{4}", c) for c in codes), codes
    pg.shot("Recovery codes shown once", "Eight single-use codes; they are not displayed again.", target=pg.locator("#mfa-card"))
    pg.click("#mfa-done")
    pg.wait_for_selector("#mfa-off")

    pg.click("#signout")
    pg.wait_for_selector("#login-user")
    sign_in(pg, "mfa_ui", pw)
    pg.wait_for_selector("#login-otp:visible")
    pg.shot("Sign-in asks for the code", "The password was correct; a verification code is now required before a session exists.")
    pg.fill("#login-otp", totp.code_at(secret, int(time.time() // 30) + 1))
    pg.click(".auth-form button[type=submit]")
    pg.wait_for_selector("#nav a")
    pg.shot("Signed in with two-step verification", "Sign-in completed after the code was accepted.")
