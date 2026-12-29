"""Two-step sign-in, password change and reset over HTTP: what each answer says, what it leaves
in the audit trail, and what bounds the guessing (ADR-040)."""

from __future__ import annotations

import base64
import json
from datetime import timedelta
from typing import Any

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient

from aegisnet.domain import totp
from aegisnet.domain.auth import derive_key
from aegisnet.domain.enums import AuditResult, UserRole
from aegisnet.domain.ports import UserRecord
from tests.conftest import PASSWORD, TEST_SECRET_KEY
from tests.fakes import FakeWiring

pytestmark = pytest.mark.integration

LOGIN = "/api/v1/auth/login"
SECOND_STEP = "/api/v1/auth/login/mfa"
REFRESH = "/api/v1/auth/refresh"
ME = "/api/v1/auth/me"
MFA = "/api/v1/account/mfa"
CHANGE = "/api/v1/account/password"
RESET = "/api/v1/account/password/reset"
EMAIL = "ana@example.test"
NEW_PASSWORD = "a different long password"


class Phone:
    """An authenticator app. It is given the text a person would type, and nothing else."""

    def __init__(self, secret: str, wiring: FakeWiring) -> None:
        self._secret = base64.b32decode(secret)
        self._clock = wiring.clock

    def code(self, steps: int = 0) -> str:
        return totp.code_at(self._secret, totp.step_at(self._clock.now) + steps)


@pytest.fixture
async def ana(wiring: FakeWiring) -> UserRecord:
    return await wiring.add_user(EMAIL, UserRole.analyst)


def login(client: TestClient, password: str = PASSWORD) -> httpx.Response:
    return client.post(LOGIN, json={"email": EMAIL, "password": password})


def second_step(client: TestClient, challenge: str, code: str) -> httpx.Response:
    return client.post(SECOND_STEP, json={"challenge": challenge, "code": code})


def bearer(response: httpx.Response) -> dict[str, str]:
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def error(response: httpx.Response) -> tuple[int, str]:
    return response.status_code, response.json()["error"]["code"]


@pytest.fixture
def protected(client: TestClient, wiring: FakeWiring, ana: UserRecord) -> tuple[Phone, list[str]]:
    """Ana's phone and recovery codes, a minute after she turned two-step sign-in on."""
    headers = bearer(login(client))
    setup = client.post(f"{MFA}/setup", json={"password": PASSWORD}, headers=headers)
    assert setup.status_code == 200, setup.text
    phone = Phone(setup.json()["secret"], wiring)
    assert setup.json()["secret"] in setup.json()["uri"]
    enabled = client.post(f"{MFA}/enable", json={"code": phone.code()}, headers=headers)
    assert enabled.status_code == 200, enabled.text
    wiring.clock.advance(timedelta(minutes=16))  # and past the windows this used up
    wiring.audit_store.entries.clear()
    return phone, enabled.json()["recovery_codes"]


def test_signing_in_takes_both_steps(
    client: TestClient, wiring: FakeWiring, ana: UserRecord, protected: tuple[Phone, list[str]]
) -> None:
    phone, _ = protected
    first = login(client)
    assert first.status_code == 200 and "set-cookie" not in first.headers
    assert first.json() == {
        "mfa_required": True,
        "challenge": first.json()["challenge"],
        "expires_in": 300,
    }
    second = second_step(client, first.json()["challenge"], phone.code())
    assert second.headers["set-cookie"].startswith("aegisnet_refresh=")
    assert client.get(ME, headers=bearer(second)).json()["email"] == EMAIL

    challenged, signed_in = wiring.audit_store.entries
    assert challenged.action == "auth.mfa_challenged" and challenged.actor_user_id is None
    assert signed_in.action == "auth.login_success"
    assert signed_in.detail == {"second_factor": "totp"} and signed_in.actor_user_id == ana.id


def test_a_recovery_code_signs_in_and_is_counted_off(
    client: TestClient, wiring: FakeWiring, protected: tuple[Phone, list[str]]
) -> None:
    _, codes = protected
    response = second_step(client, login(client).json()["challenge"], codes[3])
    status = client.get(MFA, headers=bearer(response)).json()
    assert status["enabled"] is True and status["recovery_codes_left"] == 9
    assert wiring.audit_store.entries[-1].detail == {"second_factor": "recovery_code"}


def test_a_wrong_code_and_a_spent_challenge_say_different_things(
    client: TestClient, wiring: FakeWiring, ana: UserRecord, protected: tuple[Phone, list[str]]
) -> None:
    """One means "try the next code", the other "back to the password"."""
    phone, _ = protected
    challenge = login(client).json()["challenge"]
    assert error(second_step(client, challenge, phone.code(40))) == (401, "invalid_credentials")
    entry = wiring.audit_store.entries[-1]
    assert (entry.action, entry.result) == ("auth.login_failed", AuditResult.denied)
    assert entry.detail == {"reason": "wrong_code", "locked": False}
    assert entry.target_id == str(ana.id)

    assert second_step(client, challenge, phone.code()).status_code == 200
    assert error(second_step(client, challenge, phone.code(1))) == (401, "challenge_expired")
    assert error(second_step(client, "made up", phone.code(1))) == (401, "challenge_expired")


def test_codes_have_their_own_budget_and_it_fails_closed(
    client: TestClient, wiring: FakeWiring, protected: tuple[Phone, list[str]]
) -> None:
    phone, _ = protected
    challenge = login(client).json()["challenge"]
    for _ in range(wiring.settings.rate_limit_login_per_15min):
        assert second_step(client, challenge, phone.code(40)).status_code == 401
    assert error(second_step(client, challenge, phone.code())) == (429, "rate_limited")
    wiring.clock.advance(timedelta(minutes=16))
    wiring.limiter.broken = True
    assert error(second_step(client, challenge, phone.code())) == (429, "rate_limited")


async def test_a_forged_challenge_does_not_spend_somebody_elses_budget(
    client: TestClient, wiring: FakeWiring, ana: UserRecord, protected: tuple[Phone, list[str]]
) -> None:
    """The account a challenge names is only believed once its signature has been checked."""
    phone, _ = protected
    real = login(client).json()["challenge"]
    claims = jwt.decode(real, options={"verify_signature": False})
    assert claims["sub"] == str(ana.id)
    forged = jwt.encode(claims, derive_key("not the secret", "mfa-challenge"), algorithm="HS256")
    wiring.settings = wiring.settings.model_copy(update={"rate_limit_login_ip_per_15min": 100})
    client.app.state.services = wiring.services()  # type: ignore[attr-defined]
    for _ in range(20):
        assert error(second_step(client, forged, "000000")) == (401, "challenge_expired")
    assert second_step(client, real, phone.code()).status_code == 200


def test_turning_it_on_ends_every_session_and_tells_the_recovery_codes_once(
    client: TestClient, wiring: FakeWiring, ana: UserRecord
) -> None:
    session = login(client)
    headers = bearer(session)
    assert client.get(MFA, headers=headers).json() == {
        "enabled": False,
        "enabled_at": None,
        "recovery_codes_left": 0,
    }
    wrong = client.post(f"{MFA}/setup", json={"password": "wrong"}, headers=headers)
    assert error(wrong) == (422, "reauthentication_failed")
    early = client.post(f"{MFA}/enable", json={"code": "000000"}, headers=headers)
    assert error(early) == (409, "conflict")

    setup = client.post(f"{MFA}/setup", json={"password": PASSWORD}, headers=headers).json()
    phone = Phone(setup["secret"], wiring)
    off = client.post(f"{MFA}/enable", json={"code": phone.code(40)}, headers=headers)
    assert error(off) == (422, "reauthentication_failed")
    on = client.post(f"{MFA}/enable", json={"code": phone.code()}, headers=headers)
    codes = on.json()["recovery_codes"]
    assert len(codes) == 10

    assert client.get(ME, headers=headers).status_code == 401
    assert client.post(REFRESH).status_code == 401
    assert wiring.audit_actions() == [
        "auth.login_success",
        "auth.reauthentication_failed",
        "user.mfa_setup_started",
        "auth.reauthentication_failed",
        "user.mfa_enabled",
    ], "and no auth.refresh_reuse_detected: ending a session is not a theft"
    trail = json.dumps([entry.detail for entry in wiring.audit_store.entries], default=str)
    stored = repr(wiring.users.rows) + repr(wiring.users.recovery_codes)
    for secret in (setup["secret"], *codes):
        assert secret not in trail and secret not in stored


def test_turning_it_off_takes_the_password_and_a_code(
    client: TestClient, wiring: FakeWiring, protected: tuple[Phone, list[str]]
) -> None:
    phone, codes = protected
    headers = bearer(second_step(client, login(client).json()["challenge"], phone.code()))

    def turn_off(password: str, code: str) -> httpx.Response:
        body = {"password": password, "code": code}
        return client.post(f"{MFA}/disable", json=body, headers=headers)

    assert error(turn_off("wrong", codes[0])) == (422, "reauthentication_failed")
    assert error(turn_off(PASSWORD, phone.code())) == (422, "reauthentication_failed"), "used"
    assert turn_off(PASSWORD, codes[0]).status_code == 204
    assert client.get(ME, headers=headers).status_code == 401
    assert "access_token" in login(client).json()
    denied = [e.detail for e in wiring.audit_store.entries if e.result is AuditResult.denied]
    assert denied == [{"attempted": "user.mfa_disabled", "locked": False}] * 2


def test_changing_the_password(client: TestClient, wiring: FakeWiring, ana: UserRecord) -> None:
    headers = bearer(login(client))

    def change(current: str, new: str) -> httpx.Response:
        body = {"current_password": current, "new_password": new}
        return client.post(CHANGE, json=body, headers=headers)

    short = change(PASSWORD, "short")
    assert error(short) == (422, "validation_failed")
    [detail] = short.json()["error"]["details"]
    assert detail["field"] == "new_password" and "at least 12" in detail["issue"]
    assert error(change("wrong", NEW_PASSWORD)) == (422, "reauthentication_failed")
    assert change(PASSWORD, NEW_PASSWORD).status_code == 204
    assert client.get(ME, headers=headers).status_code == 401
    assert login(client).status_code == 401
    assert login(client, NEW_PASSWORD).status_code == 200
    assert "user.password_changed" in wiring.audit_actions()


def test_guesses_at_a_password_are_counted_after_signing_in_as_well(
    client: TestClient, wiring: FakeWiring, ana: UserRecord
) -> None:
    headers = bearer(login(client))
    too_short = {"current_password": PASSWORD, "new_password": "short"}
    for _ in range(wiring.settings.rate_limit_login_per_15min):
        assert client.post(CHANGE, json=too_short, headers=headers).status_code == 422
    assert error(client.post(CHANGE, json=too_short, headers=headers)) == (429, "rate_limited")

    wiring.clock.advance(timedelta(minutes=16))
    headers = bearer(login(client))
    wiring.limiter.broken = True
    body = {"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    assert error(client.post(CHANGE, json=body, headers=headers)) == (429, "rate_limited")


async def test_a_signed_in_person_is_told_that_the_account_is_locked(
    client: TestClient, wiring: FakeWiring, ana: UserRecord
) -> None:
    headers = bearer(login(client))
    body = {"current_password": "not the password", "new_password": NEW_PASSWORD}
    for _ in range(wiring.settings.login_max_failures):
        refused = client.post(CHANGE, json=body, headers=headers)
        assert error(refused) == (422, "reauthentication_failed")
    response = client.post(CHANGE, json=body | {"current_password": PASSWORD}, headers=headers)
    assert error(response) == (429, "rate_limited")
    assert response.headers["retry-after"] == "900"
    assert wiring.audit_store.entries[-1].detail["locked"] is True


async def test_a_reset_code_works_once_and_every_refusal_looks_the_same(
    client: TestClient, wiring: FakeWiring, ana: UserRecord
) -> None:
    session = login(client)
    issued = await wiring.account.issue_reset(EMAIL)
    assert issued is not None

    def reset(code: str) -> httpx.Response:
        return client.post(RESET, json={"code": code, "new_password": NEW_PASSWORD})

    made_up = reset("AAAA-BBBB-CCCC-DDDD")
    assert reset(issued.code).status_code == 204
    used = reset(issued.code)
    assert error(made_up) == error(used) == (401, "invalid_credentials")
    assert made_up.json()["error"]["message"] == used.json()["error"]["message"]
    assert client.get(ME, headers=bearer(session)).status_code == 401
    assert login(client, NEW_PASSWORD).status_code == 200
    actions = [entry for entry in wiring.audit_store.entries if "reset" in entry.action]
    assert [(entry.action, entry.actor_user_id) for entry in actions] == [
        ("auth.password_reset_refused", None),
        ("user.password_reset", ana.id),
        ("auth.password_reset_refused", None),
    ]


async def test_reset_codes_are_limited_by_address_and_fail_closed(
    client: TestClient, wiring: FakeWiring, ana: UserRecord
) -> None:
    body: dict[str, Any] = {"code": "AAAA-BBBB-CCCC-DDDD", "new_password": NEW_PASSWORD}
    for _ in range(wiring.settings.rate_limit_login_ip_per_15min):
        assert client.post(RESET, json=body).status_code == 401
    assert error(client.post(RESET, json=body)) == (429, "rate_limited")
    wiring.clock.advance(timedelta(minutes=16))
    wiring.limiter.broken = True
    assert error(client.post(RESET, json=body)) == (429, "rate_limited")


def test_the_signing_keys_are_not_the_configured_one(wiring: FakeWiring) -> None:
    purposes = [derive_key(TEST_SECRET_KEY, purpose) for purpose in ("mfa-challenge", "totp")]
    assert len({TEST_SECRET_KEY.encode(), *purposes}) == 3
