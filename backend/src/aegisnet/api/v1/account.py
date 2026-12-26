"""How the calling user signs in: two-step sign-in and the password (ADR-040).

Every change asks for the password again, ends every session of the user, and is audited. A
refused attempt is audited too: a signed-in browser that keeps getting the password wrong is
somebody else's hands on it.

``/password/reset`` is the one route here without a session. Its credential is the one-time code
an operator issued with ``reset-password``.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import APIRouter, Depends, Request, status

from aegisnet.api.deps import (
    AppServices,
    client_ip,
    correlation_id,
    limit_guesses,
    rate_limit,
    require,
    services,
)
from aegisnet.api.schemas import (
    CodeProof,
    MfaDisableRequest,
    MfaSetupOut,
    MfaStatusOut,
    PasswordChangeRequest,
    PasswordProof,
    PasswordResetRequest,
    RecoveryCodesOut,
)
from aegisnet.domain.auth import (
    AccountLockedError,
    Permission,
    Principal,
    ReauthenticationError,
    ResetRefusedError,
)
from aegisnet.domain.enums import AuditResult

router = APIRouter(prefix="/api/v1/account", tags=["account"])

Services = Annotated[AppServices, Depends(services)]
Self = Annotated[Principal, Depends(require(Permission.auth_self))]


def guesses(scope: str) -> Callable[..., Awaitable[None]]:
    """The budget for one route that checks a password or a code, per signed-in user."""

    async def dependency(svc: Services, principal: Self) -> None:
        await limit_guesses(svc, scope, account=str(principal.id))

    dependency.__name__ = f"limit_{scope}"
    return dependency


async def _audited[T](
    svc: AppServices, request: Request, principal: Principal, action: str, change: Awaitable[T]
) -> T:
    """Make the change and record it as ``action``, or as a refusal when the proof in it was
    wrong."""

    async def record(name: str, result: AuditResult, detail: dict[str, object]) -> None:
        await svc.audit.record(
            name,
            target_type="user",
            target_id=str(principal.id),
            result=result,
            detail=detail,
            principal=principal,
            actor_ip=client_ip(request),
            correlation_id=correlation_id(),
        )

    try:
        outcome = await change
    except (ReauthenticationError, AccountLockedError) as error:
        locked = isinstance(error, AccountLockedError)
        await record(
            "auth.reauthentication_failed",
            AuditResult.denied,
            {"attempted": action, "locked": locked},
        )
        raise
    await record(action, AuditResult.success, {})
    return outcome


@router.get(
    "/mfa",
    summary="Whether two-step sign-in is on",
    dependencies=[Depends(rate_limit("read"))],
)
async def mfa_status(svc: Services, principal: Self) -> MfaStatusOut:
    found = await svc.account.mfa_status(principal.id)
    return MfaStatusOut(
        enabled=found.enabled_at is not None,
        enabled_at=found.enabled_at,
        recovery_codes_left=found.recovery_codes_left,
    )


@router.post(
    "/mfa/setup",
    summary="Start setting two-step sign-in up; the secret is shown once",
    dependencies=[Depends(guesses("mfa_setup"))],
)
async def mfa_setup(
    body: PasswordProof, request: Request, svc: Services, principal: Self
) -> MfaSetupOut:
    starting = svc.account.begin_mfa(principal.id, body.password)
    setup = await _audited(svc, request, principal, "user.mfa_setup_started", starting)
    return MfaSetupOut(secret=setup.secret, uri=setup.uri)


@router.post(
    "/mfa/enable",
    summary="Turn it on with a first code; returns the recovery codes and ends every session",
    dependencies=[Depends(guesses("mfa_enable"))],
)
async def mfa_enable(
    body: CodeProof, request: Request, svc: Services, principal: Self
) -> RecoveryCodesOut:
    enabling = svc.account.enable_mfa(principal.id, body.code)
    codes = await _audited(svc, request, principal, "user.mfa_enabled", enabling)
    return RecoveryCodesOut(recovery_codes=codes)


@router.post(
    "/mfa/disable",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Turn it off; ends every session",
    dependencies=[Depends(guesses("mfa_disable"))],
)
async def mfa_disable(
    body: MfaDisableRequest, request: Request, svc: Services, principal: Self
) -> None:
    disabling = svc.account.disable_mfa(principal.id, body.password, body.code)
    await _audited(svc, request, principal, "user.mfa_disabled", disabling)


@router.post(
    "/password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Change the password; ends every session",
    dependencies=[Depends(guesses("password_change"))],
)
async def change_password(
    body: PasswordChangeRequest, request: Request, svc: Services, principal: Self
) -> None:
    changing = svc.account.change_password(principal.id, body.current_password, body.new_password)
    await _audited(svc, request, principal, "user.password_changed", changing)


@router.post(
    "/password/reset",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Choose a new password with a code an operator issued; ends every session",
)
async def reset_password(body: PasswordResetRequest, request: Request, svc: Services) -> None:
    ip = client_ip(request)
    await limit_guesses(svc, "password_reset", ip="unknown" if ip is None else str(ip))
    try:
        user_id = await svc.account.redeem_reset(body.code, body.new_password)
    except ResetRefusedError:
        await svc.audit.record(
            "auth.password_reset_refused",
            target_type="user",
            result=AuditResult.denied,
            actor_ip=ip,
            correlation_id=correlation_id(),
        )
        raise
    await svc.audit.record(
        "user.password_reset",
        target_type="user",
        target_id=str(user_id),
        actor_user_id=user_id,
        actor_ip=ip,
        correlation_id=correlation_id(),
    )
