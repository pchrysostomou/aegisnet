"""Login, refresh, logout, me (FR-10.1, T-2.1, T-2.4).

``/login``, ``/login/mfa`` and ``/refresh`` have no permission dependency: the first two create
the session, the third renews it from the HttpOnly refresh cookie. All are rate limited by
client address, the two login steps also per account, and every outcome is audited.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse

from aegisnet.api.deps import (
    REFRESH_COOKIE,
    AppServices,
    client_ip,
    correlation_id,
    limit_guesses,
    rate_limit,
    require,
    services,
)
from aegisnet.api.errors import invalid_credentials_response
from aegisnet.api.schemas import (
    LoginRequest,
    MfaChallengeOut,
    MfaLoginRequest,
    TokenResponse,
    UserOut,
)
from aegisnet.domain.auth import InvalidCredentialsError, Permission, Principal, RefreshReuseError
from aegisnet.domain.enums import AuditResult
from aegisnet.services.auth_service import LoginOutcome, LoginRejectedError, MfaChallenge

AUTH_PREFIX = "/api/v1/auth"
"""The router's prefix and the refresh cookie's ``Path``: it is sent here and nowhere else."""

router = APIRouter(prefix=AUTH_PREFIX, tags=["auth"])


def _set_refresh_cookie(response: Response, outcome: LoginOutcome, svc: AppServices) -> None:
    response.set_cookie(
        REFRESH_COOKIE,
        outcome.refresh_token,
        max_age=svc.settings.refresh_ttl_days * 24 * 3600,
        expires=outcome.refresh_expires_at,
        path=AUTH_PREFIX,
        secure=svc.settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )


def _clear_refresh_cookie(response: Response, svc: AppServices) -> None:
    response.delete_cookie(
        REFRESH_COOKIE,
        path=AUTH_PREFIX,
        secure=svc.settings.cookie_secure,
        httponly=True,
        samesite="strict",
    )


async def _refused_login(error: LoginRejectedError, request: Request, svc: AppServices) -> None:
    await svc.audit.record(
        "auth.login_failed",
        target_type="user",
        target_id=None if error.failure.user_id is None else str(error.failure.user_id),
        result=AuditResult.denied,
        detail={"reason": error.failure.reason, "locked": error.failure.locked},
        actor_ip=client_ip(request),
        correlation_id=correlation_id(),
    )


async def _signed_in(
    outcome: LoginOutcome, request: Request, response: Response, svc: AppServices
) -> TokenResponse:
    factor = outcome.second_factor
    await svc.audit.record(
        "auth.login_success",
        target_type="user",
        target_id=str(outcome.user.id),
        detail={} if factor is None else {"second_factor": factor.value},
        actor_user_id=outcome.user.id,
        actor_ip=client_ip(request),
        correlation_id=correlation_id(),
    )
    _set_refresh_cookie(response, outcome, svc)
    return TokenResponse(access_token=outcome.access_token, expires_in=outcome.access_expires_in)


@router.post("/login", summary="Password login; an account with two-step sign-in gets a challenge")
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    svc: Annotated[AppServices, Depends(services)],
) -> TokenResponse | MfaChallengeOut:
    ip = client_ip(request)
    ip_key = "unknown" if ip is None else str(ip)
    await limit_guesses(svc, "login", ip=ip_key, account=body.email)
    try:
        outcome = await svc.auth.login(
            body.email,
            body.password,
            ip=ip_key,
            user_agent=request.headers.get("user-agent"),
        )
    except LoginRejectedError as error:
        await _refused_login(error, request, svc)
        raise
    if isinstance(outcome, MfaChallenge):
        # Worth its own entry: a right password that no code follows is what a stolen password
        # looks like from here.
        await svc.audit.record(
            "auth.mfa_challenged",
            target_type="user",
            target_id=str(outcome.user.id),
            actor_ip=ip,
            correlation_id=correlation_id(),
        )
        return MfaChallengeOut(challenge=outcome.token, expires_in=outcome.expires_in)
    return await _signed_in(outcome, request, response, svc)


@router.post("/login/mfa", summary="Finish signing in with a one-time code")
async def login_mfa(
    body: MfaLoginRequest,
    request: Request,
    response: Response,
    svc: Annotated[AppServices, Depends(services)],
) -> TokenResponse:
    ip = client_ip(request)
    ip_key = "unknown" if ip is None else str(ip)
    await limit_guesses(svc, "mfa", ip=ip_key)
    # Read before the account's budget is touched: a made-up challenge must not spend it.
    password_step = svc.auth.read_challenge(body.challenge)
    await limit_guesses(svc, "mfa", account=str(password_step.user_id))
    try:
        outcome = await svc.auth.complete_login(
            password_step,
            body.code,
            ip=ip_key,
            user_agent=request.headers.get("user-agent"),
        )
    except LoginRejectedError as error:
        await _refused_login(error, request, svc)
        raise
    return await _signed_in(outcome, request, response, svc)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Rotate the refresh cookie and mint a new access token",
    dependencies=[Depends(rate_limit("default"))],
)
async def refresh(
    request: Request, response: Response, svc: Annotated[AppServices, Depends(services)]
) -> Response:
    """A refused refresh answers 401 *and* clears the cookie: a dead token is never resent."""
    ip = client_ip(request)
    presented = request.cookies.get(REFRESH_COOKIE)
    if not presented:
        return _refused(svc)
    try:
        outcome = await svc.auth.refresh(
            presented,
            ip=None if ip is None else str(ip),
            user_agent=request.headers.get("user-agent"),
        )
    except RefreshReuseError:
        await svc.audit.record(
            "auth.refresh_reuse_detected",
            target_type="refresh_token",
            result=AuditResult.denied,
            actor_ip=ip,
            correlation_id=correlation_id(),
        )
        return _refused(svc)
    except InvalidCredentialsError:
        return _refused(svc)
    await svc.audit.record(
        "auth.refresh",
        target_type="user",
        target_id=str(outcome.user.id),
        actor_user_id=outcome.user.id,
        actor_ip=ip,
        correlation_id=correlation_id(),
    )
    _set_refresh_cookie(response, outcome, svc)
    body = TokenResponse(access_token=outcome.access_token, expires_in=outcome.access_expires_in)
    return JSONResponse(body.model_dump(mode="json"), headers=response.headers)


def _refused(svc: AppServices) -> JSONResponse:
    refused = invalid_credentials_response()
    _clear_refresh_cookie(refused, svc)
    return refused


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke the refresh chain and the current access token",
)
async def logout(
    request: Request,
    response: Response,
    svc: Annotated[AppServices, Depends(services)],
    principal: Annotated[Principal, Depends(require(Permission.auth_self))],
) -> Response:
    revoked = await svc.auth.logout(request.cookies.get(REFRESH_COOKIE), principal)
    await svc.audit.record(
        "auth.logout",
        target_type="user",
        target_id=str(principal.id),
        detail={"sessions_revoked": revoked},
        principal=principal,
        actor_ip=client_ip(request),
        correlation_id=correlation_id(),
    )
    out = Response(status_code=status.HTTP_204_NO_CONTENT)
    _clear_refresh_cookie(out, svc)
    return out


@router.get("/me", response_model=UserOut, summary="The calling user")
async def me(
    svc: Annotated[AppServices, Depends(services)],
    principal: Annotated[Principal, Depends(require(Permission.auth_self))],
) -> UserOut:
    user = await svc.auth.current_user(principal)
    return UserOut.from_record(user)
