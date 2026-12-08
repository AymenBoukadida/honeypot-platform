from __future__ import annotations

import hmac
import secrets
from typing import Any

from argon2 import PasswordHasher
from fastapi import HTTPException, Request, Response
from itsdangerous import URLSafeTimedSerializer
from itsdangerous.exc import BadData, BadSignature
from honeypot.settings import Settings

SESSION_COOKIE = "hp_admin"
SESSION_MAX_AGE = 12 * 60 * 60
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "testclient"})
CSRF_TOKEN_BYTES = 16
CSRF_TOKEN_LENGTH = 32

_password_hasher = PasswordHasher()


def is_loopback(request: Request) -> bool:
    """Check the direct peer address only; forwarded headers are ignored."""
    client = request.client
    host = client.host if client is not None else ""
    return host in LOOPBACK_HOSTS


def require_loopback(request: Request) -> None:
    if not is_loopback(request):
        raise HTTPException(status_code=403, detail="admin access is restricted to loopback")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bool(_password_hasher.verify(password_hash, password))
    except Exception:  # noqa: BLE001 - any hash verification failure means invalid
        return False


def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def serializer(settings: Settings) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(secret_key=settings.session_secret, salt="hp-admin-session")


def create_session_cookie(settings: Settings, *, csrf: str) -> str:
    return serializer(settings).dumps({"sub": "admin", "csrf": csrf})


def read_session(request: Request, settings: Settings) -> dict[str, Any] | None:
    value = request.cookies.get(SESSION_COOKIE)
    if not value:
        return None
    try:
        payload = serializer(settings).loads(value, max_age=SESSION_MAX_AGE)
    except (BadData, BadSignature, ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    if payload.get("sub") != "admin":
        return None
    csrf = payload.get("csrf")
    if not isinstance(csrf, str) or len(csrf) != CSRF_TOKEN_LENGTH:
        return None
    return {"sub": "admin", "csrf": csrf}


def set_session_cookie(response: Response, settings: Settings, value: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=value,
        max_age=SESSION_MAX_AGE,
        path="/admin",
        httponly=True,
        samesite="strict",
        secure=settings.admin_secure_cookie,
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE, path="/admin")


def current_session(request: Request) -> dict[str, Any]:
    """Request-scoped admin session dependency; redirects to login when absent."""
    session = read_session(request, request.app.state.settings)
    if session is None:
        raise HTTPException(status_code=303, headers={"Location": "/admin/login"})
    return session


def csrf_token(request: Request) -> str:
    """Return the session-bound CSRF token, issuing a fresh one when unbound."""
    state = getattr(request.state, "admin_csrf", None)
    if isinstance(state, str) and state:
        return state
    session = read_session(request, request.app.state.settings)
    if session is not None and isinstance(session.get("csrf"), str):
        return str(session["csrf"])
    token = secrets.token_hex(CSRF_TOKEN_BYTES)
    request.state.admin_csrf = token
    return token


def verify_csrf(request: Request, submitted: str | None) -> None:
    """Compare the submitted CSRF token with the bound token, constant time."""
    expected = _bound_csrf(request)
    if (
        not isinstance(submitted, str)
        or not isinstance(expected, str)
        or not hmac.compare_digest(expected, submitted)
    ):
        raise HTTPException(status_code=403, detail="csrf token mismatch")


def _bound_csrf(request: Request) -> str | None:
    state = getattr(request.state, "admin_csrf", None)
    if isinstance(state, str) and state:
        return state
    session = read_session(request, request.app.state.settings)
    if session is None:
        return None
    csrf = session.get("csrf")
    return csrf if isinstance(csrf, str) else None
