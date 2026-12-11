from __future__ import annotations

import hmac
import ipaddress
import secrets
import time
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
CSRF_SALT = "hp-admin-csrf"
ISSUED_CSRF_MAX_AGE = 10 * 60
MAX_USED_CSRF = 5000
LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW_SECONDS = 15 * 60

_password_hasher = PasswordHasher()


def is_loopback(request: Request) -> bool:
    """Check the direct peer address only; forwarded headers are ignored."""
    client = request.client
    host = client.host if client is not None else ""
    return host in LOOPBACK_HOSTS


def is_allowed_peer(request: Request, settings: Settings) -> bool:
    """Allow loopback peers plus the operator's explicit allowlist.

    Docker publishes the admin port to the host loopback, but the container
    may see the bridge gateway as the peer. ``HP_ADMIN_ALLOWED_PEERS`` lets
    the operator name that address without trusting forwarded headers.
    """
    if is_loopback(request):
        return True
    client = request.client
    host = client.host if client is not None else ""
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    for entry in settings.admin_allowed_peers:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if address in network:
            return True
    return False


def require_loopback(request: Request) -> None:
    if not is_allowed_peer(request, request.app.state.settings):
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


def issue_csrf(settings: Settings) -> str:
    """Sign a one-off CSRF token for unauthenticated forms (login)."""
    return URLSafeTimedSerializer(
        secret_key=settings.session_secret, salt=CSRF_SALT
    ).dumps(secrets.token_hex(CSRF_TOKEN_BYTES))


def new_csrf() -> str:
    return secrets.token_hex(CSRF_TOKEN_BYTES)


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
    """Return the session-bound CSRF token, or a signed one-off token."""
    session = read_session(request, request.app.state.settings)
    if session is not None:
        return str(session["csrf"])
    state = getattr(request.state, "admin_csrf", None)
    if isinstance(state, str) and state:
        return state
    token = issue_csrf(request.app.state.settings)
    request.state.admin_csrf = token
    return token


def verify_csrf(request: Request, submitted: str | None) -> None:
    """Compare the submitted CSRF token in constant time."""
    if not isinstance(submitted, str):
        raise HTTPException(status_code=403, detail="csrf token mismatch")
    expected = _bound_csrf(request)
    if isinstance(expected, str) and hmac.compare_digest(expected, submitted):
        return
    if _consume_issued_csrf(request, submitted):
        return
    raise HTTPException(status_code=403, detail="csrf token mismatch")


def _consume_issued_csrf(request: Request, value: str) -> bool:
    """Accept one signed login token exactly once."""
    payload = _read_issued_csrf(value, request.app.state.settings)
    if payload is None:
        return False
    used: set[str] = getattr(request.app.state, "used_csrf", None)  # type: ignore[assignment]
    if used is None:
        used = set()
        request.app.state.used_csrf = used
    if value in used:
        return False
    if len(used) >= MAX_USED_CSRF:
        used.clear()
    used.add(value)
    return True


def _read_issued_csrf(value: str, settings: Settings) -> str | None:
    try:
        payload = URLSafeTimedSerializer(
            secret_key=settings.session_secret, salt=CSRF_SALT
        ).loads(value, max_age=ISSUED_CSRF_MAX_AGE)
    except (BadData, BadSignature, ValueError, TypeError):
        return None
    if not isinstance(payload, str) or len(payload) != CSRF_TOKEN_LENGTH:
        return None
    return payload


def _login_failures(request: Request) -> list[float]:
    store: dict[str, list[float]] = getattr(
        request.app.state, "login_failures", None
    )  # type: ignore[assignment]
    if store is None:
        store = {}
        request.app.state.login_failures = store
    client = request.client
    peer = client.host if client is not None else "unknown"
    entries = store.setdefault(peer, [])
    now = time.monotonic()
    entries[:] = [stamp for stamp in entries if now - stamp < LOGIN_WINDOW_SECONDS]
    return entries


def login_locked(request: Request) -> bool:
    """Return True when this peer exhausted its recent login attempts."""
    return len(_login_failures(request)) >= LOGIN_MAX_FAILURES


def record_login_failure(request: Request) -> None:
    _login_failures(request).append(time.monotonic())


def clear_login_failures(request: Request) -> None:
    store = getattr(request.app.state, "login_failures", None)
    if not isinstance(store, dict):
        return
    client = request.client
    store.pop(client.host if client is not None else "unknown", None)


def _bound_csrf(request: Request) -> str | None:
    session = read_session(request, request.app.state.settings)
    if session is None:
        return None
    csrf = session.get("csrf")
    return csrf if isinstance(csrf, str) else None
