from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session as OrmSession

from honeypot.admin import auth
from honeypot.alerts import rules
from honeypot.artifacts import ArtifactStore, ArtifactValidationError
from honeypot.models import (
    Alert,
    Artifact,
    CanaryToken,
    Event,
    RetentionRun,
    Session as SessionRecord,
)
from honeypot.retention import RetentionService
from honeypot.timeline import build_timeline

TEMPLATES_DIR = Path(__file__).parent / "templates"

KIND_LABELS = {
    "artifact_download": "artifact download",
    "canary_hit": "canary hit",
    "service_event": "service event",
}
MAX_ITEMS = 200


def build_admin_router(get_session) -> APIRouter:
    router = APIRouter(prefix="/admin", dependencies=[Depends(auth.require_loopback)])
    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

    @router.get("")
    def admin_index(admin: dict = Depends(auth.current_session)) -> RedirectResponse:
        return RedirectResponse(url="/admin/timeline", status_code=303)

    @router.get("/login")
    def login_page(request: Request) -> Response:
        settings = request.app.state.settings
        if auth.read_session(request, settings) is not None:
            return RedirectResponse(url="/admin/timeline", status_code=303)
        token = auth.csrf_token(request)
        return templates.TemplateResponse(
            request,
            "login.html",
            {"request": request, "csrf": token, "error": None},
        )

    @router.post("/login")
    async def login(request: Request) -> Response:
        form = await request.form()
        password = form.get("password")
        submitted = form.get("csrf")
        settings = request.app.state.settings
        valid_token = (
            isinstance(submitted, str)
            and len(submitted) == auth.CSRF_TOKEN_LENGTH
            and all(char in "0123456789abcdef" for char in submitted.lower())
        )
        if not valid_token:
            raise HTTPException(status_code=403, detail="csrf token mismatch")
        if not auth.verify_password(str(password or ""), settings.admin_password_hash):
            return templates.TemplateResponse(
                request,
                "login.html",
                {
                    "request": request,
                    "csrf": auth.csrf_token(request),
                    "error": "invalid password",
                },
                status_code=401,
            )
        redirect = RedirectResponse(url="/admin/timeline", status_code=303)
        auth.set_session_cookie(
            redirect, settings, auth.create_session_cookie(settings, csrf=submitted)
        )
        return redirect

    @router.post("/logout")
    async def logout(
        request: Request,
        admin: dict = Depends(auth.current_session),
    ) -> RedirectResponse:
        form = await request.form()
        auth.verify_csrf(request, form.get("csrf"))
        redirect = RedirectResponse(url="/admin/login", status_code=303)
        auth.clear_session_cookie(redirect)
        return redirect

    @router.get("/timeline")
    def timeline_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
        service_instance_id: str | None = None,
        session_id: str | None = None,
        token_id: str | None = None,
        source_ip: str | None = None,
        since: str | None = None,
        until: str | None = None,
        limit: int = 200,
    ) -> Response:
        filters: dict[str, Any] = {
            "service_instance_id": service_instance_id,
            "session_id": session_id,
            "token_id": token_id,
            "source_ip": source_ip,
            "limit": limit,
        }
        since_at = _parse_datetime(since)
        until_at = _parse_datetime(until)
        if since_at is not None:
            filters["since"] = since_at
        if until_at is not None:
            filters["until"] = until_at
        page = build_timeline(db, filters)
        return templates.TemplateResponse(
            request,
            "timeline.html",
            {
                "request": request,
                "items": _timeline_rows(db, page.items),
                "csrf": auth.csrf_token(request),
            },
        )

    @router.get("/sessions")
    def sessions_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        rows = (
            db.scalars(
                select(SessionRecord)
                .order_by(SessionRecord.started_at.desc())
                .limit(MAX_ITEMS)
            )
            .all()
        )
        return templates.TemplateResponse(
            request,
            "sessions.html",
            {
                "request": request,
                "sessions": rows,
                "counts": _event_counts(db, [row.id for row in rows]),
            },
        )

    @router.get("/alerts")
    def alerts_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
        severity: str | None = None,
        state: str | None = None,
    ) -> Response:
        query = select(Alert).order_by(Alert.created_at.desc()).limit(MAX_ITEMS)
        if severity is not None:
            query = query.where(Alert.severity == severity)
        if state is not None:
            query = query.where(Alert.state == state)
        alerts = db.scalars(query).all()
        return templates.TemplateResponse(
            request,
            "alerts.html",
            {
                "request": request,
                "alerts": alerts,
                "csrf": auth.csrf_token(request),
            },
        )

    @router.post("/alerts/{alert_id}/ack")
    async def alert_ack(
        alert_id: str,
        request: Request,
        db: OrmSession = Depends(get_session),
    ) -> RedirectResponse:
        form = await request.form()
        auth.verify_csrf(request, form.get("csrf"))
        try:
            alert = rules.acknowledge_alert(db, alert_id)
        except LookupError:
            raise HTTPException(status_code=404, detail="alert not found") from None
        db.commit()
        return RedirectResponse(url="/admin/alerts", status_code=303)

    @router.get("/tokens")
    def tokens_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        tokens = (
            db.scalars(
                select(CanaryToken).order_by(CanaryToken.created_at.desc()).limit(MAX_ITEMS)
            )
            .all()
        )
        return templates.TemplateResponse(
            request,
            "tokens.html",
            {"request": request, "tokens": tokens, "csrf": auth.csrf_token(request)},
        )

    @router.get("/artifacts")
    def artifacts_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        settings = request.app.state.settings
        store = ArtifactStore(settings.data_dir)
        artifacts = (
            db.scalars(
                select(Artifact).order_by(Artifact.created_at.desc()).limit(MAX_ITEMS)
            )
            .all()
        )
        rows = []
        for artifact in artifacts:
            stored = False
            try:
                stored = store.quarantine_path(artifact.quarantine_id).is_file()
            except ArtifactValidationError:
                stored = False
            rows.append(
                {
                    "display_name": artifact.display_name,
                    "template_name": artifact.template_name,
                    "size": artifact.size,
                    "sha256_prefix": artifact.content_sha256[:16],
                    "stored": stored,
                }
            )
        return templates.TemplateResponse(
            request,
            "artifacts.html",
            {"request": request, "artifacts": rows, "csrf": auth.csrf_token(request)},
        )

    @router.get("/storage")
    def storage_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        settings = request.app.state.settings
        store = ArtifactStore(settings.data_dir)
        retention = RetentionService(db, store, settings)
        database_bytes = retention.database_bytes()
        artifact_bytes = store.total_bytes()
        artifact_files = len(
            [entry for entry in store.quarantine_dir.iterdir() if entry.is_file()]
        )
        newest_run = (
            db.scalars(
                select(RetentionRun).order_by(RetentionRun.ran_at.desc()).limit(1)
            ).first()
        )
        return templates.TemplateResponse(
            request,
            "storage.html",
            {
                "request": request,
                "database_bytes": database_bytes,
                "artifact_bytes": artifact_bytes,
                "artifact_files": artifact_files,
                "retention_days": settings.retention_days,
                "database_budget_bytes": settings.database_budget_bytes,
                "artifact_quota_bytes": settings.artifact_quota_bytes,
                "newest_run": newest_run,
                "csrf": auth.csrf_token(request),
            },
        )

    return router


def _parse_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def _timeline_rows(db: OrmSession, items: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in items:
        provider_test = False
        if item.kind == "canary_hit" and item.token_id is not None:
            token = db.get(CanaryToken, item.token_id)
            memo = token.memo if token is not None else ""
            provider_test = memo.startswith("selftest_") or "synthetic" in memo.lower()
        username = None
        if item.event_id is not None:
            event = db.get(Event, item.event_id)
            username = event.username if event is not None else None
        rows.append(
            {
                "occurred_at": item.occurred_at,
                "kind": item.kind,
                "kind_label": KIND_LABELS.get(item.kind, item.kind),
                "relationship": item.relationship,
                "summary": item.summary,
                "event_id": item.event_id,
                "session_id": item.session_id,
                "token_id": item.token_id,
                "artifact_id": item.artifact_id,
                "source_ip": item.source_ip,
                "provider_test": provider_test,
                "username": username,
            }
        )
    return rows


def _event_counts(db: OrmSession, session_ids: list[str]) -> dict[str, int]:
    if not session_ids:
        return {}
    rows = (
        db.execute(
            select(Event.session_id, func.count(Event.id))
            .where(Event.session_id.in_(session_ids))
            .group_by(Event.session_id)
        )
        .all()
    )
    return {str(session_id): int(count) for session_id, count in rows if session_id}
