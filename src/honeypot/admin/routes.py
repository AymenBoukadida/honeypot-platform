from __future__ import annotations

import secrets
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session as OrmSession

from honeypot.admin import auth
from honeypot.admin.forms import FormError, parse_service_selection, parse_token_material
from honeypot.alerts import rules
from honeypot.artifacts import ArtifactStore, ArtifactValidationError
from honeypot.canary.lifecycle import TokenService
from honeypot.canary.provider import TokenMaterialError
from honeypot.ingest.spool import read_spool_stats
from honeypot.models import (
    Alert,
    Artifact,
    CanaryHit,
    CanaryToken,
    Deployment,
    Event,
    RetentionRun,
    ServiceInstance,
    utc_now,
)
from honeypot.models import Session as SessionRecord
from honeypot.packs.builtins import load_builtin_packs
from honeypot.packs.contract import ServicePack
from honeypot.retention import RetentionService
from honeypot.security import hash_service_token
from honeypot.timeline import build_timeline

TEMPLATES_DIR = Path(__file__).parent / "templates"

KIND_LABELS = {
    "artifact_download": "artifact download",
    "canary_hit": "canary hit",
    "service_event": "service event",
}
MAX_ITEMS = 200
SELF_TEST_STATES = frozenset({"planted", "active", "triggered"})


def _pack_rows(packs: dict[str, ServicePack]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for pack in packs.values():
        rows.append(
            {
                "pack_id": pack.pack_id,
                "ports": [spec.port for spec in pack.ports],
                "token_types": list(pack.token_types),
            }
        )
    return rows


def _service_row(service: ServiceInstance) -> dict[str, Any]:
    return {
        "id": service.id,
        "name": service.name,
        "pack_id": service.pack_id or service.service_type,
        "port": service.port,
        "hostname": service.hostname,
        "enabled": service.is_enabled,
        "artifacts": [],
        "tokens": [],
    }


def _setup_warnings(
    services: list[Any], pack_rows: list[dict[str, Any]]
) -> list[str]:
    warnings: list[str] = []
    configured_ports = [service.port for service in services if service.port is not None]
    for service in services:
        if service.port == 22:
            warnings.append(
                f"TCP/22 on service {service.name} requires explicit operator confirmation"
            )
    for row in pack_rows:
        for port in row["ports"]:
            if port in configured_ports:
                warnings.append(
                    f"port {port} for {row['pack_id']} is already configured"
                )
    return warnings


def _setup_steps(db: OrmSession, services: list[Any]) -> list[dict[str, Any]]:
    token_total = int(
        db.scalar(select(func.count()).select_from(CanaryToken)) or 0
    )
    enrolled = int(
        db.scalar(
            select(func.count())
            .select_from(CanaryToken)
            .where(CanaryToken.state != "draft")
        )
        or 0
    )
    event_total = int(db.scalar(select(func.count()).select_from(Event)) or 0)
    validation_total = int(
        db.scalar(
            select(func.count())
            .select_from(CanaryHit)
            .where(CanaryHit.kind == "validation")
        )
        or 0
    )
    alert_total = int(db.scalar(select(func.count()).select_from(Alert)) or 0)
    return [
        {
            "label": "Create a service",
            "done": bool(services),
            "detail": f"{len(services)} configured" if services else "none yet",
        },
        {
            "label": "Create tokens at canarytokens.org and enroll their material",
            "done": token_total > 0 and enrolled == token_total,
            "detail": f"{enrolled}/{token_total} enrolled",
        },
        {
            "label": (
                "Paste service tokens into .env (HP_HTTP_DECOY_TOKEN / "
                "HP_COWRIE_TOKEN) and restart the stack"
            ),
            "done": event_total > 0,
            "detail": "events arriving" if event_total else "waiting for first event",
        },
        {
            "label": "Run a self-test for each planted token",
            "done": validation_total > 0,
            "detail": f"{validation_total} self-test(s)",
        },
        {
            "label": "Confirm an alert appears and delivery works",
            "done": alert_total > 0,
            "detail": f"{alert_total} alert(s)",
        },
    ]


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
        if auth.login_locked(request):
            return templates.TemplateResponse(
                request,
                "login.html",
                {
                    "request": request,
                    "csrf": auth.csrf_token(request),
                    "error": "too many attempts; wait 15 minutes",
                },
                status_code=429,
            )
        form = await request.form()
        password = form.get("password")
        submitted = form.get("csrf")
        settings = request.app.state.settings
        auth.verify_csrf(request, submitted)
        if not auth.verify_password(str(password or ""), settings.admin_password_hash):
            auth.record_login_failure(request)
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
        auth.clear_login_failures(request)
        redirect = RedirectResponse(url="/admin/timeline", status_code=303)
        auth.set_session_cookie(
            redirect, settings, auth.create_session_cookie(settings, csrf=auth.new_csrf())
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
        admin: dict = Depends(auth.current_session),
    ) -> RedirectResponse:
        form = await request.form()
        auth.verify_csrf(request, form.get("csrf"))
        try:
            rules.acknowledge_alert(db, alert_id)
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
        app_spool = read_spool_stats(settings.data_dir / "spool")
        decoy_spool = (
            read_spool_stats(settings.decoy_spool_dir)
            if settings.decoy_spool_dir is not None
            else None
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
                "retention_interval_hours": settings.retention_interval_hours,
                "database_budget_bytes": settings.database_budget_bytes,
                "artifact_quota_bytes": settings.artifact_quota_bytes,
                "newest_run": newest_run,
                "app_spool": app_spool,
                "decoy_spool": decoy_spool,
                "csrf": auth.csrf_token(request),
            },
        )

    @router.get("/setup")
    def setup_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        packs = load_builtin_packs()
        rows = _pack_rows(packs)
        services = (
            db.scalars(
                select(ServiceInstance)
                .order_by(ServiceInstance.created_at.desc())
                .limit(MAX_ITEMS)
            )
            .all()
        )
        return templates.TemplateResponse(
            request,
            "setup.html",
            {
                "request": request,
                "csrf": auth.csrf_token(request),
                "packs": rows,
                "services": [_service_row(service) for service in services],
                "warnings": _setup_warnings(services, rows),
                "steps": _setup_steps(db, services),
                "error": None,
                "form": {
                    "pack_id": "",
                    "port": "",
                    "confirm_custom_port": "",
                    "confirm_ssh": "",
                },
            },
        )

    @router.post("/setup/services")
    async def setup_services(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        form = await request.form()
        auth.verify_csrf(request, form.get("csrf"))
        settings = request.app.state.settings
        packs = load_builtin_packs()
        rows = _pack_rows(packs)
        services = (
            db.scalars(
                select(ServiceInstance)
                .order_by(ServiceInstance.created_at.desc())
                .limit(MAX_ITEMS)
            )
            .all()
        )
        used_ports = {service.port for service in services if service.port is not None}

        try:
            pack, port = parse_service_selection(form, packs, used_ports)
        except FormError as error:
            return templates.TemplateResponse(
                request,
                "setup.html",
                {
                    "request": request,
                    "csrf": auth.csrf_token(request),
                    "packs": rows,
                    "services": [_service_row(service) for service in services],
                    "warnings": _setup_warnings(services, rows),
                "steps": _setup_steps(db, services),
                    "error": error.message,
                    "form": {
                        "pack_id": str(form.get("pack_id") or ""),
                        "port": str(form.get("port") or ""),
                        "confirm_custom_port": str(form.get("confirm_custom_port") or ""),
                        "confirm_ssh": str(form.get("confirm_ssh") or ""),
                    },
                },
                status_code=422,
            )

        deployment = db.scalar(select(Deployment).where(Deployment.name == "default"))
        if deployment is None:
            deployment = Deployment(name="default")
            db.add(deployment)
            db.flush()

        raw_token = "svc_" + secrets.token_hex(24)
        store = ArtifactStore(settings.data_dir)
        token_service = TokenService(db, store, rendered_dir=settings.rendered_dir)

        service = ServiceInstance(
            deployment_id=deployment.id,
            name=f"{pack.pack_id}-{port}"[:128],
            service_type=pack.pack_id,
            hostname=settings.decoy_hostname,
            pack_id=pack.pack_id,
            port=port,
            token_hash=hash_service_token(raw_token),
        )
        db.add(service)
        db.flush()

        drafts: list[dict[str, Any]] = []
        for template in pack.artifact_templates:
            stored = store.store(
                BytesIO(template.content_template.encode("utf-8")),
                template.name,
            )
            artifact = Artifact(
                service_instance_id=service.id,
                template_name=template.name,
                content_template=template.content_template,
                display_name=template.name,
                version=1,
                content_sha256=stored.sha256,
                size=stored.size,
                quarantine_id=stored.artifact_id,
            )
            db.add(artifact)
            db.flush()
            token = token_service.create_draft(service.id, artifact.id, template.token_type)
            drafts.append(
                {
                    "token_id": token.id,
                    "memo": token.memo,
                    "artifact_display_name": token.artifact.display_name,
                    "token_type": token.token_type,
                    "state": token.state,
                }
            )

        db.commit()

        services = (
            db.scalars(
                select(ServiceInstance)
                .order_by(ServiceInstance.created_at.desc())
                .limit(MAX_ITEMS)
            )
            .all()
        )
        webhook_url = (
            f"https://{settings.hooks_hostname}/hooks/nest/{settings.nest_webhook_secret}"
        )
        return templates.TemplateResponse(
            request,
            "services.html",
            {
                "request": request,
                "csrf": auth.csrf_token(request),
                "services": [_service_row(service) for service in services],
                "raw_token": raw_token,
                "webhook_url": webhook_url,
                "drafts": drafts,
                "enrolled": True,
            },
            status_code=200,
        )

    @router.get("/services")
    def services_page(
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        settings = request.app.state.settings
        services = (
            db.scalars(
                select(ServiceInstance)
                .order_by(ServiceInstance.created_at.desc())
                .limit(MAX_ITEMS)
            )
            .all()
        )
        webhook_url = (
            f"https://{settings.hooks_hostname}/hooks/nest/{settings.nest_webhook_secret}"
        )
        draft_tokens = db.scalars(
            select(CanaryToken)
            .where(CanaryToken.state == "draft")
            .order_by(CanaryToken.created_at.asc())
            .limit(MAX_ITEMS)
        ).all()
        drafts = [
            {
                "token_id": token.id,
                "memo": token.memo,
                "artifact_display_name": token.artifact.display_name,
                "token_type": token.token_type,
                "state": token.state,
            }
            for token in draft_tokens
            if token.artifact is not None
        ]
        return templates.TemplateResponse(
            request,
            "services.html",
            {
                "request": request,
                "csrf": auth.csrf_token(request),
                "services": [_service_row(service) for service in services],
                "raw_token": None,
                "webhook_url": webhook_url,
                "drafts": drafts,
                "enrolled": False,
            },
        )

    @router.post("/services/{service_id}/toggle")
    async def service_toggle(
        service_id: str,
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> RedirectResponse:
        form = await request.form()
        auth.verify_csrf(request, form.get("csrf"))
        service = db.get(ServiceInstance, service_id)
        if service is None:
            raise HTTPException(status_code=404, detail="service not found")
        service.is_enabled = str(form.get("enabled") or "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        db.commit()
        return RedirectResponse(url="/admin/services", status_code=303)

    @router.get("/tokens/{token_id}/enroll")
    def token_enroll_page(
        token_id: str,
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        token = db.get(CanaryToken, token_id)
        if token is None:
            raise HTTPException(status_code=404, detail="token not found")
        settings = request.app.state.settings
        webhook_url = (
            f"https://{settings.hooks_hostname}/hooks/nest/{settings.nest_webhook_secret}"
        )
        return templates.TemplateResponse(
            request,
            "token_enroll.html",
            {
                "request": request,
                "csrf": auth.csrf_token(request),
                "token": token,
                "webhook_url": webhook_url,
                "error": None,
                "enrolled": bool(request.query_params.get("enrolled")),
                "selftest": bool(request.query_params.get("selftest")),
            },
        )

    @router.post("/tokens/{token_id}/material")
    async def token_material(
        token_id: str,
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        token = db.get(CanaryToken, token_id)
        if token is None:
            raise HTTPException(status_code=404, detail="token not found")
        form = await request.form()
        auth.verify_csrf(request, form.get("csrf"))
        settings = request.app.state.settings
        webhook_url = (
            f"https://{settings.hooks_hostname}/hooks/nest/{settings.nest_webhook_secret}"
        )

        def _render(status_code: int, error: str | None) -> Response:
            return templates.TemplateResponse(
                request,
                "token_enroll.html",
                {
                    "request": request,
                    "csrf": auth.csrf_token(request),
                    "token": token,
                    "webhook_url": webhook_url,
                    "error": error,
                    "enrolled": False,
                    "selftest": False,
                },
                status_code=status_code,
            )

        if token.state != "draft":
            return _render(409, f"token {token_id} is {token.state}; only draft tokens can enroll")

        try:
            material = parse_token_material(form)
        except FormError as error:
            return _render(422, error.message)

        token_service = TokenService(
            db,
            ArtifactStore(settings.data_dir),
            rendered_dir=settings.rendered_dir,
        )
        try:
            token = token_service.enroll(token.id, material)
            token_service.plant(token.id)
        except TokenMaterialError as error:
            return _render(
                422,
                f"invalid token material: expected {token.token_type} token: {error}",
            )
        db.commit()
        return RedirectResponse(url=f"/admin/tokens/{token_id}/enroll?enrolled=1", status_code=303)

    @router.post("/tokens/{token_id}/selftest")
    async def token_selftest(
        token_id: str,
        request: Request,
        db: OrmSession = Depends(get_session),
        admin: dict = Depends(auth.current_session),
    ) -> Response:
        token = db.get(CanaryToken, token_id)
        if token is None:
            raise HTTPException(status_code=404, detail="token not found")
        form = await request.form()
        auth.verify_csrf(request, form.get("csrf"))
        settings = request.app.state.settings
        webhook_url = (
            f"https://{settings.hooks_hostname}/hooks/nest/{settings.nest_webhook_secret}"
        )

        def _render(status_code: int, error: str | None) -> Response:
            return templates.TemplateResponse(
                request,
                "token_enroll.html",
                {
                    "request": request,
                    "csrf": auth.csrf_token(request),
                    "token": token,
                    "webhook_url": webhook_url,
                    "error": error,
                    "enrolled": False,
                    "selftest": False,
                },
                status_code=status_code,
            )

        if token.state not in SELF_TEST_STATES:
            return _render(
                409,
                f"token {token_id} is {token.state}; only planted tokens can self-test",
            )

        hit = CanaryHit(
            token_id=token.id,
            kind="validation",
            provider_token_sha256=hash_service_token(token.material),
            memo=f"selftest_{token.public_registration_id}"[:128],
            token_type=token.token_type,
            channel="self-test",
            provider_time=utc_now(),
            received_at=utc_now(),
            source_ip="127.0.0.1",
            source_data={"synthetic": True, "label": "test"},
            additional_data={},
            dedupe_key="selftest:" + secrets.token_hex(16),
        )
        db.add(hit)
        db.commit()
        return RedirectResponse(url=f"/admin/tokens/{token_id}/enroll?selftest=1", status_code=303)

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
        if item.kind == "canary_hit":
            hit = db.get(CanaryHit, item.hit_id) if item.hit_id else None
            hit_memo = (hit.memo if hit is not None else "").lower()
            token = (
                db.get(CanaryToken, item.token_id) if item.token_id is not None else None
            )
            memo = (token.memo if token is not None else "").lower()
            provider_test = (
                hit_memo.startswith("selftest_")
                or memo.startswith("selftest_")
                or "synthetic" in memo
                or "synthetic" in hit_memo
            )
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
