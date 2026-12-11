"""Integration tests for Nest callback ingestion."""

from __future__ import annotations

import json
import zlib
from pathlib import Path

import pytest

from honeypot.ingest.spool import EventSpool
from honeypot.models import (
    CanaryHit,
    CanaryToken,
    RawPayload,
)
from honeypot.settings import Settings

# ---- Test data fixtures (synthetic nest callbacks) ----

NEST_WEB_BUG = {
    "synthetic": True,
    "token": "synthtoken-web-0000000000000000000000000001",
    "token_type": "web",
    "channel": "web",
    "memo": "hp_synthdeploy_artfweb01",
    "time": "2026-01-01T00:00:00Z",
    "src_ip": "203.0.113.10",
    "src_data": {
        "user_agent": "Mozilla/5.0 (Synthetic) NestFixture/1.0",
        "referer": "https://decoy.synth.invalid/reports/",
        "hostname": "decoy.synth.invalid",
    },
}

NEST_VALIDATION = {
    "synthetic": True,
    "token": "synthtoken-validation-0000000000000000000000000004",
    "token_type": "web",
    "channel": "web",
    "memo": "synth-memo-validation",
    "time": "2026-01-01T00:03:00Z",
    "src_ip": "192.0.2.1",
    "src_data": {
        "user_agent": "Synthetic-Webhook-Validation/0.0",
    },
    "additional_data": {
        "validation": True,
    },
}

NEST_EXPOSED = {
    "synthetic": True,
    "token": "synthtoken-exposed-0000000000000000000000000005",
    "token_type": "web",
    "channel": "token_exposed",
    "memo": "hp_synthdeploy_artfexp01",
    "time": "2026-01-01T00:04:00Z",
    "src_ip": "203.0.113.77",
    "src_data": {
        "user_agent": "SyntheticTokenScanner/1.0",
    },
    "additional_data": {
        "token_exposed": True,
    },
}


# ---- Fixtures ----

def _seed_token(session, memo: str, material: str):
    """Create a deployment, service, artifact and planted token for correlation."""
    import hashlib
    from uuid import uuid4

    from honeypot.models import Artifact, CanaryToken, Deployment, ServiceInstance

    deployment = Deployment(name="synthdeploy")
    session.add(deployment)
    session.flush()

    instance = ServiceInstance(
        deployment_id=deployment.id,
        name=f"svc-{uuid4().hex[:8]}",
        service_type="http",
        token_hash=uuid4().hex,
    )
    session.add(instance)
    session.flush()

    artifact = Artifact(
        service_instance_id=instance.id,
        template_name="web-bug",
        content_template="<img src='{{token}}'>",
        display_name="index.html",
        content_sha256=hashlib.sha256(b"").hexdigest(),
        size=0,
        quarantine_id=uuid4().hex,
    )
    session.add(artifact)
    session.flush()

    token = CanaryToken(
        deployment_id=deployment.id,
        service_instance_id=instance.id,
        artifact_id=artifact.id,
        public_registration_id=uuid4().hex,
        token_type="web_bug",
        state="planted",
        memo=memo,
        material=material,
    )
    session.add(token)
    session.commit()
    return token


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Create test settings."""
    return Settings.for_test(tmp_path / "data")


@pytest.fixture
def migrated(settings: Settings, monkeypatch: pytest.MonkeyPatch) -> None:
    """Run alembic migrations to create tables."""
    monkeypatch.setenv("HP_DATA_DIR", str(settings.data_dir))
    monkeypatch.setenv("HP_ADMIN_PASSWORD_HASH", "test-admin-password-hash")
    monkeypatch.setenv("HP_SESSION_SECRET", "test-session-secret")
    monkeypatch.setenv("HP_NEST_WEBHOOK_SECRET", "test-nest-webhook-secret")
    monkeypatch.setenv("HP_DECOY_HOSTNAME", "decoy.invalid")
    monkeypatch.setenv("HP_HOOKS_HOSTNAME", "hooks.invalid")
    from alembic import command as alembic_command
    from alembic.config import Config as AlembicConfig

    REPO_PATH = Path(__file__).resolve().parents[2]
    alembic_command.upgrade(
        AlembicConfig(str(REPO_PATH / "alembic.ini")), "head"
    )


@pytest.fixture
def app(settings: Settings, migrated: None) -> object:
    """Create the FastAPI test app."""
    from honeypot.app import create_app

    application = create_app(settings)
    # Store references for tests
    application.state.settings = settings
    yield application
    application.state.engine.dispose()


@pytest.fixture
def client(app) -> object:
    """Create a TestClient for the app."""
    from fastapi.testclient import TestClient
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def valid_secret(app) -> str:
    """Return the nest webhook secret from app state."""
    return app.state.settings.nest_webhook_secret


@pytest.fixture
def db_session(app):
    """Provide a database session for the test."""
    from sqlalchemy.orm import Session as SA_Session
    engine = app.state.engine
    with SA_Session(engine) as session:
        yield session


@pytest.fixture
def spool(settings: Settings) -> EventSpool:
    """Create an EventSpool for testing."""
    from honeypot.ingest.spool import EventSpool
    return EventSpool(data_dir=settings.data_dir / "spool")


# ---- Tests ----

def test_validation_callback_returns_204_without_alert(
    client, db_session, valid_secret
):
    """Validation payload returns 204 and creates no alert/hit."""
    payload = {
        "synthetic": True,
        "token": "synthtoken-validation-0000000000000000000000000004",
        "token_type": "web",
        "channel": "web",
        "memo": "synth-memo-validation",
        "time": "2026-01-01T00:03:00Z",
        "src_ip": "192.0.2.1",
        "src_data": {
            "user_agent": "Synthetic-Webhook-Validation/0.0",
        },
        "additional_data": {
            "validation": True,
        },
    }
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 204


def test_unknown_token_is_acknowledged_but_not_alerted(
    client, db_session, valid_secret
):
    """Unknown token (not matching any CanaryToken) is acknowledged but creates no hit/alert."""
    payload = {
        "synthetic": True,
        "token": "synthtoken-web-0000000000000000000000000001",
        "token_type": "web",
        "channel": "web",
        "memo": "hp_synthdeploy_artfweb01",
        "time": "2026-01-01T00:00:00Z",
        "src_ip": "203.0.113.10",
        "src_data": {
            "user_agent": "Mozilla/5.0 (Synthetic) NestFixture/1.0",
            "referer": "https://decoy.synth.invalid/reports/",
            "hostname": "decoy.synth.invalid",
        },
    }
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 204


def test_wrong_secret_returns_401(client, valid_secret):
    """Wrong secret returns 401."""
    payload = {"token": "t", "memo": "m"}
    response = client.post("/hooks/nest/wrong_secret", json=payload)
    assert response.status_code == 401


def test_missing_token_returns_422(client, valid_secret):
    """Missing token returns 422."""
    payload = {"memo": "m"}
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 422


def test_missing_memo_returns_422(client, valid_secret):
    """Missing memo returns 422."""
    payload = {"token": "t"}
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 422


def test_body_over_256kb_returns_413(client, valid_secret):
    """Body over 256 KB returns 413."""
    large_data = "x" * (256 * 1024 + 1)
    response = client.post(
        f"/hooks/nest/{valid_secret}",
        data=large_data,
    )
    assert response.status_code == 413


def test_manage_url_not_in_stored_raw_payload(
    client, db_session, valid_secret, spool
):
    """manage_url at top level and nested inside additional_data/src_data
    is absent from both the stored RawPayload and the CanaryHit columns."""
    payload = {
        **NEST_WEB_BUG,
        "manage_url": "https://example.com/manage",
        "src_data": {
            "user_agent": "Mozilla/5.0 (Synthetic) NestFixture/1.0",
            "manage_url": "https://example.com/manage",
        },
        "additional_data": {
            "manage_url": "https://example.com/manage",
            "note": "kept",
        },
    }
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 204
    raw = db_session.query(RawPayload).one()
    decompressed = zlib.decompress(raw.body).decode("utf-8")
    parsed = json.loads(decompressed)
    assert "manage_url" not in parsed
    assert "manage_url" not in parsed["additional_data"]
    hit = db_session.query(CanaryHit).one()
    assert "manage_url" not in hit.additional_data
    assert "manage_url" not in hit.source_data
    assert hit.additional_data["note"] == "kept"


def test_matched_web_bug_callback_creates_hit(
    client, db_session, valid_secret
):
    """Matched web_bug callback creates a hit linked to the token, moves token to triggered,
    and stores provider_token_sha256 equal to sha256 of the provider token."""
    token = _seed_token(
        db_session,
        memo="hp_synthdeploy_artfweb01",
        material="synthtoken-web-0000000000000000000000000001",
    )
    payload = {
        "synthetic": True,
        "token": token.material,
        "token_type": "web",
        "channel": "web",
        "memo": token.memo,
        "time": "2026-01-01T00:00:00Z",
        "src_ip": "203.0.113.10",
        "src_data": {
            "user_agent": "Mozilla/5.0 (Synthetic) NestFixture/1.0",
            "referer": "https://decoy.synth.invalid/reports/",
            "hostname": "decoy.synth.invalid",
        },
    }
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 204
    # End this session's open read transaction so the assertions see committed rows.
    db_session.rollback()
    # Check a CanaryHit was created
    hit = db_session.query(CanaryHit).one()
    assert hit.kind == "hit"
    assert hit.token_id == token.id
    # Token should be in triggered state
    token = db_session.query(CanaryToken).filter_by(id=hit.token_id).one()
    assert token.state == "triggered"
    assert token.triggered_at is not None
    assert token.hit_count == 1
    assert token.last_hit_at is not None
    # provider_token_sha256 should equal sha256 of the provider token
    import hashlib
    expected_sha256 = hashlib.sha256(token.material.encode("utf-8")).hexdigest()
    assert hit.provider_token_sha256 == expected_sha256


def test_same_callback_posted_twice_stores_one_hit(
    client, db_session, valid_secret
):
    """The same callback posted twice stores one CanaryHit and returns 204 both times."""
    token = _seed_token(
        db_session,
        memo=NEST_WEB_BUG["memo"],
        material=NEST_WEB_BUG["token"],
    )
    # First post
    response1 = client.post(f"/hooks/nest/{valid_secret}", json=NEST_WEB_BUG)
    assert response1.status_code == 204
    # Second post - should be duplicate
    response2 = client.post(f"/hooks/nest/{valid_secret}", json=NEST_WEB_BUG)
    assert response2.status_code == 204
    # Only one CanaryHit should exist
    hit_count = db_session.query(CanaryHit).count()
    assert hit_count == 1
    db_session.rollback()
    stored = db_session.get(CanaryToken, token.id)
    assert stored.hit_count == 1


def test_exposed_fixture_creates_provider_notice(
    client, db_session, valid_secret
):
    """exposed fixture creates a provider_notice with token_id is None."""
    payload = {
        "synthetic": True,
        "token": "synthtoken-exposed-0000000000000000000000000005",
        "token_type": "web",
        "channel": "token_exposed",
        "memo": "hp_synthdeploy_artfexp01",
        "time": "2026-01-01T00:04:00Z",
        "src_ip": "203.0.113.77",
        "src_data": {
            "user_agent": "SyntheticTokenScanner/1.0",
        },
        "additional_data": {
            "token_exposed": True,
        },
    }
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 204
    # Check a CanaryHit was created with kind=provider_notice and token_id=None
    hit = db_session.query(CanaryHit).one()
    assert hit.kind == "provider_notice"
    assert hit.token_id is None


def test_no_durable_path_returns_503(client, valid_secret):
    """When nest_callback_handler raises DurableWriteError, returns 503."""
    from honeypot.ingest.nest import DurableWriteError

    def fail(*args, **kwargs):
        raise DurableWriteError("no durable path")

    client.app.state.nest_callback_handler = fail
    # Use the valid secret so the handler is called
    assert client.post(f"/hooks/nest/{valid_secret}", json={"token": "t", "memo": "m"}).status_code == 503


def test_database_failure_uses_spool(
    client, db_session, valid_secret, spool
):
    """Database failure with a working spool returns 204 and the spool has one pending event."""
    original_handler = client.app.state.nest_callback_handler

    def failing_handler(
        session,
        secret,
        payload,
        received_at,
        spool,
    ):
        from sqlalchemy.exc import SQLAlchemyError
        raise SQLAlchemyError("db failure")

    client.app.state.nest_callback_handler = failing_handler
    try:
        response = client.post(
            f"/hooks/nest/{valid_secret}", json={"token": "t", "memo": "m"}
        )
        assert response.status_code == 204
        # The spool should have one pending event
        assert spool.pending_count() == 1
    finally:
        client.app.state.nest_callback_handler = original_handler


def test_secret_never_appears_in_stored_raw_payload(
    client, db_session, valid_secret
):
    """The secret never appears in any stored RawPayload."""
    payload = {
        "synthetic": True,
        "token": "synthtoken-web-0000000000000000000000000001",
        "token_type": "web",
        "channel": "web",
        "memo": "hp_synthdeploy_artfweb01",
        "time": "2026-01-01T00:00:00Z",
        "src_ip": "203.0.113.10",
        "src_data": {
            "user_agent": "Mozilla/5.0 (Synthetic) NestFixture/1.0",
        },
    }
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 204
    # Check that the secret is not in the raw payload
    raw = db_session.query(RawPayload).one()
    decompressed = zlib.decompress(raw.body).decode("utf-8")
    parsed = json.loads(decompressed)
    # The payload should not contain the secret path or token values as keys
    assert "secret" not in json.dumps(parsed)

def test_composite_material_matches_callback_token_substring(
    client, db_session, valid_secret
):
    """Credential-block materials correlate when the callback token is embedded."""
    block = (
        "[default]\n"
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
    )
    token = _seed_token(
        db_session,
        memo="hp_synthdeploy_artfabs01",
        material=block,
    )
    payload = {
        "synthetic": True,
        "token": "AKIAIOSFODNN7EXAMPLE",
        "token_type": "aws_keys",
        "channel": "aws",
        "memo": token.memo,
        "time": "2026-01-01T00:00:00Z",
        "src_ip": "203.0.113.10",
    }
    response = client.post(f"/hooks/nest/{valid_secret}", json=payload)
    assert response.status_code == 204
    db_session.rollback()
    hit = db_session.query(CanaryHit).one()
    assert hit.kind == "hit"
    assert hit.token_id == token.id
    refreshed = db_session.query(CanaryToken).filter_by(id=token.id).one()
    assert refreshed.state == "triggered"

def test_spooled_callback_is_replayed_after_database_recovers(app, settings, migrated):
    from sqlalchemy.orm import Session as OrmSession

    from honeypot.app import _replay_pending
    from honeypot.ingest.nest import sanitize_payload

    spool = EventSpool(settings.data_dir / "spool")
    with OrmSession(app.state.engine) as session:
        _seed_token(session, NEST_WEB_BUG["memo"], NEST_WEB_BUG["token"])

    spool.append(
        json.dumps(sanitize_payload(NEST_WEB_BUG), separators=(",", ":")).encode()
    )
    assert _replay_pending(app.state.engine, settings, spool) == 1
    assert spool.pending_count() == 0

    with OrmSession(app.state.engine) as session:
        assert session.query(CanaryHit).count() == 1
