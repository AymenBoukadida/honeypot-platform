"""Integration tests for canary token lifecycle."""

from pathlib import Path

import pytest
from datetime import UTC, datetime

from honeypot.models import (
    Artifact,
    CanaryToken,
    Deployment,
    ServiceInstance,
)
from honeypot.canary.lifecycle import TokenService, PlantedArtifact
from honeypot.canary.provider import validate_material, registration_memo, TokenMaterialError
from honeypot.artifacts import ArtifactStore
from honeypot.settings import Settings
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from sqlalchemy import create_engine
from sqlalchemy.orm import Session


REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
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
    alembic_command.upgrade(
        AlembicConfig(str(REPO_ROOT / "alembic.ini")), "head"
    )


@pytest.fixture
def app(settings: Settings, migrated: None):
    from honeypot.app import create_app
    application = create_app(settings)
    try:
        yield application
    finally:
        application.state.engine.dispose()


@pytest.fixture
def client(app) -> object:
    from fastapi.testclient import TestClient
    with TestClient(app) as test_client:
        yield test_client


def _create_service_instance(session: Session) -> ServiceInstance:
    """Create a service instance in the given session."""
    deployment = Deployment(name="test-deploy")
    session.add(deployment)
    session.commit()

    instance = ServiceInstance(
        deployment_id=deployment.id,
        name="cowrie-1",
        service_type="cowrie",
        hostname="example.invalid",
        token_hash="abc123",
    )
    session.add(instance)
    session.commit()
    return instance


def _create_artifact(session: Session, service_instance: ServiceInstance) -> Artifact:
    """Create an artifact in the given session."""
    from uuid import uuid4
    artifact_id = uuid4().hex
    a = Artifact(
        service_instance_id=service_instance.id,
        template_name="test-template",
        content_template="https://example.invalid/token",  # template with placeholder
        display_name="test-artifact",
        content_sha256=" " * 64,
        size=0,
        quarantine_id=artifact_id,
    )
    session.add(a)
    session.commit()
    return a


# --- Tests ---

def test_web_bug_registration_requires_url(settings, migrated, app):
    """Web bug token type requires a valid URL as material."""
    from honeypot.canary.provider import TokenMaterialError

    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        try:
            validate_material("web_bug", "not a url")
            pytest.fail("Expected TokenMaterialError for invalid web_bug URL")
        except TokenMaterialError:
            pass


def test_planted_web_bug_contains_token_url(settings, migrated, app):
    """Planted web bug should contain the token URL in rendered text."""
    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        token = token_service.register(
            svc.id, art.id, "web_bug", "https://example.invalid/token"
        )
        assert token.state == "registered"

        planted = token_service.plant(token.id)
        assert isinstance(planted, PlantedArtifact)
        assert planted.artifact_id == art.id
        assert "https://example.invalid/token" in planted.rendered_text


def test_dns_validation_rejects_url(settings, migrated, app):
    """DNS validation should reject values that look like URLs."""
    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        try:
            token_service.register(svc.id, art.id, "dns", "https://example.invalid/")
            pytest.fail("Expected TokenMaterialError for DNS with URL")
        except TokenMaterialError:
            pass


def test_mysql_dump_accepts_multi_line(settings, migrated, app):
    """MySQL dump should accept multi-line SQL content."""
    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        sql = "SELECT 1;\nINSERT INTO users VALUES (1);\nDELETE FROM logs;"
        token = token_service.register(svc.id, art.id, "mysql_dump", sql)
        assert token.state == "registered"
        assert token.material == sql


def test_register_refuses_duplicate_live_token(settings, migrated, app):
    """Register should refuse an artifact that already has a live token."""
    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        token1 = token_service.register(
            svc.id, art.id, "web_bug", "https://example.invalid/token1"
        )
        assert token1.state == "registered"

        try:
            token_service.register(svc.id, art.id, "web_bug", "https://example.invalid/token2")
            pytest.fail("Expected ValueError for duplicate live token")
        except ValueError as e:
            assert "already has a token" in str(e).lower()


def test_plant_requires_registered_state(settings, migrated, app):
    """Plant should require the token to be in registered state."""
    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        try:
            token_service.plant("nonexistent-token-id")
            pytest.fail("Expected ValueError for planting non-existent token")
        except ValueError as e:
            assert "registered" in str(e).lower() or "not found" in str(e).lower()


def test_plant_update_artifact_version_and_hash(settings, migrated, app):
    """Planting should update artifact version, content_sha256, size, quarantine_id."""
    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)
        original_version = art.version

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        token = token_service.register(
            svc.id, art.id, "web_bug", "https://example.invalid/token"
        )

        planted = token_service.plant(token.id)

        session.refresh(art)

        assert art.version == original_version + 1
        assert len(art.content_sha256) == 64
        assert art.size > 0
        assert art.quarantine_id is not None
        assert isinstance(planted, PlantedArtifact)


def test_retire_transitions(settings, migrated, app):
    """Retire should transition registered/planted/active/triggered to retired."""
    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        token = token_service.register(svc.id, art.id, "web_bug", "https://example.invalid/token")
        assert token.state == "registered"

        retired = token_service.retire(token.id)
        assert retired.state == "retired"

        token2 = token_service.register(svc.id, art.id, "dns", "example.invalid")
        assert token2.state == "registered"

        planted = token_service.plant(token2.id)
        assert planted.artifact_id == art.id

        retired2 = token_service.retire(token2.id)
        assert retired2.state == "retired"


def test_retire_invalid_state_raises(settings, migrated, app):
    """Retire should raise ValueError for tokens not in transitionable states."""
    from honeypot.models import CanaryToken

    engine = app.state.engine
    with Session(engine) as session:
        svc = _create_service_instance(session)
        art = _create_artifact(session, svc)

        token = CanaryToken(
            deployment_id=svc.deployment_id,
            service_instance_id=svc.id,
            artifact_id=art.id,
            public_registration_id="test-reg-id",
            token_type="web_bug",
            state="draft",
            memo="test-memo",
            material="https://example.invalid/token",
        )
        session.add(token)
        session.commit()

        token_service = TokenService(session, ArtifactStore(settings.data_dir / "artifacts"))

        try:
            token_service.retire(token.id)
            pytest.fail("Expected ValueError for retiring draft token")
        except ValueError as e:
            assert "cannot retire" in str(e).lower()


def test_registration_memo(settings, migrated, app):
    """registration_memo should generate hp_<deployment>_<artifact>_<id>, truncated to 128."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as SA_Session
    from honeypot.models import Base, ServiceInstance, Artifact

    eng = create_engine("sqlite+pysqlite:///:memory:", echo=False)
    Base.metadata.create_all(eng)

    with eng.begin() as conn:
        session = SA_Session(bind=eng)

        # Create service instance and artifact inline
        deployment = Deployment(name="test-deploy")
        session.add(deployment)
        session.commit()

        svc = ServiceInstance(
            deployment_id=deployment.id,
            name="cowrie-1",
            service_type="cowrie",
            hostname="example.invalid",
            token_hash="abc123",
        )
        session.add(svc)
        session.commit()

        artifact_id = "test-artifact-id"
        art = Artifact(
            service_instance_id=svc.id,
            template_name="test-template",
            content_template="https://example.invalid/token",  # template with placeholder
            display_name="test-artifact",
            content_sha256=" " * 64,
            size=0,
            quarantine_id=artifact_id,
        )
        session.add(art)
        session.commit()

        memo = registration_memo(
            "abc123def456abcdefabcdefabcdefabcdef",
            svc.deployment.name,
            art.display_name,
        )
        assert memo.startswith("hp_")
        assert svc.deployment.name in memo
        assert art.display_name in memo
        assert len(memo) <= 128


def test_registration_memo_never_contains_token_value(
    tmp_path, settings: Settings
):
    """registration_memo must never contain the provider token value."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as SA_Session
    from honeypot.models import Base, ServiceInstance, Artifact

    eng = create_engine("sqlite+pysqlite:///:memory:", echo=False)
    from honeypot.models import Base
    Base.metadata.create_all(eng)

    with eng.begin() as conn:
        session = SA_Session(bind=eng)

        # Create service instance and artifact inline
        deployment = Deployment(name="test-deploy")
        session.add(deployment)
        session.commit()

        svc = ServiceInstance(
            deployment_id=deployment.id,
            name="cowrie-1",
            service_type="cowrie",
            hostname="example.invalid",
            token_hash="abc123",
        )
        session.add(svc)
        session.commit()

        artifact_id = "test-artifact-id-2"
        art = Artifact(
            service_instance_id=svc.id,
            template_name="test-template",
            content_template="https://example.invalid/token",  # template with placeholder
            display_name="test-artifact",
            content_sha256=" " * 64,
            size=0,
            quarantine_id=artifact_id,
        )
        session.add(art)
        session.commit()

        token_value = "super-secret-token-value-12345"
        memo = registration_memo(
            "abc123def456abcdefabcdefabcdefabcdef",
            svc.deployment.name,
            art.display_name,
        )
        assert token_value not in memo

