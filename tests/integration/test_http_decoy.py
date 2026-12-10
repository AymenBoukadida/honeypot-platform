from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from honeypot.decoys.http.app import DecoySettings, create_http_decoy
from honeypot.ingest.spool import EventSpool


@pytest.fixture
def decoy(tmp_path):
    spool = EventSpool(tmp_path / "spool", max_bytes=10 * 1024 * 1024)
    content_root = tmp_path / "content"
    content_root.mkdir(parents=True)
    (content_root / "test.txt").write_text("hello world")

    settings = DecoySettings(spool=spool, content_root=content_root)
    app = create_http_decoy(settings)
    return TestClient(app)


def test_login_captures_attempt_and_returns_401(decoy):
    response = decoy.post("/login", data={"username": "admin", "password": "secret"})

    assert response.status_code == 401
    event = decoy.app.state.emitter.events[-1]
    assert event.event_type == "login_attempt"
    assert event.username == "admin"
    assert event.normalized["username"] == "admin"
    assert event.normalized["password"] == "secret"


def test_login_does_not_echo_credentials(decoy):
    response = decoy.post("/login", data={"username": "admin", "password": "secret"})

    assert "admin" not in response.text
    assert "secret" not in response.text


def test_login_truncates_oversized_fields(decoy):
    decoy.post("/login", data={"username": "a" * 300, "password": "b" * 300})

    event = decoy.app.state.emitter.events[-1]
    assert event.normalized["username"] == "a" * 256
    assert event.normalized["password"] == "b" * 256


def test_upload_over_10mb_is_rejected_and_recorded(decoy):
    response = decoy.post("/upload", content=b"x" * (10 * 1024 * 1024 + 1))

    assert response.status_code == 413
    assert decoy.app.state.emitter.events[-1].event_type == "upload_rejected"


def test_upload_records_size_only_never_body(decoy):
    response = decoy.post("/upload", content=b"secret-payload")

    assert response.status_code == 200
    event = decoy.app.state.emitter.events[-1]
    assert event.event_type == "upload_received"
    assert event.normalized == {"byte_count": len(b"secret-payload")}
    assert "secret-payload" not in json.dumps(event.normalized)


def test_download_real_file_returns_200_and_emits_attempt(tmp_path):
    spool = EventSpool(tmp_path / "spool", max_bytes=10 * 1024 * 1024)
    content_root = tmp_path / "content"
    content_root.mkdir()
    (content_root / "backup.sql").write_text("dump")

    client = TestClient(
        create_http_decoy(DecoySettings(spool=spool, content_root=content_root))
    )
    response = client.get("/backups/backup.sql")

    assert response.status_code == 200
    assert response.content == b"dump"
    event = client.app.state.emitter.events[-1]
    assert event.event_type == "download_attempt"
    assert event.normalized["name"] == "backup.sql"


def test_download_path_traversal_returns_404(decoy):
    # TestClient normalizes a literal "../" before sending, so use the
    # percent-encoded form that actually reaches the route handler.
    response = decoy.get("/backups/%2e%2e%2fetc%2fpasswd")

    assert response.status_code == 404
    assert decoy.app.state.emitter.events[-1].event_type == "download_missing"


def test_download_unknown_file_returns_404(decoy):
    response = decoy.get("/backups/nope.txt")

    assert response.status_code == 404
    assert decoy.app.state.emitter.events[-1].event_type == "download_missing"


def test_download_does_not_serve_nested_path(decoy, tmp_path):
    (tmp_path / "content" / "sub").mkdir()
    (tmp_path / "content" / "sub" / "nested.txt").write_text("nested")

    response = decoy.get("/backups/sub%2Fnested.txt")

    assert response.status_code == 404


def test_unknown_api_path_returns_404(decoy):
    response = decoy.get("/api/some/path")

    assert response.status_code == 404
    event = decoy.app.state.emitter.events[-1]
    assert event.event_type == "api_probe"
    assert event.normalized["path"] == "some/path"


def test_server_header_configured(decoy):
    response = decoy.get("/")

    assert response.headers["Server"] == "nginx/1.24.0"


def test_server_header_on_not_found(decoy):
    response = decoy.get("/nope")

    assert response.status_code == 404
    assert response.headers["Server"] == "nginx/1.24.0"


def test_page_view_emitted(decoy):
    decoy.get("/")

    assert decoy.app.state.emitter.events[-1].event_type == "page_view"


def test_spool_receives_serialized_events(tmp_path):
    spool = EventSpool(tmp_path / "spool", max_bytes=1024 * 1024)
    content_root = tmp_path / "content"
    content_root.mkdir()

    client = TestClient(
        create_http_decoy(DecoySettings(spool=spool, content_root=content_root))
    )
    client.post("/login", data={"username": "u", "password": "p"})

    assert spool.pending_count() == 1


def test_spool_failure_does_not_change_response(tmp_path):
    class BrokenSpool:
        def append(self, payload: bytes) -> None:
            raise OSError("disk full")

    content_root = tmp_path / "content"
    content_root.mkdir()

    client = TestClient(
        create_http_decoy(DecoySettings(spool=BrokenSpool(), content_root=content_root))
    )
    response = client.post("/login", data={"username": "u", "password": "p"})

    assert response.status_code == 401
    assert client.app.state.emitter.events[-1].event_type == "login_attempt"


def test_forwarded_header_sets_the_recorded_source_ip(decoy):
    decoy.get("/", headers={"X-Forwarded-For": "198.51.100.77"})

    assert decoy.app.state.emitter.events[-1].source_ip == "198.51.100.77"


def test_invalid_forwarded_header_falls_back_to_the_peer(decoy):
    decoy.get("/", headers={"X-Forwarded-For": "not-an-address"})

    assert decoy.app.state.emitter.events[-1].source_ip is None


def test_health_check_is_not_recorded(decoy):
    before = len(decoy.app.state.emitter.events)

    response = decoy.get("/healthz")

    assert response.status_code == 200
    assert len(decoy.app.state.emitter.events) == before
