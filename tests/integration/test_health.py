from fastapi.testclient import TestClient

from honeypot.app import create_app
from honeypot.settings import Settings


def test_health_reports_database_ok(tmp_path):
    app = create_app(Settings.for_test(tmp_path))
    response = TestClient(app).get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "ok"}
