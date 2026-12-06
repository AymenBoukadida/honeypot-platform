import json
from pathlib import Path

FIXTURES = Path("tests/fixtures/nest")

EXPECTED = {
    "web_bug.json",
    "dns.json",
    "mysql.json",
    "validation.json",
    "exposed.json",
}


def test_nest_fixture_set_is_complete():
    assert FIXTURES.is_dir(), "nest fixture directory is missing"
    assert {path.name for path in FIXTURES.glob("*.json")} == EXPECTED


def test_each_nest_fixture_has_correlation_fields():
    for path in sorted(FIXTURES.glob("*.json")):
        payload = json.loads(path.read_text())
        assert payload["token"]
        assert payload["memo"]
        assert "manage_url" not in json.dumps(payload)
        assert payload.get("synthetic") is True
