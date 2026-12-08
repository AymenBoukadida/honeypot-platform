"""Evidence export tests."""

from __future__ import annotations

import json
import stat
import sys
from datetime import timedelta

import pytest

from honeypot.export import REDACTED, export_evidence
from honeypot.models import Artifact, utc_now

WINDOWS = sys.platform == "win32"


def _read(bundle, name):
    return json.loads((bundle / name).read_text(encoding="utf-8"))


def test_export_redacts_and_flags_truncation(export_world, tmp_path):
    bundle = tmp_path / "bundle"
    manifest = export_evidence(
        export_world["session"],
        bundle,
        data_dir=None,
        store=export_world["store"],
    )

    record = next(
        item
        for item in _read(bundle, "events.json")["events"]
        if item["id"] == export_world["event"].id
    )
    assert record["password"] == REDACTED
    assert record["Authorization"] == REDACTED
    assert record["token"] == REDACTED
    assert record["manage_url"] == REDACTED
    assert record["path"] == "/admin"
    assert record["redacted"] is True
    assert record["truncated"] is True
    assert len(record["long_field"]) == 2000

    assert "password" in manifest.redacted_fields
    assert "authorization" in manifest.redacted_fields
    assert "manage_url" in manifest.redacted_fields
    assert manifest.truncated is False


def test_no_manage_url_or_material_anywhere(export_world, tmp_path):
    bundle = tmp_path / "bundle"
    export_evidence(
        export_world["session"],
        bundle,
        store=export_world["store"],
    )

    for path in bundle.iterdir():
        text = path.read_text(encoding="utf-8")
        assert "canarytokens.org/manage" not in text
        assert "secret-material" not in text
        assert '"manage_url": "https' not in text

    tokens = _read(bundle, "tokens.json")["tokens"]
    assert tokens
    assert all("material" not in token for token in tokens)
    assert tokens[0]["token_id"] == export_world["token"].id


def test_tokens_include_aggregate_counters(export_world, tmp_path):
    bundle = tmp_path / "bundle"
    export_evidence(export_world["session"], bundle, store=export_world["store"])
    token = _read(bundle, "tokens.json")["tokens"][0]
    assert token["hit_count"] == 1
    assert token["state"] == "triggered"


def test_artifact_marked_stored_only_when_file_exists(export_world, tmp_path):
    session = export_world["session"]
    session.add(
        Artifact(
            service_instance_id=export_world["service"].id,
            template_name="missing",
            content_template="missing",
            display_name="missing.bin",
            version=1,
            content_sha256="e" * 64,
            size=7,
            quarantine_id="f" * 32,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
    )
    session.flush()

    bundle = tmp_path / "bundle"
    export_evidence(session, bundle, store=export_world["store"])

    artifacts = {
        item["display_name"]: item for item in _read(bundle, "artifacts.json")["artifacts"]
    }
    assert artifacts["invoice.csv"]["stored"] is True
    assert artifacts["missing.bin"]["stored"] is False
    assert all("quarantine" not in json.dumps(item) for item in artifacts.values())


def test_filters_apply_to_events_and_hits(export_world, tmp_path):
    bundle = tmp_path / "bundle"
    manifest = export_evidence(
        export_world["session"],
        bundle,
        filters={"source_ip": "203.0.113.44"},
        store=export_world["store"],
    )

    assert manifest.filters == {"source_ip": "203.0.113.44"}
    events = _read(bundle, "events.json")["events"]
    assert [event["id"] for event in events] == [export_world["event"].id]
    assert manifest.counts["events"] == 1
    hits = _read(bundle, "hits.json")["hits"]
    assert [hit["id"] for hit in hits] == [export_world["hit"].id]


def test_unknown_filter_keys_ignored(export_world, tmp_path):
    bundle = tmp_path / "bundle"
    manifest = export_evidence(
        export_world["session"],
        bundle,
        filters={"bogus": "value", "since": utc_now() - timedelta(days=1)},
        store=export_world["store"],
    )
    assert manifest.filters == {"since": manifest.filters["since"]}
    assert manifest.counts["events"] == 2


def test_limit_sets_truncated(export_world, tmp_path):
    bundle = tmp_path / "bundle"
    manifest = export_evidence(
        export_world["session"],
        bundle,
        limit=1,
        store=export_world["store"],
    )
    assert manifest.truncated is True
    assert manifest.counts["events"] == 1


def test_destination_inside_data_dir_raises(export_world, tmp_path):
    data_dir = tmp_path / "data"
    with pytest.raises(ValueError):
        export_evidence(
            export_world["session"],
            data_dir / "export",
            data_dir=data_dir,
            store=export_world["store"],
        )
    with pytest.raises(ValueError):
        export_evidence(
            export_world["session"],
            tmp_path,
            data_dir=data_dir,
            store=export_world["store"],
        )


def test_manifest_and_file_modes(export_world, tmp_path):
    bundle = tmp_path / "bundle"
    manifest = export_evidence(
        export_world["session"], bundle, store=export_world["store"]
    )

    written = _read(bundle, "manifest.json")
    assert written["counts"] == manifest.counts
    assert set(manifest.files) == {
        "manifest.json",
        "events.json",
        "events.csv",
        "sessions.json",
        "tokens.json",
        "artifacts.json",
        "alerts.json",
        "hits.json",
    }
    assert all((bundle / name).is_file() for name in manifest.files)

    sessions = _read(bundle, "sessions.json")["sessions"]
    assert sessions[0]["event_count"] == 1

    alerts = _read(bundle, "alerts.json")["alerts"]
    assert alerts[0]["details"]["manage_url"] == REDACTED

    if not WINDOWS:
        assert stat.S_IMODE(bundle.stat().st_mode) == 0o700
        for name in manifest.files:
            assert stat.S_IMODE((bundle / name).stat().st_mode) == 0o600


def test_export_is_atomic_on_failure(export_world, tmp_path, monkeypatch):
    bundle = tmp_path / "bundle"

    def boom(*args, **kwargs):
        raise RuntimeError("write failed")

    monkeypatch.setattr("honeypot.export._write_csv", boom)
    with pytest.raises(RuntimeError):
        export_evidence(export_world["session"], bundle, store=export_world["store"])

    assert not bundle.exists()
    leftovers = list(tmp_path.glob(".honeypot-export-*"))
    assert leftovers == []
