"""Unit tests for artifact quarantine store."""

import hashlib
import io

import pytest

from honeypot.artifacts import (
    ArtifactStore,
    ArtifactTooLarge,
    ArtifactValidationError,
    StoredArtifact,
)


def test_artifact_store_rejects_path_traversal(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    with pytest.raises(ArtifactValidationError):
        store.store(io.BytesIO(b"x"), "../../etc/passwd", max_bytes=1024)


def test_artifact_store_removes_partial_file_on_limit(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=4)
    with pytest.raises(ArtifactTooLarge):
        store.store(io.BytesIO(b"12345"), "backup.sql", max_bytes=4)
    assert not any((tmp_path / "quarantine").iterdir())


def test_artifact_store_valid_file(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    data = b"hello world"
    stream = io.BytesIO(data)
    result = store.store(stream, "test.txt", max_bytes=1024)
    assert isinstance(result, StoredArtifact)
    assert result.size == len(data)
    # Verify the sha256 matches the stored file
    qpath = store.quarantine_path(result.artifact_id)
    assert qpath.exists()
    stored_data = qpath.read_bytes()
    assert result.sha256 == hashlib.sha256(stored_data).hexdigest()
    assert result.size == len(stored_data)


def test_artifact_store_rejects_path_separator_in_filename(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    stream = io.BytesIO(b"test content")
    with pytest.raises(ArtifactValidationError):
        store.store(stream, "/path/to/my long filename 12345.txt", max_bytes=1024)


def test_artifact_store_display_name_capped_at_128(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    long_name = "a" * 200 + ".txt"
    data = b"x"
    stream = io.BytesIO(data)
    result = store.store(stream, long_name, max_bytes=1024)
    assert len(result.display_name) <= 128


def test_artifact_store_quarantine_path_rejects_bad_id(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    with pytest.raises(ArtifactValidationError):
        store.quarantine_path("not-a-valid-id")
    with pytest.raises(ArtifactValidationError):
        store.quarantine_path("../../etc/passwd")


def test_artifact_store_total_bytes(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    data = b"hello"
    stream = io.BytesIO(data)
    result = store.store(stream, "file1.txt", max_bytes=1024)
    assert store.total_bytes() == result.size

    data2 = b"world"
    stream2 = io.BytesIO(data2)
    result2 = store.store(stream2, "file2.txt", max_bytes=1024)
    assert store.total_bytes() == result.size + result2.size


def test_artifact_store_delete_oldest(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    data1 = b"first"
    stream1 = io.BytesIO(data1)
    r1 = store.store(stream1, "first.txt", max_bytes=1024)

    data2 = b"second"
    stream2 = io.BytesIO(data2)
    r2 = store.store(stream2, "second.txt", max_bytes=1024)

    data3 = b"third"
    stream3 = io.BytesIO(data3)
    r3 = store.store(stream3, "third.txt", max_bytes=1024)

    # delete_oldest deletes the n oldest by mtime (first created = oldest)
    deleted = store.delete_oldest(1)
    assert deleted == 1
    # The oldest (r1, created first) should be deleted
    assert not (tmp_path / "quarantine" / r1.artifact_id).exists()
    # remaining should still be there
    assert (tmp_path / "quarantine" / r2.artifact_id).exists()
    assert (tmp_path / "quarantine" / r3.artifact_id).exists()

    # Delete the remaining two oldest
    deleted = store.delete_oldest(2)
    assert deleted == 2
    assert not any((tmp_path / "quarantine").iterdir())


def test_artifact_store_per_call_max_bytes_override(tmp_path):
    store = ArtifactStore(tmp_path, max_bytes=1024)
    # Use a small per-call limit to trigger ArtifactTooLarge
    data = b"x" * 2000
    stream = io.BytesIO(data)
    with pytest.raises(ArtifactTooLarge):
        store.store(stream, "big.txt", max_bytes=100)
    # Constructor default should still be 1024
    # (store was already created with max_bytes=1024, but the per-call override
    # took precedence for this call)