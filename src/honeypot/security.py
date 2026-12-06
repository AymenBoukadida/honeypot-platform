from __future__ import annotations

import hashlib
import hmac


def hash_service_token(value: str) -> str:
    """Return the hex SHA-256 digest used to store a service token."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify_service_token(value: str, expected_hash: str) -> bool:
    """Compare a presented service token against a stored hash in constant time."""
    if not value or not expected_hash:
        return False
    return hmac.compare_digest(hash_service_token(value), expected_hash)
