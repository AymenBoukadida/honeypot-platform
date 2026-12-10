from __future__ import annotations

import os
import secrets
import tempfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from honeypot.artifacts import ArtifactStore
from honeypot.canary.provider import (
    TokenMaterialError,
    registration_memo,
    validate_material,
)
from honeypot.models import Artifact, CanaryToken, ServiceInstance, utc_now

RETIRABLE_STATES = frozenset({"registered", "planted", "active", "triggered"})


@dataclass(frozen=True, slots=True)
class PlantedArtifact:
    artifact_id: str
    rendered_text: str
    content_sha256: str


class TokenService:
    """Owns canary token registration, planting and retirement.

    The caller owns the transaction: this service only flushes.
    """

    def __init__(
        self,
        session: Session,
        store: ArtifactStore,
        rendered_dir: Path | None = None,
    ) -> None:
        self.session = session
        self.store = store
        self.rendered_dir = (
            Path(rendered_dir) if rendered_dir is not None else store.root / "rendered"
        )
        self.rendered_dir.mkdir(parents=True, exist_ok=True)

    def register(
        self,
        service_instance_id: str,
        artifact_id: str,
        token_type: str,
        material: str,
    ) -> CanaryToken:
        service_instance = self.session.get(ServiceInstance, service_instance_id)
        if service_instance is None:
            raise LookupError(f"service instance not found: {service_instance_id}")

        artifact = self.session.get(Artifact, artifact_id)
        if artifact is None:
            raise LookupError(f"artifact not found: {artifact_id}")

        validated = validate_material(token_type, material)

        live_token = self.session.scalar(
            select(CanaryToken).where(
                CanaryToken.artifact_id == artifact_id,
                CanaryToken.state != "retired",
            )
        )
        if live_token is not None:
            raise ValueError(
                f"artifact {artifact_id} already has a token in state "
                f"{live_token.state}: {live_token.id}"
            )

        public_registration_id = secrets.token_hex(16)
        token = CanaryToken(
            deployment_id=service_instance.deployment_id,
            service_instance_id=service_instance_id,
            artifact_id=artifact_id,
            public_registration_id=public_registration_id,
            token_type=token_type,
            state="registered",
            memo=registration_memo(
                public_registration_id,
                service_instance.deployment.name,
                artifact.display_name,
            ),
            material=validated,
        )
        self.session.add(token)
        self.session.flush()
        return token

    def create_draft(
        self,
        service_instance_id: str,
        artifact_id: str,
        token_type: str,
    ) -> CanaryToken:
        """Open a draft registration for one artifact without a provider token."""
        service_instance = self.session.get(ServiceInstance, service_instance_id)
        if service_instance is None:
            raise LookupError(f"service instance not found: {service_instance_id}")

        artifact = self.session.get(Artifact, artifact_id)
        if artifact is None:
            raise LookupError(f"artifact not found: {artifact_id}")

        live_token = self.session.scalar(
            select(CanaryToken).where(
                CanaryToken.artifact_id == artifact_id,
                CanaryToken.state != "retired",
            )
        )
        if live_token is not None:
            raise ValueError(
                f"artifact {artifact_id} already has a token in state "
                f"{live_token.state}: {live_token.id}"
            )

        public_registration_id = secrets.token_hex(16)
        token = CanaryToken(
            deployment_id=service_instance.deployment_id,
            service_instance_id=service_instance_id,
            artifact_id=artifact_id,
            public_registration_id=public_registration_id,
            token_type=token_type,
            state="draft",
            memo=registration_memo(
                public_registration_id,
                service_instance.deployment.name,
                artifact.display_name,
            ),
            material="",
        )
        self.session.add(token)
        self.session.flush()
        return token

    def enroll(self, token_id: str, material: str) -> CanaryToken:
        """Validate provider material for a draft token and register it."""
        token = self.session.get(CanaryToken, token_id)
        if token is None:
            raise LookupError(f"token not found: {token_id}")
        if token.state != "draft":
            raise ValueError(
                f"token {token_id} is {token.state}; only draft tokens can enroll"
            )

        validated = validate_material(token.token_type, material)
        token.material = validated
        token.state = "registered"
        token.updated_at = utc_now()
        self.session.add(token)
        self.session.flush()
        return token

    def plant(self, token_id: str) -> PlantedArtifact:
        token = self.session.get(CanaryToken, token_id)
        if token is None:
            raise ValueError(f"token not found: {token_id}")
        if token.state != "registered":
            raise ValueError(
                f"token {token_id} is {token.state}; only registered tokens can be planted"
            )

        artifact = self.session.get(Artifact, token.artifact_id)
        if artifact is None:
            raise ValueError(f"artifact not found: {token.artifact_id}")

        rendered_text = artifact.content_template.replace("{{token}}", token.material)
        if rendered_text.count(token.material) != 1:
            raise ValueError("rendered artifact must contain the token material once")

        stored = self.store.store(
            BytesIO(rendered_text.encode("utf-8")),
            f"{artifact.display_name}",
        )

        artifact.version += 1
        artifact.content_sha256 = stored.sha256
        artifact.size = stored.size
        artifact.quarantine_id = stored.artifact_id
        artifact.updated_at = utc_now()

        token.state = "planted"
        token.planted_at = utc_now()
        token.updated_at = utc_now()

        self.session.add_all([artifact, token])
        self.session.flush()
        if self._publishes_to_decoy(token):
            self._publish(artifact.display_name, rendered_text)

        return PlantedArtifact(
            artifact_id=token.artifact_id,
            rendered_text=rendered_text,
            content_sha256=stored.sha256,
        )

    def republish_all(self) -> int:
        """Rewrite every live rendered artifact from stored token material.

        The rendered copies live on a separate volume, so a restore of the
        data directory alone leaves them missing. This rebuilds them without
        touching token state or hit counters.
        """
        tokens = self.session.scalars(
            select(CanaryToken).where(
                CanaryToken.state.in_(("planted", "triggered"))
            )
        ).all()
        published = 0
        for token in tokens:
            artifact = self.session.get(Artifact, token.artifact_id)
            if artifact is None or not token.material:
                continue
            rendered_text = artifact.content_template.replace(
                "{{token}}", token.material
            )
            if rendered_text.count(token.material) != 1:
                continue
            if not self._publishes_to_decoy(token):
                continue
            self._publish(artifact.display_name, rendered_text)
            published += 1
        return published

    def _publishes_to_decoy(self, token: CanaryToken) -> bool:
        """Only http-decoy artifacts are served from the rendered directory.

        Cowrie pack artifacts share display names with the HTTP pack. Publishing
        them would overwrite the HTTP decoy's files, and the Cowrie container
        does not mount the rendered directory. Their tokens are still tracked
        and correlated; planting into the SSH filesystem is not wired up.
        """
        service = self.session.get(ServiceInstance, token.service_instance_id)
        return service is not None and service.pack_id == "http-decoy"

    def _publish(self, display_name: str, rendered_text: str) -> None:
        """Make the rendered artifact servable by the decoy.

        The file is written to a shared, decoy-readable directory because the
        quarantine store is private and never served.
        """
        target = self.rendered_dir / display_name
        if target.parent != self.rendered_dir or display_name in {"", ".", ".."}:
            raise ValueError(f"unsafe artifact display name: {display_name!r}")
        descriptor, temporary = tempfile.mkstemp(
            dir=self.rendered_dir, prefix=".publish-"
        )
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(rendered_text.encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def _unpublish(self, display_name: str) -> None:
        try:
            (self.rendered_dir / display_name).unlink()
        except OSError:
            pass

    def retire(self, token_id: str) -> CanaryToken:
        token = self.session.get(CanaryToken, token_id)
        if token is None:
            raise ValueError(f"token not found: {token_id}")
        if token.state not in RETIRABLE_STATES:
            raise ValueError(f"token {token_id} is {token.state}; cannot retire")

        artifact = self.session.get(Artifact, token.artifact_id)
        if artifact is not None and self._publishes_to_decoy(token):
            self._unpublish(artifact.display_name)

        token.state = "retired"
        token.updated_at = utc_now()
        self.session.add(token)
        self.session.flush()
        return token


__all__ = [
    "PlantedArtifact",
    "TokenMaterialError",
    "TokenService",
    "RETIRABLE_STATES",
]
