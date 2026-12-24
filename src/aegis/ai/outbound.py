import hashlib
import hmac
import json
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

from aegis.ai.context import redact_secrets
from aegis.ai.hypotheses import EvidenceSource


def payload_fingerprint(payload: dict[str, Any]) -> str:
    """Calculate a deterministic SHA-256 fingerprint of a payload."""

    if not isinstance(payload, dict):
        raise TypeError("Payload must be a dictionary")

    try:
        canonical_payload = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("Payload must contain JSON-serializable data") from exc

    return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()


def _sanitize_hypothesis_candidates(
    candidates: list,
) -> list[dict[str, Any]]:
    """Validate and redact structured hypothesis candidates."""

    if not isinstance(candidates, list):
        raise TypeError("Invalid context package: hypothesis_candidates must be a list")

    required_fields = {
        "hypothesis",
        "changed_function",
        "affected_function",
        "potential_impact",
        "evidence",
        "validation_tests",
        "status",
    }

    safe_candidates = []

    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise TypeError("Invalid context package: invalid hypothesis candidate")

        allowed_fields = required_fields | {"evidence_sources"}

        if not required_fields.issubset(candidate):
            raise ValueError("Invalid hypothesis candidate fields")

        if set(candidate) - allowed_fields:
            raise ValueError("Invalid hypothesis candidate fields")

        for field in (
            "hypothesis",
            "changed_function",
            "affected_function",
            "potential_impact",
            "status",
        ):
            if not isinstance(candidate[field], str):
                raise TypeError(
                    f"Invalid hypothesis candidate: {field} must be a string"
                )

        for field in ("evidence", "validation_tests"):
            if not isinstance(candidate[field], list) or not all(
                isinstance(item, str) for item in candidate[field]
            ):
                raise TypeError(
                    f"Invalid hypothesis candidate: {field} must be a list of strings"
                )

        evidence_sources = candidate.get("evidence_sources", [])

        if not isinstance(evidence_sources, list):
            raise TypeError(
                "Invalid hypothesis candidate: evidence_sources must be a list"
            )

        safe_sources = []

        for source in evidence_sources:
            validated_source = EvidenceSource.from_dict(source)

            safe_sources.append(
                {
                    "source_type": validated_source.source_type,
                    "source_id": redact_secrets(validated_source.source_id),
                    "relationship": redact_secrets(validated_source.relationship),
                    "description": redact_secrets(validated_source.description),
                }
            )

        safe_candidate = {
            "hypothesis": redact_secrets(candidate["hypothesis"]),
            "changed_function": redact_secrets(candidate["changed_function"]),
            "affected_function": redact_secrets(candidate["affected_function"]),
            "potential_impact": redact_secrets(candidate["potential_impact"]),
            "evidence": [redact_secrets(item) for item in candidate["evidence"]],
            "validation_tests": [
                redact_secrets(item) for item in candidate["validation_tests"]
            ],
            "status": redact_secrets(candidate["status"]),
        }

        if "evidence_sources" in candidate:
            safe_candidate["evidence_sources"] = safe_sources

        safe_candidates.append(safe_candidate)

    return safe_candidates


def _validate_provider_identity(
    provider_identity: dict[str, str] | None,
) -> dict[str, str] | None:
    """Validate and normalize non-secret provider identity."""

    if provider_identity is None:
        return None

    required_fields = {
        "provider",
        "model",
        "base_url",
    }

    if (
        not isinstance(provider_identity, dict)
        or set(provider_identity) != required_fields
        or not all(
            isinstance(value, str) and value.strip()
            for value in provider_identity.values()
        )
    ):
        raise ValueError("Invalid provider identity")

    return {key: provider_identity[key].strip() for key in sorted(required_fields)}


def inspect_outbound_context(
    package: dict[str, Any],
    provider_identity: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Prepare a redacted outbound preview without sending data."""

    if not isinstance(package, dict):
        raise TypeError("Context package must be a dictionary")

    provider_identity = _validate_provider_identity(provider_identity)

    snippets = package.get("snippets", [])

    if not isinstance(snippets, list):
        raise TypeError("Invalid context package: snippets must be a list")

    safe_snippets = []

    for snippet in snippets:
        if not isinstance(snippet, dict):
            raise TypeError("Invalid context package: invalid snippet")

        source = snippet.get("source", "")

        if not isinstance(source, str):
            raise TypeError("Invalid context package: invalid source")

        safe_snippets.append(
            {
                "id": snippet.get("id"),
                "file": snippet.get("file"),
                "name": snippet.get("name"),
                "start_line": snippet.get("start_line"),
                "end_line": snippet.get("end_line"),
                "reason": snippet.get("reason"),
                "source": redact_secrets(source),
            }
        )

    safe_candidates = _sanitize_hypothesis_candidates(
        package.get("hypothesis_candidates", [])
    )

    payload = {
        "schema_version": 2,
        "repository": package.get("repository"),
        "base_revision": package.get("base_revision"),
        "head_revision": package.get("head_revision"),
        "provider_identity": provider_identity,
        "snippets": safe_snippets,
        "hypothesis_candidates": safe_candidates,
    }

    return {
        "destination": (
            provider_identity["base_url"] if provider_identity is not None else None
        ),
        "approval_required": True,
        "approved": False,
        "send_enabled": False,
        "network_requests": 0,
        "payload_sha256": payload_fingerprint(payload),
        "payload": payload,
    }


def _approval_signature(
    approval: dict[str, Any],
    signing_key: bytes,
) -> str:
    """Sign canonical approval metadata using HMAC-SHA256."""

    fields = {
        key: approval[key]
        for key in (
            "approved",
            "payload_sha256",
            "approval_version",
            "approval_id",
            "issued_at",
            "expires_at",
        )
    }

    message = json.dumps(
        fields,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return hmac.new(
        signing_key,
        message,
        hashlib.sha256,
    ).hexdigest()


def create_outbound_approval(
    preview: dict[str, Any],
    *,
    user_confirmed: bool,
    signing_key: bytes,
    ttl_seconds: int = 900,
) -> dict[str, Any]:
    """Create a signed approval for an explicitly approved payload."""

    if user_confirmed is not True:
        raise PermissionError("Explicit user approval is required")

    if not isinstance(signing_key, bytes) or len(signing_key) < 32:
        raise ValueError("Signing key must contain at least 32 bytes")

    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool):
        raise TypeError("ttl_seconds must be an integer")

    if ttl_seconds <= 0:
        raise ValueError("ttl_seconds must be greater than zero")

    if not isinstance(preview, dict):
        raise TypeError("Preview must be a dictionary")

    payload = preview.get("payload")
    stored_fingerprint = preview.get("payload_sha256")

    if not isinstance(payload, dict):
        raise TypeError("Preview has no valid payload")

    current_fingerprint = payload_fingerprint(payload)

    if not isinstance(stored_fingerprint, str) or not hmac.compare_digest(
        stored_fingerprint,
        current_fingerprint,
    ):
        raise PermissionError("Preview payload integrity check failed")

    issued_at = int(time.time())

    approval = {
        "approved": True,
        "payload_sha256": current_fingerprint,
        "approval_version": 2,
        "approval_id": str(uuid.uuid4()),
        "issued_at": issued_at,
        "expires_at": issued_at + ttl_seconds,
    }

    approval["signature"] = _approval_signature(
        approval,
        signing_key,
    )

    return approval


def verify_outbound_approval(
    preview: dict[str, Any],
    approval: dict[str, Any],
    *,
    signing_key: bytes,
) -> bool:
    """Verify approval signature, payload integrity and expiration."""

    if not isinstance(preview, dict) or not isinstance(approval, dict):
        return False

    if not isinstance(signing_key, bytes) or len(signing_key) < 32:
        return False

    expected_fields = {
        "approved",
        "payload_sha256",
        "approval_version",
        "approval_id",
        "issued_at",
        "expires_at",
        "signature",
    }

    if set(approval) != expected_fields:
        return False

    if approval.get("approved") is not True:
        return False

    if approval.get("approval_version") != 2:
        return False

    payload = preview.get("payload")
    stored_fingerprint = preview.get("payload_sha256")
    approved_fingerprint = approval.get("payload_sha256")

    if not isinstance(payload, dict):
        return False

    if not isinstance(stored_fingerprint, str):
        return False

    if not isinstance(approved_fingerprint, str):
        return False

    issued_at = approval.get("issued_at")
    expires_at = approval.get("expires_at")
    approval_id = approval.get("approval_id")
    signature = approval.get("signature")

    if (
        not isinstance(issued_at, int)
        or isinstance(issued_at, bool)
        or not isinstance(expires_at, int)
        or isinstance(expires_at, bool)
        or not isinstance(approval_id, str)
        or not approval_id
        or not isinstance(signature, str)
    ):
        return False

    current_time = int(time.time())

    if expires_at <= current_time or issued_at > current_time:
        return False

    if expires_at <= issued_at:
        return False

    current_fingerprint = payload_fingerprint(payload)

    if not (
        hmac.compare_digest(
            stored_fingerprint,
            current_fingerprint,
        )
        and hmac.compare_digest(
            approved_fingerprint,
            current_fingerprint,
        )
    ):
        return False

    expected_signature = _approval_signature(
        approval,
        signing_key,
    )

    return hmac.compare_digest(signature, expected_signature)


def consume_outbound_approval(
    preview: dict[str, Any],
    approval: dict[str, Any],
    *,
    signing_key: bytes,
    store_path: str | Path,
) -> bool:
    """Atomically verify and consume an approval exactly once."""

    if not isinstance(store_path, (str, Path)):
        raise TypeError("Store path must be a string or Path")

    if not verify_outbound_approval(
        preview,
        approval,
        signing_key=signing_key,
    ):
        return False

    approval_id = approval["approval_id"]
    database_path = Path(store_path)

    database_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    with sqlite3.connect(
        str(database_path),
        timeout=10,
    ) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS consumed_approvals (
                approval_id TEXT PRIMARY KEY,
                consumed_at INTEGER NOT NULL
            )
            """
        )

        connection.execute("BEGIN IMMEDIATE")

        # Verify again immediately before recording consumption.
        if not verify_outbound_approval(
            preview,
            approval,
            signing_key=signing_key,
        ):
            connection.rollback()
            return False

        try:
            connection.execute(
                """
                INSERT INTO consumed_approvals (
                    approval_id,
                    consumed_at
                )
                VALUES (?, ?)
                """,
                (approval_id, int(time.time())),
            )
        except sqlite3.IntegrityError:
            connection.rollback()
            return False

    return True
