import time

import pytest

from aegis.ai.outbound import (
    consume_outbound_approval,
    create_outbound_approval,
    inspect_outbound_context,
    payload_fingerprint,
    verify_outbound_approval,
)

TEST_KEY = b"aegis-test-signing-key-1234567890"


def sample_package():
    return {
        "repository": "demo",
        "base_revision": "base123",
        "head_revision": "head123",
        "snippets": [
            {
                "id": "f1",
                "file": "src/app.py",
                "name": "calculate",
                "start_line": 1,
                "end_line": 3,
                "reason": "changed_function",
                "source": 'API_KEY = "secret123"',
            }
        ],
    }


def approved_preview():
    preview = inspect_outbound_context(sample_package())

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
    )

    return preview, approval


def test_preview_requires_approval():
    preview = inspect_outbound_context(sample_package())

    assert preview["approval_required"] is True
    assert preview["approved"] is False
    assert preview["send_enabled"] is False
    assert preview["network_requests"] == 0


def test_preview_redacts_secrets():
    preview = inspect_outbound_context(sample_package())

    source = preview["payload"]["snippets"][0]["source"]

    assert "secret123" not in source
    assert "[REDACTED]" in source


def test_preview_contains_only_selected_snippets():
    preview = inspect_outbound_context(sample_package())

    assert len(preview["payload"]["snippets"]) == 1
    assert "graph" not in preview["payload"]


def test_preview_rejects_invalid_snippets():
    with pytest.raises(TypeError):
        inspect_outbound_context({"snippets": "invalid"})


def test_preview_rejects_invalid_source():
    with pytest.raises(TypeError):
        inspect_outbound_context({"snippets": [{"source": 123}]})


def test_payload_fingerprint_is_deterministic():
    first = {"name": "demo", "version": 1}
    second = {"version": 1, "name": "demo"}

    assert payload_fingerprint(first) == payload_fingerprint(second)


def test_preview_contains_payload_fingerprint():
    preview = inspect_outbound_context({"snippets": []})

    assert len(preview["payload_sha256"]) == 64
    assert preview["approved"] is False


def test_approval_requires_explicit_confirmation():
    preview = inspect_outbound_context({"snippets": []})

    with pytest.raises(PermissionError):
        create_outbound_approval(
            preview,
            user_confirmed=False,
            signing_key=TEST_KEY,
        )


def test_approval_requires_strong_signing_key():
    preview = inspect_outbound_context({"snippets": []})

    with pytest.raises(ValueError, match="32 bytes"):
        create_outbound_approval(
            preview,
            user_confirmed=True,
            signing_key=b"short",
        )


def test_approval_is_signed_and_valid():
    preview, approval = approved_preview()

    assert approval["approved"] is True
    assert approval["approval_version"] == 2
    assert approval["approval_id"]
    assert approval["signature"]
    assert verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_modified_payload_invalidates_approval():
    preview, approval = approved_preview()

    preview["payload"]["repository"] = "modified-repository"

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_modified_fingerprint_invalidates_approval():
    preview, approval = approved_preview()

    preview["payload_sha256"] = "0" * 64

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_wrong_signing_key_invalidates_approval():
    preview, approval = approved_preview()

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=b"different-signing-key-123456789",
    )


def test_modified_approval_invalidates_signature():
    preview, approval = approved_preview()

    approval["expires_at"] += 1000

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_expired_approval_is_rejected():
    preview = inspect_outbound_context({"snippets": []})

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
        ttl_seconds=1,
    )

    approval["issued_at"] -= 10
    approval["expires_at"] -= 10
    approval["signature"] = __import__(
        "aegis.ai.outbound",
        fromlist=["_approval_signature"],
    )._approval_signature(approval, TEST_KEY)

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_approval_cannot_be_used_before_issued():
    preview = inspect_outbound_context({"snippets": []})

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
    )

    approval["issued_at"] = int(time.time()) + 1000

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_approval_rejects_invalid_version():
    preview, approval = approved_preview()

    approval["approval_version"] = 1

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_approval_rejects_extra_fields():
    preview, approval = approved_preview()

    approval["unexpected"] = "value"

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_unapproved_payload_is_rejected():
    preview = inspect_outbound_context({"snippets": []})

    approval = {
        "approved": False,
        "payload_sha256": preview["payload_sha256"],
        "approval_version": 2,
    }

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_approval_can_be_consumed_once(tmp_path):
    preview, approval = approved_preview()
    store = tmp_path / "approvals.sqlite3"

    first_result = consume_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
        store_path=store,
    )

    second_result = consume_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
        store_path=store,
    )

    assert first_result is True
    assert second_result is False


def test_consumed_approval_stays_consumed_after_reopening_database(
    tmp_path,
):
    preview, approval = approved_preview()
    store = tmp_path / "approvals.sqlite3"

    assert consume_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
        store_path=store,
    )

    # A second call uses a new SQLite connection.
    assert not consume_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
        store_path=store,
    )


def test_unapproved_payload_cannot_be_consumed(tmp_path):
    preview = inspect_outbound_context({"snippets": []})
    store = tmp_path / "approvals.sqlite3"

    approval = {
        "approved": False,
        "payload_sha256": preview["payload_sha256"],
        "approval_version": 2,
    }

    assert not consume_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
        store_path=store,
    )

    assert not store.exists() or store.stat().st_size > 0


def sample_hypothesis_candidate():
    return {
        "hypothesis": "Order totals may be calculated incorrectly.",
        "changed_function": "pricing.py:calculate_total",
        "affected_function": "pricing.py:checkout",
        "potential_impact": "Incorrect order amounts.",
        "evidence": [
            "checkout calls calculate_total",
            'API_KEY = "candidate-secret-value"',
        ],
        "validation_tests": [
            "tests/test_pricing.py::test_calculate_total",
        ],
        "status": "unverified",
    }


def test_preview_includes_hypothesis_candidates():
    package = sample_package()
    package["hypothesis_candidates"] = [sample_hypothesis_candidate()]

    preview = inspect_outbound_context(package)

    candidates = preview["payload"]["hypothesis_candidates"]

    assert len(candidates) == 1
    assert candidates[0]["changed_function"] == ("pricing.py:calculate_total")
    assert candidates[0]["status"] == "unverified"


def test_preview_redacts_secrets_in_hypothesis_candidates():
    package = sample_package()
    package["hypothesis_candidates"] = [sample_hypothesis_candidate()]

    preview = inspect_outbound_context(package)

    evidence = preview["payload"]["hypothesis_candidates"][0]["evidence"]

    assert "candidate-secret-value" not in evidence[1]
    assert "[REDACTED]" in evidence[1]


def test_modified_hypothesis_candidate_invalidates_approval():
    package = sample_package()
    package["hypothesis_candidates"] = [sample_hypothesis_candidate()]

    preview = inspect_outbound_context(package)

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
    )

    preview["payload"]["hypothesis_candidates"][0]["status"] = "modified"

    assert not verify_outbound_approval(
        preview,
        approval,
        signing_key=TEST_KEY,
    )


def test_preview_rejects_invalid_hypothesis_candidates():
    package = sample_package()
    package["hypothesis_candidates"] = "invalid"

    with pytest.raises(TypeError):
        inspect_outbound_context(package)


def test_preview_rejects_incomplete_hypothesis_candidate():
    package = sample_package()
    package["hypothesis_candidates"] = [{"hypothesis": "Incomplete candidate"}]

    with pytest.raises(ValueError, match="fields"):
        inspect_outbound_context(package)


def test_preview_rejects_invalid_candidate_evidence():
    candidate = sample_hypothesis_candidate()
    candidate["evidence"] = "not-a-list"

    package = sample_package()
    package["hypothesis_candidates"] = [candidate]

    with pytest.raises(TypeError, match="evidence"):
        inspect_outbound_context(package)


def test_preview_redacts_secrets_in_evidence_sources():
    package = sample_package()
    candidate = sample_hypothesis_candidate()

    candidate["evidence_sources"] = [
        {
            "source_type": "changed_function",
            "source_id": 'API_KEY = "source-secret-value"',
            "relationship": "changed",
            "description": 'TOKEN = "description-secret-value"',
        }
    ]

    package["hypothesis_candidates"] = [candidate]

    preview = inspect_outbound_context(package)

    source = preview["payload"]["hypothesis_candidates"][0]["evidence_sources"][0]

    assert "source-secret-value" not in source["source_id"]
    assert "description-secret-value" not in source["description"]
    assert "[REDACTED]" in source["source_id"]
    assert "[REDACTED]" in source["description"]


def test_preview_preserves_valid_evidence_source_type():
    package = sample_package()
    candidate = sample_hypothesis_candidate()

    candidate["evidence_sources"] = [
        {
            "source_type": "dependency_graph",
            "source_id": "pricing.py:checkout:5",
            "relationship": "direct",
            "description": "Direct dependency identified.",
        }
    ]

    package["hypothesis_candidates"] = [candidate]

    preview = inspect_outbound_context(package)

    source = preview["payload"]["hypothesis_candidates"][0]["evidence_sources"][0]

    assert source["source_type"] == "dependency_graph"
    assert source["source_id"] == "pricing.py:checkout:5"
    assert source["relationship"] == "direct"


def test_preview_rejects_malformed_evidence_sources():
    package = sample_package()
    candidate = sample_hypothesis_candidate()

    candidate["evidence_sources"] = [
        {
            "source_type": "unknown_source",
            "source_id": "pricing.py:checkout:5",
            "relationship": "direct",
            "description": "Invalid provenance.",
        }
    ]

    package["hypothesis_candidates"] = [candidate]

    with pytest.raises(ValueError):
        inspect_outbound_context(package)


def test_preview_rejects_unexpected_evidence_source_fields():
    package = sample_package()
    candidate = sample_hypothesis_candidate()

    candidate["evidence_sources"] = [
        {
            "source_type": "dependency_graph",
            "source_id": "pricing.py:checkout:5",
            "relationship": "direct",
            "description": "Valid dependency.",
            "trusted": True,
        }
    ]

    package["hypothesis_candidates"] = [candidate]

    with pytest.raises(ValueError):
        inspect_outbound_context(package)
