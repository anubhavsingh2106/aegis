import copy

import pytest

from aegis.ai.generator import prepare_approved_hypothesis_preview
from aegis.ai.outbound import (
    create_outbound_approval,
    inspect_outbound_context,
)
from aegis.ai.secure_adapter import SecureHypothesisAdapter

TEST_KEY = b"aegis-test-signing-key-1234567890"


def make_package():
    return {
        "repository": "demo",
        "base_revision": "abc123",
        "head_revision": "def456",
        "snippets": [
            {
                "id": "pricing.py:calculate_total",
                "file": "pricing.py",
                "name": "calculate_total",
                "start_line": 1,
                "end_line": 3,
                "reason": "changed_function",
                "source": (
                    "def calculate_total(price, quantity):\n    return price * quantity"
                ),
            }
        ],
    }


def make_response():
    return [
        {
            "hypothesis": "Order totals may be calculated incorrectly.",
            "changed_function": "pricing.py:calculate_total",
            "affected_function": "checkout",
            "potential_impact": "Incorrect order amounts.",
            "evidence": [
                "calculate_total was modified",
            ],
            "validation_tests": [
                "tests/test_pricing.py::test_calculate_total",
            ],
            "status": "unverified",
        }
    ]


class FakeProvider:
    def __init__(self, response=None):
        self.response = response if response is not None else make_response()
        self.calls = 0
        self.received_payload = None

    @property
    def approval_identity(self):
        return {
            "provider": "test",
            "model": "test-model",
            "base_url": "http://localhost:9999",
        }

    def generate(self, payload):
        self.calls += 1
        self.received_payload = copy.deepcopy(payload)
        return self.response


def make_approved_request():
    provider_identity = {
        "provider": "test",
        "model": "test-model",
        "base_url": "http://localhost:9999",
    }

    preview = inspect_outbound_context(
        make_package(),
        provider_identity=provider_identity,
    )

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
    )

    return preview, approval


def make_adapter(provider, tmp_path):
    return SecureHypothesisAdapter(
        provider,
        TEST_KEY,
        tmp_path / "approvals.sqlite3",
    )


def test_valid_approval_allows_provider_call(tmp_path):
    provider = FakeProvider()
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    result = adapter.generate(preview, approval)

    assert provider.calls == 1
    assert len(result) == 1
    assert result[0].status == "unverified"


def test_unapproved_request_is_blocked(tmp_path):
    provider = FakeProvider()
    adapter = make_adapter(provider, tmp_path)
    preview, _ = make_approved_request()

    with pytest.raises(PermissionError):
        adapter.generate(preview, {})

    assert provider.calls == 0


def test_modified_payload_is_blocked(tmp_path):
    provider = FakeProvider()
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    preview["payload"]["repository"] = "modified-repository"

    with pytest.raises(PermissionError):
        adapter.generate(preview, approval)

    assert provider.calls == 0


def test_modified_fingerprint_is_blocked(tmp_path):
    provider = FakeProvider()
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    preview["payload_sha256"] = "invalid-fingerprint"

    with pytest.raises(PermissionError):
        adapter.generate(preview, approval)

    assert provider.calls == 0


def test_wrong_signing_key_blocks_provider_call(tmp_path):
    provider = FakeProvider()
    wrong_key = b"different-signing-key-1234567890"

    adapter = SecureHypothesisAdapter(
        provider,
        wrong_key,
        tmp_path / "approvals.sqlite3",
    )

    preview, approval = make_approved_request()

    with pytest.raises(PermissionError):
        adapter.generate(preview, approval)

    assert provider.calls == 0


def test_rejects_non_list_provider_response(tmp_path):
    provider = FakeProvider(response={"hypothesis": "invalid"})
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    with pytest.raises(TypeError, match="response must be a list"):
        adapter.generate(preview, approval)

    assert provider.calls == 1


def test_rejects_invalid_hypothesis_from_provider(tmp_path):
    response = make_response()
    response[0]["status"] = "confirmed"

    provider = FakeProvider(response=response)
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    with pytest.raises(ValueError, match="unverified"):
        adapter.generate(preview, approval)

    assert provider.calls == 1


def test_rejects_non_dictionary_hypothesis(tmp_path):
    provider = FakeProvider(response=["invalid"])
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    with pytest.raises(TypeError, match="dictionary"):
        adapter.generate(preview, approval)

    assert provider.calls == 1


def test_empty_provider_response_is_allowed(tmp_path):
    provider = FakeProvider(response=[])
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    result = adapter.generate(preview, approval)

    assert result == []
    assert provider.calls == 1


def test_adapter_rejects_weak_signing_key(tmp_path):
    provider = FakeProvider()

    with pytest.raises(ValueError, match="32 bytes"):
        SecureHypothesisAdapter(
            provider,
            b"short",
            tmp_path / "approvals.sqlite3",
        )


def test_replayed_approval_cannot_call_provider(tmp_path):
    provider = FakeProvider()
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    first_result = adapter.generate(preview, approval)

    assert len(first_result) == 1
    assert provider.calls == 1

    with pytest.raises(PermissionError):
        adapter.generate(preview, approval)

    assert provider.calls == 1


def test_generated_candidates_reach_provider_only_after_approval(
    tmp_path,
):
    impact_report = {
        "changed_functions": [
            {
                "id": "pricing.py:calculate_total:1",
                "name": "calculate_total",
                "file": "pricing.py",
            }
        ],
        "potentially_affected_callers": [
            {
                "id": "pricing.py:checkout:5",
                "name": "checkout",
                "file": "pricing.py",
            }
        ],
        "candidate_tests": [
            {
                "id": "tests/test_pricing.py:test_calculate_total:4",
                "pytest_node_id": ("tests/test_pricing.py::test_calculate_total"),
            }
        ],
        "graph": {
            "nodes": [
                {"id": "tests/test_pricing.py:test_calculate_total:4"},
                {"id": "pricing.py:checkout:5"},
                {"id": "pricing.py:calculate_total:1"},
            ],
            "edges": [
                {
                    "caller": ("tests/test_pricing.py:test_calculate_total:4"),
                    "callee": "pricing.py:checkout:5",
                },
                {
                    "caller": "pricing.py:checkout:5",
                    "callee": "pricing.py:calculate_total:1",
                },
            ],
        },
    }

    provider = FakeProvider()

    preview = prepare_approved_hypothesis_preview(
        impact_report,
        make_package(),
        provider_identity=provider.approval_identity,
    )

    adapter = make_adapter(provider, tmp_path)

    assert provider.calls == 0

    candidates = preview["payload"]["hypothesis_candidates"]

    assert len(candidates) == 1
    assert candidates[0]["status"] == "unverified"

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
    )

    result = adapter.generate(preview, approval)

    assert provider.calls == 1
    assert len(result) == 1
    assert result[0].status == "unverified"


def test_provider_receives_exact_approved_payload(tmp_path):
    class RecordingProvider(FakeProvider):
        def __init__(self):
            super().__init__()
            self.received_payload = None

        def generate(self, payload):
            self.calls += 1
            self.received_payload = copy.deepcopy(payload)
            return self.response

    provider = RecordingProvider()
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    expected_payload = copy.deepcopy(preview["payload"])

    adapter.generate(preview, approval)

    assert provider.calls == 1
    assert provider.received_payload == expected_payload
    assert provider.received_payload is not preview["payload"]
    assert provider.received_payload["snippets"] is not preview["payload"]["snippets"]


def test_payload_mutation_after_snapshot_does_not_reach_provider(
    tmp_path,
    monkeypatch,
):
    provider = FakeProvider()
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    expected_payload = copy.deepcopy(preview["payload"])

    def fake_consume(preview_arg, approval_arg, **kwargs):
        preview["payload"]["repository"] = "attacker-modified"
        return True

    monkeypatch.setattr(
        "aegis.ai.secure_adapter.consume_outbound_approval",
        fake_consume,
    )

    adapter.generate(preview, approval)

    assert provider.calls == 1
    assert preview["payload"]["repository"] == "attacker-modified"
    assert provider.received_payload == expected_payload


def test_adapter_rejects_provider_supplied_evidence_sources(tmp_path):
    response = make_response()
    response[0]["evidence_sources"] = [
        {
            "source_type": "changed_function",
            "source_id": "fake.py:malicious_function:1",
            "relationship": "changed",
            "description": "Fabricated trusted evidence.",
        }
    ]

    provider = FakeProvider(response=response)
    adapter = make_adapter(provider, tmp_path)
    preview, approval = make_approved_request()

    with pytest.raises(
        ValueError,
        match="must not supply trusted evidence provenance",
    ):
        adapter.generate(preview, approval)

    assert provider.calls == 1
