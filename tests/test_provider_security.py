
import io
import json

import pytest

from aegis.ai.outbound import (
    create_outbound_approval,
    inspect_outbound_context,
)
from aegis.ai.providers.factory import create_ai_provider
from aegis.ai.secure_adapter import SecureHypothesisAdapter
from aegis.config import AIProviderConfig

TEST_KEY = b"aegis-provider-security-test-key-123456"


def make_preview():
    package = {
        "repository": "demo",
        "base_revision": "abc123",
        "head_revision": "def456",
        "snippets": [
            {
                "id": "pricing.py:calculate_total",
                "file": "pricing.py",
                "name": "calculate_total",
                "reason": "changed_function",
                "source": "def calculate_total(price, quantity):\n"
                "    return price * quantity",
            }
        ],
    }

    return inspect_outbound_context(package)


def make_hypothesis_response():
    hypothesis = {
        "hypothesis": "Order totals may be calculated incorrectly.",
        "changed_function": "pricing.py:calculate_total",
        "affected_function": "checkout",
        "potential_impact": "Incorrect order amounts.",
        "evidence": ["The calculation function was modified."],
        "validation_tests": [
            "tests/test_pricing.py::test_calculate_total"
        ],
        "status": "unverified",
    }

    content = json.dumps([hypothesis])

    return io.BytesIO(
        json.dumps(
            {
                "message": {
                    "content": content,
                }
            }
        ).encode("utf-8")
    )


def make_adapter(tmp_path):
    config = AIProviderConfig(
        provider="ollama",
        model="test-model",
    )

    provider = create_ai_provider(config)

    return SecureHypothesisAdapter(
        provider,
        TEST_KEY,
        tmp_path / "approvals.sqlite3",
    )


def test_unapproved_request_never_reaches_provider(
    monkeypatch,
    tmp_path,
):
    calls = []

    def fake_urlopen(request, timeout):
        calls.append(request)
        return make_hypothesis_response()

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        fake_urlopen,
    )

    adapter = make_adapter(tmp_path)
    preview = make_preview()

    with pytest.raises(PermissionError):
        adapter.generate(preview, {})

    assert calls == []


def test_approved_request_reaches_provider(
    monkeypatch,
    tmp_path,
):
    calls = []

    def fake_urlopen(request, timeout):
        calls.append(request)
        return make_hypothesis_response()

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        fake_urlopen,
    )

    adapter = make_adapter(tmp_path)
    preview = make_preview()

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
    )

    result = adapter.generate(preview, approval)

    assert len(calls) == 1
    assert len(result) == 1
    assert result[0].status == "unverified"


def test_replayed_approval_never_reaches_provider(
    monkeypatch,
    tmp_path,
):
    calls = []

    def fake_urlopen(request, timeout):
        calls.append(request)
        return make_hypothesis_response()

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        fake_urlopen,
    )

    adapter = make_adapter(tmp_path)
    preview = make_preview()

    approval = create_outbound_approval(
        preview,
        user_confirmed=True,
        signing_key=TEST_KEY,
    )

    adapter.generate(preview, approval)

    with pytest.raises(PermissionError):
        adapter.generate(preview, approval)

    assert len(calls) == 1
