import io
import json

import pytest

from aegis.ai.providers.ollama import OllamaProvider
from aegis.config import AIProviderConfig


def make_provider():
    return OllamaProvider(
        AIProviderConfig(
            provider="ollama",
            model="test-model",
        )
    )


def make_response(hypotheses):
    content = json.dumps(hypotheses)

    return io.BytesIO(
        json.dumps(
            {
                "message": {
                    "content": content,
                }
            }
        ).encode("utf-8")
    )


def make_hypothesis():
    return {
        "hypothesis": "Order totals may be incorrect.",
        "changed_function": "pricing.py:calculate_total",
        "affected_function": "checkout",
        "potential_impact": "Incorrect order amounts.",
        "evidence": ["The calculation function changed."],
        "validation_tests": ["tests/test_pricing.py::test_calculate_total"],
        "status": "unverified",
    }


def test_ollama_generates_hypotheses(monkeypatch):
    provider = make_provider()
    expected = [make_hypothesis()]
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["timeout"] = timeout
        captured["body"] = json.loads(request.data)
        return make_response(expected)

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        fake_urlopen,
    )

    result = provider.generate({"repository": "demo"})

    assert result == expected
    assert captured["url"].endswith("/api/chat")
    assert captured["timeout"] == 120
    assert captured["body"]["model"] == "test-model"
    assert captured["body"]["stream"] is False


def test_ollama_rejects_non_dictionary_payload():
    provider = make_provider()

    with pytest.raises(TypeError, match="dictionary"):
        provider.generate([])


def test_ollama_rejects_invalid_response(monkeypatch):
    provider = make_provider()

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        lambda request, timeout: io.BytesIO(b"invalid"),
    )

    with pytest.raises(ValueError, match="invalid JSON"):
        provider.generate({"repository": "demo"})


def test_ollama_rejects_non_list_hypotheses(monkeypatch):
    provider = make_provider()

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        lambda request, timeout: make_response({"hypothesis": "invalid"}),
    )

    with pytest.raises(TypeError, match="must be a list"):
        provider.generate({"repository": "demo"})


def test_ollama_rejects_non_dictionary_hypothesis(monkeypatch):
    provider = make_provider()

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        lambda request, timeout: make_response(["invalid"]),
    )

    with pytest.raises(TypeError, match="dictionary"):
        provider.generate({"repository": "demo"})


def test_ollama_handles_connection_failure(monkeypatch):
    provider = make_provider()

    def fail(request, timeout):
        raise OSError("connection failed")

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        fail,
    )

    with pytest.raises(RuntimeError, match="communicate"):
        provider.generate({"repository": "demo"})


@pytest.mark.parametrize(
    "hypothesis, error, message",
    [
        (
            {
                "changed_function": "pricing.py:calculate_total",
                "affected_function": "checkout",
                "potential_impact": "Incorrect totals.",
                "evidence": ["Calculation changed."],
                "validation_tests": ["tests/test_pricing.py"],
                "status": "unverified",
            },
            ValueError,
            "Missing hypothesis fields",
        ),
        (
            {
                **make_hypothesis(),
                "extra_field": "unexpected",
            },
            ValueError,
            "Unexpected hypothesis fields",
        ),
        (
            {
                **make_hypothesis(),
                "hypothesis": "   ",
            },
            ValueError,
            "hypothesis must be a non-empty string",
        ),
        (
            {
                **make_hypothesis(),
                "evidence": [],
            },
            ValueError,
            "evidence cannot be empty",
        ),
        (
            {
                **make_hypothesis(),
                "validation_tests": [],
            },
            ValueError,
            "validation_tests cannot be empty",
        ),
        (
            {
                **make_hypothesis(),
                "status": "confirmed",
            },
            ValueError,
            "unverified",
        ),
        (
            {
                **make_hypothesis(),
                "evidence": ["Valid evidence.", 123],
            },
            ValueError,
            "Every item in evidence",
        ),
    ],
)
def test_ollama_rejects_malformed_hypotheses(
    monkeypatch,
    hypothesis,
    error,
    message,
):
    provider = make_provider()

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        lambda request, timeout: make_response([hypothesis]),
    )

    with pytest.raises(error, match=message):
        provider.generate({"repository": "demo"})


def test_ollama_rejects_too_many_hypotheses(monkeypatch):
    provider = make_provider()

    hypotheses = [make_hypothesis() for _ in range(51)]

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        lambda request, timeout: make_response(hypotheses),
    )

    with pytest.raises(ValueError, match="maximum number"):
        provider.generate({"repository": "demo"})


@pytest.mark.parametrize(
    "evidence_sources",
    [
        [],
        [
            {
                "source_type": "changed_function",
                "source_id": "fake.py:malicious_function:1",
                "relationship": "changed",
                "description": "Fabricated trusted evidence.",
            }
        ],
    ],
)
def test_ollama_rejects_provider_supplied_evidence_sources(
    monkeypatch,
    evidence_sources,
):
    provider = make_provider()

    malicious_hypothesis = {
        **make_hypothesis(),
        "evidence_sources": evidence_sources,
    }

    monkeypatch.setattr(
        "aegis.ai.providers.ollama.urlopen",
        lambda request, timeout: make_response([malicious_hypothesis]),
    )

    with pytest.raises(
        ValueError,
        match="must not supply trusted evidence provenance",
    ):
        provider.generate({"repository": "demo"})
