
import pytest

from aegis.ai.hypotheses import FailureHypothesis


def make_hypothesis():
    return {
        "hypothesis": "Order totals may be calculated incorrectly.",
        "changed_function": "pricing.py:calculate_total",
        "affected_function": "checkout",
        "potential_impact": "Incorrect order amounts.",
        "evidence": [
            "checkout calls calculate_total",
            "calculate_total was modified",
        ],
        "validation_tests": [
            "tests/test_pricing.py::test_calculate_total",
        ],
        "status": "unverified",
    }


def test_creates_valid_hypothesis():
    hypothesis = FailureHypothesis.from_dict(make_hypothesis())

    assert hypothesis.status == "unverified"
    assert hypothesis.changed_function == "pricing.py:calculate_total"
    assert len(hypothesis.evidence) == 2


def test_converts_hypothesis_to_dictionary():
    hypothesis = FailureHypothesis.from_dict(make_hypothesis())

    result = hypothesis.to_dict()

    assert result["hypothesis"] == (
        "Order totals may be calculated incorrectly."
    )
    assert result["status"] == "unverified"
    assert isinstance(result["evidence"], list)


def test_rejects_missing_fields():
    data = make_hypothesis()
    del data["evidence"]

    with pytest.raises(ValueError, match="Missing hypothesis fields"):
        FailureHypothesis.from_dict(data)


def test_rejects_empty_hypothesis():
    data = make_hypothesis()
    data["hypothesis"] = ""

    with pytest.raises(ValueError, match="hypothesis"):
        FailureHypothesis.from_dict(data)


def test_rejects_empty_evidence():
    data = make_hypothesis()
    data["evidence"] = []

    with pytest.raises(ValueError, match="evidence cannot be empty"):
        FailureHypothesis.from_dict(data)


def test_rejects_invalid_evidence_type():
    data = make_hypothesis()
    data["evidence"] = "not a list"

    with pytest.raises(TypeError, match="evidence must be a list"):
        FailureHypothesis.from_dict(data)


def test_rejects_confirmed_ai_hypothesis():
    data = make_hypothesis()
    data["status"] = "confirmed"

    with pytest.raises(ValueError, match="unverified"):
        FailureHypothesis.from_dict(data)


def test_hypothesis_is_immutable():
    hypothesis = FailureHypothesis.from_dict(make_hypothesis())

    with pytest.raises(AttributeError):
        hypothesis.status = "confirmed"


def test_rejects_unexpected_fields():
    data = make_hypothesis()
    data["confidence"] = 99

    with pytest.raises(ValueError, match="Unexpected hypothesis fields"):
        FailureHypothesis.from_dict(data)


def test_rejects_empty_validation_tests():
    data = make_hypothesis()
    data["validation_tests"] = []

    with pytest.raises(ValueError, match="validation_tests cannot be empty"):
        FailureHypothesis.from_dict(data)


@pytest.mark.parametrize(
    "field, value, message",
    [
        (
            "hypothesis",
            "A" * 2001,
            "hypothesis exceeds maximum length",
        ),
        (
            "changed_function",
            "A" * 501,
            "changed_function exceeds maximum length",
        ),
        (
            "affected_function",
            "A" * 501,
            "affected_function exceeds maximum length",
        ),
        (
            "potential_impact",
            "A" * 2001,
            "potential_impact exceeds maximum length",
        ),
        (
            "evidence",
            ["Evidence"] * 11,
            "evidence exceeds maximum number",
        ),
        (
            "evidence",
            ["A" * 2001],
            "evidence item exceeds maximum length",
        ),
        (
            "validation_tests",
            ["test.py"] * 21,
            "validation_tests exceeds maximum number",
        ),
        (
            "validation_tests",
            ["A" * 501],
            "validation test exceeds maximum length",
        ),
    ],
)
def test_rejects_oversized_hypothesis_fields(field, value, message):
    data = make_hypothesis()
    data[field] = value

    with pytest.raises(ValueError, match=message):
        FailureHypothesis.from_dict(data)
