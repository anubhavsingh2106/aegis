
from aegis.verification.confidence import calculate_confidence


def test_high_confidence_new_direct_regression():
    result = calculate_confidence(
        failure_classification="new_failure",
        relationship="direct",
        failure={
            "expected": "20",
            "actual": "12",
        },
    )

    assert result["confidence_score"] == 100
    assert result["confidence_level"] == "high"


def test_medium_confidence_new_indirect_regression():
    result = calculate_confidence(
        failure_classification="new_failure",
        relationship="indirect",
        failure={
            "expected": "20",
            "actual": "12",
        },
    )

    assert result["confidence_score"] == 85
    assert result["confidence_level"] == "high"


def test_pre_existing_failure_has_low_confidence():
    result = calculate_confidence(
        failure_classification="pre_existing_failure",
        relationship="direct",
        failure={
            "expected": "20",
            "actual": "12",
        },
    )

    assert result["confidence_score"] == 50
    assert result["confidence_level"] == "medium"


def test_unverified_failure_has_low_confidence():
    result = calculate_confidence(
        failure_classification="unverified_failure",
        relationship="indirect",
        failure={},
        test_matched=False,
    )

    assert result["confidence_score"] == 15
    assert result["confidence_level"] == "low"


def test_missing_assertion_values_reduce_score():
    result = calculate_confidence(
        failure_classification="new_failure",
        relationship="direct",
        failure={},
    )

    assert result["confidence_score"] == 90
    assert result["confidence_level"] == "high"


def test_unmatched_test_reduces_score():
    result = calculate_confidence(
        failure_classification="new_failure",
        relationship="direct",
        failure={
            "expected": "20",
            "actual": "12",
        },
        test_matched=False,
    )

    assert result["confidence_score"] == 90
    assert result["confidence_level"] == "high"
