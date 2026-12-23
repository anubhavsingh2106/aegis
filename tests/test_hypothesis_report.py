import pytest

from aegis.ai.hypotheses import FailureHypothesis
from aegis.reporting.hypothesis_report import (
    build_hypothesis_report,
    build_hypothesis_report_from_data,
)


def make_hypothesis():
    return FailureHypothesis(
        hypothesis="Order totals may be calculated incorrectly.",
        changed_function="pricing.py:calculate_total:1",
        affected_function="pricing.py:checkout:5",
        potential_impact="Incorrect order amounts.",
        evidence=("checkout calls calculate_total",),
        validation_tests=("tests/test_pricing.py::test_calculate_total",),
        status="unverified",
    )


def make_result(status="valid"):
    return {
        "hypothesis": make_hypothesis(),
        "status": status,
        "errors": [],
        "warnings": [],
        "regression_confirmed": False,
    }


def test_builds_empty_hypothesis_report():
    report = build_hypothesis_report([])

    assert report["total"] == 0
    assert report["valid"] == []
    assert report["unresolved"] == []
    assert report["invalid"] == []
    assert report["regression_confirmed"] is False


def test_groups_valid_hypotheses():
    report = build_hypothesis_report([make_result("valid")])

    assert report["total"] == 1
    assert len(report["valid"]) == 1
    assert report["unresolved"] == []
    assert report["invalid"] == []


def test_groups_unresolved_hypotheses():
    result = make_result("unresolved")
    result["warnings"] = ["Manual review required."]

    report = build_hypothesis_report([result])

    assert len(report["unresolved"]) == 1
    assert report["unresolved"][0]["warnings"]


def test_groups_invalid_hypotheses():
    result = make_result("invalid")
    result["errors"] = ["Unknown changed function."]

    report = build_hypothesis_report([result])

    assert len(report["invalid"]) == 1
    assert report["invalid"][0]["errors"]


def test_serializes_hypothesis_to_dictionary():
    report = build_hypothesis_report([make_result()])

    hypothesis = report["valid"][0]["hypothesis"]

    assert isinstance(hypothesis, dict)
    assert hypothesis["changed_function"] == ("pricing.py:calculate_total:1")


def test_never_allows_confirmed_regression():
    result = make_result()
    result["regression_confirmed"] = True

    with pytest.raises(ValueError, match="cannot confirm"):
        build_hypothesis_report([result])


def test_rejects_invalid_validation_status():
    with pytest.raises(ValueError, match="Unknown"):
        build_hypothesis_report([make_result("unknown")])


def test_rejects_non_dictionary_result():
    with pytest.raises(TypeError, match="dictionary"):
        build_hypothesis_report([None])


def test_rejects_non_list_input():
    with pytest.raises(TypeError, match="list"):
        build_hypothesis_report({})


def test_rejects_non_dictionary_json_entry():
    with pytest.raises(TypeError, match="dictionary"):
        build_hypothesis_report_from_data(
            [None],
            {},
        )


def make_json_result():
    return {
        "hypothesis": "Order totals may be calculated incorrectly.",
        "changed_function": "pricing.py:calculate_total:1",
        "affected_function": "pricing.py:checkout:5",
        "potential_impact": "Incorrect order amounts.",
        "evidence": ["checkout calls calculate_total"],
        "validation_tests": ["tests/test_pricing.py::test_calculate_total"],
        "status": "unverified",
    }


class MockValidator:
    def __init__(self):
        self.called = False

    def validate(
        self,
        hypotheses,
        impact_report,
        regression_analysis=None,
    ):
        self.called = True

        assert len(hypotheses) == 1
        assert impact_report == {"changed_functions": []}

        return [
            {
                "hypothesis": hypotheses[0],
                "status": "valid",
                "errors": [],
                "warnings": [],
                "regression_confirmed": False,
            }
        ]


def test_builds_report_from_raw_json_data():
    validator = MockValidator()

    report = build_hypothesis_report_from_data(
        [make_json_result()],
        {"changed_functions": []},
        validator=validator,
    )

    assert validator.called is True
    assert report["total"] == 1
    assert len(report["valid"]) == 1
    assert report["valid"][0]["hypothesis"]["status"] == "unverified"


def test_rejects_non_list_json_data():
    with pytest.raises(TypeError, match="list"):
        build_hypothesis_report_from_data(
            {},
            {},
        )


def test_rejects_malformed_hypothesis_data():
    with pytest.raises(ValueError, match="Missing hypothesis fields"):
        build_hypothesis_report_from_data(
            [{"hypothesis": "Incomplete"}],
            {},
        )
