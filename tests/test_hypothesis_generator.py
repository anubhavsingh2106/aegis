
import pytest

from aegis.ai.generator import (
    LocalHypothesisGenerator,
    generate_hypotheses,
)
from aegis.ai.hypotheses import FailureHypothesis


def make_candidate():
    return {
        "hypothesis": "Order totals may be calculated incorrectly.",
        "changed_function": "pricing.py:calculate_total:1",
        "affected_function": "pricing.py:checkout:5",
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


def make_impact_report():
    return {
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
                "pytest_node_id": (
                    "tests/test_pricing.py::test_calculate_total"
                ),
            }
        ],
        "graph": {
            "edges": [
                {
                    "caller": "tests/test_pricing.py:test_calculate_total:4",
                    "callee": "pricing.py:checkout:5",
                },
                {
                    "caller": "pricing.py:checkout:5",
                    "callee": "pricing.py:calculate_total:1",
                },
            ]
        },
    }


def test_generates_hypotheses_from_impact_report():
    result = generate_hypotheses(make_impact_report())

    assert len(result) == 1
    assert result[0].status == "unverified"
    assert result[0].changed_function == (
        "pricing.py:calculate_total:1"
    )


def test_generates_no_hypotheses_for_empty_report():
    result = generate_hypotheses({})

    assert result == []


def test_accepts_custom_generator():
    class CustomGenerator:
        def generate(self, context):
            assert len(context["hypothesis_candidates"]) == 1
            return LocalHypothesisGenerator().generate(context)

    result = generate_hypotheses(
        make_impact_report(),
        generator=CustomGenerator(),
    )

    assert len(result) == 1
    assert isinstance(result[0], FailureHypothesis)
    assert result[0].status == "unverified"


def test_generates_failure_backed_hypothesis():
    regression = {
        "correlations": [
            {
                "test": "tests/test_pricing.py::test_calculate_total",
                "changed_function": {
                    "id": "pricing.py:calculate_total:1"
                },
                "relationship": "direct",
                "failure_classification": "new_failure",
                "evidence": "Direct dependency path found.",
            }
        ]
    }

    result = generate_hypotheses(
        make_impact_report(),
        regression,
    )

    assert len(result) == 1
    assert result[0].affected_function == (
        "tests/test_pricing.py::test_calculate_total"
    )


def test_local_generator_still_validates_candidates():
    generator = LocalHypothesisGenerator()
    candidate = make_candidate()
    candidate["status"] = "confirmed"

    with pytest.raises(ValueError, match="unverified"):
        generator.generate({
            "hypothesis_candidates": [candidate],
        })
