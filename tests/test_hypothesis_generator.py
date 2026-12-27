import pytest

from aegis.ai.generator import (
    LocalHypothesisGenerator,
    generate_approved_hypotheses,
    generate_hypotheses,
    generate_validated_approved_hypotheses,
    generate_validated_hypotheses,
    prepare_approved_hypothesis_preview,
)
from aegis.ai.hypotheses import FailureHypothesis


def make_candidate():
    return {
        "hypothesis": "Order totals may be calculated incorrectly.",
        "changed_function": "pricing.py:calculate_total:1",
        "affected_function": "pricing.py:checkout:5",
        "potential_impact": "Incorrect order amounts.",
        "evidence": [
            "Affected caller: pricing.py:checkout:5",
            "Changed function: pricing.py:calculate_total:1",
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
                "pytest_node_id": ("tests/test_pricing.py::test_calculate_total"),
            }
        ],
        "graph": {
            "nodes": [
                {
                    "id": "tests/test_pricing.py:test_calculate_total:4",
                    "name": "test_calculate_total",
                },
                {
                    "id": "pricing.py:checkout:5",
                    "name": "checkout",
                },
                {
                    "id": "pricing.py:calculate_total:1",
                    "name": "calculate_total",
                },
            ],
            "edges": [
                {
                    "caller": "tests/test_pricing.py:test_calculate_total:4",
                    "callee": "pricing.py:checkout:5",
                },
                {
                    "caller": "pricing.py:checkout:5",
                    "callee": "pricing.py:calculate_total:1",
                },
            ],
        },
    }


def test_generates_hypotheses_from_impact_report():
    result = generate_hypotheses(make_impact_report())

    assert len(result) == 1
    assert result[0].status == "unverified"
    assert result[0].changed_function == ("pricing.py:calculate_total:1")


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
                "changed_function": {"id": "pricing.py:calculate_total:1"},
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
        generator.generate(
            {
                "hypothesis_candidates": [candidate],
            }
        )


def test_approved_generation_uses_secure_adapter():
    expected = FailureHypothesis.from_dict(make_candidate())

    class FakeAdapter:
        def generate(self, preview, approval):
            assert preview["payload"]["repository"] == "demo"
            assert approval["approved"] is True
            return [expected]

    preview = {
        "payload": {
            "repository": "demo",
        }
    }
    approval = {
        "approved": True,
    }

    result = generate_approved_hypotheses(
        preview,
        approval,
        FakeAdapter(),
    )

    assert result == [expected]


def test_approved_generation_rejects_invalid_preview():
    class FakeAdapter:
        def generate(self, preview, approval):
            pytest.fail("Adapter must not be called")

    with pytest.raises(TypeError, match="Preview"):
        generate_approved_hypotheses(
            [],
            {},
            FakeAdapter(),
        )


def test_approved_generation_rejects_invalid_approval():
    class FakeAdapter:
        def generate(self, preview, approval):
            pytest.fail("Adapter must not be called")

    with pytest.raises(TypeError, match="Approval"):
        generate_approved_hypotheses(
            {},
            [],
            FakeAdapter(),
        )


def test_approved_generation_rejects_invalid_adapter():
    with pytest.raises(TypeError, match="Adapter"):
        generate_approved_hypotheses(
            {},
            {},
            object(),
        )


def test_approved_generation_propagates_adapter_errors():
    class FakeAdapter:
        def generate(self, preview, approval):
            raise PermissionError("Approval rejected")

    with pytest.raises(PermissionError, match="Approval rejected"):
        generate_approved_hypotheses(
            {},
            {},
            FakeAdapter(),
        )


def test_prepares_preview_with_generated_candidates():
    context_package = {
        "repository": "demo",
        "base_revision": "base123",
        "head_revision": "head123",
        "snippets": [],
    }

    preview = prepare_approved_hypothesis_preview(
        make_impact_report(),
        context_package,
    )

    assert preview["approved"] is False
    assert preview["send_enabled"] is False

    candidates = preview["payload"]["hypothesis_candidates"]

    assert len(candidates) == 1
    assert candidates[0]["status"] == "unverified"
    assert candidates[0]["changed_function"] == ("pricing.py:calculate_total:1")


def test_prepared_preview_contains_regression_evidence():
    regression = {
        "correlations": [
            {
                "test": "tests/test_pricing.py::test_calculate_total",
                "changed_function": {"id": "pricing.py:calculate_total:1"},
                "relationship": "direct",
                "failure_classification": "new_failure",
                "evidence": "Direct dependency path found.",
            }
        ]
    }

    preview = prepare_approved_hypothesis_preview(
        make_impact_report(),
        {
            "repository": "demo",
            "snippets": [],
        },
        regression,
    )

    candidates = preview["payload"]["hypothesis_candidates"]

    assert len(candidates) == 1
    assert candidates[0]["status"] == "unverified"
    assert "Direct dependency path found." in (candidates[0]["evidence"])


def test_preview_preparation_rejects_invalid_impact_report():
    with pytest.raises(TypeError, match="Impact report"):
        prepare_approved_hypothesis_preview(
            [],
            {"snippets": []},
        )


def test_preview_preparation_rejects_invalid_context_package():
    with pytest.raises(TypeError, match="Context package"):
        prepare_approved_hypothesis_preview(
            {},
            [],
        )


def test_generates_and_validates_hypotheses():
    result = generate_validated_hypotheses(make_impact_report())

    assert len(result) == 1
    assert result[0]["status"] == "valid"
    assert result[0]["errors"] == []
    assert result[0]["regression_confirmed"] is False


def test_returns_empty_validated_results_for_empty_report():
    result = generate_validated_hypotheses({})

    assert result == []


def test_marks_invalid_generated_hypothesis():
    class InvalidGenerator:
        def generate(self, context):
            candidate = make_candidate()
            candidate["changed_function"] = "unknown.py:missing:1"

            return [FailureHypothesis.from_dict(candidate)]

    result = generate_validated_hypotheses(
        make_impact_report(),
        generator=InvalidGenerator(),
    )

    assert len(result) == 1
    assert result[0]["status"] == "invalid"
    assert result[0]["errors"]
    assert result[0]["regression_confirmed"] is False


def test_marks_unresolved_generated_hypothesis():
    class UnresolvedGenerator:
        def generate(self, context):
            candidate = make_candidate()
            candidate["evidence"] = [
                "An unrelated observation without repository references."
            ]

            return [FailureHypothesis.from_dict(candidate)]

    result = generate_validated_hypotheses(
        make_impact_report(),
        generator=UnresolvedGenerator(),
    )

    assert len(result) == 1
    assert result[0]["status"] == "unresolved"
    assert result[0]["warnings"]


def test_generates_and_validates_approved_hypotheses():
    expected = FailureHypothesis.from_dict(make_candidate())

    class FakeAdapter:
        def generate(self, preview, approval):
            assert preview["payload"]["repository"] == "demo"
            assert approval["approved"] is True
            return [expected]

    result = generate_validated_approved_hypotheses(
        {"payload": {"repository": "demo"}},
        {"approved": True},
        FakeAdapter(),
        make_impact_report(),
    )

    assert len(result) == 1
    assert result[0]["status"] == "valid"
    assert result[0]["errors"] == []
    assert result[0]["regression_confirmed"] is False


def test_validated_approved_generation_rejects_invalid_hypothesis():
    candidate = make_candidate()
    candidate["changed_function"] = "unknown.py:missing:1"
    expected = FailureHypothesis.from_dict(candidate)

    class FakeAdapter:
        def generate(self, preview, approval):
            return [expected]

    result = generate_validated_approved_hypotheses(
        {"payload": {"repository": "demo"}},
        {"approved": True},
        FakeAdapter(),
        make_impact_report(),
    )

    assert len(result) == 1
    assert result[0]["status"] == "invalid"
    assert result[0]["errors"]
    assert result[0]["regression_confirmed"] is False


def test_validated_approved_generation_propagates_approval_errors():
    class FakeAdapter:
        def generate(self, preview, approval):
            raise PermissionError("Approval rejected")

    with pytest.raises(PermissionError, match="Approval rejected"):
        generate_validated_approved_hypotheses(
            {},
            {},
            FakeAdapter(),
            make_impact_report(),
        )
