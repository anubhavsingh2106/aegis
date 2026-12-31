import pytest

from aegis.ai.hypotheses import EvidenceSource, FailureHypothesis
from aegis.ai.hypothesis_validator import HypothesisValidator


def make_hypothesis(
    changed_function="pricing.py:calculate_total:1",
    affected_function="pricing.py:checkout:5",
    evidence=None,
    validation_tests=None,
    evidence_sources=None,
):
    if evidence_sources is None and evidence is None:
        evidence_sources = (
            EvidenceSource(
                source_type="changed_function",
                source_id=changed_function,
                relationship="changed",
                description="Function identified in changed-functions analysis.",
            ),
            EvidenceSource(
                source_type="dependency_graph",
                source_id=affected_function,
                relationship="direct",
                description="Direct dependency from affected caller to changed function.",
            ),
        )
    else:
        evidence_sources = tuple(evidence_sources or ())

    return FailureHypothesis(
        hypothesis="Order totals may be calculated incorrectly.",
        changed_function=changed_function,
        affected_function=affected_function,
        potential_impact="Incorrect order amounts.",
        evidence=tuple(
            evidence
            or [
                "Changed function: pricing.py:calculate_total:1",
                "Affected caller: pricing.py:checkout:5",
            ]
        ),
        validation_tests=tuple(
            validation_tests or ["tests/test_pricing.py::test_calculate_total"]
        ),
        status="unverified",
        evidence_sources=evidence_sources,
    )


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
                    "id": "pricing.py:checkout:5",
                    "name": "checkout",
                },
                {
                    "id": "pricing.py:calculate_total:1",
                    "name": "calculate_total",
                },
                {
                    "id": "tests/test_pricing.py:test_calculate_total:4",
                    "name": "test_calculate_total",
                },
            ],
            "edges": [
                {
                    "caller": "pricing.py:checkout:5",
                    "callee": "pricing.py:calculate_total:1",
                },
                {
                    "caller": "tests/test_pricing.py:test_calculate_total:4",
                    "callee": "pricing.py:calculate_total:1",
                },
            ],
        },
    }


def test_accepts_valid_impact_hypothesis():
    validator = HypothesisValidator()

    result = validator.validate(
        [make_hypothesis()],
        make_impact_report(),
    )

    assert len(result) == 1
    assert result[0]["status"] == "valid"
    assert result[0]["errors"] == []
    assert result[0]["warnings"] == []
    assert result[0]["regression_confirmed"] is False


def test_rejects_unknown_changed_function():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(changed_function="unknown.py:missing_function:1")

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "invalid"
    assert any("Changed function" in error for error in result[0]["errors"])


def test_rejects_unknown_affected_function():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(affected_function="unknown.py:missing_function:1")

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "invalid"
    assert any("Affected function" in error for error in result[0]["errors"])


def test_rejects_unknown_validation_test():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(
        validation_tests=["tests/test_unknown.py::test_missing"]
    )

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "invalid"
    assert any("unknown test identifiers" in error for error in result[0]["errors"])


def test_accepts_correlated_test_as_affected_reference():
    validator = HypothesisValidator()

    test_id = "tests/test_pricing.py::test_calculate_total"

    hypothesis = make_hypothesis(
        affected_function=test_id,
        evidence=[
            "Changed function: pricing.py:calculate_total:1",
            f"Affected test: {test_id}",
        ],
        evidence_sources=(
            EvidenceSource(
                source_type="changed_function",
                source_id="pricing.py:calculate_total:1",
                relationship="changed",
                description="Function identified in changed-functions analysis.",
            ),
            EvidenceSource(
                source_type="regression_correlation",
                source_id=test_id,
                relationship="direct",
                description="Direct dependency path found.",
            ),
        ),
    )
    regression_analysis = {
        "correlations": [
            {
                "test": test_id,
                "changed_function": {
                    "id": "pricing.py:calculate_total:1",
                },
                "dependency_path": [
                    "tests/test_pricing.py:test_calculate_total:4",
                    "pricing.py:calculate_total:1",
                ],
                "relationship": "direct",
                "evidence": "Direct dependency path found.",
                "failure_classification": "new_failure",
            }
        ]
    }

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
        regression_analysis,
    )

    assert result[0]["status"] == "valid"
    assert result[0]["errors"] == []


def test_rejects_mismatched_regression_correlation_relationship():
    validator = HypothesisValidator()
    test_id = "tests/test_pricing.py::test_calculate_total"

    hypothesis = make_hypothesis(
        affected_function=test_id,
        evidence_sources=(
            EvidenceSource(
                source_type="changed_function",
                source_id="pricing.py:calculate_total:1",
                relationship="changed",
                description="Changed function.",
            ),
            EvidenceSource(
                source_type="regression_correlation",
                source_id=test_id,
                relationship="indirect",
                description="Indirect dependency.",
            ),
        ),
    )

    regression_analysis = {
        "correlations": [
            {
                "test": test_id,
                "changed_function": {
                    "id": "pricing.py:calculate_total:1",
                },
                "dependency_path": [
                    "tests/test_pricing.py:test_calculate_total:4",
                    "pricing.py:calculate_total:1",
                ],
                "relationship": "direct",
            }
        ]
    }

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
        regression_analysis,
    )

    assert result[0]["status"] == "invalid"
    assert any(
        "no matching validated correlation" in error for error in result[0]["errors"]
    )
    assert result[0]["regression_confirmed"] is False


def test_marks_unmatched_evidence_as_unresolved():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(
        evidence=["An unrelated observation with no code reference."]
    )

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "unresolved"
    assert result[0]["errors"] == []
    assert result[0]["warnings"]


def test_never_confirms_a_regression():
    validator = HypothesisValidator()

    result = validator.validate(
        [make_hypothesis()],
        make_impact_report(),
    )

    assert result[0]["regression_confirmed"] is False


def test_rejects_non_hypothesis_objects():
    validator = HypothesisValidator()

    with pytest.raises(TypeError, match="FailureHypothesis"):
        validator.validate(
            [{}],
            make_impact_report(),
        )


def test_rejects_invalid_impact_report():
    validator = HypothesisValidator()

    with pytest.raises(TypeError, match="Impact report"):
        validator.validate([], [])


def test_rejects_partial_word_evidence_match():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(
        evidence=["mycheckoutservice contains unrelated logic."]
    )

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "unresolved"
    assert result[0]["warnings"]
    assert result[0]["regression_confirmed"] is False


def test_marks_missing_dependency_relationship_unresolved():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["graph"]["edges"] = []

    result = validator.validate(
        [make_hypothesis()],
        report,
    )

    assert result[0]["status"] == "unresolved"
    assert result[0]["errors"] == []
    assert result[0]["warnings"]


def test_rejects_correlated_test_with_fabricated_dependency_path():
    validator = HypothesisValidator()

    test_id = "tests/test_pricing.py::test_calculate_total"

    hypothesis = make_hypothesis(
        affected_function=test_id,
        evidence=[
            "Changed function: pricing.py:calculate_total:1",
            f"Affected test: {test_id}",
        ],
    )

    regression_analysis = {
        "correlations": [
            {
                "test": test_id,
                "changed_function": {
                    "id": "pricing.py:calculate_total:1",
                },
                "dependency_path": [
                    "tests/test_pricing.py:test_calculate_total:4",
                    "unknown.py:fake_function:1",
                    "pricing.py:calculate_total:1",
                ],
                "relationship": "indirect",
            }
        ]
    }

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
        regression_analysis,
    )

    assert result[0]["status"] == "unresolved"
    assert result[0]["regression_confirmed"] is False


def test_rejects_non_dictionary_graph():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["graph"] = []

    with pytest.raises(TypeError, match="graph must be a dictionary"):
        validator.validate([make_hypothesis()], report)


def test_rejects_non_list_graph_edges():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["graph"]["edges"] = None

    with pytest.raises(TypeError, match="graph edges must be a list"):
        validator.validate([make_hypothesis()], report)


def test_ignores_malformed_individual_edges_safely():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["graph"]["edges"] = [
        None,
        {"caller": "pricing.py:checkout:5"},
        {"caller": 123, "callee": "pricing.py:calculate_total:1"},
    ]

    result = validator.validate([make_hypothesis()], report)

    assert result[0]["status"] == "unresolved"
    assert result[0]["errors"] == []
    assert result[0]["warnings"]
    assert result[0]["regression_confirmed"] is False


def test_duplicate_edges_do_not_affect_validation():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["graph"]["edges"].append(
        {
            "caller": "pricing.py:checkout:5",
            "callee": "pricing.py:calculate_total:1",
        }
    )

    result = validator.validate([make_hypothesis()], report)

    assert result[0]["status"] == "valid"


def test_self_referencing_edge_does_not_prove_dependency():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["graph"]["edges"] = [
        {
            "caller": "pricing.py:checkout:5",
            "callee": "pricing.py:checkout:5",
        }
    ]

    result = validator.validate([make_hypothesis()], report)

    assert result[0]["status"] == "unresolved"
    assert result[0]["warnings"]


def test_cyclic_graph_with_valid_path_does_not_loop():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["graph"]["edges"].extend(
        [
            {
                "caller": "pricing.py:calculate_total:1",
                "callee": "pricing.py:checkout:5",
            },
            {
                "caller": "pricing.py:checkout:5",
                "callee": "pricing.py:calculate_total:1",
            },
        ]
    )

    result = validator.validate([make_hypothesis()], report)

    assert result[0]["status"] == "valid"


def test_missing_graph_produces_unresolved_hypothesis():
    validator = HypothesisValidator()
    report = make_impact_report()
    report.pop("graph")

    result = validator.validate([make_hypothesis()], report)

    assert result[0]["status"] == "unresolved"
    assert result[0]["errors"] == []
    assert result[0]["warnings"]
    assert result[0]["regression_confirmed"] is False


def test_malformed_candidate_test_is_not_accepted():
    validator = HypothesisValidator()
    report = make_impact_report()
    report["candidate_tests"] = [
        {"pytest_node_id": "tests/test_pricing.py::test_calculate_total"}
    ]

    hypothesis = make_hypothesis(
        affected_function="tests/test_pricing.py::test_calculate_total"
    )

    result = validator.validate([hypothesis], report)

    assert result[0]["status"] == "invalid"
    assert result[0]["errors"]
    assert result[0]["regression_confirmed"] is False


def test_accepts_valid_indirect_dependency():
    validator = HypothesisValidator()
    report = make_impact_report()

    report["graph"]["nodes"].append(
        {
            "id": "pricing.py:helper:3",
            "name": "helper",
        }
    )
    report["graph"]["edges"] = [
        {
            "caller": "pricing.py:checkout:5",
            "callee": "pricing.py:helper:3",
        },
        {
            "caller": "pricing.py:helper:3",
            "callee": "pricing.py:calculate_total:1",
        },
    ]

    hypothesis = make_hypothesis(
        evidence_sources=(
            EvidenceSource(
                source_type="changed_function",
                source_id="pricing.py:calculate_total:1",
                relationship="changed",
                description="Changed function from impact analysis.",
            ),
            EvidenceSource(
                source_type="dependency_graph",
                source_id="pricing.py:checkout:5",
                relationship="indirect",
                description="Indirect dependency through helper.",
            ),
        )
    )

    result = validator.validate([hypothesis], report)

    assert result[0]["status"] == "valid"
    assert result[0]["errors"] == []
    assert result[0]["warnings"] == []


def test_prefers_direct_path_when_indirect_path_also_exists():
    validator = HypothesisValidator()
    report = make_impact_report()

    report["graph"]["edges"].extend(
        [
            {
                "caller": "pricing.py:checkout:5",
                "callee": "pricing.py:helper:3",
            },
            {
                "caller": "pricing.py:helper:3",
                "callee": "pricing.py:calculate_total:1",
            },
        ]
    )

    result = validator.validate(
        [make_hypothesis()],
        report,
    )

    assert result[0]["status"] == "valid"
    assert result[0]["errors"] == []
    assert result[0]["warnings"] == []


def test_rejects_fabricated_dependency_relationship():
    validator = HypothesisValidator()
    report = make_impact_report()

    report["graph"]["nodes"].append(
        {
            "id": "pricing.py:helper:3",
            "name": "helper",
        }
    )

    report["graph"]["edges"] = [
        {
            "caller": "pricing.py:checkout:5",
            "callee": "pricing.py:helper:3",
        },
        {
            "caller": "pricing.py:helper:3",
            "callee": "pricing.py:calculate_total:1",
        },
    ]

    hypothesis = make_hypothesis(
        evidence_sources=(
            EvidenceSource(
                source_type="changed_function",
                source_id="pricing.py:calculate_total:1",
                relationship="changed",
                description="Changed function.",
            ),
            EvidenceSource(
                source_type="dependency_graph",
                source_id="pricing.py:checkout:5",
                relationship="direct",
                description="Fabricated direct dependency.",
            ),
        )
    )

    result = validator.validate([hypothesis], report)

    assert result[0]["status"] == "invalid"
    assert any("relationship does not match" in error for error in result[0]["errors"])
    assert result[0]["regression_confirmed"] is False


def test_rejects_mismatched_dependency_source_id():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(
        evidence_sources=(
            EvidenceSource(
                source_type="changed_function",
                source_id="pricing.py:calculate_total:1",
                relationship="changed",
                description="Changed function.",
            ),
            EvidenceSource(
                source_type="dependency_graph",
                source_id="pricing.py:fake_function:10",
                relationship="direct",
                description="Fabricated dependency source.",
            ),
        )
    )

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "invalid"
    assert any(
        "does not match the affected function" in error for error in result[0]["errors"]
    )
    assert result[0]["regression_confirmed"] is False


def test_candidate_test_without_regression_correlation_remains_unresolved():
    validator = HypothesisValidator()
    test_id = "tests/test_pricing.py::test_calculate_total"

    hypothesis = make_hypothesis(
        affected_function=test_id,
        evidence_sources=(
            EvidenceSource(
                source_type="changed_function",
                source_id="pricing.py:calculate_total:1",
                relationship="changed",
                description="Changed function.",
            ),
        ),
    )

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "unresolved"
    assert any(
        "verified regression correlation" in warning
        for warning in result[0]["warnings"]
    )
    assert result[0]["regression_confirmed"] is False


def test_missing_changed_function_provenance_remains_unresolved():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(
        evidence_sources=(
            EvidenceSource(
                source_type="dependency_graph",
                source_id="pricing.py:checkout:5",
                relationship="direct",
                description="Direct dependency.",
            ),
        ),
    )

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "unresolved"
    assert any(
        "does not identify the changed function" in warning
        for warning in result[0]["warnings"]
    )
    assert result[0]["regression_confirmed"] is False


def test_missing_structured_provenance_remains_unresolved():
    validator = HypothesisValidator()

    hypothesis = make_hypothesis(
        evidence_sources=(),
    )

    result = validator.validate(
        [hypothesis],
        make_impact_report(),
    )

    assert result[0]["status"] == "unresolved"
    assert result[0]["errors"] == []
    assert result[0]["warnings"]
    assert result[0]["regression_confirmed"] is False


@pytest.mark.parametrize(
    "classification",
    ["pre_existing_failure", "unverified_failure", None],
)
def test_rejects_non_new_regression_correlations(classification):
    validator = HypothesisValidator()

    correlation = {
        "failure_classification": classification,
        "changed_function": {
            "id": "pricing.py:calculate_total:1",
        },
        "test": "tests/test_pricing.py::test_calculate_total",
        "dependency_path": [
            "tests/test_pricing.py:test_calculate_total:4",
            "pricing.py:calculate_total:1",
        ],
        "relationship": "direct",
    }

    result = validator._valid_correlation(
        correlation,
        "pricing.py:calculate_total:1",
        "tests/test_pricing.py::test_calculate_total",
        "tests/test_pricing.py:test_calculate_total:4",
        {
            (
                "tests/test_pricing.py:test_calculate_total:4",
                "pricing.py:calculate_total:1",
            )
        },
    )

    assert result is False


def test_accepts_new_failure_regression_correlation():
    validator = HypothesisValidator()

    correlation = {
        "failure_classification": "new_failure",
        "changed_function": {
            "id": "pricing.py:calculate_total:1",
        },
        "test": "tests/test_pricing.py::test_calculate_total",
        "dependency_path": [
            "tests/test_pricing.py:test_calculate_total:4",
            "pricing.py:calculate_total:1",
        ],
        "relationship": "direct",
    }

    result = validator._valid_correlation(
        correlation,
        "pricing.py:calculate_total:1",
        "tests/test_pricing.py::test_calculate_total",
        "tests/test_pricing.py:test_calculate_total:4",
        {
            (
                "tests/test_pricing.py:test_calculate_total:4",
                "pricing.py:calculate_total:1",
            )
        },
    )

    assert result is True

@pytest.mark.parametrize(
    ("source_type", "source_id", "relationship"),
    [
        (
            "changed_function",
            "pricing.py:calculate_total:1",
            "changed",
        ),
        (
            "dependency_graph",
            "pricing.py:checkout:5",
            "direct",
        ),
        (
            "regression_correlation",
            "tests/test_pricing.py::test_calculate_total",
            "direct",
        ),
    ],
)
def test_rejects_duplicate_evidence_provenance(
    source_type,
    source_id,
    relationship,
):
    validator = HypothesisValidator()

    source = EvidenceSource(
        source_type=source_type,
        source_id=source_id,
        relationship=relationship,
        description="Evidence source.",
    )

    duplicate = EvidenceSource(
        source_type=source_type,
        source_id=source_id,
        relationship=relationship,
        description="Repeated evidence source.",
    )

    hypothesis = make_hypothesis(
        evidence_sources=(source, duplicate),
    )

    errors, _ = validator._validate_sources(
        hypothesis,
        "pricing.py:calculate_total:1",
        "pricing.py:checkout:5",
        {},
        set(),
        set(),
        [],
    )

    assert any("Duplicate evidence provenance source" in error for error in errors)