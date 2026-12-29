import pytest

from aegis.ai.candidate_builder import build_hypothesis_candidates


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
                {"id": "tests/test_pricing.py:test_calculate_total:4"},
                {"id": "pricing.py:checkout:5"},
                {"id": "pricing.py:calculate_total:1"},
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


def test_builds_impact_based_hypothesis():
    result = build_hypothesis_candidates(make_impact_report())

    assert len(result) == 1
    assert result[0]["changed_function"] == ("pricing.py:calculate_total:1")
    assert result[0]["affected_function"] == "pricing.py:checkout:5"
    assert result[0]["status"] == "unverified"


def test_includes_linked_validation_test():
    result = build_hypothesis_candidates(make_impact_report())

    assert result[0]["validation_tests"] == [
        "tests/test_pricing.py::test_calculate_total"
    ]


def test_returns_empty_when_no_linked_tests_exist():
    report = make_impact_report()
    report["candidate_tests"] = []

    result = build_hypothesis_candidates(report)

    assert result == []


def test_returns_empty_when_no_affected_callers_exist():
    report = make_impact_report()
    report["potentially_affected_callers"] = []

    result = build_hypothesis_candidates(report)

    assert result == []


def test_adds_failure_backed_hypothesis():
    regression_analysis = {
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

    result = build_hypothesis_candidates(
        make_impact_report(),
        regression_analysis,
    )

    assert len(result) == 1
    assert result[0]["affected_function"] == (
        "tests/test_pricing.py::test_calculate_total"
    )
    assert result[0]["validation_tests"] == [
        "tests/test_pricing.py::test_calculate_total"
    ]


def test_does_not_duplicate_failure_and_impact_hypotheses():
    regression_analysis = {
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

    result = build_hypothesis_candidates(
        make_impact_report(),
        regression_analysis,
    )

    assert len(result) == 1


def test_impact_hypothesis_stays_unverified():
    result = build_hypothesis_candidates(make_impact_report())

    assert result[0]["status"] == "unverified"


@pytest.mark.parametrize(
    "classification",
    ["pre_existing_failure", "unverified_failure"],
)
def test_non_new_failures_do_not_create_regression_hypotheses(
    classification,
):
    regression_analysis = {
        "correlations": [
            {
                "test": "tests/test_pricing.py::test_calculate_total",
                "changed_function": {
                    "id": "pricing.py:calculate_total:1",
                },
                "relationship": "direct",
                "failure_classification": classification,
                "evidence": "Test failure correlated with changed code.",
            }
        ]
    }

    result = build_hypothesis_candidates(
        make_impact_report(),
        regression_analysis,
    )

    assert len(result) == 1
    assert result[0]["affected_function"] == "pricing.py:checkout:5"
    assert result[0]["validation_tests"] == [
        "tests/test_pricing.py::test_calculate_total"
    ]
    assert result[0]["status"] == "unverified"


@pytest.mark.parametrize(
    "correlation",
    [
        None,
        [],
        {"changed_function": None},
        {"changed_function": {"id": 123}},
        {"changed_function": {"id": "valid"}, "test": None},
        {
            "changed_function": {"id": "valid"},
            "test": "test_example",
            "failure_classification": "new_failure",
            "relationship": "unknown",
            "evidence": "Evidence",
        },
        {
            "changed_function": {"id": "valid"},
            "test": "test_example",
            "failure_classification": "new_failure",
            "relationship": "direct",
            "evidence": None,
        },
        {
            "changed_function": {"id": "valid"},
            "test": "test_example",
            "failure_classification": "invalid",
            "relationship": "direct",
            "evidence": "Evidence",
        },
    ],
)
def test_ignores_malformed_regression_correlations(correlation):
    regression_analysis = {"correlations": [correlation]}

    result = build_hypothesis_candidates(
        make_impact_report(),
        regression_analysis,
    )

    assert len(result) == 1
    assert result[0]["affected_function"] == "pricing.py:checkout:5"
    assert result[0]["validation_tests"] == [
        "tests/test_pricing.py::test_calculate_total"
    ]
    assert result[0]["status"] == "unverified"


@pytest.mark.parametrize("correlations", [None, {}, "invalid"])
def test_ignores_invalid_correlation_collections(correlations):
    result = build_hypothesis_candidates(
        make_impact_report(),
        {"correlations": correlations},
    )

    assert len(result) == 1
    assert result[0]["affected_function"] == "pricing.py:checkout:5"


def test_ignores_invalid_regression_analysis_container():
    result = build_hypothesis_candidates(
        make_impact_report(),
        ["invalid"],
    )

    assert len(result) == 1
    assert result[0]["affected_function"] == "pricing.py:checkout:5"


@pytest.mark.parametrize("impact_report", [None, [], "invalid"])
def test_returns_empty_for_invalid_impact_report(impact_report):
    assert build_hypothesis_candidates(impact_report) == []


@pytest.mark.parametrize(
    "field",
    [
        "changed_functions",
        "potentially_affected_callers",
        "candidate_tests",
    ],
)
def test_ignores_malformed_records_in_impact_sections(field):
    report = make_impact_report()
    report[field].append(None)
    report[field].append({"id": 123})

    result = build_hypothesis_candidates(report)

    assert len(result) == 1
    assert result[0]["affected_function"] == "pricing.py:checkout:5"


@pytest.mark.parametrize(
    "graph_data",
    [
        None,
        [],
        {"nodes": [], "edges": None},
        {
            "nodes": [
                {"id": "tests/test_pricing.py:test_calculate_total:4"},
                {"id": "pricing.py:checkout:5"},
                {"id": "pricing.py:calculate_total:1"},
            ],
            "edges": [
                {"caller": None, "callee": "pricing.py:checkout:5"},
                {"caller": "unknown", "callee": "pricing.py:checkout:5"},
            ],
        },
    ],
)
def test_invalid_graph_data_does_not_create_impact_hypotheses(graph_data):
    report = make_impact_report()
    report["graph"] = graph_data

    result = build_hypothesis_candidates(report)

    assert result == []


@pytest.mark.parametrize(
    "field",
    [
        "changed_functions",
        "potentially_affected_callers",
        "candidate_tests",
    ],
)
def test_ignores_invalid_impact_section_types(field):
    report = make_impact_report()
    report[field] = "invalid"

    assert build_hypothesis_candidates(report) == []


def test_rejects_affected_caller_without_dependency_path():
    report = make_impact_report()
    report["graph"]["edges"] = [
        {
            "caller": "tests/test_pricing.py:test_calculate_total:4",
            "callee": "pricing.py:calculate_total:1",
        }
    ]

    result = build_hypothesis_candidates(report)

    assert result == []


def test_only_links_tests_that_reach_the_affected_caller():
    report = make_impact_report()

    unrelated_test_id = "tests/test_other.py:test_other:10"
    report["candidate_tests"].append(
        {
            "id": unrelated_test_id,
            "pytest_node_id": "tests/test_other.py::test_other",
        }
    )
    report["graph"]["nodes"].append({"id": unrelated_test_id})
    report["graph"]["nodes"].append({"id": "pricing.py:other_helper:10"})
    report["graph"]["edges"].extend(
        [
            {
                "caller": unrelated_test_id,
                "callee": "pricing.py:other_helper:10",
            },
            {
                "caller": "pricing.py:other_helper:10",
                "callee": "pricing.py:calculate_total:1",
            },
        ]
    )

    result = build_hypothesis_candidates(report)

    assert len(result) == 1
    assert result[0]["validation_tests"] == [
        "tests/test_pricing.py::test_calculate_total"
    ]


def test_accepts_test_reaching_affected_caller_through_indirect_path():
    report = make_impact_report()
    report["graph"]["edges"] = [
        {
            "caller": "tests/test_pricing.py:test_calculate_total:4",
            "callee": "pricing.py:checkout:5",
        },
        {
            "caller": "pricing.py:checkout:5",
            "callee": "pricing.py:calculate_total:1",
        },
    ]

    result = build_hypothesis_candidates(report)

    assert len(result) == 1
    assert result[0]["affected_function"] == "pricing.py:checkout:5"
    assert result[0]["validation_tests"] == [
        "tests/test_pricing.py::test_calculate_total"
    ]
