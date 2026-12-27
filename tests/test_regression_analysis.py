import pytest

from aegis.verification.regression_analysis import correlate_failures


def make_report():
    test_id = "test-node"
    changed_id = "changed-node"

    return {
        "candidate_tests": [
            {
                "id": test_id,
                "name": "test_calculate_total",
                "qualified_name": "test_calculate_total",
                "file": "tests/test_pricing.py",
                "pytest_node_id": ("tests/test_pricing.py::test_calculate_total"),
            }
        ],
        "changed_functions": [
            {
                "id": changed_id,
                "name": "calculate_total",
                "file": "pricing.py",
            }
        ],
        "graph": {
            "nodes": [
                {"id": test_id, "name": "test_calculate_total"},
                {"id": changed_id, "name": "calculate_total"},
            ],
            "edges": [
                {
                    "caller": test_id,
                    "callee": changed_id,
                }
            ],
        },
    }


def make_failure():
    return {
        "test": "test_calculate_total",
        "failure_type": "assertion_error",
        "expected": "20",
        "actual": "12",
        "traceback": "tests/test_pricing.py:5: AssertionError",
    }


def make_verification():
    return {
        "baseline": {
            "status": "passed",
            "failures": [],
        },
        "changed": {
            "status": "failed",
            "failures": [make_failure()],
        },
    }


def test_correlates_failed_test_with_changed_function():
    report = correlate_failures(
        make_report(),
        make_verification(),
    )

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 1

    correlation = report["correlations"][0]

    assert correlation["relationship"] == "direct"
    assert correlation["changed_function"]["name"] == "calculate_total"
    assert correlation["causality_confirmed"] is False
    assert correlation["failure_classification"] == "new_failure"


def test_reports_missing_dependency_path():
    impact = make_report()
    impact["graph"]["edges"] = []

    report = correlate_failures(
        impact,
        make_verification(),
    )

    assert report["status"] == "uncorrelated"
    assert len(report["unmatched_failures"]) == 1
    assert report["unmatched_failures"][0]["classification"] == "new_failure"


def test_reports_no_failures():
    verification = {
        "baseline": {"status": "passed", "failures": []},
        "changed": {"status": "passed", "failures": []},
    }

    report = correlate_failures(
        make_report(),
        verification,
    )

    assert report["status"] == "no_failures"
    assert report["correlations"] == []


def test_classifies_pre_existing_failure():
    verification = {
        "baseline": {
            "status": "failed",
            "failures": [make_failure()],
        },
        "changed": {
            "status": "failed",
            "failures": [make_failure()],
        },
    }

    report = correlate_failures(
        make_report(),
        verification,
    )

    assert (
        report["failure_classifications"][0]["classification"] == "pre_existing_failure"
    )

    assert report["correlations"][0]["failure_classification"] == "pre_existing_failure"


def test_classifies_failure_as_unverified_when_baseline_is_unknown():
    verification = {
        "baseline": {
            "status": "error",
            "failures": [],
        },
        "changed": {
            "status": "failed",
            "failures": [make_failure()],
        },
    }

    report = correlate_failures(
        make_report(),
        verification,
    )

    assert (
        report["failure_classifications"][0]["classification"] == "unverified_failure"
    )


def test_classifies_failure_as_unverified_when_baseline_test_is_missing():
    verification = {
        "baseline": {
            "status": "failed",
            "failures": [],
        },
        "changed": {
            "status": "failed",
            "failures": [make_failure()],
        },
    }

    report = correlate_failures(
        make_report(),
        verification,
    )

    assert (
        report["failure_classifications"][0]["classification"] == "unverified_failure"
    )


def test_correlates_multiple_failures_with_changed_function():
    impact = make_report()

    second_test_id = "test-checkout-node"

    impact["candidate_tests"].append(
        {
            "id": second_test_id,
            "name": "test_checkout",
            "qualified_name": "test_checkout",
            "file": "tests/test_checkout.py",
            "pytest_node_id": "tests/test_checkout.py::test_checkout",
        }
    )

    impact["graph"]["nodes"].append({"id": second_test_id, "name": "test_checkout"})

    impact["graph"]["edges"].append(
        {
            "caller": second_test_id,
            "callee": "changed-node",
        }
    )

    second_failure = {
        "test": "test_checkout",
        "failure_type": "assertion_error",
        "expected": "20",
        "actual": "12",
        "traceback": "tests/test_checkout.py:8: AssertionError",
    }

    verification = make_verification()
    verification["changed"]["failures"].append(second_failure)

    report = correlate_failures(impact, verification)

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 2
    assert len(report["unmatched_failures"]) == 0

    correlated_tests = {item["test"] for item in report["correlations"]}

    assert correlated_tests == {
        "tests/test_pricing.py::test_calculate_total",
        "tests/test_checkout.py::test_checkout",
    }

    for correlation in report["correlations"]:
        assert correlation["failure_classification"] == "new_failure"
        assert correlation["causality_confirmed"] is False


def test_correlates_failure_through_indirect_dependency_path():
    impact = make_report()

    impact["graph"]["nodes"].append(
        {"id": "helper-node", "name": "calculate_via_helper"}
    )

    impact["graph"]["edges"] = [
        {
            "caller": "test-node",
            "callee": "helper-node",
        },
        {
            "caller": "helper-node",
            "callee": "changed-node",
        },
    ]

    report = correlate_failures(
        impact,
        make_verification(),
    )

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 1

    correlation = report["correlations"][0]

    assert correlation["relationship"] == "indirect"
    assert correlation["dependency_path"] == [
        "test-node",
        "helper-node",
        "changed-node",
    ]
    assert correlation["failure_classification"] == "new_failure"
    assert correlation["causality_confirmed"] is False
    assert correlation["confidence_score"] == 85
    assert correlation["confidence_level"] == "high"


def test_selects_shortest_dependency_path():
    impact = make_report()

    impact["graph"]["nodes"].extend(
        [
            {"id": "helper-a", "name": "helper_a"},
            {"id": "helper-b", "name": "helper_b"},
            {"id": "helper-c", "name": "helper_c"},
        ]
    )

    impact["graph"]["edges"] = [
        {
            "caller": "test-node",
            "callee": "helper-a",
        },
        {
            "caller": "helper-a",
            "callee": "changed-node",
        },
        {
            "caller": "test-node",
            "callee": "helper-b",
        },
        {
            "caller": "helper-b",
            "callee": "helper-c",
        },
        {
            "caller": "helper-c",
            "callee": "changed-node",
        },
    ]

    report = correlate_failures(
        impact,
        make_verification(),
    )

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 1

    correlation = report["correlations"][0]

    assert correlation["dependency_path"] == [
        "test-node",
        "helper-a",
        "changed-node",
    ]
    assert correlation["relationship"] == "indirect"
    assert correlation["causality_confirmed"] is False


def test_correlates_failure_with_multiple_matching_candidates():
    impact = make_report()

    impact["candidate_tests"].append(
        {
            "id": "second-test-node",
            "name": "test_calculate_total",
            "qualified_name": "test_calculate_total",
            "file": "tests/test_pricing.py",
            "pytest_node_id": ("tests/test_pricing.py::test_calculate_total"),
        }
    )

    impact["graph"]["nodes"].append(
        {"id": "second-test-node", "name": "test_calculate_total"}
    )

    impact["graph"]["edges"].extend(
        [
            {
                "caller": "second-test-node",
                "callee": "changed-node",
            }
        ]
    )

    report = correlate_failures(
        impact,
        make_verification(),
    )

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 2

    correlated_tests = {item["test"] for item in report["correlations"]}

    assert correlated_tests == {
        "tests/test_pricing.py::test_calculate_total",
    }

    assert all(item["causality_confirmed"] is False for item in report["correlations"])


def test_duplicate_candidate_records_produce_duplicate_correlations():
    impact = make_report()

    impact["candidate_tests"].append(impact["candidate_tests"][0].copy())

    report = correlate_failures(
        impact,
        make_verification(),
    )

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 1


def test_preserves_separate_failures_with_same_dependency_path():
    impact = make_report()
    verification = make_verification()

    second_failure = make_failure()
    second_failure["expected"] = "30"
    second_failure["actual"] = "15"

    verification["changed"]["failures"].append(second_failure)

    report = correlate_failures(impact, verification)

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 2

    assert all(
        item["dependency_path"]
        == [
            "test-node",
            "changed-node",
        ]
        for item in report["correlations"]
    )


@pytest.mark.parametrize("graph_value", [None, [], "invalid"])
def test_rejects_graph_with_invalid_type(graph_value):
    impact = make_report()
    impact["graph"] = graph_value

    with pytest.raises(TypeError, match="graph must be a dictionary"):
        correlate_failures(impact, make_verification())


@pytest.mark.parametrize("edges_value", [None, {}, "invalid"])
def test_rejects_edges_with_invalid_type(edges_value):
    impact = make_report()
    impact["graph"]["edges"] = edges_value

    with pytest.raises(TypeError, match="graph edges must be a list"):
        correlate_failures(impact, make_verification())


def test_rejects_dependency_edge_with_invalid_type():
    impact = make_report()
    impact["graph"]["edges"] = [None]

    with pytest.raises(
        TypeError,
        match="Every dependency edge must be a dictionary",
    ):
        correlate_failures(impact, make_verification())


@pytest.mark.parametrize(
    "edge",
    [
        {"caller": "test-node"},
        {"callee": "changed-node"},
        {},
    ],
)
def test_rejects_dependency_edge_with_missing_fields(edge):
    impact = make_report()
    impact["graph"]["edges"] = [edge]

    with pytest.raises(
        ValueError,
        match="Every dependency edge must contain caller and callee",
    ):
        correlate_failures(impact, make_verification())


@pytest.mark.parametrize(
    "edge",
    [
        {"caller": 123, "callee": "changed-node"},
        {"caller": "test-node", "callee": None},
    ],
)
def test_rejects_non_string_dependency_node_identifiers(edge):
    impact = make_report()
    impact["graph"]["edges"] = [edge]

    with pytest.raises(
        TypeError,
        match="Dependency node identifiers must be strings",
    ):
        correlate_failures(impact, make_verification())


@pytest.mark.parametrize(
    "edge",
    [
        {"caller": "", "callee": "changed-node"},
        {"caller": "test-node", "callee": ""},
    ],
)
def test_rejects_empty_dependency_node_identifiers(edge):
    impact = make_report()
    impact["graph"]["edges"] = [edge]

    with pytest.raises(
        ValueError,
        match="Dependency node identifiers cannot be empty",
    ):
        correlate_failures(impact, make_verification())


def test_rejects_edge_with_unknown_caller():
    impact = make_report()
    impact["graph"]["edges"] = [{"caller": "unknown-node", "callee": "changed-node"}]

    with pytest.raises(
        ValueError,
        match="Dependency edge references an unknown graph node",
    ):
        correlate_failures(impact, make_verification())


def test_rejects_edge_with_unknown_callee():
    impact = make_report()
    impact["graph"]["edges"] = [{"caller": "test-node", "callee": "unknown-node"}]

    with pytest.raises(
        ValueError,
        match="Dependency edge references an unknown graph node",
    ):
        correlate_failures(impact, make_verification())


def test_supports_valid_intermediate_graph_nodes():
    impact = make_report()

    impact["graph"]["nodes"].append(
        {"id": "helper-node", "name": "calculate_via_helper"}
    )

    impact["graph"]["edges"] = [
        {"caller": "test-node", "callee": "helper-node"},
        {"caller": "helper-node", "callee": "changed-node"},
    ]

    report = correlate_failures(impact, make_verification())

    assert report["status"] == "correlated"
    assert len(report["correlations"]) == 1
    assert report["correlations"][0]["relationship"] == "indirect"
    assert report["correlations"][0]["dependency_path"] == [
        "test-node",
        "helper-node",
        "changed-node",
    ]


@pytest.mark.parametrize(
    ("nodes", "error_type", "error_message"),
    [
        (
            {},
            TypeError,
            "graph nodes must be a list",
        ),
        (
            [None],
            TypeError,
            "Every graph node must be a dictionary",
        ),
        (
            [{"name": "missing_id"}],
            TypeError,
            "Graph node identifiers must be strings",
        ),
        (
            [{"id": 123, "name": "invalid_id"}],
            TypeError,
            "Graph node identifiers must be strings",
        ),
        (
            [{"id": "", "name": "empty_id"}],
            ValueError,
            "Graph node identifiers cannot be empty",
        ),
        (
            [
                {"id": "test-node", "name": "first"},
                {"id": "test-node", "name": "duplicate"},
            ],
            ValueError,
            "Graph node identifiers must be unique",
        ),
    ],
)
def test_rejects_invalid_graph_nodes(nodes, error_type, error_message):
    impact = make_report()
    impact["graph"]["nodes"] = nodes

    with pytest.raises(error_type, match=error_message):
        correlate_failures(impact, make_verification())
