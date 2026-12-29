import networkx as nx

from aegis.graph.validation import validate_dependency_graph


def _get_dependency_relationship(graph, source, target):
    """Determine whether a dependency path is direct or indirect."""

    try:
        path = nx.shortest_path(graph, source=source, target=target)
    except (nx.NetworkXNoPath, nx.NodeNotFound):
        return "unknown"

    return "direct" if len(path) == 2 else "indirect"


def _is_valid_regression_correlation(correlation: object) -> bool:
    """Check whether a regression correlation has the expected structure."""

    if not isinstance(correlation, dict):
        return False

    changed_function = correlation.get("changed_function")
    if not isinstance(changed_function, dict):
        return False

    changed_id = changed_function.get("id")
    test_name = correlation.get("test")
    classification = correlation.get("failure_classification")

    return (
        classification in {"new_failure", "pre_existing_failure", "unverified_failure"}
        and isinstance(changed_id, str)
        and bool(changed_id.strip())
        and isinstance(test_name, str)
        and bool(test_name.strip())
        and correlation.get("relationship") in {"direct", "indirect"}
        and isinstance(correlation.get("evidence"), str)
        and bool(correlation["evidence"].strip())
    )


def build_hypothesis_candidates(
    impact_report: dict,
    regression_analysis: dict | None = None,
) -> list[dict]:
    """Build evidence-backed hypothesis candidates from Aegis reports."""

    if not isinstance(impact_report, dict):
        return []

    candidates = []
    seen = set()

    graph = nx.DiGraph()

    try:
        node_ids, edges = validate_dependency_graph(
            impact_report.get("graph", {}),
            strict=False,
        )
    except (TypeError, ValueError):
        node_ids, edges = set(), set()

    graph.add_nodes_from(node_ids)
    graph.add_edges_from(edges)

    def valid_records(field, required_fields):
        records = impact_report.get(field, [])
        if not isinstance(records, list):
            return []

        return [
            item
            for item in records
            if isinstance(item, dict)
            and all(
                isinstance(item.get(key), str) and item[key].strip()
                for key in required_fields
            )
        ]

    changed_functions = valid_records("changed_functions", ("id",))
    affected_callers = valid_records(
        "potentially_affected_callers",
        ("id",),
    )
    candidate_tests = valid_records(
        "candidate_tests",
        ("id", "pytest_node_id"),
    )

    regression_data = (
        regression_analysis if isinstance(regression_analysis, dict) else {}
    )
    raw_correlations = regression_data.get("correlations", [])
    correlations = raw_correlations if isinstance(raw_correlations, list) else []
    valid_correlations = [
        item for item in correlations if _is_valid_regression_correlation(item)
    ]

    correlated_pairs = {
        (
            correlation.get("changed_function", {}).get("id"),
            correlation.get("test"),
        )
        for correlation in valid_correlations
        if correlation.get("failure_classification") == "new_failure"
        and correlation.get("changed_function", {}).get("id")
        and correlation.get("test")
    }

    for changed in changed_functions:
        changed_id = changed.get("id")

        if not changed_id or changed_id not in graph:
            continue

        for affected in affected_callers:
            affected_id = affected.get("id")

            if not affected_id or affected_id not in graph:
                continue

            relationship = _get_dependency_relationship(
                graph,
                affected_id,
                changed_id,
            )

            if relationship == "unknown":
                continue

            relevant_tests = []

            for test in candidate_tests:
                test_id = test.get("id")
                pytest_node_id = test.get("pytest_node_id")

                if (
                    not isinstance(test_id, str)
                    or not isinstance(pytest_node_id, str)
                    or test_id not in graph
                    or not nx.has_path(graph, test_id, affected_id)
                ):
                    continue

                if (changed_id, pytest_node_id) in correlated_pairs:
                    continue

                relevant_tests.append(pytest_node_id)

            if not relevant_tests:
                continue

            key = (changed_id, affected_id)

            if key in seen:
                continue

            seen.add(key)

            candidates.append(
                {
                    "hypothesis": (
                        f"Changes in {changed_id} may affect "
                        f"the behavior of {affected_id}."
                    ),
                    "changed_function": changed_id,
                    "affected_function": affected_id,
                    "potential_impact": (
                        "Downstream behavior may change because "
                        "an affected function depends on changed code."
                    ),
                    "evidence": [
                        f"Changed function: {changed_id}",
                        f"Potentially affected caller: {affected_id}",
                    ],
                    "evidence_sources": [
                        {
                            "source_type": "changed_function",
                            "source_id": changed_id,
                            "relationship": "changed",
                            "description": (
                                "Function identified in the changed-functions analysis."
                            ),
                        },
                        {
                            "source_type": "dependency_graph",
                            "source_id": affected_id,
                            "relationship": relationship,
                            "description": (
                                "Dependency relationship between "
                                "the affected caller and changed function."
                            ),
                        },
                    ],
                    "validation_tests": relevant_tests,
                    "status": "unverified",
                }
            )

    for correlation in valid_correlations:
        if correlation.get("failure_classification") != "new_failure":
            continue

        changed = correlation.get("changed_function", {})
        changed_id = changed.get("id")
        test_name = correlation.get("test")

        if not changed_id or not test_name:
            continue

        key = (changed_id, test_name)

        if key in seen:
            continue

        seen.add(key)

        relationship = correlation.get("relationship", "unknown")
        correlation_evidence = correlation.get("evidence") or (
            "Regression analysis recorded a dependency correlation."
        )

        candidates.append(
            {
                "hypothesis": (
                    f"The failure in {test_name} may be related "
                    f"to changes in {changed_id}."
                ),
                "changed_function": changed_id,
                "affected_function": test_name,
                "potential_impact": (
                    "A test failure is correlated with a changed "
                    "function through the dependency graph."
                ),
                "evidence": [
                    correlation_evidence,
                    (
                        "Failure classification: "
                        f"{correlation.get('failure_classification', 'unknown')}"
                    ),
                    (f"Dependency relationship: {relationship}"),
                ],
                "evidence_sources": [
                    {
                        "source_type": "changed_function",
                        "source_id": changed_id,
                        "relationship": "changed",
                        "description": (
                            "Function identified in the changed-functions analysis."
                        ),
                    },
                    {
                        "source_type": "regression_correlation",
                        "source_id": test_name,
                        "relationship": relationship,
                        "description": correlation_evidence,
                    },
                ],
                "validation_tests": [test_name],
                "status": "unverified",
            }
        )

    return candidates
