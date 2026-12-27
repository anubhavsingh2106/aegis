import networkx as nx

from aegis.verification.confidence import calculate_confidence


def _classify_failure(
    failure: dict,
    baseline: dict,
) -> str:
    """Classify a changed-revision failure using baseline results."""

    baseline_status = baseline.get("status")
    test_name = failure.get("test", "")

    baseline_failures = baseline.get("failures", [])

    baseline_failed_tests = {item.get("test", "") for item in baseline_failures}

    if baseline_status == "passed":
        return "new_failure"

    if baseline_status == "failed" and test_name in baseline_failed_tests:
        return "pre_existing_failure"

    return "unverified_failure"


def correlate_failures(
    impact_report: dict,
    verification: dict,
) -> dict:
    """Connect failures to changed functions through dependency paths."""

    failures = verification.get("changed", {}).get("failures", [])
    baseline = verification.get("baseline", {})

    candidates = impact_report.get("candidate_tests", [])
    changed_functions = impact_report.get("changed_functions", [])

    graph_data = impact_report.get("graph", {})

    if not isinstance(graph_data, dict):
        raise TypeError("graph must be a dictionary")

    nodes = graph_data.get("nodes", [])

    if not isinstance(nodes, list):
        raise TypeError("graph nodes must be a list")

    valid_node_ids = set()

    for node in nodes:
        if not isinstance(node, dict):
            raise TypeError("Every graph node must be a dictionary")

        node_id = node.get("id")

        if not isinstance(node_id, str):
            raise TypeError("Graph node identifiers must be strings")

        if not node_id:
            raise ValueError("Graph node identifiers cannot be empty")

        if node_id in valid_node_ids:
            raise ValueError("Graph node identifiers must be unique")

        valid_node_ids.add(node_id)

    edges = graph_data.get("edges", [])

    if not isinstance(edges, list):
        raise TypeError("graph edges must be a list")

    graph = nx.DiGraph()

    for edge in edges:
        if not isinstance(edge, dict):
            raise TypeError("Every dependency edge must be a dictionary")

        if "caller" not in edge or "callee" not in edge:
            raise ValueError("Every dependency edge must contain caller and callee")

        caller = edge["caller"]
        callee = edge["callee"]

        if not isinstance(caller, str) or not isinstance(callee, str):
            raise TypeError("Dependency node identifiers must be strings")

        if not caller or not callee:
            raise ValueError("Dependency node identifiers cannot be empty")

        if caller not in valid_node_ids or callee not in valid_node_ids:
            raise ValueError("Dependency edge references an unknown graph node")

        graph.add_edge(caller, callee)

    correlations = []
    unmatched_failures = []
    failure_classifications = []

    for failure in failures:
        correlation_keys = set()
        classification = _classify_failure(failure, baseline)

        failure_classifications.append(
            {
                "test": failure.get("test", ""),
                "classification": classification,
            }
        )

        test_name = failure.get("test", "")
        traceback = failure.get("traceback", "").replace("\\", "/")

        matching_candidates = [
            candidate
            for candidate in candidates
            if (
                candidate.get("name") == test_name
                or candidate.get("qualified_name", "").endswith(test_name)
            )
            and candidate.get("file", "").replace("\\", "/") in traceback
        ]

        if not matching_candidates:
            unmatched_failures.append(
                {
                    "failure": failure,
                    "classification": classification,
                    "reason": "Could not match failure to a discovered test.",
                }
            )
            continue

        matched = False

        for candidate in matching_candidates:
            test_id = candidate["id"]

            for changed in changed_functions:
                changed_id = changed["id"]

                if test_id not in graph or changed_id not in graph:
                    continue

                try:
                    path = nx.shortest_path(
                        graph,
                        source=test_id,
                        target=changed_id,
                    )
                except nx.NetworkXNoPath:
                    continue

                relationship = "direct" if len(path) == 2 else "indirect"

                correlation_key = (
                    candidate["pytest_node_id"],
                    changed_id,
                    tuple(path),
                )

                if correlation_key in correlation_keys:
                    matched = True
                    continue

                correlation_keys.add(correlation_key)

                confidence = calculate_confidence(
                    failure_classification=classification,
                    relationship=relationship,
                    failure=failure,
                    test_matched=True,
                )

                correlations.append(
                    {
                        "test": candidate["pytest_node_id"],
                        "changed_function": {
                            "id": changed_id,
                            "name": changed["name"],
                            "file": changed["file"],
                        },
                        "dependency_path": path,
                        "relationship": relationship,
                        "failure_classification": classification,
                        "evidence": (
                            f"The failed test has a {relationship} "
                            f"dependency path to the changed function."
                        ),
                        "causality_confirmed": False,
                        "confidence_score": confidence["confidence_score"],
                        "confidence_level": confidence["confidence_level"],
                        "confidence_evidence": confidence["confidence_evidence"],
                    }
                )

                matched = True

        if not matched:
            unmatched_failures.append(
                {
                    "failure": failure,
                    "classification": classification,
                    "reason": (
                        "The test was discovered, but no dependency "
                        "path to a changed function was found."
                    ),
                }
            )

    if correlations:
        status = "correlated"
    elif unmatched_failures:
        status = "uncorrelated"
    else:
        status = "no_failures"

    return {
        "status": status,
        "correlations": correlations,
        "unmatched_failures": unmatched_failures,
        "failure_classifications": failure_classifications,
    }
