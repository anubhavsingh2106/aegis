
import networkx as nx

from aegis.graph.validation import validate_dependency_graph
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

    valid_node_ids, edges = validate_dependency_graph(
        graph_data,
        strict=True,
    )

    graph = nx.DiGraph()
    graph.add_nodes_from(valid_node_ids)
    graph.add_edges_from(edges)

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
