import networkx as nx


def to_pytest_node_id(test_data: dict) -> str:
    """Convert parsed function metadata into a pytest node ID."""

    file = test_data["file"].replace("\\", "/")
    qualified_name = test_data["qualified_name"]

    return f"{file}::{qualified_name.replace('.', '::')}"


def discover_tests(
    graph: nx.DiGraph,
    test_functions: dict,
    changed_ids: list[str],
) -> list[dict]:
    """Discover and rank tests that depend on changed functions."""

    discovered = []

    for test_id, test_data in test_functions.items():
        if test_id not in graph:
            continue

        shortest_distance = None

        for changed_id in changed_ids:
            if changed_id not in graph:
                continue

            try:
                distance = nx.shortest_path_length(
                    graph,
                    source=test_id,
                    target=changed_id,
                )
            except nx.NetworkXNoPath:
                continue

            if shortest_distance is None or distance < shortest_distance:
                shortest_distance = distance

        if shortest_distance is None:
            continue

        if shortest_distance == 0:
            score = 100.0
            reason = "Test is itself a changed function"
        elif shortest_distance == 1:
            score = 100.0
            reason = "Direct dependency on a changed function"
        else:
            score = round(100 / shortest_distance, 2)
            reason = (
                f"Indirect dependency through "
                f"{shortest_distance - 1} intermediate call(s)"
            )

        discovered.append(
            {
                **test_data,
                "id": test_id,
                "pytest_node_id": to_pytest_node_id(test_data),
                "distance": shortest_distance,
                "score": score,
                "reason": reason,
            }
        )

    return sorted(
        discovered,
        key=lambda item: (
            -item["score"],
            item["id"],
        ),
    )
