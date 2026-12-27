
def validate_dependency_graph(
    graph_data: dict,
    *,
    strict: bool = True,
) -> tuple[set[str], set[tuple[str, str]]]:
    """Validate a dependency graph and return its node IDs and edges."""

    if not isinstance(graph_data, dict):
        raise TypeError("graph must be a dictionary")

    raw_nodes = graph_data.get("nodes", [])

    if not isinstance(raw_nodes, list):
        raise TypeError("graph nodes must be a list")

    valid_node_ids = set()
    invalid_node_ids = set()

    for node in raw_nodes:
        if not isinstance(node, dict):
            if strict:
                raise TypeError("Every graph node must be a dictionary")
            continue

        node_id = node.get("id")

        if not isinstance(node_id, str):
            if strict:
                raise TypeError("Graph node identifiers must be strings")
            continue

        if not node_id:
            if strict:
                raise ValueError("Graph node identifiers cannot be empty")
            continue

        if node_id in valid_node_ids:
            if strict:
                raise ValueError("Graph node identifiers must be unique")
            valid_node_ids.remove(node_id)
            invalid_node_ids.add(node_id)
            continue

        if node_id not in invalid_node_ids:
            valid_node_ids.add(node_id)

    raw_edges = graph_data.get("edges", [])

    if not isinstance(raw_edges, list):
        raise TypeError("graph edges must be a list")

    edges = set()

    for edge in raw_edges:
        if not isinstance(edge, dict):
            if strict:
                raise TypeError("Every dependency edge must be a dictionary")
            continue

        if "caller" not in edge or "callee" not in edge:
            if strict:
                raise ValueError(
                    "Every dependency edge must contain caller and callee"
                )
            continue

        caller = edge["caller"]
        callee = edge["callee"]

        if not isinstance(caller, str) or not isinstance(callee, str):
            if strict:
                raise TypeError(
                    "Dependency node identifiers must be strings"
                )
            continue

        if not caller or not callee:
            if strict:
                raise ValueError(
                    "Dependency node identifiers cannot be empty"
                )
            continue

        if caller not in valid_node_ids or callee not in valid_node_ids:
            if strict:
                raise ValueError(
                    "Dependency edge references an unknown graph node"
                )
            continue

        edges.add((caller, callee))

    return valid_node_ids, edges
