from collections import deque
from itertools import pairwise

from aegis.ai.hypotheses import FailureHypothesis


class HypothesisValidator:
    """Validate hypotheses against trusted Aegis analysis."""

    def _collect_ids(self, items: list[dict]) -> set[str]:
        return {
            item["id"]
            for item in items
            if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]
        }

    def _dependency_relationship(
        self,
        source: str,
        target: str,
        edges: set[tuple[str, str]],
    ) -> str | None:
        if source == target:
            return None

        pending = deque([(source, 0)])
        visited = {source}

        while pending:
            current, distance = pending.popleft()

            for caller, callee in edges:
                if caller != current or callee in visited:
                    continue

                next_distance = distance + 1

                if callee == target:
                    return "direct" if next_distance == 1 else "indirect"

                visited.add(callee)
                pending.append((callee, next_distance))

        return None

    def _valid_correlation(
        self,
        correlation: dict,
        changed_id: str,
        test_id: str,
        test_node_id: str,
        edges: set[tuple[str, str]],
    ) -> bool:
        changed = correlation.get("changed_function")

        if not isinstance(changed, dict):
            return False

        if changed.get("id") != changed_id:
            return False

        if correlation.get("test") != test_node_id:
            return False

        path = correlation.get("dependency_path")

        if not isinstance(path, list) or len(path) < 2:
            return False

        if not all(isinstance(node, str) and node for node in path):
            return False

        if path[0] != test_id or path[-1] != changed_id:
            return False

        if any((caller, callee) not in edges for caller, callee in pairwise(path)):
            return False

        expected = "direct" if len(path) == 2 else "indirect"

        return correlation.get("relationship") == expected

    def _validate_sources(
        self,
        hypothesis: FailureHypothesis,
        changed_id: str,
        affected_id: str,
        changed_ids: set[str],
        test_map: dict[str, str],
        correlations: list[dict],
        edges: set[tuple[str, str]],
    ) -> tuple[list[str], list[str]]:
        errors = []
        warnings = []

        sources = hypothesis.evidence_sources

        if not sources:
            warnings.append(
                "Structured evidence provenance is missing. "
                "String evidence alone cannot establish provenance."
            )
            return errors, warnings

        source_types = set()

        for source in sources:
            source_type = source.source_type
            source_id = source.source_id
            relationship = source.relationship

            source_types.add(source_type)

            if source_type == "changed_function":
                if (
                    source_id != changed_id
                    or source_id not in changed_ids
                    or relationship != "changed"
                ):
                    errors.append(
                        "Changed-function evidence source does not "
                        "match the trusted impact report."
                    )

            elif source_type == "dependency_graph":
                if source_id != affected_id:
                    errors.append(
                        "Dependency evidence source does not match "
                        "the affected function."
                    )
                    continue

                expected = self._dependency_relationship(
                    affected_id,
                    changed_id,
                    edges,
                )

                if expected is None:
                    warnings.append(
                        "Dependency evidence could not be verified "
                        "against the impact graph."
                    )
                elif relationship != expected:
                    errors.append(
                        "Dependency evidence relationship does not "
                        "match the impact graph."
                    )

            elif source_type == "regression_correlation":
                test_id = test_map.get(source_id)

                if test_id is None:
                    errors.append("Regression evidence references an unknown test.")
                    continue

                matching = [
                    correlation
                    for correlation in correlations
                    if isinstance(correlation, dict)
                    and correlation.get("test") == source_id
                    and isinstance(correlation.get("changed_function"), dict)
                    and correlation["changed_function"].get("id") == changed_id
                ]

                valid = any(
                    self._valid_correlation(
                        correlation,
                        changed_id,
                        test_id,
                        source_id,
                        edges,
                    )
                    and correlation.get("relationship") == relationship
                    for correlation in matching
                )

                if not valid:
                    errors.append(
                        "Regression correlation evidence could not "
                        "be verified against trusted analysis."
                    )

            else:
                errors.append(f"Unsupported evidence source type: {source_type}")

        if "changed_function" not in source_types:
            warnings.append(
                "Evidence provenance does not identify the changed function."
            )

        if not (
            "dependency_graph" in source_types
            or "regression_correlation" in source_types
        ):
            warnings.append(
                "Evidence provenance does not contain a dependency "
                "or regression relationship."
            )

        return errors, warnings

    def validate(
        self,
        hypotheses: list[FailureHypothesis],
        impact_report: dict,
        regression_analysis: dict | None = None,
    ) -> list[dict]:
        """Validate hypotheses without confirming regressions."""

        if not isinstance(hypotheses, list):
            raise TypeError("Hypotheses must be a list")

        if not isinstance(impact_report, dict):
            raise TypeError("Impact report must be a dictionary")

        if regression_analysis is None:
            regression_analysis = {}

        if not isinstance(regression_analysis, dict):
            raise TypeError("Regression analysis must be a dictionary")

        if not all(
            isinstance(hypothesis, FailureHypothesis) for hypothesis in hypotheses
        ):
            raise TypeError("Every hypothesis must be a FailureHypothesis")

        changed_functions = impact_report.get("changed_functions", [])
        affected_callers = impact_report.get("potentially_affected_callers", [])
        candidate_tests = impact_report.get("candidate_tests", [])

        for field, values in (
            ("changed_functions", changed_functions),
            ("potentially_affected_callers", affected_callers),
            ("candidate_tests", candidate_tests),
        ):
            if not isinstance(values, list):
                raise TypeError(f"{field} must be a list")

        correlations = regression_analysis.get("correlations", [])

        if not isinstance(correlations, list):
            raise TypeError("correlations must be a list")

        graph_data = impact_report.get("graph", {})

        if not isinstance(graph_data, dict):
            raise TypeError("graph must be a dictionary")

        raw_edges = graph_data.get("edges", [])

        if not isinstance(raw_edges, list):
            raise TypeError("graph edges must be a list")

        edges = set()

        for edge in raw_edges:
            if not isinstance(edge, dict):
                continue

            caller = edge.get("caller")
            callee = edge.get("callee")

            if (
                isinstance(caller, str)
                and caller
                and isinstance(callee, str)
                and callee
            ):
                edges.add((caller, callee))

        changed_ids = self._collect_ids(changed_functions)
        affected_ids = self._collect_ids(affected_callers)

        test_map = {
            item["pytest_node_id"]: item["id"]
            for item in candidate_tests
            if isinstance(item, dict)
            and isinstance(item.get("id"), str)
            and isinstance(item.get("pytest_node_id"), str)
            and item["id"]
            and item["pytest_node_id"]
        }

        test_ids = set(test_map)
        results = []

        for hypothesis in hypotheses:
            errors = []
            warnings = []

            changed_id = hypothesis.changed_function
            affected_id = hypothesis.affected_function

            if changed_id not in changed_ids:
                errors.append("Changed function does not exist in the impact report.")

            affected_is_function = affected_id in affected_ids
            affected_is_test = affected_id in test_ids

            if not affected_is_function and not affected_is_test:
                errors.append(
                    "Affected function is not a known affected caller "
                    "or a valid candidate test."
                )

            invalid_tests = [
                test for test in hypothesis.validation_tests if test not in test_ids
            ]

            if invalid_tests:
                errors.append(
                    "Validation tests contain unknown test identifiers: "
                    + ", ".join(invalid_tests)
                )

            if affected_is_function and changed_id in changed_ids and not edges:
                warnings.append(
                    "Dependency graph is missing or contains no verifiable edges."
                )

            if affected_is_test and changed_id in changed_ids:
                test_id = test_map[affected_id]

                if not any(
                    isinstance(correlation, dict)
                    and self._valid_correlation(
                        correlation,
                        changed_id,
                        test_id,
                        affected_id,
                        edges,
                    )
                    for correlation in correlations
                ):
                    warnings.append(
                        "A verified regression correlation could not "
                        "be established for the affected test."
                    )

            source_errors, source_warnings = self._validate_sources(
                hypothesis,
                changed_id,
                affected_id,
                changed_ids,
                test_map,
                correlations,
                edges,
            )

            errors.extend(source_errors)
            warnings.extend(source_warnings)

            if errors:
                status = "invalid"
            elif warnings:
                status = "unresolved"
            else:
                status = "valid"

            results.append(
                {
                    "hypothesis": hypothesis,
                    "status": status,
                    "errors": errors,
                    "warnings": warnings,
                    "regression_confirmed": False,
                }
            )

        return results
