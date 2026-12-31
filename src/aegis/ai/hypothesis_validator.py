from collections import deque
from itertools import pairwise

from aegis.ai.hypotheses import FailureHypothesis
from aegis.graph.validation import validate_dependency_graph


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

                if callee == target:
                    return "direct" if distance == 0 else "indirect"

                visited.add(callee)
                pending.append((callee, distance + 1))

        return None

    def _valid_correlation(
        self,
        correlation: dict,
        changed_id: str,
        pytest_node_id: str,
        graph_test_id: str,
        edges: set[tuple[str, str]],
    ) -> bool:
        if not isinstance(correlation, dict):
            return False

        if correlation.get("failure_classification") != "new_failure":
            return False

        changed_function = correlation.get("changed_function")

        if (
            not isinstance(changed_function, dict)
            or changed_function.get("id") != changed_id
        ):
            return False

        if correlation.get("test") != pytest_node_id:
            return False

        path = correlation.get("dependency_path")

        if (
            not isinstance(path, list)
            or len(path) < 2
            or path[0] != graph_test_id
            or path[-1] != changed_id
            or not all(isinstance(node, str) and node for node in path)
        ):
            return False

        if any(edge not in edges for edge in pairwise(path)):
            return False

        expected_relationship = "direct" if len(path) == 2 else "indirect"

        return correlation.get("relationship") == expected_relationship

    def _validate_sources(
        self,
        hypothesis: FailureHypothesis,
        changed_id: str,
        affected_id: str,
        test_map: dict[str, str],
        valid_node_ids: set[str],
        edges: set[tuple[str, str]],
        correlations: list[dict],
    ) -> tuple[list[str], list[str]]:
        errors = []
        warnings = []

        evidence_sources = hypothesis.evidence_sources

        if not evidence_sources:
            warnings.append("Hypothesis has no structured evidence provenance.")
            return errors, warnings

        source_types = set()
        source_identities = set()

        for source in evidence_sources:
            source_type = source.source_type
            source_id = source.source_id

            source_identity = (source_type, source_id)

            if source_identity in source_identities:
                errors.append(
                    f"Duplicate evidence provenance source: {source_type}:{source_id}."
                )
                continue

            source_identities.add(source_identity)
            source_types.add(source_type)

            if source_type == "changed_function":
                if source_id != changed_id or source.relationship != "changed":
                    errors.append(
                        "Changed function provenance does not match the hypothesis."
                    )

            elif source_type == "dependency_graph":
                if source_id != affected_id:
                    errors.append(
                        "Dependency graph provenance does not match the affected function."
                    )
                    continue

                if source_id not in valid_node_ids or changed_id not in valid_node_ids:
                    warnings.append(
                        "Dependency graph is missing or contains no verifiable nodes."
                    )
                    continue

                relationship = self._dependency_relationship(
                    affected_id,
                    changed_id,
                    edges,
                )

                if relationship is None:
                    warnings.append(
                        "Dependency graph provenance does not have a verifiable path."
                    )
                elif source.relationship != relationship:
                    errors.append(
                        "Dependency graph provenance relationship does not match "
                        "the validated graph."
                    )

            elif source_type == "regression_correlation":
                if source_id not in test_map:
                    errors.append(
                        "Regression correlation references an unknown candidate test."
                    )
                    continue

                graph_test_id = test_map[source_id]

                matching_correlations = [
                    correlation
                    for correlation in correlations
                    if self._valid_correlation(
                        correlation,
                        changed_id,
                        source_id,
                        graph_test_id,
                        edges,
                    )
                    and correlation.get("relationship") == source.relationship
                ]

                if not matching_correlations:
                    errors.append(
                        "Regression correlation provenance has no matching "
                        "validated correlation."
                    )

            else:
                errors.append(f"Unsupported evidence provenance type: {source_type}.")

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

        valid_node_ids, edges = validate_dependency_graph(
            graph_data,
            strict=False,
        )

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
                    self._valid_correlation(
                        correlation,
                        changed_id,
                        affected_id,
                        test_id,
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
                test_map,
                valid_node_ids,
                edges,
                correlations,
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
