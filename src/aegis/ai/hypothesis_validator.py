import re
from itertools import pairwise

from aegis.ai.hypotheses import FailureHypothesis


class HypothesisValidator:
    """Validate AI hypotheses against Aegis repository analysis."""

    def _collect_ids(self, items: list[dict]) -> set[str]:
        return {
            item["id"]
            for item in items
            if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]
        }

    def _matches_anchor(self, evidence: tuple[str, ...], anchor: str) -> bool:
        if not isinstance(anchor, str) or len(anchor) < 3:
            return False

        pattern = rf"(?<![A-Za-z0-9_]){re.escape(anchor)}(?![A-Za-z0-9_])"

        return any(
            re.search(pattern, item, re.IGNORECASE) is not None for item in evidence
        )

    def _has_dependency_path(
        self,
        source: str,
        target: str,
        edges: set[tuple[str, str]],
    ) -> bool:
        if source == target:
            return False

        visited = set()
        pending = [source]

        while pending:
            current = pending.pop()

            if current == target:
                return True

            if current in visited:
                continue

            visited.add(current)

            pending.extend(
                callee
                for caller, callee in edges
                if caller == current and callee not in visited
            )

        return False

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

        if path[0] != test_id or path[-1] != changed_id:
            return False

        if not all(isinstance(node, str) and node for node in path):
            return False

        if any((caller, callee) not in edges for caller, callee in pairwise(path)):
            return False

        expected_relationship = "direct" if len(path) == 2 else "indirect"

        return correlation.get("relationship") == expected_relationship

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

        for hypothesis in hypotheses:
            if not isinstance(hypothesis, FailureHypothesis):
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

            relationship_verified = False

            if not errors and affected_is_function and changed_id in changed_ids:
                relationship_verified = self._has_dependency_path(
                    affected_id,
                    changed_id,
                    edges,
                )

            if not errors and affected_is_test and changed_id in changed_ids:
                test_id = test_map[affected_id]

                relationship_verified = any(
                    self._valid_correlation(
                        correlation,
                        changed_id,
                        test_id,
                        affected_id,
                        edges,
                    )
                    for correlation in correlations
                    if isinstance(correlation, dict)
                )

            if not relationship_verified and not errors:
                warnings.append(
                    "A verified dependency relationship between the "
                    "changed function and affected reference could not "
                    "be established. Manual review required."
                )

            changed_evidence = self._matches_anchor(
                hypothesis.evidence,
                changed_id,
            )

            affected_evidence = self._matches_anchor(
                hypothesis.evidence,
                affected_id,
            )

            if (not changed_evidence or not affected_evidence) and not warnings:
                warnings.append(
                    "Evidence must independently reference both "
                    "the changed function and affected reference."
                )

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
