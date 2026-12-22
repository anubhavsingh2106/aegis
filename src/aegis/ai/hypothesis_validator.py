import re

from aegis.ai.hypotheses import FailureHypothesis


class HypothesisValidator:
    """Validate AI hypotheses against Aegis repository analysis."""

    def _collect_ids(self, items: list[dict]) -> set[str]:
        return {
            item["id"]
            for item in items
            if isinstance(item, dict)
            and isinstance(item.get("id"), str)
            and item["id"]
        }

    def _collect_evidence_anchors(
        self,
        impact_report: dict,
        regression_analysis: dict,
    ) -> set[str]:
        anchors = set()

        sections = (
            "changed_functions",
            "potentially_affected_callers",
            "candidate_tests",
        )

        for section in sections:
            for item in impact_report.get(section, []):
                if not isinstance(item, dict):
                    continue

                for field in (
                    "id",
                    "name",
                    "qualified_name",
                    "file",
                    "pytest_node_id",
                ):
                    value = item.get(field)

                    if isinstance(value, str) and value.strip():
                        anchors.add(value.strip().lower())

        for correlation in regression_analysis.get("correlations", []):
            if not isinstance(correlation, dict):
                continue

            evidence = correlation.get("evidence")

            if isinstance(evidence, str) and evidence.strip():
                anchors.add(evidence.strip().lower())

            changed = correlation.get("changed_function", {})

            if isinstance(changed, dict):
                changed_id = changed.get("id")

                if isinstance(changed_id, str) and changed_id:
                    anchors.add(changed_id.lower())

            test = correlation.get("test")

            if isinstance(test, str) and test:
                anchors.add(test.lower())

        return anchors

    def validate(
        self,
        hypotheses: list[FailureHypothesis],
        impact_report: dict,
        regression_analysis: dict | None = None,
    ) -> list[dict]:
        """Validate hypotheses against repository analysis.

        Results have one of three statuses:
        valid, unresolved, or invalid.

        Validation never confirms a regression.
        """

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
                raise TypeError(
                    "Every hypothesis must be a FailureHypothesis"
                )

        changed_functions = impact_report.get("changed_functions", [])
        affected_callers = impact_report.get(
            "potentially_affected_callers", []
        )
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

        changed_ids = self._collect_ids(changed_functions)
        affected_ids = self._collect_ids(affected_callers)

        test_ids = {
            item["pytest_node_id"]
            for item in candidate_tests
            if isinstance(item, dict)
            and isinstance(item.get("pytest_node_id"), str)
            and item["pytest_node_id"]
        }

        correlated_pairs = set()

        for correlation in correlations:
            if not isinstance(correlation, dict):
                continue

            changed = correlation.get("changed_function", {})
            test = correlation.get("test")

            if (
                isinstance(changed, dict)
                and isinstance(changed.get("id"), str)
                and isinstance(test, str)
                and test
            ):
                correlated_pairs.add((changed["id"], test))

        evidence_anchors = self._collect_evidence_anchors(
            impact_report,
            regression_analysis,
        )

        results = []

        for hypothesis in hypotheses:
            errors = []
            warnings = []

            changed_id = hypothesis.changed_function
            affected_id = hypothesis.affected_function

            if changed_id not in changed_ids:
                errors.append(
                    "Changed function does not exist in the impact report."
                )

            affected_is_function = affected_id in affected_ids

            affected_is_correlated_test = (
                (changed_id, affected_id) in correlated_pairs
                and affected_id in test_ids
            )

            if not (
                affected_is_function
                or affected_is_correlated_test
            ):
                errors.append(
                    "Affected function is not a known affected caller "
                    "or a valid correlated test."
                )

            invalid_tests = [
                test
                for test in hypothesis.validation_tests
                if test not in test_ids
            ]

            if invalid_tests:
                errors.append(
                    "Validation tests contain unknown test identifiers: "
                    + ", ".join(invalid_tests)
                )

            evidence_matched = any(
                re.search(
                    rf"(?<![A-Za-z0-9_]){re.escape(anchor)}(?![A-Za-z0-9_])",
                    evidence_item,
                    re.IGNORECASE,
                )
                is not None
                for evidence_item in hypothesis.evidence
                for anchor in evidence_anchors
                if len(anchor) >= 3
            )

            if not evidence_matched:
                warnings.append(
                    "Evidence could not be independently matched "
                    "to known repository analysis. Manual review required."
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
