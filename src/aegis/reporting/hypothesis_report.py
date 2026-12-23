from aegis.ai.hypotheses import FailureHypothesis
from aegis.ai.hypothesis_validator import HypothesisValidator


def build_hypothesis_report(
    validation_results: list[dict],
) -> dict:
    """Build a JSON-compatible report from validated hypotheses."""

    if not isinstance(validation_results, list):
        raise TypeError("Validation results must be a list")

    report = {
        "total": len(validation_results),
        "valid": [],
        "unresolved": [],
        "invalid": [],
        "regression_confirmed": False,
    }

    for result in validation_results:
        if not isinstance(result, dict):
            raise TypeError("Every validation result must be a dictionary")

        hypothesis = result.get("hypothesis")
        status = result.get("status")
        errors = result.get("errors")
        warnings = result.get("warnings")
        regression_confirmed = result.get("regression_confirmed")

        if not isinstance(hypothesis, FailureHypothesis):
            raise TypeError("Result must contain a FailureHypothesis")

        if status not in ("valid", "unresolved", "invalid"):
            raise ValueError("Unknown hypothesis validation status")

        if not isinstance(errors, list):
            raise TypeError("Hypothesis errors must be a list")

        if not isinstance(warnings, list):
            raise TypeError("Hypothesis warnings must be a list")

        if not isinstance(regression_confirmed, bool):
            raise TypeError("regression_confirmed must be a boolean")

        if regression_confirmed:
            raise ValueError("Hypothesis validation cannot confirm a regression")

        entry = {
            "hypothesis": hypothesis.to_dict(),
            "errors": errors.copy(),
            "warnings": warnings.copy(),
            "regression_confirmed": False,
        }

        report[status].append(entry)

    return report


def build_hypothesis_report_from_data(
    data: list[dict],
    impact_report: dict,
    regression_analysis: dict | None = None,
    validator: HypothesisValidator | None = None,
) -> dict:
    """Validate raw hypothesis data against repository analysis."""

    if not isinstance(data, list):
        raise TypeError("Hypothesis data must be a list")

    hypotheses = [FailureHypothesis.from_dict(item) for item in data]

    if validator is None:
        validator = HypothesisValidator()

    validation_results = validator.validate(
        hypotheses,
        impact_report,
        regression_analysis,
    )

    return build_hypothesis_report(validation_results)
