
from dataclasses import dataclass


@dataclass(frozen=True)
class FailureHypothesis:
    """Structured representation of a potential software regression."""

    hypothesis: str
    changed_function: str
    affected_function: str
    potential_impact: str
    evidence: tuple[str, ...]
    validation_tests: tuple[str, ...]
    status: str = "unverified"

    def __post_init__(self):
        required_fields = {
            "hypothesis": self.hypothesis,
            "changed_function": self.changed_function,
            "affected_function": self.affected_function,
            "potential_impact": self.potential_impact,
        }

        for field, value in required_fields.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string")

        for field, values in (
            ("evidence", self.evidence),
            ("validation_tests", self.validation_tests),
        ):
            if not isinstance(values, tuple):
                raise TypeError(f"{field} must be a tuple")

            if not values:
                raise ValueError(f"{field} cannot be empty")

            if any(
                not isinstance(item, str) or not item.strip()
                for item in values
            ):
                raise ValueError(
                    f"Every item in {field} must be a non-empty string"
                )

        if self.status != "unverified":
            raise ValueError(
                "AI-generated hypotheses must initially be unverified"
            )

    @classmethod
    def from_dict(cls, data: dict) -> "FailureHypothesis":
        """Validate and construct a hypothesis from dictionary data."""

        if not isinstance(data, dict):
            raise TypeError("Hypothesis data must be a dictionary")

        required_fields = {
            "hypothesis",
            "changed_function",
            "affected_function",
            "potential_impact",
            "evidence",
            "validation_tests",
            "status",
        }

        missing = required_fields - data.keys()

        if missing:
            raise ValueError(
                f"Missing hypothesis fields: {', '.join(sorted(missing))}"
            )

        unexpected = data.keys() - required_fields

        if unexpected:
            raise ValueError(
                f"Unexpected hypothesis fields: "
                f"{', '.join(sorted(unexpected))}"
            )

        evidence = data["evidence"]
        validation_tests = data["validation_tests"]

        if not isinstance(evidence, list):
            raise TypeError("evidence must be a list")

        if not isinstance(validation_tests, list):
            raise TypeError("validation_tests must be a list")

        return cls(
            hypothesis=data["hypothesis"],
            changed_function=data["changed_function"],
            affected_function=data["affected_function"],
            potential_impact=data["potential_impact"],
            evidence=tuple(evidence),
            validation_tests=tuple(validation_tests),
            status=data["status"],
        )

    def to_dict(self) -> dict:
        """Convert the hypothesis into JSON-compatible data."""

        return {
            "hypothesis": self.hypothesis,
            "changed_function": self.changed_function,
            "affected_function": self.affected_function,
            "potential_impact": self.potential_impact,
            "evidence": list(self.evidence),
            "validation_tests": list(self.validation_tests),
            "status": self.status,
        }
