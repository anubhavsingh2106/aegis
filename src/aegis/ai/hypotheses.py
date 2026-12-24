from dataclasses import dataclass
from typing import ClassVar


@dataclass(frozen=True)
class EvidenceSource:
    """Structured provenance for hypothesis evidence."""

    VALID_SOURCE_TYPES: ClassVar[set[str]] = {
        "changed_function",
        "dependency_graph",
        "regression_correlation",
    }

    source_type: str
    source_id: str
    relationship: str
    description: str

    def __post_init__(self):
        fields = {
            "source_type": self.source_type,
            "source_id": self.source_id,
            "relationship": self.relationship,
            "description": self.description,
        }

        for field, value in fields.items():
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} must be a non-empty string")

            if len(value) > 1000:
                raise ValueError(f"{field} exceeds maximum length")

        if self.source_type not in self.VALID_SOURCE_TYPES:
            raise ValueError("Unsupported evidence source type")

    @classmethod
    def from_dict(cls, data: dict) -> "EvidenceSource":
        if not isinstance(data, dict):
            raise TypeError("Evidence source must be a dictionary")

        required = {
            "source_type",
            "source_id",
            "relationship",
            "description",
        }

        if data.keys() != required:
            raise ValueError("Invalid evidence source fields")

        return cls(**data)

    def to_dict(self) -> dict:
        return {
            "source_type": self.source_type,
            "source_id": self.source_id,
            "relationship": self.relationship,
            "description": self.description,
        }


@dataclass(frozen=True)
class FailureHypothesis:
    """Structured representation of a potential software regression."""

    MAX_TEXT_LENGTHS: ClassVar[dict[str, int]] = {
        "hypothesis": 2000,
        "changed_function": 500,
        "affected_function": 500,
        "potential_impact": 2000,
    }

    MAX_EVIDENCE_ITEMS: ClassVar[int] = 10
    MAX_EVIDENCE_LENGTH: ClassVar[int] = 2000

    MAX_VALIDATION_TESTS: ClassVar[int] = 20
    MAX_VALIDATION_TEST_LENGTH: ClassVar[int] = 500

    hypothesis: str
    changed_function: str
    affected_function: str
    potential_impact: str
    evidence: tuple[str, ...]
    validation_tests: tuple[str, ...]
    status: str = "unverified"
    evidence_sources: tuple[EvidenceSource, ...] = ()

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

            if len(value) > self.MAX_TEXT_LENGTHS[field]:
                raise ValueError(f"{field} exceeds maximum length")

        for field, values in (
            ("evidence", self.evidence),
            ("validation_tests", self.validation_tests),
        ):
            if not isinstance(values, tuple):
                raise TypeError(f"{field} must be a tuple")

            if not values:
                raise ValueError(f"{field} cannot be empty")

            max_items = (
                self.MAX_EVIDENCE_ITEMS
                if field == "evidence"
                else self.MAX_VALIDATION_TESTS
            )

            max_length = (
                self.MAX_EVIDENCE_LENGTH
                if field == "evidence"
                else self.MAX_VALIDATION_TEST_LENGTH
            )

            if len(values) > max_items:
                raise ValueError(f"{field} exceeds maximum number of items")

            for item in values:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(
                        f"Every item in {field} must be a non-empty string"
                    )

                if len(item) > max_length:
                    item_name = (
                        "evidence item" if field == "evidence" else "validation test"
                    )
                    raise ValueError(f"{item_name} exceeds maximum length")

        if not isinstance(self.evidence_sources, tuple):
            raise TypeError("evidence_sources must be a tuple")

        if len(self.evidence_sources) > 20:
            raise ValueError("Too many evidence sources")

        if not all(
            isinstance(source, EvidenceSource) for source in self.evidence_sources
        ):
            raise TypeError("Every evidence source must be an EvidenceSource")

        if self.status != "unverified":
            raise ValueError("AI-generated hypotheses must initially be unverified")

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

        allowed_fields = required_fields | {"evidence_sources"}

        missing = required_fields - data.keys()
        unexpected = data.keys() - allowed_fields

        if missing:
            raise ValueError(f"Missing hypothesis fields: {', '.join(sorted(missing))}")

        if unexpected:
            raise ValueError(
                f"Unexpected hypothesis fields: {', '.join(sorted(unexpected))}"
            )

        evidence = data["evidence"]
        validation_tests = data["validation_tests"]
        evidence_sources = data.get("evidence_sources", [])

        if not isinstance(evidence, list):
            raise TypeError("evidence must be a list")

        if not isinstance(validation_tests, list):
            raise TypeError("validation_tests must be a list")

        if not isinstance(evidence_sources, list):
            raise TypeError("evidence_sources must be a list")

        return cls(
            hypothesis=data["hypothesis"],
            changed_function=data["changed_function"],
            affected_function=data["affected_function"],
            potential_impact=data["potential_impact"],
            evidence=tuple(evidence),
            validation_tests=tuple(validation_tests),
            status=data["status"],
            evidence_sources=tuple(
                EvidenceSource.from_dict(source) for source in evidence_sources
            ),
        )

    def to_dict(self) -> dict:
        """Convert the hypothesis into serializable dictionary data."""

        return {
            "hypothesis": self.hypothesis,
            "changed_function": self.changed_function,
            "affected_function": self.affected_function,
            "potential_impact": self.potential_impact,
            "evidence": list(self.evidence),
            "validation_tests": list(self.validation_tests),
            "status": self.status,
            "evidence_sources": [source.to_dict() for source in self.evidence_sources],
        }
