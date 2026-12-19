
from typing import Protocol

from aegis.ai.candidate_builder import build_hypothesis_candidates
from aegis.ai.hypotheses import FailureHypothesis


class HypothesisGenerator(Protocol):
    """Interface for generating structured failure hypotheses."""

    def generate(
        self,
        context: dict,
    ) -> list[FailureHypothesis]:
        """Generate hypotheses from an approved context package."""
        ...


class LocalHypothesisGenerator:
    """Deterministic generator for testing the hypothesis workflow."""

    def generate(
        self,
        context: dict,
    ) -> list[FailureHypothesis]:
        """Generate hypotheses from explicitly supplied local candidates."""

        candidates = context.get("hypothesis_candidates", [])

        if not isinstance(candidates, list):
            raise TypeError("hypothesis_candidates must be a list")

        return [
            FailureHypothesis.from_dict(candidate)
            for candidate in candidates
        ]


def generate_hypotheses(
    impact_report: dict,
    regression_analysis: dict | None = None,
    generator: HypothesisGenerator | None = None,
) -> list[FailureHypothesis]:
    """Build and generate hypotheses from Aegis analysis reports."""

    candidates = build_hypothesis_candidates(
        impact_report,
        regression_analysis,
    )

    active_generator = generator or LocalHypothesisGenerator()

    return active_generator.generate(
        {
            "hypothesis_candidates": candidates,
        }
    )
