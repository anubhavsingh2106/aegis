from dataclasses import replace
from typing import Any, Protocol

from aegis.ai.candidate_builder import build_hypothesis_candidates
from aegis.ai.hypotheses import EvidenceSource, FailureHypothesis
from aegis.ai.hypothesis_validator import HypothesisValidator
from aegis.ai.outbound import inspect_outbound_context


class HypothesisGenerator(Protocol):
    """Interface for generating structured failure hypotheses."""

    def generate(
        self,
        context: dict,
    ) -> list[FailureHypothesis]:
        """Generate hypotheses from an approved context package."""
        ...


class ApprovedHypothesisAdapter(Protocol):
    """Interface for secure, approval-controlled AI generation."""

    def generate(
        self,
        preview: dict[str, Any],
        approval: dict[str, Any],
    ) -> list[FailureHypothesis]:
        """Generate hypotheses using an approved outbound preview."""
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

        return [FailureHypothesis.from_dict(candidate) for candidate in candidates]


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


def generate_validated_hypotheses(
    impact_report: dict,
    regression_analysis: dict | None = None,
    generator: HypothesisGenerator | None = None,
    validator: HypothesisValidator | None = None,
) -> list[dict]:
    """Generate hypotheses and validate them against repository analysis."""

    hypotheses = generate_hypotheses(
        impact_report,
        regression_analysis,
        generator,
    )

    active_validator = validator or HypothesisValidator()

    return active_validator.validate(
        hypotheses,
        impact_report,
        regression_analysis,
    )


def generate_approved_hypotheses(
    preview: dict[str, Any],
    approval: dict[str, Any],
    adapter: ApprovedHypothesisAdapter,
) -> list[FailureHypothesis]:
    """Generate hypotheses through the secure approval-controlled adapter."""

    if not isinstance(preview, dict):
        raise TypeError("Preview must be a dictionary")

    if not isinstance(approval, dict):
        raise TypeError("Approval must be a dictionary")

    if not callable(getattr(adapter, "generate", None)):
        raise TypeError("Adapter must implement the approved generation interface")

    return adapter.generate(preview, approval)


def generate_validated_approved_hypotheses(
    preview: dict[str, Any],
    approval: dict[str, Any],
    adapter: ApprovedHypothesisAdapter,
    impact_report: dict,
    regression_analysis: dict | None = None,
    validator: HypothesisValidator | None = None,
) -> list[dict]:
    """Generate hypotheses and attach provenance from trusted Aegis analysis."""

    hypotheses = generate_approved_hypotheses(
        preview,
        approval,
        adapter,
    )

    trusted_candidates = build_hypothesis_candidates(
        impact_report,
        regression_analysis,
    )

    trusted_sources = {
        (
            candidate["changed_function"],
            candidate["affected_function"],
        ): tuple(
            EvidenceSource.from_dict(source) for source in candidate["evidence_sources"]
        )
        for candidate in trusted_candidates
    }

    enriched_hypotheses = []

    for hypothesis in hypotheses:
        if not isinstance(hypothesis, FailureHypothesis):
            raise TypeError("Every generated hypothesis must be a FailureHypothesis")

        sources = trusted_sources.get(
            (
                hypothesis.changed_function,
                hypothesis.affected_function,
            ),
            (),
        )

        enriched_hypotheses.append(
            replace(
                hypothesis,
                evidence_sources=sources,
            )
        )

    active_validator = validator or HypothesisValidator()

    return active_validator.validate(
        enriched_hypotheses,
        impact_report,
        regression_analysis,
    )


def prepare_approved_hypothesis_preview(
    impact_report: dict,
    context_package: dict[str, Any],
    regression_analysis: dict | None = None,
    provider_identity: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Prepare an inspected preview containing evidence-backed candidates."""

    if not isinstance(impact_report, dict):
        raise TypeError("Impact report must be a dictionary")

    if not isinstance(context_package, dict):
        raise TypeError("Context package must be a dictionary")

    candidates = build_hypothesis_candidates(
        impact_report,
        regression_analysis,
    )

    package = {
        **context_package,
        "hypothesis_candidates": candidates,
    }

    return inspect_outbound_context(
        package,
        provider_identity=provider_identity,
    )
