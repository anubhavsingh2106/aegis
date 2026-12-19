
from pathlib import Path
from typing import Any, Protocol

from aegis.ai.hypotheses import FailureHypothesis
from aegis.ai.outbound import consume_outbound_approval


class AIProvider(Protocol):
    """Common interface for external or local AI providers."""

    def generate(self, payload: dict[str, Any]) -> list[dict[str, Any]]:
        """Generate structured hypotheses from an approved payload."""
        ...


class SecureHypothesisAdapter:
    """Enforce signed, one-time approval before provider calls."""

    def __init__(
        self,
        provider: AIProvider,
        signing_key: bytes,
        approval_store_path: str | Path,
    ):
        if not isinstance(signing_key, bytes) or len(signing_key) < 32:
            raise ValueError(
                "Signing key must contain at least 32 bytes"
            )

        if not isinstance(approval_store_path, (str, Path)):
            raise TypeError(
                "Approval store path must be a string or Path"
            )

        self.provider = provider
        self.signing_key = signing_key
        self.approval_store_path = Path(approval_store_path)

    def generate(
        self,
        preview: dict[str, Any],
        approval: dict[str, Any],
    ) -> list[FailureHypothesis]:
        """Consume approval before calling the provider."""

        consumed = consume_outbound_approval(
            preview,
            approval,
            signing_key=self.signing_key,
            store_path=self.approval_store_path,
        )

        if not consumed:
            raise PermissionError(
                "Valid, unused signed approval is required"
            )

        response = self.provider.generate(preview["payload"])

        if not isinstance(response, list):
            raise TypeError("Provider response must be a list")

        hypotheses = []

        for item in response:
            if not isinstance(item, dict):
                raise TypeError(
                    "Each provider hypothesis must be a dictionary"
                )

            hypotheses.append(
                FailureHypothesis.from_dict(item)
            )

        return hypotheses
