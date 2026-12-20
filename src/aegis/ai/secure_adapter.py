
import copy
from pathlib import Path
from typing import Any

from aegis.ai.hypotheses import FailureHypothesis
from aegis.ai.outbound import consume_outbound_approval
from aegis.ai.providers.base import AIProvider


class SecureHypothesisAdapter:
    """Enforce signed, provider-bound, one-time approval."""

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

        if not callable(getattr(provider, "generate", None)):
            raise TypeError("Provider must implement generate()")

        identity = getattr(provider, "approval_identity", None)

        if not isinstance(identity, dict):
            raise TypeError(
                "Provider must expose a valid approval_identity"
            )

        required_fields = {"provider", "model", "base_url"}

        if (
            set(identity) != required_fields
            or not all(
                isinstance(value, str) and value.strip()
                for value in identity.values()
            )
        ):
            raise ValueError("Invalid provider approval identity")

        self.provider = provider
        self.provider_identity = {
            key: identity[key].strip()
            for key in sorted(required_fields)
        }
        self.signing_key = signing_key
        self.approval_store_path = Path(approval_store_path)

    def generate(
        self,
        preview: dict[str, Any],
        approval: dict[str, Any],
    ) -> list[FailureHypothesis]:
        """Consume matching approval before calling the provider."""

        if not isinstance(preview, dict):
            raise TypeError("Preview must be a dictionary")

        payload = preview.get("payload")

        if not isinstance(payload, dict):
            raise PermissionError("Invalid approved payload")

        approved_identity = payload.get("provider_identity")

        if approved_identity != self.provider_identity:
            raise PermissionError(
                "Approved provider identity does not match "
                "the configured provider"
            )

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

        approved_payload = copy.deepcopy(payload)

        response = self.provider.generate(approved_payload)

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
