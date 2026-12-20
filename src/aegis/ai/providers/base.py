from typing import Any, Protocol


class AIProvider(Protocol):
    """Common interface for all Aegis AI providers."""

    def generate(
        self,
        payload: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Generate structured, unverified failure hypotheses."""
        ...
