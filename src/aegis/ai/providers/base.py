
from typing import Any, Protocol


class AIProvider(Protocol):
    """Common interface for all Aegis AI providers."""

    @property
    def approval_identity(self) -> dict[str, str]:
        """Return the non-secret identity bound to user approval."""
        ...

    def generate(
        self,
        payload: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Generate structured, unverified failure hypotheses."""
        ...
