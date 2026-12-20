
import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AIProviderConfig:
    provider: str = "ollama"
    model: str = "qwen2.5-coder:7b"
    base_url: str = "http://localhost:11434"
    api_key: str | None = field(default=None, repr=False)
    timeout: int = 120

    def __post_init__(self):
        if self.provider not in ("ollama", "openai-compatible"):
            raise ValueError(
                "Provider must be 'ollama' or 'openai-compatible'"
            )

        if not isinstance(self.model, str) or not self.model.strip():
            raise ValueError("Model must be a non-empty string")

        if not isinstance(self.base_url, str) or not self.base_url.strip():
            raise ValueError("Base URL must be a non-empty string")

        if (
            not isinstance(self.timeout, int)
            or isinstance(self.timeout, bool)
            or self.timeout <= 0
        ):
            raise ValueError("Timeout must be a positive integer")

        if (
            self.provider == "openai-compatible"
            and (
                not isinstance(self.api_key, str)
                or not self.api_key.strip()
            )
        ):
            raise ValueError(
                "An API key is required for this provider"
            )

    @property
    def approval_identity(self) -> dict[str, str]:
        """Return non-secret provider details for signed approval."""

        return {
            "provider": self.provider,
            "model": self.model,
            "base_url": self.base_url.rstrip("/"),
        }

    @classmethod
    def from_env(cls):
        provider = os.getenv("AEGIS_AI_PROVIDER", "ollama")
        model = os.getenv(
            "AEGIS_AI_MODEL",
            "qwen2.5-coder:7b",
        )
        base_url = os.getenv(
            "AEGIS_AI_BASE_URL",
            "http://localhost:11434",
        )
        api_key = os.getenv("AEGIS_AI_API_KEY")
        timeout_value = os.getenv("AEGIS_AI_TIMEOUT", "120")

        try:
            timeout = int(timeout_value)
        except ValueError as exc:
            raise ValueError(
                "AEGIS_AI_TIMEOUT must be an integer"
            ) from exc

        return cls(
            provider=provider.strip().lower(),
            model=model.strip(),
            base_url=base_url.strip().rstrip("/"),
            api_key=api_key,
            timeout=timeout,
        )
