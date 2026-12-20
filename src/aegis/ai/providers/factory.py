
from aegis.ai.providers.base import AIProvider
from aegis.ai.providers.ollama import OllamaProvider
from aegis.config import AIProviderConfig


def create_ai_provider(config: AIProviderConfig) -> AIProvider:
    """Create the configured Aegis AI provider."""

    if not isinstance(config, AIProviderConfig):
        raise TypeError("Invalid AI provider configuration")

    if config.provider == "ollama":
        return OllamaProvider(config)

    raise NotImplementedError(
        f"Provider '{config.provider}' is not implemented yet"
    )
