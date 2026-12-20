
import pytest

from aegis.ai.providers.factory import create_ai_provider
from aegis.ai.providers.ollama import OllamaProvider
from aegis.config import AIProviderConfig


def test_factory_creates_ollama_provider():
    config = AIProviderConfig(provider="ollama")

    provider = create_ai_provider(config)

    assert isinstance(provider, OllamaProvider)


def test_factory_rejects_invalid_configuration():
    with pytest.raises(TypeError, match="configuration"):
        create_ai_provider("ollama")


def test_factory_rejects_unimplemented_provider():
    config = AIProviderConfig(
        provider="openai-compatible",
        api_key="test-key",
    )

    with pytest.raises(NotImplementedError, match="not implemented"):
        create_ai_provider(config)
