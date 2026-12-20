
import pytest

from aegis.config import AIProviderConfig


def test_default_configuration():
    config = AIProviderConfig()

    assert config.provider == "ollama"
    assert config.model == "qwen2.5-coder:7b"
    assert config.api_key is None


def test_load_ollama_configuration(monkeypatch):
    monkeypatch.setenv("AEGIS_AI_PROVIDER", "ollama")
    monkeypatch.setenv("AEGIS_AI_MODEL", "qwen2.5-coder:7b")
    monkeypatch.setenv(
        "AEGIS_AI_BASE_URL",
        "http://localhost:11434/",
    )

    config = AIProviderConfig.from_env()

    assert config.provider == "ollama"
    assert config.base_url == "http://localhost:11434"


def test_load_cloud_configuration(monkeypatch):
    monkeypatch.setenv(
        "AEGIS_AI_PROVIDER",
        "openai-compatible",
    )
    monkeypatch.setenv("AEGIS_AI_MODEL", "test-model")
    monkeypatch.setenv(
        "AEGIS_AI_BASE_URL",
        "https://api.example.com/v1",
    )
    monkeypatch.setenv("AEGIS_AI_API_KEY", "test-secret")

    config = AIProviderConfig.from_env()

    assert config.provider == "openai-compatible"
    assert config.model == "test-model"
    assert config.api_key == "test-secret"


def test_cloud_provider_requires_api_key():
    with pytest.raises(ValueError, match="API key"):
        AIProviderConfig(
            provider="openai-compatible",
            model="test-model",
        )


def test_invalid_provider_rejected():
    with pytest.raises(ValueError, match="Provider"):
        AIProviderConfig(provider="unknown")


def test_invalid_timeout_rejected():
    with pytest.raises(ValueError, match="Timeout"):
        AIProviderConfig(timeout=0)


def test_api_key_hidden_from_repr():
    config = AIProviderConfig(
        provider="openai-compatible",
        api_key="secret-value",
    )

    assert "secret-value" not in repr(config)
