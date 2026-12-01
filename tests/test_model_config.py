
from langchain_core.runnables import RunnableLambda

from modules import risk_analyzer


def test_gemini_timeout_configuration(monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    monkeypatch.setenv("GEMINI_MODEL", "test-model")

    captured = {}

    def fake_gemini(**kwargs):
        captured.update(kwargs)

        # Return a valid LangChain Runnable
        return RunnableLambda(lambda value: value)

    monkeypatch.setattr(
        risk_analyzer,
        "ChatGoogleGenerativeAI",
        fake_gemini
    )

    risk_analyzer._build_chain()

    assert captured["timeout"] == 30
    assert captured["max_retries"] == 2
    assert captured["temperature"] == 0.1
    assert captured["model"] == "test-model"
    assert captured["google_api_key"] == "test-key"
