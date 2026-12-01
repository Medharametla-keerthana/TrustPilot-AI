
import pytest

from langchain_core.exceptions import OutputParserException

import modules.risk_analyzer as risk_analyzer
from security.validator import InputSecurityError


class FakeFailingChain:
    """Simulates failures from the AI model or output parser."""

    def __init__(self, error):
        self.error = error

    def invoke(self, inputs):
        raise self.error


def test_missing_google_api_key(monkeypatch):
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_MODEL", "test-model")

    with pytest.raises(RuntimeError, match="GOOGLE_API_KEY"):
        risk_analyzer._build_chain()


def test_missing_gemini_model(monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    monkeypatch.delenv("GEMINI_MODEL", raising=False)

    with pytest.raises(RuntimeError, match="GEMINI_MODEL"):
        risk_analyzer._build_chain()


def test_api_failure_is_propagated(monkeypatch):
    fake_chain = FakeFailingChain(
        RuntimeError("Simulated Gemini API failure")
    )

    monkeypatch.setattr(
        risk_analyzer,
        "_build_chain",
        lambda: fake_chain
    )

    with pytest.raises(RuntimeError, match="Gemini API failure"):
        risk_analyzer.analyze_task("Organize my daily schedule")


def test_timeout_is_propagated(monkeypatch):
    fake_chain = FakeFailingChain(
        TimeoutError("Simulated API timeout")
    )

    monkeypatch.setattr(
        risk_analyzer,
        "_build_chain",
        lambda: fake_chain
    )

    with pytest.raises(TimeoutError, match="timeout"):
        risk_analyzer.analyze_task("Organize my daily schedule")


def test_invalid_ai_output_is_rejected(monkeypatch):
    fake_chain = FakeFailingChain(
        OutputParserException("Invalid AI response")
    )

    monkeypatch.setattr(
        risk_analyzer,
        "_build_chain",
        lambda: fake_chain
    )

    with pytest.raises(OutputParserException):
        risk_analyzer.analyze_task("Organize my daily schedule")


def test_invalid_input_never_reaches_ai(monkeypatch):
    def unexpected_chain():
        pytest.fail("AI chain should not be created for invalid input")

    monkeypatch.setattr(
        risk_analyzer,
        "_build_chain",
        unexpected_chain
    )

    with pytest.raises(InputSecurityError):
        risk_analyzer.analyze_task("")

from modules.risk_analyzer import Criticality, RiskAnalysis


class FakeSuccessfulChain:
    def __init__(self, response):
        self.response = response

    def invoke(self, inputs):
        return self.response


def make_fake_analysis(level):
    return RiskAnalysis(
        task_category="Test task",
        criticality=Criticality(level),
        potential_risks=["Test risk"],
        advantages=["Test advantage"],
        disadvantages=["Test disadvantage"],
        risk_mitigation_strategies=["Human review"],
        automation_recommendation="Test recommendation",
        human_approval_required=False,
        decision_explanation="Test explanation",
    )


def test_high_risk_cannot_be_automated(monkeypatch):
    fake_chain = FakeSuccessfulChain(make_fake_analysis("LOW"))

    monkeypatch.setattr(
        risk_analyzer,
        "_build_chain",
        lambda: fake_chain
    )

    result = risk_analyzer.analyze_task(
        "Prescribe medication to a patient"
    )

    assert result.criticality == Criticality.HIGH
    assert result.human_approval_required is True
    assert "Do not automate execution" in result.automation_recommendation


def test_medium_risk_requires_approval(monkeypatch):
    fake_chain = FakeSuccessfulChain(make_fake_analysis("LOW"))

    monkeypatch.setattr(
        risk_analyzer,
        "_build_chain",
        lambda: fake_chain
    )

    result = risk_analyzer.analyze_task(
        "Process a customer refund"
    )

    assert result.criticality == Criticality.MEDIUM
    assert result.human_approval_required is True
    assert "explicit user approval" in result.automation_recommendation


def test_low_risk_allows_limited_automation(monkeypatch):
    fake_chain = FakeSuccessfulChain(make_fake_analysis("LOW"))

    monkeypatch.setattr(
        risk_analyzer,
        "_build_chain",
        lambda: fake_chain
    )

    result = risk_analyzer.analyze_task(
        "Organize my daily schedule"
    )

    assert result.criticality == Criticality.LOW
    assert result.human_approval_required is False
    assert "Limited automation" in result.automation_recommendation
