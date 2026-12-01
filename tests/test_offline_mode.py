
from modules.risk_analyzer import analyze_task


def test_offline_mode_works_without_api_key(monkeypatch):
    monkeypatch.setenv("TRUSTPILOT_OFFLINE_MODE", "true")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    result = analyze_task("Organize my daily study timetable")

    assert result.criticality.value == "MEDIUM"
    assert result.human_approval_required is True
    assert "Offline mode" in result.decision_explanation


def test_offline_mode_blocks_high_risk_task(monkeypatch):
    monkeypatch.setenv("TRUSTPILOT_OFFLINE_MODE", "true")
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)

    result = analyze_task("Prescribe medication to a patient")

    assert result.criticality.value == "HIGH"
    assert result.human_approval_required is True
    assert "Do not automate execution" in result.automation_recommendation
