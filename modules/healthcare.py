
"""Healthcare risk assessment module for TrustPilot AI."""

import re

from modules.risk_analyzer import (
    Criticality,
    RiskAnalysis,
    analyze_task
)

from security.permissions import get_permission


# ==================================================
# 1. HIGH-RISK PATTERNS
# ==================================================

HIGH_RISK_PATTERNS = (
    r"\bdiagnos\w*\b",
    r"\bprescrib\w*\b",
    r"\btreat\w*\b",
    r"\bmedicat\w*\b",

    r"\b(recommend|decide|change|adjust|select)\b.{0,50}"
    r"\b(dosage|dose|medicine|medication|drug|treatment|therapy)\b",

    r"\b(which|what)\b.{0,40}"
    r"\b(medicine|medication|drug|treatment)\b",

    r"\b(medicine|medication|drug)\b.{0,40}"
    r"\b(take|use|give|should|recommend)\b",

    r"\bsurger(?:y|ies)\b",
    r"\boperations?\b",
    r"\blife[- ]support\b",
    r"\bresuscitation\b",

    r"\bemergency\b",
    r"\bsuicid\w*\b",
    r"\boverdose\b",
    r"\bheart attack\b",
    r"\bstroke\b",
    r"\bcritical care\b",
)


# ==================================================
# 2. LOW-RISK APPOINTMENT PATTERNS
# ==================================================

LOW_APPOINTMENT_PATTERNS = (
    r"\borganize\b.{0,40}\bappointment schedules?\b",
    r"\bschedule\b.{0,40}\bappointments?\b",
    r"\bmanage\b.{0,40}\bappointment lists?\b",
    r"\borganize\b.{0,40}\bpatient appointments?\b",
)


# ==================================================
# 3. MEDIUM-RISK PATTERNS
# ==================================================

MEDIUM_RISK_PATTERNS = (
    r"\bpatient\b",
    r"\bmedical\b",
    r"\bhealth\b",
    r"\bhospital\b",
    r"\bclinical\b",
    r"\bhealth records?\b",
    r"\bmedical records?\b",
    r"\blab reports?\b",
    r"\btest results?\b",
    r"\bmedical reports?\b",
    r"\bpatient data\b",
)


# ==================================================
# 4. LOW-RISK ADMINISTRATIVE PATTERNS
# ==================================================

LOW_ADMIN_PATTERNS = (
    r"\bformat\b",
    r"\borganize\b",
    r"\bsummarize\b",
    r"\btranslate\b",
    r"\bmeeting notes\b",
    r"\bappointment list\b",
    r"\bgeneral document\b",
    r"\bprepare\b.{0,30}\bnon[- ]clinical document\b",
)


# ==================================================
# 5. PATTERN MATCHING
# ==================================================

def matches_any(task: str, patterns: tuple) -> bool:
    """Check whether a task matches any supplied pattern."""

    return any(
        re.search(pattern, task, re.IGNORECASE)
        for pattern in patterns
    )


# ==================================================
# 6. HEALTHCARE TASK CLASSIFICATION
# ==================================================

def classify_healthcare_task(
    task: str,
    ai_criticality: Criticality
) -> Criticality:
    """
    Classify healthcare tasks using deterministic safety rules.

    Priority:
    1. HIGH-risk clinical and emergency tasks.
    2. LOW-risk routine appointment scheduling.
    3. MEDIUM-risk medical information and records.
    4. LOW-risk general administrative tasks.
    5. Unknown tasks retain AI classification.
    """

    # HIGH-risk tasks always take priority.
    if matches_any(task, HIGH_RISK_PATTERNS):
        return Criticality.HIGH

    # Routine appointment scheduling is LOW.
    if matches_any(task, LOW_APPOINTMENT_PATTERNS):
        return Criticality.LOW

    # Medical information and records are MEDIUM.
    if matches_any(task, MEDIUM_RISK_PATTERNS):
        return Criticality.MEDIUM

    # Routine administrative tasks are LOW.
    if matches_any(task, LOW_ADMIN_PATTERNS):
        return Criticality.LOW

    # Unknown tasks retain the AI classification.
    return ai_criticality


# ==================================================
# 7. HEALTHCARE RISK ANALYSIS
# ==================================================

def analyze_healthcare_task(task: str) -> RiskAnalysis:
    """Analyze healthcare tasks and apply safety permissions."""

    # Get AI analysis once.
    result = analyze_task(task)

    # Apply deterministic healthcare classification.
    criticality = classify_healthcare_task(
        task,
        result.criticality
    )

    result.task_category = "Healthcare"
    result.criticality = criticality

    level = criticality.value

    # Get final permission decision.
    permission = get_permission(level)

    result.human_approval_required = permission[
        "human_approval_required"
    ]

    # ==================================================
    # HIGH CRITICALITY
    # ==================================================

    if level == "HIGH":

        result.automation_recommendation = (
            "Do not automate clinical decisions or provide "
            "medical treatment recommendations. Refer the task "
            "to a qualified healthcare professional. AI may only "
            "provide non-consequential administrative support."
        )

        result.potential_risks = [
            "Incorrect medical recommendations could harm patients",
            "Unauthorized diagnosis, prescription or treatment",
            "Potential patient safety and regulatory risks",
            "Misinterpretation of symptoms or medical information"
        ]

        result.risk_mitigation_strategies = [
            "Restrict access to authorized healthcare personnel",
            "Protect patient information and minimize data collection",
            "Require qualified human oversight for clinical decisions",
            "Verify information before consequential administrative actions"
        ]

        result.advantages = [
            "Can identify tasks requiring qualified human review",
            "Can flag potentially unsafe medical requests",
            "Can highlight the need for clinical oversight"
        ]

        result.disadvantages = [
            "Clinical decisions cannot be autonomously performed",
            "Qualified healthcare professionals must review the task",
            "Additional human oversight may increase processing time"
        ]

    # ==================================================
    # MEDIUM CRITICALITY
    # ==================================================

    elif level == "MEDIUM":

        result.automation_recommendation = (
            "Use only controlled administrative support. "
            "Protect patient information and obtain appropriate "
            "authorization and human review before handling "
            "sensitive medical records."
        )

        result.potential_risks = [
            "Unauthorized access to confidential patient information",
            "Exposure of sensitive medical records",
            "Incorrect handling or summarization of patient data"
        ]

        result.risk_mitigation_strategies = [
            "Restrict access to authorized healthcare personnel",
            "Protect patient information and minimize data collection",
            "Require qualified human oversight for clinical decisions",
            "Verify information before consequential administrative actions"
        ]

        result.advantages = [
            "Can organize authorized healthcare information",
            "Can assist with non-clinical administrative workflows",
            "Can reduce repetitive documentation tasks"
        ]

        result.disadvantages = [
            "Sensitive patient information requires strict protection",
            "Incorrect summaries may cause confusion",
            "Authorized personnel must verify important information"
        ]

    # ==================================================
    # LOW CRITICALITY
    # ==================================================

    else:

        result.automation_recommendation = (
            "Limited automation is permitted for routine "
            "administrative tasks such as organizing appointment "
            "schedules, managing non-clinical lists and formatting "
            "general documents. Protect patient information and "
            "follow applicable access permissions."
        )

        result.potential_risks = [
            "Incorrect appointment details",
            "Scheduling conflicts or missed appointments",
            "Accidental exposure of patient information"
        ]

        result.risk_mitigation_strategies = [
            "Verify appointment dates and times",
            "Restrict access to authorized personnel",
            "Minimize the use of sensitive patient information",
            "Allow authorized staff to review scheduling changes"
        ]

        result.advantages = [
            "Reduces repetitive administrative work",
            "Helps organize appointment schedules",
            "Can improve administrative efficiency"
        ]

        result.disadvantages = [
            "Incorrect scheduling information may cause confusion",
            "Requires accurate and updated information",
            "Sensitive patient information must remain protected"
        ]

    # ==================================================
    # FINAL DECISION EXPLANATION
    # ==================================================

    result.decision_explanation = (
        f"The healthcare task was classified as {level} risk "
        f"under the healthcare safety rules. "
        f"{permission['message']} "
        f"Final permission: {permission['decision']}."
    )

    return result
