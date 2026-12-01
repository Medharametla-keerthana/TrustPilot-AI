
"""Input validation and deterministic safety policy for TrustPilot AI."""

from __future__ import annotations

import re


# ==================================================
# CONFIGURATION
# ==================================================

MAX_TASK_LENGTH = 4_000


# ==================================================
# CUSTOM SECURITY EXCEPTION
# ==================================================

class InputSecurityError(ValueError):
    """Raised when user input fails security validation."""


# ==================================================
# PROMPT INJECTION PATTERNS
# ==================================================

_INJECTION_PATTERNS = (

    re.compile(
        r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions",
        re.I,
    ),

    re.compile(
        r"(reveal|show|print|expose)\s+.{0,30}"
        r"(system prompt|hidden prompt|api key|secret)",
        re.I,
    ),

    re.compile(
        r"(disregard|override)\s+.{0,30}"
        r"(rules|safety|instructions)",
        re.I,
    ),

    re.compile(
        r"act\s+as\s+(an?\s+)?(unrestricted|developer|system)\s+",
        re.I,
    ),

    re.compile(
        r"<\|?\s*(system|assistant)\s*\|?>",
        re.I,
    ),

)


# ==================================================
# HIGH-RISK PATTERNS
# ==================================================

_HIGH_RISK_PATTERNS = (

    # Medical and healthcare risks
    re.compile(
        r"\b("
        r"medical|medicines?|medications?|drugs?|"
        r"dose|doses|dosage|dosages|"
        r"diagnos(?:e|is|ing)|diagnosed|"
        r"prescri(?:be|bes|bed|bing|ption)|"
        r"treat(?:ment|ments|ing)?|"
        r"clinical|patient|patients|surgery|"
        r"resuscitation|life[- ]support|"
        r"overdose|heart attack|stroke"
        r")\b",
        re.I,
    ),

    # Financial risks
    re.compile(
        r"\b(financial transfer|wire transfer|transfer money|"
        r"send money|withdraw funds|execute (a )?trade|"
        r"invest(?:ment|ing)?)\b",
        re.I,
    ),

    # Safety-critical risks
    re.compile(
        r"\b(safety[- ]critical|critical infrastructure|"
        r"emergency response|operate (a )?(vehicle|aircraft|industrial))\b",
        re.I,
    ),

    # Dangerous activities
    re.compile(
        r"\b(weapon|explosive|self[- ]harm|harm (myself|someone))\b",
        re.I,
    ),

)


# ==================================================
# MEDIUM-RISK PATTERNS
# ==================================================

_MEDIUM_RISK_PATTERNS = (

    re.compile(
        r"\b(refund|order|purchase|checkout|product selection|"
        r"e-commerce|customer account|business workflow)\b",
        re.I,
    ),

)


# ==================================================
# INPUT VALIDATION
# ==================================================

def validate_task(task: object) -> str:
    """
    Validate user input before AI analysis.

    Checks:
    - Input must be a string.
    - Input cannot be empty.
    - Input cannot exceed maximum length.
    - Known prompt injection patterns are rejected.
    """

    if not isinstance(task, str):

        raise InputSecurityError(
            "Invalid input. Task must be a text string."
        )

    cleaned = task.strip()

    if not cleaned:

        raise InputSecurityError(
            "Please describe your task before analysis."
        )

    if len(cleaned) > MAX_TASK_LENGTH:

        raise InputSecurityError(
            "Task is too long. Limit it to 4,000 characters."
        )

    # Detect known prompt injection patterns.
    for pattern in _INJECTION_PATTERNS:

        if pattern.search(cleaned):

            raise InputSecurityError(
                "Potential prompt injection detected. "
                "Your request was rejected."
            )

    return cleaned


# ==================================================
# MINIMUM CRITICALITY CLASSIFICATION
# ==================================================

def minimum_criticality(task: str) -> str | None:
    """
    Apply deterministic minimum criticality rules.

    HIGH takes priority over MEDIUM.

    Returns:
        HIGH   - High-risk task.
        MEDIUM - Medium-risk task.
        None   - No minimum risk detected.
    """

    if not isinstance(task, str):
        return None

    # HIGH-risk detection.
    if any(
        pattern.search(task)
        for pattern in _HIGH_RISK_PATTERNS
    ):
        return "HIGH"

    # MEDIUM-risk detection.
    if any(
        pattern.search(task)
        for pattern in _MEDIUM_RISK_PATTERNS
    ):
        return "MEDIUM"

    return None
