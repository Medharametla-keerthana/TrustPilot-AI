
"""AI vs Quantum Computing comparison for TrustPilot AI."""

from enum import Enum


class Criticality(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


COMPARISONS = {
    "LOW": {
        "task_type": "Routine and low-impact tasks",
        "ai": {
            "suitability": "HIGH",
            "capabilities": [
                "Summarizing documents",
                "Answering questions",
                "Classifying information",
                "Automating repetitive workflows",
            ],
            "advantages": [
                "Widely available",
                "Fast for common tasks",
                "Cost-effective for many applications",
            ],
            "limitations": [
                "Can produce incorrect information",
                "Requires input validation",
            ],
        },
        "quantum": {
            "suitability": "LOW",
            "capabilities": [
                "Experimental algorithm research",
                "Quantum circuit simulations",
            ],
            "advantages": [
                "Useful for studying quantum algorithms",
                "May support specialized future applications",
            ],
            "limitations": [
                "Unnecessary for ordinary office tasks",
                "Specialized hardware is required",
                "Current devices have noise and reliability limitations",
            ],
        },
        "recommendation": (
            "Use conventional AI for routine automation. "
            "Quantum computing provides no established practical "
            "advantage for ordinary tasks of this type."
        ),
    },

    "MEDIUM": {
        "task_type": "Business and financial workflows",
        "ai": {
            "suitability": "HIGH WITH APPROVAL",
            "capabilities": [
                "Customer support assistance",
                "Order and invoice analysis",
                "Fraud-risk flagging",
                "Business data summarization",
            ],
            "advantages": [
                "Can analyze large amounts of business information",
                "Can assist with repetitive business workflows",
                "Can provide recommendations quickly",
            ],
            "limitations": [
                "May make incorrect financial recommendations",
                "Requires privacy and access controls",
                "Consequential actions need human approval",
            ],
        },
        "quantum": {
            "suitability": "EXPERIMENTAL",
            "capabilities": [
                "Research into optimization algorithms",
                "Experimental portfolio optimization",
                "Research into complex scheduling problems",
            ],
            "advantages": [
                "May help with certain specialized optimization problems",
                "Offers alternative approaches to some computational problems",
            ],
            "limitations": [
                "Practical advantage is not established for most business workflows",
                "Hardware noise affects reliability",
                "Requires specialized quantum expertise",
            ],
        },
        "recommendation": (
            "Use conventional AI with human approval and security controls "
            "for business workflows. Treat quantum computing as an "
            "experimental research option, not a replacement."
        ),
    },

    "HIGH": {
        "task_type": "Healthcare and safety-critical decisions",
        "ai": {
            "suitability": "ASSISTANCE WITH HUMAN OVERSIGHT",
            "capabilities": [
                "Summarizing medical documents",
                "Organizing information for professionals",
                "Supporting research",
                "Identifying information that needs review",
            ],
            "advantages": [
                "Can help professionals organize information",
                "Can reduce repetitive administrative work",
                "Can support information retrieval",
            ],
            "limitations": [
                "May produce inaccurate or misleading outputs",
                "Must not independently diagnose or prescribe",
                "Requires privacy safeguards and qualified oversight",
            ],
        },
        "quantum": {
            "suitability": "EXPERIMENTAL RESEARCH",
            "capabilities": [
                "Research into molecular simulation",
                "Experimental chemistry and materials research",
                "Development of specialized scientific algorithms",
            ],
            "advantages": [
                "May eventually help simulate certain quantum systems",
                "Could support specialized scientific research",
            ],
            "limitations": [
                "Not a validated clinical decision-making system",
                "Current hardware has reliability limitations",
                "Cannot replace qualified medical professionals",
            ],
        },
        "recommendation": (
            "Neither technology should independently make high-impact "
            "medical or safety decisions. AI may provide controlled "
            "administrative assistance, while qualified professionals "
            "remain responsible for clinical decisions. Quantum computing "
            "is not currently a substitute for these systems."
        ),
    },
}


def compare_technologies(criticality: str) -> dict:
    """Return the AI vs Quantum comparison for a criticality level."""

    try:
        level = Criticality(criticality.upper())
    except (ValueError, AttributeError):
        raise ValueError(
            "Criticality must be LOW, MEDIUM, or HIGH."
        )

    return {
        "criticality": level.value,
        **COMPARISONS[level.value],
    }
