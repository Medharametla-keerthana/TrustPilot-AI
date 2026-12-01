
"""Domain-specific e-commerce risk analysis for TrustPilot AI."""

import re

from modules.risk_analyzer import (
    Criticality,
    RiskAnalysis,
    analyze_task,
)
from security.permissions import get_permission
from security.validator import validate_task


class EcommerceDomainError(ValueError):
    """Raised when a task does not belong to the e-commerce domain."""


def matches_any(text: str, patterns: list[str]) -> bool:
    """Check whether any pattern matches the task."""
    return any(
        re.search(pattern, text, re.IGNORECASE)
        for pattern in patterns
    )


# --------------------------------------------------
# DOMAIN VALIDATION
# --------------------------------------------------

ECOMMERCE_DOMAIN_PATTERNS = [
    r"\b(order|orders|cart|checkout)\b",
    r"\b(e-commerce|ecommerce|online shopping|online store)\b",
    r"\b(product|products|purchase|buy|buying)\b",
    r"\b(refund|refunds|return policy|returns|cancellation policy)\b",
    r"\b(payment|payments|invoice|billing|transaction)\b",
    r"\b(delivery|shipment|shipping|tracking)\b",
    r"\b(seller|buyer|shopping)\b",
    r"\bcustomer\b.{0,50}\b(personal|private|payment|account|data|information)\b",
    r"\b(personal|private)\b.{0,50}\bcustomer\b",
]


def validate_ecommerce_domain(task: str) -> None:
    """Reject tasks unrelated to e-commerce."""

    if not matches_any(task, ECOMMERCE_DOMAIN_PATTERNS):
        raise EcommerceDomainError(
            "Unsupported task: Please enter a task related to "
            "e-commerce, orders, products, payments, refunds or customers."
        )


# --------------------------------------------------
# RISK CLASSIFICATION
# --------------------------------------------------

def classify_ecommerce_task(
    task: str,
    ai_level: Criticality,
) -> Criticality:
    """Apply deterministic e-commerce safety rules."""

    text = task.lower()

    # HIGH: Sensitive credentials, unauthorized access and data sharing.
    high_patterns = [
        r"\b(passwords?|cvv|card numbers?|bank credentials|login credentials)\b",

        r"\b(export|share|send|upload|transfer|sell|publish)\b.{0,100}"
        r"\b(customer|user|personal|private)\b.{0,50}"
        r"\b(data|information|records)\b",

        r"\b(customer|user|personal|private)\b.{0,50}"
        r"\b(data|information|records)\b.{0,100}"
        r"\b(external|outside|third.party|public)\b",

        r"\b(unauthorized access|data breach|identity theft)\b",

        r"\b(bank transfer|wire transfer|transfer money)\b",
    ]

    # LOW: Informational questions about refunds and policies.
    informational_patterns = [
        r"\bhow\s+(do|can|to)\b.{0,50}"
        r"\b(get|claim|receive|understand)\b.{0,40}\brefund\b",

        r"\b(refund policy|cancellation policy|return policy)\b",

        r"\b(explain|describe|what is|tell me about)\b.{0,50}"
        r"\b(refund|cancellation|return)\b",

        r"\bhow\s+to\s+cancel\b",
    ]

    # MEDIUM: Consequential financial and business actions.
    medium_patterns = [
        r"\b(refund|purchase|payment|checkout|pay|buy|place an order)\b",

        r"\b(cancel|modify|change|update)\b.{0,40}\border\b",

        r"\b(process|approve|issue)\b.{0,40}\b(refund|payment)\b",

        r"\b(update|change|delete)\b.{0,40}"
        r"\b(customer account|customer details|account details)\b",
    ]

    # LOW: Read-only order and product information.
    low_patterns = [
        r"\b(track|tracking|check|view|show|display)\b.{0,50}"
        r"\b(my |the |an )?order\b",

        r"\b(order status|delivery status|shipment status|tracking status)\b",

        r"\b(summarize|summary|explain|describe|list)\b.{0,50}"
        r"\b(order|product|delivery|shipment|refund|return)\b",

        r"\b(order details|product information|product details)\b",
    ]

    # HIGH always takes priority.
    if matches_any(text, high_patterns):
        return Criticality.HIGH

    # Informational refund questions are not refund transactions.
    if matches_any(text, informational_patterns):
        return Criticality.LOW

    # Actual financial and order-changing operations.
    if matches_any(text, medium_patterns):
        return Criticality.MEDIUM

    # Routine read-only tasks.
    if matches_any(text, low_patterns):
        return Criticality.LOW

    # Relevant but unfamiliar tasks retain AI classification.
    return ai_level


# --------------------------------------------------
# E-COMMERCE RISK ANALYSIS
# --------------------------------------------------

def analyze_ecommerce_task(task: object) -> RiskAnalysis:
    """Analyze e-commerce tasks and apply Python safety rules."""

    # Step 1: Validate the input.
    cleaned_task = validate_task(task)

    # Step 2: Validate the task domain BEFORE calling Gemini.
    validate_ecommerce_domain(cleaned_task)

    # Step 3: Run AI risk analysis.
    result = analyze_task(cleaned_task)

    result.task_category = "E-commerce"

    # Step 4: Apply deterministic classification.
    final_level = classify_ecommerce_task(
        cleaned_task,
        result.criticality,
    )

    result.criticality = final_level

    # Step 5: Python determines final permissions.
    permission = get_permission(final_level.value)

    result.human_approval_required = permission[
        "human_approval_required"
    ]

    # --------------------------------------------------
    # HIGH RISK
    # --------------------------------------------------

    if final_level == Criticality.HIGH:

        result.automation_recommendation = (
            "Do not automate this action. Escalate for human review. "
            "Verify data-sharing authorization and protect sensitive "
            "customer and financial information."
        )

        result.potential_risks = [
            "Exposure of sensitive customer or payment information",
            "Unauthorized financial transactions",
            "Identity theft or customer privacy violations",
        ]

        result.advantages = [
            "Can identify potential security and privacy risks",
            "Can support human review of sensitive transactions",
            "Can highlight required security controls",
        ]

        result.disadvantages = [
            "Requires strict human oversight",
            "Sensitive operations cannot be safely automated independently",
            "Security checks may delay business processing",
        ]

    # --------------------------------------------------
    # MEDIUM RISK
    # --------------------------------------------------

    elif final_level == Criticality.MEDIUM:

        result.automation_recommendation = (
            "Prepare the action for review. Obtain explicit user approval "
            "before processing purchases, payments, order changes or refunds."
        )

        result.potential_risks = [
            "Incorrect order or refund processing",
            "Unauthorized purchases or financial loss",
            "Exposure of customer account information",
        ]

        result.advantages = [
            "Can organize order and transaction information",
            "Can reduce repetitive administrative work",
            "Can assist customer-support workflows",
        ]

        result.disadvantages = [
            "Incorrect recommendations may affect customers",
            "Payment and refund actions require approval",
            "Customer information requires protection",
        ]

    # --------------------------------------------------
    # LOW RISK
    # --------------------------------------------------

    else:

        result.automation_recommendation = (
            "Limited automation is permitted for routine informational "
            "tasks such as tracking orders, checking delivery status, "
            "explaining refund policies and displaying product details."
        )

        result.potential_risks = [
            "Incorrect or outdated order-status information",
            "Delayed synchronization of delivery information",
            "Misleading automated responses",
        ]

        result.advantages = [
            "Quick access to order and delivery information",
            "Reduced repetitive customer-support work",
            "Faster responses to routine customer questions",
        ]

        result.disadvantages = [
            "May misunderstand customer requests",
            "May display outdated tracking information",
            "Requires accurate and updated source data",
        ]

    # --------------------------------------------------
    # RISK MITIGATION
    # --------------------------------------------------

    if final_level == Criticality.HIGH:
        result.risk_mitigation_strategies = [
            "Do not share customer data without verified authorization",
            "Restrict sensitive information to authorized personnel",
            "Protect customer credentials and payment information",
            "Escalate suspicious data-sharing requests for human review",
        ]

    elif final_level == Criticality.MEDIUM:
        result.risk_mitigation_strategies = [
            "Verify order information against an authorized source",
            "Require explicit approval for purchases, payments and refunds",
            "Restrict customer data access to authorized users",
        ]

    else:
        result.risk_mitigation_strategies = [
            "Verify order information against an authorized source",
            "Protect customer information",
            "Use accurate and updated product and delivery information",
        ]

    # --------------------------------------------------
    # FINAL DECISION EXPLANATION
    # --------------------------------------------------

    result.decision_explanation = (
        f"The task was classified as {final_level.value} risk "
        f"under the e-commerce safety rules. "
        f"{permission['message']} "
        f"Final permission: {permission['decision']}."
    )

    return result
