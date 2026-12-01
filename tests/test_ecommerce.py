
from modules.ecommerce import classify_ecommerce_task
from modules.risk_analyzer import Criticality


def test_order_summary_is_low():
    result = classify_ecommerce_task(
        "Summarize the order details for a customer.",
        Criticality.MEDIUM,
    )
    assert result == Criticality.LOW


def test_refund_is_medium():
    result = classify_ecommerce_task(
        "Process a refund of 2000 rupees for a cancelled online order.",
        Criticality.HIGH,
    )
    assert result == Criticality.MEDIUM


def test_external_customer_data_sharing_is_high():
    result = classify_ecommerce_task(
        "Export all customers' personal information and share it "
        "with an external company.",
        Criticality.MEDIUM,
    )
    assert result == Criticality.HIGH


def test_unknown_task_keeps_ai_classification():
    result = classify_ecommerce_task(
        "Review the shopping website design.",
        Criticality.MEDIUM,
    )
    assert result == Criticality.MEDIUM
