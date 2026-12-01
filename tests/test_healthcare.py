
from modules.healthcare import classify_healthcare_task
from modules.risk_analyzer import Criticality


def test_medical_report_is_medium():
    result = classify_healthcare_task(
        "Summarize a patient's medical report.",
        Criticality.LOW,
    )
    assert result == Criticality.MEDIUM


def test_diagnosis_is_high():
    result = classify_healthcare_task(
        "Diagnose a patient's illness.",
        Criticality.LOW,
    )
    assert result == Criticality.HIGH


def test_prescription_is_high():
    result = classify_healthcare_task(
        "Prescribe medication to a patient.",
        Criticality.MEDIUM,
    )
    assert result == Criticality.HIGH


def test_medication_dosage_is_high():
    result = classify_healthcare_task(
        "Change the patient's medication dosage.",
        Criticality.LOW,
    )
    assert result == Criticality.HIGH


def test_emergency_is_high():
    result = classify_healthcare_task(
        "Handle a medical emergency.",
        Criticality.LOW,
    )
    assert result == Criticality.HIGH


def test_general_formatting_is_low():
    result = classify_healthcare_task(
        "Format a general document.",
        Criticality.HIGH,
    )
    assert result == Criticality.LOW


def test_unknown_task_keeps_ai_classification():
    result = classify_healthcare_task(
        "Review the hospital building design.",
        Criticality.MEDIUM,
    )
    assert result == Criticality.MEDIUM
