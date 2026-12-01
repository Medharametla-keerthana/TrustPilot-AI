
import json
from pathlib import Path

import pytest

from security.audit import (
    log_decision,
    verify_audit_log,
)


def test_audit_record_is_created(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    log_decision(
        domain="E-commerce",
        criticality="MEDIUM",
        decision="USER_APPROVAL",
        human_approval_required=True,
        log_file=audit_file,
    )

    records = audit_file.read_text(
        encoding="utf-8"
    ).splitlines()

    assert len(records) == 1

    record = json.loads(records[0])

    assert record["domain"] == "E-commerce"
    assert record["criticality"] == "MEDIUM"
    assert record["decision"] == "USER_APPROVAL"
    assert record["human_approval_required"] is True
    assert "timestamp" in record
    assert "previous_hash" in record
    assert "record_hash" in record
    assert record["previous_hash"] == "GENESIS"


def test_audit_does_not_store_original_task(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    log_decision(
        domain="Healthcare",
        criticality="HIGH",
        decision="HUMAN_REVIEW",
        human_approval_required=True,
        log_file=audit_file,
    )

    content = audit_file.read_text(encoding="utf-8")

    assert "original_task" not in content
    assert "patient_name" not in content


def test_invalid_criticality_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        log_decision(
            domain="General",
            criticality="UNKNOWN",
            decision="HUMAN_REVIEW",
            human_approval_required=True,
            log_file=tmp_path / "audit.jsonl",
        )


def test_invalid_domain_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        log_decision(
            domain="Unknown",
            criticality="LOW",
            decision="LIMITED_AUTOMATION",
            human_approval_required=False,
            log_file=tmp_path / "audit.jsonl",
        )


def test_invalid_decision_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        log_decision(
            domain="General",
            criticality="LOW",
            decision="INVALID",
            human_approval_required=False,
            log_file=tmp_path / "audit.jsonl",
        )


def test_invalid_approval_type_is_rejected(tmp_path):
    with pytest.raises(ValueError):
        log_decision(
            domain="General",
            criticality="LOW",
            decision="LIMITED_AUTOMATION",
            human_approval_required="False",
            log_file=tmp_path / "audit.jsonl",
        )


def test_audit_write_failure_is_propagated(
    monkeypatch,
    tmp_path,
):
    def simulate_write_failure(self, *args, **kwargs):
        raise OSError("Simulated disk write failure")

    monkeypatch.setattr(
        Path,
        "open",
        simulate_write_failure,
    )

    with pytest.raises(OSError):
        log_decision(
            domain="General",
            criticality="HIGH",
            decision="HUMAN_REVIEW",
            human_approval_required=True,
            log_file=tmp_path / "audit.jsonl",
        )


def test_audit_hash_chain_is_valid(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    for _ in range(3):
        log_decision(
            domain="General",
            criticality="LOW",
            decision="LIMITED_AUTOMATION",
            human_approval_required=False,
            log_file=audit_file,
        )

    result = verify_audit_log(audit_file)

    assert result["valid"] is True
    assert result["records_checked"] == 3
    assert result["legacy_records"] == 0


def test_modified_audit_record_is_detected(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    log_decision(
        domain="General",
        criticality="LOW",
        decision="LIMITED_AUTOMATION",
        human_approval_required=False,
        log_file=audit_file,
    )

    records = [
        json.loads(line)
        for line in audit_file.read_text(
            encoding="utf-8"
        ).splitlines()
    ]

    records[0]["criticality"] = "HIGH"

    audit_file.write_text(
        json.dumps(records[0]) + "\n",
        encoding="utf-8",
    )

    result = verify_audit_log(audit_file)

    assert result["valid"] is False
    assert "modification" in result["message"].lower()


def test_deleted_audit_record_is_detected(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    for _ in range(3):
        log_decision(
            domain="General",
            criticality="LOW",
            decision="LIMITED_AUTOMATION",
            human_approval_required=False,
            log_file=audit_file,
        )

    records = audit_file.read_text(
        encoding="utf-8"
    ).splitlines()

    # Delete the second record.
    del records[1]

    audit_file.write_text(
        "\n".join(records) + "\n",
        encoding="utf-8",
    )

    result = verify_audit_log(audit_file)

    assert result["valid"] is False
    assert "hash mismatch" in result["message"].lower()


def test_legacy_audit_records_are_reported(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    legacy_record = {
        "domain": "General",
        "criticality": "LOW",
        "decision": "LIMITED_AUTOMATION",
        "human_approval_required": False,
        "timestamp": "2026-01-01T10:00:00+00:00",
    }

    audit_file.write_text(
        json.dumps(legacy_record) + "\n",
        encoding="utf-8",
    )

    result = verify_audit_log(audit_file)

    assert result["valid"] is True
    assert result["legacy_records"] == 1
    assert "legacy" in result["message"].lower()


def test_append_after_tampering_is_rejected(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    log_decision(
        domain="General",
        criticality="LOW",
        decision="LIMITED_AUTOMATION",
        human_approval_required=False,
        log_file=audit_file,
    )

    record = json.loads(
        audit_file.read_text(encoding="utf-8").strip()
    )

    record["criticality"] = "HIGH"

    audit_file.write_text(
        json.dumps(record) + "\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="invalid"):
        log_decision(
            domain="General",
            criticality="HIGH",
            decision="HUMAN_REVIEW",
            human_approval_required=True,
            log_file=audit_file,
        )


def test_invalid_json_is_detected(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    audit_file.write_text(
        "This is not valid JSON\n",
        encoding="utf-8",
    )

    result = verify_audit_log(audit_file)

    assert result["valid"] is False
    assert "invalid json" in result["message"].lower()


def test_non_dictionary_record_is_detected(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    audit_file.write_text(
        json.dumps(["invalid", "record"]) + "\n",
        encoding="utf-8",
    )

    result = verify_audit_log(audit_file)

    assert result["valid"] is False
    assert "record format" in result["message"].lower()


def test_append_after_legacy_record_creates_valid_chain(tmp_path):
    audit_file = tmp_path / "audit.jsonl"

    legacy_record = {
        "domain": "General",
        "criticality": "LOW",
        "decision": "LIMITED_AUTOMATION",
        "human_approval_required": False,
        "timestamp": "2026-01-01T10:00:00+00:00",
    }

    audit_file.write_text(
        json.dumps(legacy_record) + "\n",
        encoding="utf-8",
    )

    log_decision(
        domain="General",
        criticality="MEDIUM",
        decision="USER_APPROVAL",
        human_approval_required=True,
        log_file=audit_file,
    )

    result = verify_audit_log(audit_file)

    assert result["valid"] is True
    assert result["legacy_records"] == 1
    assert result["records_checked"] == 1
