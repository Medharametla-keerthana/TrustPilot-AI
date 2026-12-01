
"""Privacy-conscious, hash-chained audit logging for TrustPilot AI."""

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


ALLOWED_DOMAINS = {
    "General",
    "E-commerce",
    "Healthcare",
}

ALLOWED_CRITICALITY = {"LOW", "MEDIUM", "HIGH"}

ALLOWED_DECISIONS = {
    "LIMITED_AUTOMATION",
    "USER_APPROVAL",
    "HUMAN_REVIEW",
}

GENESIS_HASH = "GENESIS"


def _canonical_json(record: dict) -> str:
    """Create consistent JSON for hash calculation."""
    return json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _calculate_hash(record: dict) -> str:
    """Calculate SHA-256 hash without including record_hash itself."""
    content = {
        key: value
        for key, value in record.items()
        if key != "record_hash"
    }

    return hashlib.sha256(
        _canonical_json(content).encode("utf-8")
    ).hexdigest()


def verify_audit_log(
    log_file: str | Path = "logs/audit.jsonl",
) -> dict:
    """
    Verify audit records and their hash chain.

    Legacy records created before hash chaining are reported separately.
    """

    path = Path(log_file)

    if not path.exists():
        return {
            "valid": True,
            "records_checked": 0,
            "legacy_records": 0,
            "message": "Audit log does not exist yet.",
        }

    try:
        lines = path.read_bytes().splitlines()
    except OSError:
        return {
            "valid": False,
            "records_checked": 0,
            "legacy_records": 0,
            "message": "Unable to read audit log.",
        }

    previous_hash = GENESIS_HASH
    legacy_records = 0
    records_checked = 0
    chain_started = False

    for index, line in enumerate(lines, start=1):

        if not line.strip():
            return {
                "valid": False,
                "records_checked": records_checked,
                "legacy_records": legacy_records,
                "message": f"Empty audit record at line {index}.",
            }

        try:
            record = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {
                "valid": False,
                "records_checked": records_checked,
                "legacy_records": legacy_records,
                "message": f"Invalid JSON at line {index}.",
            }

        if not isinstance(record, dict):
            return {
                "valid": False,
                "records_checked": records_checked,
                "legacy_records": legacy_records,
                "message": f"Invalid record format at line {index}.",
            }

        # Handle records created before hash chaining.
        if "record_hash" not in record:

            if chain_started:
                return {
                    "valid": False,
                    "records_checked": records_checked,
                    "legacy_records": legacy_records,
                    "message": (
                        f"Unchained record found after chain started "
                        f"at line {index}."
                    ),
                }

            legacy_records += 1
            previous_hash = hashlib.sha256(line).hexdigest()
            continue

        chain_started = True

        if not isinstance(record["record_hash"], str):
            return {
                "valid": False,
                "records_checked": records_checked,
                "legacy_records": legacy_records,
                "message": f"Invalid record hash at line {index}.",
            }

        if record.get("previous_hash") != previous_hash:
            return {
                "valid": False,
                "records_checked": records_checked,
                "legacy_records": legacy_records,
                "message": f"Previous hash mismatch at line {index}.",
            }

        expected_hash = _calculate_hash(record)

        if record["record_hash"] != expected_hash:
            return {
                "valid": False,
                "records_checked": records_checked,
                "legacy_records": legacy_records,
                "message": (
                    f"Record modification detected at line {index}."
                ),
            }

        previous_hash = record["record_hash"]
        records_checked += 1

    if legacy_records and not chain_started:
        message = (
            "Legacy records found. They are not protected by hash chaining."
        )
    elif legacy_records:
        message = (
            "Hash chain is valid. Earlier legacy records are not fully "
            "protected by hash chaining."
        )
    else:
        message = "Audit hash chain verified successfully."

    return {
        "valid": True,
        "records_checked": records_checked,
        "legacy_records": legacy_records,
        "message": message,
    }


def _get_previous_hash(path: Path) -> str:
    """Get the previous hash after verifying the existing audit log."""

    verification = verify_audit_log(path)

    if not verification["valid"]:
        raise ValueError(
            "Existing audit log is invalid. Cannot append safely. "
            + verification["message"]
        )

    if not path.exists() or path.stat().st_size == 0:
        return GENESIS_HASH

    lines = path.read_bytes().splitlines()

    if not lines:
        return GENESIS_HASH

    last_record = json.loads(lines[-1].decode("utf-8"))

    if "record_hash" in last_record:
        return last_record["record_hash"]

    # Support an older log containing records without hash chaining.
    return hashlib.sha256(lines[-1]).hexdigest()


def log_decision(
    domain: str,
    criticality: str,
    decision: str,
    human_approval_required: bool,
    log_file: str | Path = "logs/audit.jsonl",
) -> None:
    """
    Record a risk decision without storing the original task.

    Each event is stored as one JSON line with a SHA-256 hash.
    """

    if domain not in ALLOWED_DOMAINS:
        raise ValueError("Invalid audit domain.")

    if criticality not in ALLOWED_CRITICALITY:
        raise ValueError("Invalid criticality.")

    if decision not in ALLOWED_DECISIONS:
        raise ValueError("Invalid permission decision.")

    if not isinstance(human_approval_required, bool):
        raise ValueError("Approval status must be a boolean.")

    path = Path(log_file)
    path.parent.mkdir(parents=True, exist_ok=True)

    previous_hash = _get_previous_hash(path)

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "domain": domain,
        "criticality": criticality,
        "decision": decision,
        "human_approval_required": human_approval_required,
        "previous_hash": previous_hash,
    }

    record["record_hash"] = _calculate_hash(record)

    with path.open("a", encoding="utf-8") as file:
        file.write(
            json.dumps(record, ensure_ascii=False) + "\n"
        )
