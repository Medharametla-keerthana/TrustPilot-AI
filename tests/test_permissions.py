
import pytest

from security.permissions import (
    authorize_action,
    get_permission,
    get_role_permissions,
    has_capability,
)


def test_viewer_can_view_results():
    assert has_capability("VIEWER", "view_results") is True


def test_viewer_cannot_analyze_tasks():
    assert has_capability("VIEWER", "analyze_tasks") is False


def test_user_can_analyze_tasks():
    assert has_capability("USER", "analyze_tasks") is True


def test_user_can_request_approval():
    assert has_capability("USER", "request_approval") is True


def test_user_cannot_manage_settings():
    assert has_capability("USER", "manage_settings") is False


def test_admin_can_manage_settings():
    assert has_capability("ADMIN", "manage_settings") is True


def test_admin_can_manage_users():
    assert has_capability("ADMIN", "manage_users") is True


def test_auditor_can_view_audit():
    assert has_capability("AUDITOR", "view_audit") is True


def test_auditor_cannot_analyze_tasks():
    assert has_capability("AUDITOR", "analyze_tasks") is False


def test_invalid_role_is_rejected():
    with pytest.raises(ValueError):
        get_role_permissions("SUPERUSER")


def test_authorized_action():
    result = authorize_action(
        role="USER",
        action="analyze_tasks",
        criticality="LOW",
    )

    assert result["authorized"] is True


def test_unauthorized_action():
    result = authorize_action(
        role="VIEWER",
        action="analyze_tasks",
        criticality="LOW",
    )

    assert result["authorized"] is False


def test_unknown_action_is_rejected():
    with pytest.raises(ValueError):
        authorize_action(
            role="ADMIN",
            action="delete_everything",
            criticality="LOW",
        )


def test_invalid_criticality_is_rejected():
    with pytest.raises(ValueError):
        authorize_action(
            role="USER",
            action="analyze_tasks",
            criticality="UNKNOWN",
        )


def test_high_risk_never_allows_automation():
    result = get_permission("HIGH")

    assert result["allowed"] is False
    assert result["human_approval_required"] is True
    assert result["decision"] == "HUMAN_REVIEW"


def test_medium_risk_requires_approval():
    result = get_permission("MEDIUM")

    assert result["allowed"] is False
    assert result["human_approval_required"] is True
    assert result["decision"] == "USER_APPROVAL"


def test_low_risk_allows_limited_automation():
    result = get_permission("LOW")

    assert result["allowed"] is True
    assert result["human_approval_required"] is False
    assert result["decision"] == "LIMITED_AUTOMATION"
