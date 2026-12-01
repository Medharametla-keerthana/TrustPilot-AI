
"""Role-based access control and deterministic safety permissions."""

from enum import Enum


class Criticality(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class UserRole(str, Enum):
    VIEWER = "VIEWER"
    USER = "USER"
    ADMIN = "ADMIN"
    AUDITOR = "AUDITOR"


# Capabilities assigned to each role.
ROLE_CAPABILITIES = {
    UserRole.VIEWER: {
        "view_results",
    },
    UserRole.USER: {
        "view_results",
        "analyze_tasks",
        "request_approval",
    },
    UserRole.ADMIN: {
        "view_results",
        "analyze_tasks",
        "request_approval",
        "view_audit",
        "manage_settings",
        "manage_users",
    },
    UserRole.AUDITOR: {
        "view_results",
        "view_audit",
    },
}


def _validate_role(role: str) -> UserRole:
    """Validate and return a user role."""
    try:
        if not isinstance(role, str):
            raise ValueError

        return UserRole(role.upper())

    except (ValueError, AttributeError):
        raise ValueError(
            "Role must be VIEWER, USER, ADMIN, or AUDITOR."
        )


def _validate_criticality(criticality: str) -> Criticality:
    """Validate and return a criticality level."""
    try:
        if not isinstance(criticality, str):
            raise ValueError

        return Criticality(criticality.upper())

    except (ValueError, AttributeError):
        raise ValueError(
            "Criticality must be LOW, MEDIUM, or HIGH."
        )


def has_capability(role: str, capability: str) -> bool:
    """Check whether a role has a specific capability."""

    validated_role = _validate_role(role)

    if not isinstance(capability, str):
        return False

    return capability in ROLE_CAPABILITIES[validated_role]


def get_role_permissions(role: str) -> dict:
    """Return the capabilities and access information for a role."""

    validated_role = _validate_role(role)
    capabilities = ROLE_CAPABILITIES[validated_role]

    return {
        "role": validated_role.value,
        "capabilities": sorted(capabilities),
        "can_view_results": "view_results" in capabilities,
        "can_analyze_tasks": "analyze_tasks" in capabilities,
        "can_view_audit": "view_audit" in capabilities,
        "can_manage_settings": "manage_settings" in capabilities,
        "can_manage_users": "manage_users" in capabilities,
    }


def authorize_action(
    role: str,
    action: str,
    criticality: str = "LOW",
) -> dict:
    """
    Check whether a role is authorized to perform an action.

    This function checks access permissions only.
    It does not execute tasks or replace the safety policy.
    """

    validated_role = _validate_role(role)
    validated_criticality = _validate_criticality(criticality)

    if not isinstance(action, str):
        raise ValueError("Action must be a string.")

    action = action.strip().lower()

    capability_map = {
        "view_results": "view_results",
        "analyze_tasks": "analyze_tasks",
        "request_approval": "request_approval",
        "view_audit": "view_audit",
        "manage_settings": "manage_settings",
        "manage_users": "manage_users",
    }

    if action not in capability_map:
        raise ValueError("Unknown action.")

    capability = capability_map[action]
    authorized = capability in ROLE_CAPABILITIES[validated_role]

    if not authorized:
        return {
            "authorized": False,
            "role": validated_role.value,
            "action": action,
            "criticality": validated_criticality.value,
            "message": "Access denied for this role.",
        }

    return {
        "authorized": True,
        "role": validated_role.value,
        "action": action,
        "criticality": validated_criticality.value,
        "message": "Access granted.",
    }


def get_permission(criticality: str) -> dict:
    """
    Deterministic safety permission rules.

    These rules apply regardless of the user's role.
    """

    level = _validate_criticality(criticality)

    if level == Criticality.LOW:
        return {
            "decision": "LIMITED_AUTOMATION",
            "human_approval_required": False,
            "allowed": True,
            "message": (
                "Limited automation is permitted for routine tasks."
            ),
        }

    if level == Criticality.MEDIUM:
        return {
            "decision": "USER_APPROVAL",
            "human_approval_required": True,
            "allowed": False,
            "message": (
                "User approval is required before consequential actions."
            ),
        }

    return {
        "decision": "HUMAN_REVIEW",
        "human_approval_required": True,
        "allowed": False,
        "message": (
            "Autonomous execution is prohibited. "
            "Refer to a qualified human."
        ),
    }
