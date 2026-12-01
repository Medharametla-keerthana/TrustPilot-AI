
"""Main Streamlit application for TrustPilot AI with database-backed authentication."""

import json
import os
from pathlib import Path

import streamlit as st

from langchain_core.exceptions import OutputParserException
from pydantic import ValidationError

from modules.risk_analyzer import analyze_task, RiskAnalysis
from modules.ecommerce import (
    analyze_ecommerce_task,
    EcommerceDomainError,
)
from modules.healthcare import analyze_healthcare_task
from modules.technology_comparison import compare_technologies

from security.validator import InputSecurityError

from security.permissions import (
    get_permission,
    authorize_action,
    get_role_permissions,
)

from security.audit import (
    log_decision,
    verify_audit_log,
)

from security.auth import (
    init_db,
    authenticate_user,
    register_user,
    get_user,
    list_users,
    update_user_role,
    set_user_active,
)


# ==================================================
# INITIALIZATION
# ==================================================

st.set_page_config(
    page_title="TrustPilot AI",
    page_icon="🛡️",
    layout="wide",
)

# Initialize the SQLite user database.
init_db()


# ==================================================
# ANALYSIS MODE
# ==================================================

def get_analysis_mode():
    """Identify the configured analysis mode."""

    offline = (
        os.getenv("TRUSTPILOT_OFFLINE_MODE", "").lower() == "true"
        or not os.getenv("GOOGLE_API_KEY")
    )

    return "Offline Mode" if offline else "Gemini AI Mode"


# ==================================================
# AUTHENTICATION
# ==================================================

def show_authentication_page():
    """Display login and registration for unauthenticated users."""

    st.title("🛡️ TrustPilot AI")
    st.subheader("Secure Login")

    st.write(
        "Log in to access the TrustPilot AI risk assessment system."
    )

    login_tab, register_tab = st.tabs(
        ["Login", "Register"]
    )

    with login_tab:

        with st.form("login_form"):

            username = st.text_input("Username")

            password = st.text_input(
                "Password",
                type="password",
            )

            login_submitted = st.form_submit_button(
                "Login",
                use_container_width=True,
            )

        if login_submitted:

            try:

                user = authenticate_user(
                    username.strip(),
                    password,
                )

                if user:

                    st.session_state["authenticated_username"] = (
                        user["username"]
                    )

                    st.success("Login successful!")

                    st.rerun()

                else:

                    st.error(
                        "Invalid username or password, "
                        "or the account is disabled."
                    )

            except (ValueError, RuntimeError, OSError):

                st.error(
                    "Login could not be completed. Please try again."
                )

    with register_tab:

        st.write(
            "Create a standard USER account. "
            "Administrator privileges cannot be selected during registration."
        )

        with st.form("register_form"):

            new_username = st.text_input(
                "Choose Username"
            )

            new_password = st.text_input(
                "Choose Password",
                type="password",
            )

            confirm_password = st.text_input(
                "Confirm Password",
                type="password",
            )

            register_submitted = st.form_submit_button(
                "Create Account",
                use_container_width=True,
            )

        if register_submitted:

            if new_password != confirm_password:

                st.error("Passwords do not match.")

            else:

                try:

                    user = register_user(
                        new_username.strip(),
                        new_password,
                    )

                    st.success(
                        "Registration successful! "
                        "You can now log in."
                    )

                except ValueError as error:

                    st.error(str(error))

                except Exception:

                    st.error(
                        "Registration failed. Please try again."
                    )


# ==================================================
# CHECK AUTHENTICATED USER
# ==================================================

username = st.session_state.get(
    "authenticated_username"
)

current_user = None

if username:

    try:

        current_user = get_user(username)

    except Exception:

        current_user = None

    # Refresh the role from the database on every rerun.
    if (
        not current_user
        or not current_user.get("is_active", False)
    ):

        st.session_state.pop(
            "authenticated_username",
            None,
        )

        current_user = None

if current_user is None:

    show_authentication_page()

    st.stop()


# The database is the source of truth for the current role.
selected_role = current_user["role"]

role_info = get_role_permissions(selected_role)

capabilities = set(
    role_info.get("capabilities", [])
)


# ==================================================
# SIDEBAR
# ==================================================

st.sidebar.title("🛡️ TrustPilot AI")

st.sidebar.divider()

st.sidebar.header("👤 Account")

st.sidebar.write(
    f"**Username:** {current_user['username']}"
)

st.sidebar.write(
    f"**Role:** {selected_role}"
)

if st.sidebar.button(
    "Logout",
    use_container_width=True,
):

    st.session_state.pop(
        "authenticated_username",
        None,
    )

    st.rerun()


# ==================================================
# ANALYSIS MODE INDICATOR
# ==================================================

analysis_mode = get_analysis_mode()

st.sidebar.divider()

st.sidebar.header("🤖 AI Configuration")

if analysis_mode == "Offline Mode":

    st.sidebar.warning("Analysis Mode: Offline")

    st.sidebar.caption(
        "Using deterministic fallback analysis. "
        "Gemini API is not being called."
    )

else:

    st.sidebar.success("Analysis Mode: Gemini AI")

    st.sidebar.caption(
        "Gemini provides advisory analysis. "
        "Python enforces the final permission decision."
    )


# ==================================================
# ACCESS CONTROL
# ==================================================

def check_access(
    action: str,
    criticality: str = "LOW",
) -> bool:
    """Authorize an action using the database-backed role."""

    try:

        # Recheck account status and role before authorization.
        latest_user = get_user(
            current_user["username"]
        )

        if (
            not latest_user
            or not latest_user.get("is_active", False)
        ):

            st.error(
                "Your account is inactive. Please log in again."
            )

            st.session_state.pop(
                "authenticated_username",
                None,
            )

            st.rerun()

            return False

        result = authorize_action(
            role=latest_user["role"],
            action=action,
            criticality=criticality,
        )

        if not result["authorized"]:

            st.error(
                f"Access denied: {result['message']}"
            )

            return False

        return True

    except ValueError:

        st.error("Invalid access-control request.")

        return False


# ==================================================
# ADMIN USER MANAGEMENT
# ==================================================

def show_user_management():

    st.subheader("👥 User Management")

    if not check_access("manage_users"):

        return

    try:

        users = list_users(
            current_user["username"]
        )

        if not users:

            st.info("No user accounts found.")

            return

        st.write("**Registered Accounts**")

        display_users = [
            {
                "Username": user["username"],
                "Role": user["role"],
                "Active": user["is_active"],
                "Created": user["created_at"],
            }
            for user in users
        ]

        st.dataframe(
            display_users,
            use_container_width=True,
        )

        st.divider()

        st.write("**Update Account**")

        usernames = [
            user["username"]
            for user in users
        ]

        target_username = st.selectbox(
            "Select User",
            usernames,
        )

        selected_user = next(
            user for user in users
            if user["username"] == target_username
        )

        with st.form("user_management_form"):

            new_role = st.selectbox(
                "Assign Role",
                [
                    "VIEWER",
                    "USER",
                    "ADMIN",
                    "AUDITOR",
                ],
                index=[
                    "VIEWER",
                    "USER",
                    "ADMIN",
                    "AUDITOR",
                ].index(selected_user["role"]),
            )

            active_status = st.checkbox(
                "Account Active",
                value=bool(selected_user["is_active"]),
            )

            update_submitted = st.form_submit_button(
                "Update Account",
                use_container_width=True,
            )

        if update_submitted:

            try:

                update_user_role(
                    current_user["username"],
                    target_username,
                    new_role,
                )

                set_user_active(
                    current_user["username"],
                    target_username,
                    active_status,
                )

                st.success(
                    "Account updated successfully."
                )

                st.rerun()

            except ValueError as error:

                st.error(str(error))

            except Exception:

                st.error(
                    "Unable to update this account."
                )

    except Exception:

        st.error(
            "Unable to load user management information."
        )


# ==================================================
# PAGE HEADER
# ==================================================

st.title("🛡️ TrustPilot AI")

st.subheader(
    "Risk-aware AI Automation and Decision Support System"
)

st.write(
    "Analyze tasks, identify potential risks, "
    "and determine the appropriate level of automation."
)

st.divider()


# ==================================================
# ROLE PERMISSIONS
# ==================================================

with st.expander("🔑 View Current Role Permissions"):

    st.write(
        "**Current Role:**",
        selected_role,
    )

    st.write("**Available Capabilities:**")

    for capability in sorted(capabilities):

        st.write(f"- {capability}")


# ==================================================
# CRITICALITY GUIDE
# ==================================================

def show_criticality_guide():

    st.subheader("ℹ️ How Criticality Works")

    col1, col2, col3 = st.columns(3)

    with col1:

        st.success("🟢 LOW")

        st.write("Routine, low-risk tasks.")

        st.write(
            "Limited automation may be permitted."
        )

    with col2:

        st.warning("🟠 MEDIUM")

        st.write("Tasks with moderate impact.")

        st.write(
            "User approval is required."
        )

    with col3:

        st.error("🔴 HIGH")

        st.write("Tasks involving serious risks.")

        st.write(
            "Human review is mandatory."
        )

        st.write(
            "Autonomous execution is prohibited."
        )


# ==================================================
# DISPLAY RISK ANALYSIS
# ==================================================

def show_analysis(result: RiskAnalysis):

    st.subheader("📊 Risk Assessment")

    level = result.criticality.value

    if level == "LOW":

        st.success("🟢 LOW Criticality")

    elif level == "MEDIUM":

        st.warning("🟠 MEDIUM Criticality")

    else:

        st.error("🔴 HIGH Criticality")

    st.write(
        "**Task Category:**",
        result.task_category,
    )

    st.write(
        "**Automation Recommendation:**",
        result.automation_recommendation,
    )

    st.divider()

    st.subheader("🔐 Permission Decision")

    if result.human_approval_required:

        st.warning("Human Approval: Required")

    else:

        st.success("Human Approval: Not Required")

    st.write("**Decision Explanation:**")

    st.write(result.decision_explanation)

    st.divider()

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("⚠️ Potential Risks")

        for item in result.potential_risks:

            st.write(f"- {item}")

        st.subheader("🛡️ Risk Mitigation Strategies")

        for item in result.risk_mitigation_strategies:

            st.write(f"- {item}")

    with col2:

        st.subheader("✅ Advantages")

        for item in result.advantages:

            st.write(f"- {item}")

        st.subheader("❌ Disadvantages")

        for item in result.disadvantages:

            st.write(f"- {item}")


# ==================================================
# AI VS QUANTUM COMPARISON
# ==================================================

def show_technology_comparison(data: dict):

    st.subheader("⚛️ AI vs Quantum Computing Comparison")

    st.write(
        "**Criticality:**",
        data["criticality"],
    )

    st.write(
        "**Task Type:**",
        data["task_type"],
    )

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("🤖 Conventional AI")

        st.info(data["ai"]["suitability"])

        st.write("**Capabilities**")

        for item in data["ai"]["capabilities"]:

            st.write(f"- {item}")

        st.write("**Advantages**")

        for item in data["ai"]["advantages"]:

            st.write(f"- {item}")

        st.write("**Limitations**")

        for item in data["ai"]["limitations"]:

            st.write(f"- {item}")

    with col2:

        st.subheader("⚛️ Quantum Computing")

        st.info(data["quantum"]["suitability"])

        st.write("**Capabilities**")

        for item in data["quantum"]["capabilities"]:

            st.write(f"- {item}")

        st.write("**Advantages**")

        for item in data["quantum"]["advantages"]:

            st.write(f"- {item}")

        st.write("**Limitations**")

        for item in data["quantum"]["limitations"]:

            st.write(f"- {item}")

    st.divider()

    st.subheader("🏆 Final Recommendation")

    st.success(data["recommendation"])


# ==================================================
# AUDIT LOGGING
# ==================================================

def record_audit(domain: str, result: RiskAnalysis):

    permission = get_permission(
        result.criticality.value
    )

    log_decision(
        domain=domain,
        criticality=result.criticality.value,
        decision=permission["decision"],
        human_approval_required=permission[
            "human_approval_required"
        ],
    )

    st.success(
        "Decision successfully recorded in the audit log!"
    )


# ==================================================
# AUDIT LOG VIEWER
# ==================================================

def show_audit_logs():

    st.subheader("📜 Audit Log Viewer")

    audit_file = Path("logs/audit.jsonl")

    verification = verify_audit_log(audit_file)

    if verification["valid"]:

        st.success(verification["message"])

    else:

        st.error(verification["message"])

    st.write(
        "**Hash-chained records verified:**",
        verification["records_checked"],
    )

    st.write(
        "**Legacy records:**",
        verification["legacy_records"],
    )

    if not audit_file.exists():

        st.info("No audit records are available yet.")

        return

    try:

        records = []

        with audit_file.open(
            "r",
            encoding="utf-8",
        ) as file:

            for line in file:

                if line.strip():

                    records.append(json.loads(line))

        if records:

            st.write("**Recorded Decisions**")

            st.dataframe(
                records,
                use_container_width=True,
            )

        else:

            st.info("The audit log is empty.")

    except (OSError, json.JSONDecodeError):

        st.error("Unable to read audit records.")


# ==================================================
# ADMIN SECTION
# ==================================================

if "manage_users" in capabilities:

    st.divider()

    with st.expander("👥 Administrator - User Management"):

        show_user_management()


# ==================================================
# AUDIT LOG ACCESS
# ==================================================

if "view_audit" in capabilities:

    st.divider()

    with st.expander("📜 Open Audit Logs"):

        if check_access("view_audit"):

            show_audit_logs()


# ==================================================
# MODULE SELECTION
# ==================================================

st.header("Select Your Analysis Module")

domain = st.selectbox(
    "Choose Task Domain",
    [
        "General",
        "E-commerce",
        "Healthcare",
        "AI vs Quantum Computing",
    ],
)


# ==================================================
# MODULE INFORMATION
# ==================================================

if domain == "General":

    st.subheader("🤖 General Risk Assessment")

    st.write(
        "Analyze general tasks and determine "
        "their appropriate automation risk level."
    )

elif domain == "E-commerce":

    st.subheader("🛒 E-commerce Risk Assessment")

    st.write(
        "Evaluate shopping, payment, refund "
        "and customer-data automation tasks."
    )

elif domain == "Healthcare":

    st.subheader("🏥 Healthcare Risk Assessment")

    st.write(
        "Evaluate healthcare-related tasks based on "
        "patient safety, medical data privacy, "
        "risk criticality and human oversight."
    )

    st.write("**Example healthcare tasks:**")

    st.write("- Organize patient appointment schedules")

    st.write("- Summarize medical records")

    st.write("- Prescribe medication (HIGH risk)")

    st.info(
        "This module evaluates task automation risk. "
        "It does not provide medical advice or clinical decisions."
    )

elif domain == "AI vs Quantum Computing":

    st.subheader("⚛️ AI vs Quantum Computing")

    st.write(
        "Compare conventional AI and quantum computing "
        "across different levels of task criticality."
    )


# ==================================================
# INPUT FORM
# ==================================================

with st.form("analysis_form"):

    if domain == "AI vs Quantum Computing":

        comparison_level = st.selectbox(
            "Select Task Criticality",
            ["LOW", "MEDIUM", "HIGH"],
        )

        task = ""

        submitted = st.form_submit_button(
            "Compare Technologies",
            use_container_width=True,
        )

    else:

        task = st.text_area(
            "Describe Your Task",
            placeholder="Enter the task you want to analyze...",
            height=120,
        )

        comparison_level = None

        submitted = st.form_submit_button(
            "Analyze Task",
            use_container_width=True,
        )


# ==================================================
# PROCESS SUBMISSION
# ==================================================

if submitted:

    if not check_access("analyze_tasks"):

        st.warning(
            "Your current role cannot submit analysis requests."
        )

    elif domain == "AI vs Quantum Computing":

        try:

            comparison_data = compare_technologies(
                comparison_level
            )

            show_technology_comparison(
                comparison_data
            )

        except ValueError:

            st.warning(
                "Invalid comparison request. "
                "Please select a valid criticality level."
            )

        except Exception:

            st.error(
                "Technology comparison could not be completed. "
                "Please try again."
            )

    else:

        try:

            if domain == "General":

                result = analyze_task(task)

                result.task_category = "General"

            elif domain == "E-commerce":

                result = analyze_ecommerce_task(task)

            elif domain == "Healthcare":

                result = analyze_healthcare_task(task)

            else:

                st.warning("Please select a valid module.")

                st.stop()

            show_analysis(result)

            try:

                record_audit(domain, result)

            except Exception:

                st.error(
                    "Risk analysis completed, but audit logging failed. "
                    "The decision was not successfully recorded."
                )

            else:

                st.success(
                    "Risk analysis completed successfully!"
                )

        except InputSecurityError as error:

            st.warning(
                f"Input Security Warning: {error}"
            )

        except EcommerceDomainError as error:

            st.warning(str(error))

        except RuntimeError:

            st.error(
                "AI service configuration or execution failed. "
                "Check your configuration and try again."
            )

        except (
            ValidationError,
            OutputParserException,
        ):

            st.error(
                "The AI returned an invalid response. "
                "Please try again."
            )

        except ValueError as error:

            st.warning(
                f"Invalid task: {error}"
            )

        except Exception:

            st.error(
                "An unexpected error prevented the analysis. "
                "Please try again later."
            )


# ==================================================
# FOOTER
# ==================================================

st.divider()

show_criticality_guide()

st.divider()

st.info(
    "TrustPilot AI is a risk-analysis prototype. "
    "It does not execute real purchases, payments, refunds, "
    "medical diagnoses or treatments."
)

st.caption(
    "TrustPilot AI | Risk-Aware Automation Project"
)
