"""TrustPilot AI Streamlit interface.

The UI is intentionally kept as a thin layer over the existing authentication,
authorization, analysis, and audit modules.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import streamlit as st
from langchain_core.exceptions import OutputParserException
from pydantic import ValidationError

from modules.ecommerce import EcommerceDomainError, analyze_ecommerce_task
from modules.healthcare import analyze_healthcare_task
from modules.risk_analyzer import RiskAnalysis, analyze_task
from modules.technology_comparison import compare_technologies
from security.audit import log_decision, verify_audit_log
from security.auth import (
    authenticate_user,
    get_user,
    init_db,
    list_users,
    register_user,
    set_user_active,
    update_user_role,
)
from security.permissions import (
    authorize_action,
    get_permission,
    get_role_permissions,
)
from security.validator import InputSecurityError


# ---------------------------------------------------------------------------
# Page setup and design system
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="TrustPilot AI | Governance Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

init_db()

st.markdown(
    """
    <style>
    :root {
      --navy: #071426; --navy-2: #0b1d34; --blue: #2677f5;
      --blue-soft: #eaf2ff; --ink: #14233b; --muted: #68778d;
      --line: #e4eaf2; --surface: #ffffff; --canvas: #f4f7fb;
    }
    html, body, [class*="css"] { font-family: 'Aptos', 'Segoe UI', 'Inter', sans-serif; }
    .stApp { background: var(--canvas); color: var(--ink); }
    [data-testid="stHeader"] { background: rgba(244,247,251,.88); }
    [data-testid="stSidebar"] { background: linear-gradient(180deg,#071426 0%,#0b1d34 100%); border-right: 1px solid #18304d; }
    [data-testid="stSidebar"] * { color: #e8eef8; }
    [data-testid="stSidebar"] [data-testid="stRadio"] label { border-radius: 9px; padding: .42rem .55rem; }
    [data-testid="stSidebar"] [data-testid="stRadio"] label:hover { background: rgba(255,255,255,.08); }
    [data-testid="stSidebar"] [data-testid="stAlert"] [data-testid="stMarkdownContainer"] * { color: #17314f !important; }
    [data-testid="stSidebar"] .stButton > button { background: #2677f5 !important; border: 1px solid #4b91ff !important; color: #ffffff !important; }
    [data-testid="stSidebar"] .stButton > button * { color: #ffffff !important; }
    [data-testid="stSidebar"] .stButton > button:hover { background: #1765df !important; border-color: #78adff !important; }
    [data-testid="stMain"] .block-container { max-width: 1440px; padding-top: 2rem; padding-bottom: 3rem; }
    h1,h2,h3 { font-family: 'Aptos Display', 'Segoe UI', 'Inter', sans-serif; letter-spacing: -.025em; color: #10213a; }
    h1 { font-size: clamp(1.7rem,2.4vw,2.35rem) !important; font-weight: 800 !important; }
    h2 { font-size: 1.38rem !important; font-weight: 700 !important; }
    h3 { font-size: 1.04rem !important; font-weight: 700 !important; }
    p, li { color: #52637a; }
    [data-testid="stMetric"] { background: white; border: 1px solid var(--line); padding: 1rem 1.15rem; border-radius: 14px; box-shadow: 0 4px 16px rgba(19,43,77,.04); }
    [data-testid="stMetricLabel"] { color: #68778d; }
    [data-testid="stMetricValue"] { color: #10213a; font-family: 'Aptos Display', 'Segoe UI', sans-serif; }
    div[data-testid="stForm"], div[data-testid="stExpander"] { border: 1px solid var(--line); border-radius: 14px; background: white; }
    div[data-testid="stForm"] { padding: 1.2rem; }
    div[data-testid="stExpander"] summary { font-weight: 700; font-size: 1rem; color: #10213a; }
    .stButton > button, .stFormSubmitButton > button { border-radius: 9px; min-height: 2.7rem; font-weight: 700; transition: all .16s ease; }
    .stButton > button[kind="primary"], .stFormSubmitButton > button[kind="primary"] { background: var(--blue); border-color: var(--blue); }
    .stButton > button:hover, .stFormSubmitButton > button:hover { transform: translateY(-1px); box-shadow: 0 7px 18px rgba(38,119,245,.16); }
    .stTextInput input, .stTextArea textarea, [data-baseweb="select"] > div { border-radius: 9px !important; }
    .tp-brand { display:flex; align-items:center; gap:.7rem; padding:.35rem 0 1rem; }
    .tp-mark { display:grid; place-items:center; width:38px;height:38px; border-radius:12px; background:linear-gradient(135deg,#36a3ff,#2864ea); color:white; font-size:19px; box-shadow:0 6px 20px #1673e755; }
    .tp-name { font-family:'Aptos Display','Segoe UI',sans-serif; font-size:1.04rem; font-weight:800; letter-spacing:-.03em; color:white; }
    .tp-kicker { color:#71829a; text-transform:uppercase; font-size:.72rem; letter-spacing:.12em; font-weight:700; margin-bottom:.35rem; }
    .tp-hero { border-radius:18px; padding:1.6rem 1.8rem; color:white; background:radial-gradient(circle at 90% 10%,#236bd655,transparent 27%),linear-gradient(120deg,#091a30,#102b4b); border:1px solid #193656; margin-bottom:1.2rem; }
    .tp-hero h1,.tp-hero p { color:white !important; }
    .tp-hero p { opacity:.78; margin-bottom:0; max-width:760px; }
    .tp-card { height:100%; background:white; border:1px solid var(--line); border-radius:15px; padding:1.2rem 1.25rem; box-shadow:0 5px 18px rgba(19,43,77,.045); }
    .tp-card-title { color:#152943; font-family:'Aptos Display','Segoe UI',sans-serif; font-weight:750; font-size:1.02rem; margin-bottom:.35rem; }
    .tp-card-copy { color:#34445c !important; line-height:1.6; font-size:1rem; font-weight:500; }
    .tp-dash-copy { color:#34445c !important; line-height:1.55; font-size:.98rem; font-weight:500; margin:.45rem 0 .85rem; }
    .tp-access-note { color:#163b67 !important; background:#eaf2ff; border:1px solid #c9dcfb; border-radius:9px; padding:.65rem .75rem; font-size:.9rem; line-height:1.45; font-weight:700; }
    .tp-permissions { color:#12243c; font-size:1.04rem; line-height:1.7; }
    .tp-permissions-heading { color:#10213a !important; font-family:'Aptos Display','Segoe UI',sans-serif; font-size:1.25rem; line-height:1.3; font-weight:800; margin-bottom:.85rem; }
    .tp-permissions-eyebrow { color:#2677f5 !important; font-size:.72rem; letter-spacing:.12em; text-transform:uppercase; font-weight:800; margin-bottom:.25rem; }
    .tp-role-badge { display:inline-block; color:#123b70; background:#eaf2ff; border:1px solid #c6dcff; border-radius:999px; padding:.35rem .7rem; font-size:.95rem; font-weight:800; }
    .tp-permission-row { margin:.25rem 0 .8rem; }
    .tp-permission-label { color:#172b45; font-weight:800; margin-right:.45rem; }
    .tp-permission-value { color:#10213a; font-weight:700; }
    .tp-permission-chip { display:inline-block; color:#123b70; background:#edf4ff; border:1px solid #d1e2fb; border-radius:7px; padding:.25rem .5rem; margin:.15rem .25rem .15rem 0; font-size:.91rem; font-weight:700; }
    .tp-label { display:inline-block; font-size:.72rem; font-weight:800; letter-spacing:.08em; padding:.28rem .58rem; border-radius:999px; margin-bottom:.7rem; }
    .risk-low { color:#087a59;background:#e4f7ef; }
    .risk-medium { color:#9a5b00;background:#fff3d8; }
    .risk-high { color:#b42335;background:#ffe8eb; }
    .tp-result { padding:1.3rem 1.4rem; background:white; border:1px solid var(--line); border-left:5px solid var(--blue); border-radius:14px; box-shadow:0 5px 18px rgba(19,43,77,.045); margin:.6rem 0 1rem; }
    .tp-result.low { border-left-color:#14a879; } .tp-result.medium { border-left-color:#e99a16; } .tp-result.high { border-left-color:#df4355; }
    .tp-result-level { font-family:'Aptos Display','Segoe UI',sans-serif; font-size:1.32rem; font-weight:800; color:#14233b; }
    .tp-subtle { color:#718096; font-size:.86rem; }
    .tp-callout { padding:1rem 1.15rem; border-radius:12px; background:#eef5ff; border:1px solid #d7e6ff; color:#25466f; }
    .tp-divider { height:1px;background:#e7edf4;margin:1.2rem 0; }
    @media (max-width: 760px) { [data-testid="stMain"] .block-container { padding:1rem .8rem 2rem; } .tp-hero { padding:1.2rem; } }
    </style>
    """,
    unsafe_allow_html=True,
)


def get_analysis_mode() -> str:
    """Return the active analysis mode without exposing secrets."""
    offline = (
        os.getenv("TRUSTPILOT_OFFLINE_MODE", "").lower() == "true"
        or not os.getenv("GOOGLE_API_KEY")
    )
    return "Offline Mode" if offline else "Gemini AI Mode"


def _html(value: object) -> str:
    """Escape text before placing it in a small HTML presentation block."""
    import html

    return html.escape(str(value))


def _hero(title: str, subtitle: str, eyebrow: str = "TRUSTPILOT AI") -> None:
    st.markdown(
        f'<div class="tp-hero"><div class="tp-kicker">{_html(eyebrow)}</div>'
        f'<h1>{_html(title)}</h1><p>{_html(subtitle)}</p></div>',
        unsafe_allow_html=True,
    )


def _card(title: str, body: str, label: str | None = None, style: str = "") -> None:
    badge = f'<div class="tp-label {style}">{_html(label)}</div>' if label else ""
    st.markdown(
        f'<div class="tp-card">{badge}<div class="tp-card-title">{_html(title)}</div>'
        f'<div class="tp-card-copy">{_html(body)}</div></div>',
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Authentication, preserved from the original application flow
# ---------------------------------------------------------------------------

def show_authentication_page() -> None:
    """Render login and standard-user registration."""
    left, right = st.columns([1.05, 1], gap="large")
    with left:
        _hero("Trust, safety, and oversight for AI workflows", "A secure workspace for evaluating automation risk, documenting decisions, and keeping people in control.", "AI GOVERNANCE CONSOLE")
        st.markdown("### Built for accountable decisions")
        st.write("Structured risk analysis, deterministic policy enforcement, and verifiable audit records in one place.")
        a, b = st.columns(2)
        with a:
            _card("Policy first", "Python permission rules remain authoritative over advisory model output.")
        with b:
            _card("Privacy aware", "Audit events record decisions without retaining the submitted task text.")
    with right:
        st.markdown("### Sign in to your workspace")
        st.caption("Use your account or create a standard USER account.")
        login_tab, register_tab = st.tabs(["Sign in", "Create account"])
        with login_tab:
            with st.form("login_form"):
                username = st.text_input("Username", autocomplete="username")
                password = st.text_input("Password", type="password", autocomplete="current-password")
                submitted = st.form_submit_button("Sign in", type="primary", use_container_width=True)
            if submitted:
                try:
                    user = authenticate_user(username.strip(), password)
                    if user:
                        st.session_state["authenticated_username"] = user["username"]
                        st.success("Signed in successfully.")
                        st.rerun()
                    st.error("The username or password is invalid, or this account is inactive.")
                except (ValueError, RuntimeError, OSError):
                    st.error("Sign in could not be completed. Please try again.")
        with register_tab:
            with st.form("register_form"):
                new_username = st.text_input("Choose username", autocomplete="username")
                new_password = st.text_input("Create password", type="password", autocomplete="new-password")
                confirm_password = st.text_input("Confirm password", type="password", autocomplete="new-password")
                create = st.form_submit_button("Create account", type="primary", use_container_width=True)
            if create:
                if new_password != confirm_password:
                    st.error("The passwords do not match.")
                else:
                    try:
                        register_user(new_username.strip(), new_password)
                        st.success("Account created. Sign in to continue.")
                    except ValueError as error:
                        st.error(str(error))
                    except Exception:
                        st.error("Account creation failed. Please try again.")


username = st.session_state.get("authenticated_username")
current_user = None
if username:
    try:
        current_user = get_user(username)
    except Exception:
        current_user = None
    if not current_user or not current_user.get("is_active", False):
        st.session_state.pop("authenticated_username", None)
        current_user = None

if current_user is None:
    show_authentication_page()
    st.stop()

selected_role = current_user["role"]
role_info = get_role_permissions(selected_role)
capabilities = set(role_info.get("capabilities", []))


def check_access(action: str, criticality: str = "LOW") -> bool:
    """Recheck active account and authorize against the latest DB role."""
    try:
        latest_user = get_user(current_user["username"])
        if not latest_user or not latest_user.get("is_active", False):
            st.error("Your account is inactive. Sign in again to continue.")
            st.session_state.pop("authenticated_username", None)
            st.rerun()
            return False
        result = authorize_action(latest_user["role"], action, criticality)
        if not result["authorized"]:
            st.error(f"Access denied: {result['message']}")
            return False
        return True
    except ValueError:
        st.error("Invalid access-control request.")
        return False


# ---------------------------------------------------------------------------
# Sidebar navigation and role gated views
# ---------------------------------------------------------------------------

analysis_mode = get_analysis_mode()
nav_items = ["Dashboard"]
if "analyze_tasks" in capabilities:
    nav_items += ["General Risk Assessment", "E-commerce Risk Assessment", "Healthcare Risk Assessment", "AI vs Quantum Comparison"]
if "view_audit" in capabilities:
    nav_items.append("Audit Logs")
if "manage_users" in capabilities:
    nav_items.append("User Management")

st.sidebar.markdown(
    '<div class="tp-brand"><div class="tp-mark">✦</div><div class="tp-name">TrustPilot AI</div></div>',
    unsafe_allow_html=True,
)
st.sidebar.caption("AI GOVERNANCE · RISK OPERATIONS")
st.sidebar.divider()
st.sidebar.markdown("**WORKSPACE**")
page = st.sidebar.radio("Navigation", nav_items, label_visibility="collapsed", key="primary_navigation")
st.sidebar.divider()
st.sidebar.markdown("**ACCOUNT**")
st.sidebar.write(f"{current_user['username']}  ·  {selected_role}")
if analysis_mode == "Offline Mode":
    st.sidebar.warning("Offline analysis")
    st.sidebar.caption("Deterministic fallback active. Gemini is not being called.")
else:
    st.sidebar.success("Gemini advisory analysis")
    st.sidebar.caption("Python policy controls the final permission decision.")
if st.sidebar.button("Log out", use_container_width=True):
    st.session_state.pop("authenticated_username", None)
    st.session_state.pop("primary_navigation", None)
    st.rerun()


# ---------------------------------------------------------------------------
# Existing interfaces, presented with the new design
# ---------------------------------------------------------------------------

def show_user_management() -> None:
    """ADMIN-only user administration, protected by the existing RBAC API."""
    if not check_access("manage_users"):
        return
    try:
        users = list_users(current_user["username"])
        if not users:
            st.info("There are no user accounts to display yet.")
            return
        st.dataframe(
            [{"Username": u["username"], "Role": u["role"], "Active": bool(u["is_active"]), "Created": u["created_at"]} for u in users],
            use_container_width=True,
            hide_index=True,
        )
        st.markdown("#### Update account access")
        by_name = {u["username"]: u for u in users}
        target = st.selectbox("Account", list(by_name))
        selected = by_name[target]
        roles = ["VIEWER", "USER", "ADMIN", "AUDITOR"]
        with st.form("user_management_form"):
            new_role = st.selectbox("Role", roles, index=roles.index(selected["role"]))
            active = st.toggle("Account active", value=bool(selected["is_active"]))
            submitted = st.form_submit_button("Save account changes", type="primary")
        if submitted:
            try:
                update_user_role(current_user["username"], target, new_role)
                set_user_active(current_user["username"], target, active)
                st.success(f"Access for {target} was updated.")
                st.rerun()
            except ValueError as error:
                st.error(str(error))
            except Exception:
                st.error("Unable to update this account.")
    except Exception:
        st.error("Unable to load user management information.")


def show_analysis(result: RiskAnalysis) -> None:
    """Render the complete structured risk result."""
    level = result.criticality.value
    style = level.lower()
    label_style = {"LOW": "risk-low", "MEDIUM": "risk-medium", "HIGH": "risk-high"}[level]
    st.markdown(
        f'<div class="tp-result {style}"><div class="tp-label {label_style}">{level} RISK</div>'
        f'<div class="tp-result-level">{_html(result.task_category)} assessment</div>'
        f'<div class="tp-subtle">Python policy decision: {_html(get_permission(level)["decision"])}</div></div>',
        unsafe_allow_html=True,
    )
    col1, col2 = st.columns([1.3, 1], gap="large")
    with col1:
        st.markdown("#### Decision rationale")
        st.write(result.decision_explanation)
        st.markdown("#### Recommended handling")
        st.info(result.automation_recommendation)
    with col2:
        st.markdown("#### Oversight")
        st.metric("Human approval", "Required" if result.human_approval_required else "Not required")
        st.caption("This assessment is advisory. The system does not execute the task.")
    st.markdown("#### Assessment details")
    risk_col, benefit_col = st.columns(2, gap="large")
    with risk_col:
        with st.container(border=True):
            st.markdown("##### Potential risks")
            st.markdown("\n".join(f"- {item}" for item in result.potential_risks))
            st.markdown("##### Mitigation strategies")
            st.markdown("\n".join(f"- {item}" for item in result.risk_mitigation_strategies))
    with benefit_col:
        with st.container(border=True):
            st.markdown("##### Advantages")
            st.markdown("\n".join(f"- {item}" for item in result.advantages))
            st.markdown("##### Limitations")
            st.markdown("\n".join(f"- {item}" for item in result.disadvantages))


def show_technology_comparison(data: dict) -> None:
    """Render both technology cards, a compact comparison table, and guidance."""
    st.caption(f"{data['task_type']} · {data['criticality']} criticality")
    left, right = st.columns(2, gap="large")
    for column, key, title in ((left, "ai", "Conventional AI"), (right, "quantum", "Quantum computing")):
        with column:
            with st.container(border=True):
                st.markdown(f"#### {title}")
                st.markdown(f"**Suitability:** {data[key]['suitability']}")
                st.markdown("**Capabilities**")
                st.markdown("\n".join(f"- {x}" for x in data[key]["capabilities"]))
                st.markdown("**Advantages**")
                st.markdown("\n".join(f"- {x}" for x in data[key]["advantages"]))
                st.markdown("**Limitations**")
                st.markdown("\n".join(f"- {x}" for x in data[key]["limitations"]))
    st.markdown("#### At a glance")
    st.dataframe(
        [{"Dimension": "Suitability", "Conventional AI": data["ai"]["suitability"], "Quantum computing": data["quantum"]["suitability"]},
         {"Dimension": "Capabilities", "Conventional AI": "; ".join(data["ai"]["capabilities"]), "Quantum computing": "; ".join(data["quantum"]["capabilities"])},
         {"Dimension": "Limitations", "Conventional AI": "; ".join(data["ai"]["limitations"]), "Quantum computing": "; ".join(data["quantum"]["limitations"])}],
        use_container_width=True, hide_index=True,
    )
    st.markdown("#### Recommendation")
    st.info(data["recommendation"])


def record_audit(domain: str, result: RiskAnalysis) -> None:
    """Preserve privacy-conscious audit events and existing function API."""
    permission = get_permission(result.criticality.value)
    log_decision(
        domain=domain,
        criticality=result.criticality.value,
        decision=permission["decision"],
        human_approval_required=permission["human_approval_required"],
    )


def show_audit_logs() -> None:
    """Show verified audit status and actual stored records."""
    if not check_access("view_audit"):
        return
    audit_file = Path("logs/audit.jsonl")
    verification = verify_audit_log(audit_file)
    records: list[dict] = []
    if audit_file.exists():
        try:
            with audit_file.open("r", encoding="utf-8") as file:
                records = [json.loads(line) for line in file if line.strip()]
        except (OSError, json.JSONDecodeError):
            st.error("Unable to read the audit records.")
    total = len(records)
    valid_text = "Verified" if verification["valid"] else "Integrity issue"
    stat_a, stat_b, stat_c = st.columns(3)
    stat_a.metric("Integrity status", valid_text)
    stat_b.metric("Total records", total)
    stat_c.metric("Hash-chained", verification["records_checked"])
    if verification["valid"]:
        st.success(verification["message"])
    else:
        st.error(f"Audit integrity check failed: {verification['message']}")
    if verification["legacy_records"]:
        st.warning(f"{verification['legacy_records']} legacy record(s) predate hash chaining and are not fully integrity protected.")
    if not records:
        st.info("No audit events have been recorded yet. Completed risk assessments appear here.")
        return
    counts = {level: sum(1 for r in records if r.get("criticality") == level) for level in ("LOW", "MEDIUM", "HIGH")}
    st.markdown("#### Decision summary")
    metric_cols = st.columns(3)
    for col, level in zip(metric_cols, ("LOW", "MEDIUM", "HIGH")):
        col.metric(f"{level} decisions", counts[level])
    st.markdown("#### Recorded decisions")
    st.dataframe(records, use_container_width=True, hide_index=True)


def show_criticality_guide() -> None:
    """Explain the three deterministic permission levels."""
    st.markdown("#### Risk policy")
    a, b, c = st.columns(3, gap="medium")
    with a:
        _card("Routine and reversible", "Limited automation may be permitted within approved boundaries.", "LOW", "risk-low")
    with b:
        _card("Consequential workflows", "Human approval is required before consequential actions.", "MEDIUM", "risk-medium")
    with c:
        _card("High impact or safety critical", "Autonomous execution is prohibited; escalate to a qualified human.", "HIGH", "risk-high")


def _load_audit_counts() -> tuple[int, dict[str, int]]:
    """Return real counts from the current audit file; never synthesize stats."""
    path = Path("logs/audit.jsonl")
    counts = {level: 0 for level in ("LOW", "MEDIUM", "HIGH")}
    if not path.exists():
        return 0, counts
    try:
        with path.open("r", encoding="utf-8") as file:
            records = [json.loads(line) for line in file if line.strip()]
        for record in records:
            if isinstance(record, dict) and record.get("criticality") in counts:
                counts[record["criticality"]] += 1
        return len(records), counts
    except (OSError, json.JSONDecodeError):
        return 0, counts


# ---------------------------------------------------------------------------
# Dashboard and page content
# ---------------------------------------------------------------------------

def show_dashboard() -> None:
    _hero(f"Welcome, {current_user['username']}", "Monitor risk decisions, start an assessment, and keep AI workflows aligned with your organization’s policy.", "GOVERNANCE OVERVIEW")
    total, counts = _load_audit_counts()
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Recorded decisions", total)
    c2.metric("Low risk", counts["LOW"])
    c3.metric("Medium risk", counts["MEDIUM"])
    c4.metric("High risk", counts["HIGH"])
    st.markdown("#### Risk framework")
    show_criticality_guide()
    st.markdown("#### Start with a workflow")
    destinations = [
        ("General assessment", "Evaluate a task against the cross-domain risk policy.", "General Risk Assessment"),
        ("E-commerce", "Review order, payment, refund, and customer-data workflows.", "E-commerce Risk Assessment"),
        ("Healthcare", "Assess administrative and clinical workflow risk.", "Healthcare Risk Assessment"),
        ("Technology comparison", "Compare AI and quantum technology by risk level.", "AI vs Quantum Comparison"),
    ]
    grid = st.columns(2, gap="medium")
    for index, (title, body, target) in enumerate(destinations):
        with grid[index % 2]:
            with st.container(border=True):
                st.markdown(f"#### {title}")
                st.markdown(f'<div class="tp-dash-copy">{_html(body)}</div>', unsafe_allow_html=True)
                if target in nav_items:
                    st.button(
                        f"Open {title}",
                        key=f"quick_{index}",
                        use_container_width=True,
                        on_click=_navigate_to,
                        args=(target,),
                    )
                elif target not in nav_items:
                    st.markdown(
                        '<div class="tp-access-note">View-only access: your role can review results but cannot submit analyses.</div>',
                        unsafe_allow_html=True,
                    )
    st.markdown("#### How decisions are made")
    info1, info2 = st.columns(2, gap="medium")
    with info1:
        _card("AI advisory analysis", "When configured, Gemini produces a structured assessment. In offline mode, a conservative deterministic fallback remains available.")
    with info2:
        _card("Python policy enforcement", "Deterministic criticality floors and permission rules control the final approval recommendation. Submitted tasks are not executed.")
    capability_tags = "".join(
        f'<span class="tp-permission-chip">{_html(item)}</span>'
        for item in sorted(capabilities)
    ) or '<span class="tp-permission-chip">View only</span>'
    st.markdown(
        '<div class="tp-card tp-permissions">'
        '<div class="tp-permissions-eyebrow">Access control</div>'
        '<div class="tp-permissions-heading">Current role permissions</div>'
        '<div class="tp-permission-row"><span class="tp-permission-label">Role</span> '
        f'<span class="tp-role-badge">{_html(selected_role)}</span></div>'
        f'<div class="tp-permission-row"><div class="tp-permission-label">Capabilities</div>{capability_tags}</div>'
        '</div>',
        unsafe_allow_html=True,
    )


def _navigate_to(target: str) -> None:
    """Select a sidebar view through its callback-safe session state key."""
    st.session_state["primary_navigation"] = target


def show_assessment_page(domain: str) -> None:
    titles = {
        "General Risk Assessment": ("General risk assessment", "Assess task impact, reversibility, and appropriate oversight.", "General"),
        "E-commerce Risk Assessment": ("E-commerce risk assessment", "Review shopping, payments, refunds, orders, and customer data workflows.", "E-commerce"),
        "Healthcare Risk Assessment": ("Healthcare risk assessment", "Assess patient safety, sensitive data handling, and human oversight needs.", "Healthcare"),
    }
    title, subtitle, domain_value = titles[domain]
    _hero(title, subtitle, "RISK WORKSPACE")
    if domain_value == "Healthcare":
        st.info("This module evaluates automation risk. It does not provide diagnosis, treatment, or clinical advice.")
    with st.form(f"form_{domain_value.lower().replace('-', '_')}"):
        st.markdown("#### Describe the workflow")
        examples = {
            "General": "Example: Summarize internal meeting notes and list action items.",
            "E-commerce": "Example: Review a cancelled order and prepare a refund for staff approval.",
            "Healthcare": "Example: Organize appointment schedules without changing clinical records.",
        }
        task = st.text_area("Task description", placeholder=examples[domain_value], height=150, max_chars=4000, help="Do not include credentials or unnecessary sensitive personal information.")
        st.caption("Your original task is not written to the audit log.")
        submitted = st.form_submit_button("Analyze risk", type="primary", use_container_width=True)
    if submitted:
        if not check_access("analyze_tasks"):
            st.warning("Your role cannot submit analysis requests.")
            return
        try:
            with st.spinner("Evaluating risk and policy controls…"):
                if domain_value == "E-commerce":
                    result = analyze_ecommerce_task(task)
                elif domain_value == "Healthcare":
                    result = analyze_healthcare_task(task)
                else:
                    result = analyze_task(task)
                    result.task_category = "General"
            st.session_state["last_analysis"] = result.model_dump(mode="json")
            st.session_state["last_analysis_domain"] = domain_value
            show_analysis(result)
            try:
                record_audit(domain_value, result)
                st.success("Decision recorded in the integrity-checked audit log.")
            except Exception:
                st.error("The risk assessment completed, but the audit event could not be saved.")
        except InputSecurityError as error:
            st.warning(str(error))
        except EcommerceDomainError as error:
            st.warning(str(error))
        except RuntimeError:
            st.error("The analysis service could not be reached or configured. Check your API settings or use offline mode.")
        except (ValidationError, OutputParserException):
            st.error("The analysis response did not match the required structure. Please try again.")
        except ValueError as error:
            st.warning(f"Invalid task: {error}")
        except Exception as error:
            st.error("An unexpected error prevented the analysis.")
            st.caption(f"Error type: {type(error).__name__}")
    elif st.session_state.get("last_analysis_domain") == domain_value:
        with st.expander("View the most recent assessment"):
            try:
                show_analysis(RiskAnalysis.model_validate(st.session_state["last_analysis"]))
            except (KeyError, ValidationError):
                st.caption("No recent result is available.")


def show_comparison_page() -> None:
    _hero("AI vs quantum comparison", "Compare suitability, capabilities, and limitations for a selected risk context.", "TECHNOLOGY REVIEW")
    with st.form("technology_comparison_form"):
        level = st.selectbox("Task criticality", ["LOW", "MEDIUM", "HIGH"])
        submitted = st.form_submit_button("Compare technologies", type="primary", use_container_width=True)
    if submitted:
        if not check_access("analyze_tasks"):
            return
        try:
            data = compare_technologies(level)
            st.session_state["last_comparison"] = data
            show_technology_comparison(data)
        except ValueError as error:
            st.warning(str(error))
        except Exception:
            st.error("The technology comparison could not be completed.")
    elif "last_comparison" in st.session_state:
        with st.expander("View the most recent comparison"):
            show_technology_comparison(st.session_state["last_comparison"])


if page == "Dashboard":
    show_dashboard()
elif page in {"General Risk Assessment", "E-commerce Risk Assessment", "Healthcare Risk Assessment"}:
    show_assessment_page(page)
elif page == "AI vs Quantum Comparison":
    show_comparison_page()
elif page == "Audit Logs":
    if check_access("view_audit"):
        _hero("Audit logs", "Review decision events and verify the integrity of the hash chain.", "CONTROL EVIDENCE")
        show_audit_logs()
elif page == "User Management":
    if check_access("manage_users"):
        _hero("User management", "Maintain account roles and active status with administrator authorization.", "ADMINISTRATION")
        show_user_management()

st.markdown('<div class="tp-divider"></div>', unsafe_allow_html=True)
st.caption("TrustPilot AI is a risk-analysis prototype. It does not execute purchases, payments, refunds, diagnoses, or treatments.")
