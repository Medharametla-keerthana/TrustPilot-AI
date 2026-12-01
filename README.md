# 🛡️ TrustPilot AI

### Risk-Aware AI Automation and Decision Support System

TrustPilot AI is an AI-assisted risk assessment platform that evaluates tasks, identifies potential risks, and recommends appropriate levels of automation with human oversight.

It combines **Gemini AI, LangChain, Pydantic, Python-based safety policies, role-based access control, and tamper-evident audit logging**.

The system is designed to help determine when automation is appropriate, when human approval is necessary, and when autonomous execution must be prohibited.

---

## 🚀 Key Features

### 1. Multi-Domain Risk Assessment
- **General Risk Assessment:** Evaluates general automation tasks.
- **E-commerce Risk Assessment:** Evaluates shopping, payments, refunds, orders, and customer-data workflows.
- **Healthcare Risk Assessment:** Evaluates healthcare-related administrative tasks and patient-safety risks.
- **AI vs Quantum Computing:** Compares conventional AI and quantum computing across different criticality levels.

### 2. AI-Powered Analysis
- Gemini provides advisory risk analysis.
- LangChain LCEL manages the analysis pipeline.
- Pydantic validates structured AI responses.
- Python applies deterministic safety rules and makes the final permission decision.

### 3. Risk-Based Permission Policy

| Criticality | Policy |
|---|---|
| LOW | Limited automation may be permitted for routine tasks. |
| MEDIUM | Human approval is required before consequential actions. |
| HIGH | Autonomous execution is prohibited; qualified human review is required. |

### 4. Security and Access Control
- User registration and login.
- SQLite database-backed authentication.
- Salted PBKDF2 password hashing.
- Four roles: ADMIN, USER, VIEWER, and AUDITOR.
- Role-based permission enforcement.
- Administrator-only user management.

### 5. Audit Logging
- Records risk-analysis decisions.
- Uses SHA-256 hash chaining.
- Detects modifications to protected audit records.
- Supports audit-log verification.

### 6. Offline Mode
- Supports analysis without a Gemini API key.
- Uses conservative fallback analysis.
- Applies Python-based safety rules.
- Clearly distinguishes offline analysis from Gemini-powered analysis.

### 7. Input Security
- Task input validation.
- Input length restrictions.
- Basic prompt-injection pattern detection.
- Deterministic criticality guardrails.

---

## 🏗️ System Architecture

```text
              User
                |
                v
       Authentication System
                |
                v
        Role-Based Access
                |
                v
        Task Input Validation
                |
                v
       Domain Classification
                |
                v
       Gemini AI / Offline Mode
                |
                v
       Pydantic Output Validation
                |
                v
       Python Safety Guardrails
                |
                v
       Final Permission Decision
                |
          +-----+------+
          |            |
          v            v
     Human Review   Limited Automation
          |            |
          +-----+------+
                |
                v
          Audit Logging
                |
                v
       Hash-Chain Verification
```

**Important:** Gemini provides advisory analysis. Python enforces the final permission policy. The prototype analyzes tasks and records decisions; it does not execute real-world actions.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| Streamlit | User interface |
| Gemini API | AI-powered advisory analysis |
| LangChain | AI workflow orchestration |
| Pydantic | Structured output validation |
| SQLite | User account database |
| PBKDF2-HMAC-SHA256 | Password hashing |
| SHA-256 | Audit integrity verification |
| Pytest | Automated testing |

---

## 📂 Project Structure

```text
TrustPilot-AI/
│
├── app.py
├── requirements.txt
├── README.md
├── .env.example
├── .gitignore
│
├── modules/
│   ├── risk_analyzer.py
│   ├── ecommerce.py
│   ├── healthcare.py
│   └── technology_comparison.py
│
├── security/
│   ├── validator.py
│   ├── permissions.py
│   ├── audit.py
│   └── auth.py
│
├── scripts/
│   └── create_admin.py
│
├── tests/
│   ├── test_security.py
│   ├── test_audit.py
│   ├── test_ecommerce.py
│   ├── test_healthcare.py
│   ├── test_technology_comparison.py
│   ├── test_risk_analyzer.py
│   ├── test_model_config.py
│   ├── test_permissions.py
│   ├── test_auth.py
│   └── test_offline_mode.py
│
└── logs/
```

---

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or later, with compatible installed dependencies.
- Git.
- Windows, Linux, or macOS.

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd TrustPilot-AI
```

Replace the placeholder with the actual repository URL.

### 2. Create a virtual environment

Windows:

```powershell
python -m venv venv
venv\Scripts\activate
```

Linux/macOS:

```bash
python -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Copy `.env.example` to `.env`.

Example configuration:

```dotenv
GOOGLE_API_KEY=your_google_api_key_here
GEMINI_MODEL=your_supported_gemini_model
TRUSTPILOT_OFFLINE_MODE=true
```

For offline mode, no API key is required.

For Gemini mode:
- Set `TRUSTPILOT_OFFLINE_MODE=false`.
- Add your own valid Google AI Studio API key.
- Configure a supported Gemini model.

**Never upload your real `.env` file or API key to GitHub.**

### 5. Create the initial administrator

Run:

```bash
python scripts/create_admin.py
```

Follow the prompts to create the first administrator account.

New registrations receive the USER role by default. Administrator privileges must be assigned by an existing administrator.

### 6. Start the application

```bash
streamlit run app.py
```

Open the local URL displayed in your terminal.

Register a user account or log in with your administrator credentials.

---

## 🧪 Automated Testing

Run the complete test suite:

```bash
python -m pytest -v
```

**Current development test result: 109 tests passed.**

Tests cover security validation, risk analysis, domain classification, authentication, permissions, audit logging, and offline mode.

---

## 🔐 Security Design

TrustPilot AI follows several security principles:

- Least-privilege role-based access.
- Passwords are stored as salted password hashes, not plaintext.
- Registration does not allow users to choose administrator privileges.
- Sensitive tasks receive deterministic safety checks.
- AI output does not override Python permission enforcement.
- Audit records use hash-chain integrity verification.
- Secrets and local databases are excluded from Git.

### Security Limitations

This is a hackathon prototype, not a production-certified security platform.

- Prompt-injection detection uses basic pattern-based checks and cannot detect every attack.
- Hash chaining can detect record modifications but does not prevent an attacker with sufficient access from rewriting the entire log.
- Offline analysis uses conservative fallback rules and does not provide Gemini's contextual reasoning.
- Authentication does not yet include features such as email verification, password recovery, or comprehensive login rate limiting.
- Human approval is represented through policy and review requirements; the prototype does not implement a complete real-world approval workflow.

---

## ⚖️ Responsible AI and Safety

TrustPilot AI is designed around human oversight.

- HIGH-risk tasks are not approved for autonomous execution.
- MEDIUM-risk tasks require explicit human approval before consequential actions.
- LOW-risk tasks may qualify for limited automation.
- Healthcare functionality evaluates automation risk and does not provide diagnosis, prescribing, or treatment advice.

The platform is a decision-support prototype, not a replacement for qualified human judgment.

---

## 🎯 Project Objective

To build a security-focused AI decision-support platform that evaluates automation risks, enforces deterministic permission policies, and promotes responsible AI adoption through human oversight.

---

**TrustPilot AI | Risk-Aware AI Automation and Decision Support System**