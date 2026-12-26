# SentinelRCA — Autonomous Read-Only Detection, RCA & Human-Gated Remediation (Level 1 + Level 2)

**SentinelRCA** is an end-to-end AI agentic workflow covering both **Level 1 (Detection & Root Cause Diagnosis)** and **Level 2 (Remediation Recommendation & Human Approval Gate)**:

- **Level 1 (Observe -> Detect -> Investigate -> Diagnose):** Observes live data platform telemetry, detects abnormal signals, investigates across metrics, logs, data lineage, deployment history, and analytical warehouse tables, and diagnoses **What went wrong, Where, and Why** with a calibrated **Confidence Score** and **Supporting Evidence**.
- **Level 2 (Recommend -> Package -> Stop at Human Approval Gate):** Produces a structured remediation recommendation with **Risks & Mitigations**, **Impact Assessment**, **Validation Approach**, and **Rollback Considerations**, packages it into a **SHA-256 signed Approval Package**, and **halts at the Human Approval Gate with 0 changes applied**.

> **Strict Read-Only & Zero-Mutation Guarantee:** Every tool call is validated by `ReadOnlyGuard` (allowlist + `sqlglot` AST parser + SQLite `?mode=ro` & `PRAGMA query_only=ON`). Any attempt to mutate data or auto-apply remediation is hard-blocked by `ApprovalGate.attempt_apply()`.

---

## Repository Contents

| Artifact | Location | Description |
| :--- | :--- | :--- |
| **Source Code** | [`sentinel_rca/`](sentinel_rca/) & [`app.py`](app.py) | Core agent, anomaly detector, read-only guardrails, `ApprovalGate`, platform simulator, CLI & Live Demo Web UI |
| **Design Document** | [`DESIGN.md`](DESIGN.md) | Architecture, 5-phase investigation loop, 3-layer read-only enforcement, Level 2 approval gate |
| **Approval Packages** | [`approval_packages/`](approval_packages/) | Read-only policy (`read_only_policy.json`), governance (`POLICY.md`), and generated SHA-256 packages in `approval_packages/generated/` |
| **Reasoning Traces** | [`reasoning_traces/`](reasoning_traces/) | Captured end-to-end JSON reasoning traces & evidence for all 4 failure scenarios |
| **Usage Declaration** | [`USAGE_DECLARATION.md`](USAGE_DECLARATION.md) | Disclosure of AI models, tools, simulated datasets, and read-only compliance |
| **Presentation** | [`presentation/`](presentation/) | Interactive HTML slide deck (`index.html`) + PowerPoint deck (`SentinelRCA_Presentation.pptx`) |
| **Automated Tests** | [`tests/`](tests/) | 24 unit & E2E tests covering guardrails, detector, E2E RCA, and Level 2 approval gate |

---

## Live Demo & Quickstart

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Launch the Interactive Live Demo Dashboard
```bash
python -m uvicorn app:app --reload --port 8000
```
Open `http://127.0.0.1:8000` in your browser to:
- Run the full **Level 1 + Level 2** workflow on any of the 4 live scenarios.
- Inspect **Risks, Impact, Validation Approach, Rollback Considerations**, and the **SHA-256 Approval Package**.
- Click **Test Read-Only Block (DROP TABLE)** and **Test Approval Gate (Attempt Auto-Apply)** to demonstrate live safety enforcement.
- Download the signed Approval Package JSON.

### 3. Run via CLI
```bash
python -m sentinel_rca.cli --scenario schema_drift --save-approval-dir approval_packages/generated
```

### 4. Run All 24 Automated Tests
```bash
python -m pytest -v
```
