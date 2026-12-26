# SentinelRCA — System Design Document (Level 1 + Level 2)

## 1. Problem Statement & Safety Requirements
Modern data platforms fail across interconnected microservices, message buses, ETL workers, and analytical warehouses. SentinelRCA automates both:
1. **Level 1 — Detection & Root Cause Diagnosis:** Observe abnormal signals, investigate across telemetry, and diagnose **What, Where, and Why** with a calibrated **Confidence Score** and **Supporting Evidence**.
2. **Level 2 — Remediation Recommendation & Approval Gate:** Emit an actionable remediation plan detailing **Risks**, **Impact**, **Validation Approach**, and **Rollback Considerations**, package it with a **SHA-256 integrity digest**, and **stop at the Human Approval Gate** with **0 changes applied**.

---

## 2. End-to-End Architecture

```mermaid
flowchart LR
    P["Live Data Platform\n(Metrics, Logs, Lineage, Deploys, SQLite Warehouse)"]
    D["AnomalyDetector\n(Rolling Z-Score & % Delta)"]
    A["SentinelRCAAgent\n(Level 1: Observe -> Investigate -> Diagnose)"]
    G["ReadOnlyGuard\n(Allowlist + sqlglot AST + mode=ro)"]
    L2["Level 2: Remediation & ApprovalGate\n(Risks, Impact, Validation, Rollback, SHA-256)"]
    H["HUMAN APPROVAL GATE\n(HARD STOP - 0 Changes Applied)"]

    P --> D --> A
    A --> G --> P
    A --> L2 --> H
```

---

## 3. Three-Layer Read-Only Enforcement
1. **Layer 1 — Tool Allowlist (`ReadOnlyGuard.validate_tool`)**: Only the 6 approved read-only tools in `approval_packages/read_only_policy.json` can execute.
2. **Layer 2 — SQL AST Validation (`sqlglot`)**: Every SQL string is parsed into a SQLite AST. Multi-statements, DML, DDL, `PRAGMA`, and `ATTACH` raise `ReadOnlyViolationError`.
3. **Layer 3 — Driver/OS Enforcement**: SQLite connections open with `?mode=ro` URI mode and `PRAGMA query_only = ON;`.

---

## 4. Level 2 Human Approval Gate
- `ApprovalGate.build_approval_package(report)` generates a canonical **SHA-256** digest over the diagnosis and remediation proposal (`approval_status = "PENDING_HUMAN_APPROVAL"`, `changes_applied = False`).
- `ApprovalGate.attempt_apply(package)` raises `ApprovalGateBlockedError`, proving the agent cannot bypass human sign-off.
