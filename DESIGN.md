# SentinelRCA — System Design Document

## 1. Problem Statement & Goals
Modern data platforms fail across interconnected layers (microservices, message buses, ETL workers, and analytical warehouses). When an abnormal signal fires, engineers must correlate metrics, logs, lineage, recent deployments, and warehouse data without accidentally mutating production systems.

**SentinelRCA** automates this investigation end-to-end while guaranteeing **zero write side effects**:
- **Observe & Detect:** Continuously scan metric streams against rolling baselines (`z_score`, `% change`).
- **Investigate:** Traverse upstream lineage, inspect logs, diff recent deployments, and run read-only SQL queries.
- **Diagnose:** Output **What** went wrong, **Where**, **Why**, a calibrated **Confidence Score**, and **Supporting Evidence**.
- **Strictly Read-Only:** Enforce read-only access at the policy, AST, and database-driver layers.

---

## 2. High-Level Architecture

```mermaid
flowchart LR
    P["Live Data Platform\n(Metrics, Logs, Lineage, Deploys, SQLite Warehouse)"]
    D["AnomalyDetector\n(Rolling Z-Score & % Delta)"]
    A["SentinelRCAAgent\n(Observe -> Hypothesize -> Investigate -> Diagnose)"]
    G["ReadOnlyGuard\n(Tool Allowlist + sqlglot AST + Audit Log)"]
    T["ReadOnlyToolRegistry\n(SQLite mode=ro + PRAGMA query_only)"]
    R["DiagnosisReport\n(What/Where/Why + Confidence + Evidence + Approval Proposal)"]

    P --> D --> A
    A --> G --> T --> P
    A --> R
```

---

## 3. Five-Phase Agentic Workflow

1. **Observe & Detect (`observe_and_detect`)**: `AnomalyDetector` compares the recent 10-minute window against the 40-minute baseline using z-score (`|z| >= 3.0`) and percentage change (`>= 25%`).
2. **Lineage Mapping (`hypothesize`)**: `get_lineage()` traverses upstream edges from the anomalous service to bound the candidate blast radius.
3. **Multi-Source Investigation (`investigate`)**:
   - `query_logs()` extracts `WARN`/`ERROR` and version-change events.
   - `get_recent_deploys()` retrieves recent code/config diffs preceding the anomaly onset.
4. **Warehouse Verification (`verify`)**: `inspect_schema()` + `query_warehouse_sql()` confirm the anomaly in persisted analytical tables (e.g., NULL rates, partition skew, revenue drop) and eliminate competing hypotheses.
5. **Diagnosis & Confidence Scoring (`diagnose`)**: Synthesizes the causal chain (optionally refined by Gemini 2.5 Flash when `GEMINI_API_KEY` is set) and computes a 4-factor confidence score:
   - **Temporal Correlation** (did the candidate deploy/event precede the signal?)
   - **Cross-Signal Corroboration** (do metrics, logs, deploys, and SQL agree?)
   - **Hypothesis Elimination** (were unrelated services/partitions ruled out?)
   - **Evidence Specificity** (exact column, config key, or partition identified?)

---

## 4. Three-Layer Read-Only Enforcement

1. **Layer 1 — Tool Allowlist (`ReadOnlyGuard.validate_tool`)**: Only the 6 approved read-only tools in `approval_packages/read_only_policy.json` can execute. Any write/remediation tool is blocked and logged.
2. **Layer 2 — SQL AST Validation (`sqlglot`)**: Every SQL string is parsed into a SQLite AST. Multi-statements, `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`, `ATTACH`, `DETACH`, `PRAGMA`, and non-`SELECT` statements raise `ReadOnlyViolationError`.
3. **Layer 3 — Driver/OS Enforcement**: SQLite connections open with `?mode=ro` URI mode and execute `PRAGMA query_only = ON;` before any query runs.
