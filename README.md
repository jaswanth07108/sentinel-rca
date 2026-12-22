# SentinelRCA — Autonomous Read-Only Detection & Root Cause Diagnosis Agent

**SentinelRCA** is an AI agentic workflow that observes live data platform telemetry, detects abnormal signals, investigates across metrics, logs, data lineage, deployment history, and analytical warehouse tables, and diagnoses **what went wrong, where, and why** — with a transparent **confidence score** and **supporting evidence**.

> **Strict Read-Only Guarantee:** Every tool invocation and SQL query is validated by a 3-layer read-only enforcement engine (`ReadOnlyGuard` allowlist + `sqlglot` AST parser + SQLite `mode=ro` & `PRAGMA query_only=ON`). Remediation actions are emitted only as **human-approval-required proposals**.

---

## Repository Contents (Submission Checklist)

| Artifact | Location | Description |
| :--- | :--- | :--- |
| **Source Code** | [`sentinel_rca/`](sentinel_rca/) & [`app.py`](app.py) | Core agent, anomaly detector, read-only guardrails, platform simulator, CLI & FastAPI Web UI |
| **Design Document** | [`DESIGN.md`](DESIGN.md) | Architecture, 5-phase investigation loop, read-only security model, confidence scoring |
| **Approval Packages** | [`approval_packages/`](approval_packages/) | Read-only tool manifest (`read_only_policy.json`), governance (`POLICY.md`), remediation approval template |
| **Reasoning Traces** | [`reasoning_traces/`](reasoning_traces/) | Captured end-to-end JSON reasoning traces & evidence for all 4 failure scenarios |
| **Usage Declaration** | [`USAGE_DECLARATION.md`](USAGE_DECLARATION.md) | Disclosure of AI models, tools, simulated datasets, and read-only compliance |
| **Presentation** | [`presentation/`](presentation/) | Interactive HTML slide deck (`index.html`) + PowerPoint generator (`generate_pptx.py`) |
| **Automated Tests** | [`tests/`](tests/) | 20 unit & E2E tests covering guardrails, anomaly detection, and diagnosis accuracy |

---

## Quickstart

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Interactive Web Dashboard
```bash
uvicorn app:app --reload --port 8000
```
Open `http://localhost:8000` in your browser to:
- Trigger any of the **4 live platform anomaly scenarios** (`schema_drift`, `pool_exhaustion`, `partition_skew`, `silent_truncation`)
- Inspect the **Root Cause Diagnosis**, **Confidence Breakdown**, **Reasoning Trace**, and **Supporting Evidence**
- Test the **Read-Only Guardrail** live by attempting a blocked `DROP TABLE orders;` query

### 3. Run via CLI
```bash
python -m sentinel_rca.cli --scenario schema_drift
```
*(Optional)* Set `GEMINI_API_KEY` to enable Gemini 2.5 Flash synthesis on top of the gathered read-only evidence; without an API key, SentinelRCA automatically runs its deterministic causal-inference engine.

### 4. Run Tests
```bash
python -m pytest -v
```

---

## Supported Failure Scenarios

1. **`schema_drift`**: Upstream `checkout-api` v2.4.1 renamed `payment_status` to `payment_state`, causing a 42.8% NULL spike in `orders_mart` and an ETL freshness SLA breach.
2. **`pool_exhaustion`**: Config deploy `rel-2026.12.22-09` reduced `DB_POOL_MAX` from 50 to 5, causing `checkout-api` p99 latency to spike to 4,850 ms and 18.4% HTTP 503 errors.
3. **`partition_skew`**: Flash sale for merchant `M-9999` flooded Kafka partition 3 (89% of topic traffic), causing 412s ingestion lag and consumer rebalance loops.
4. **`silent_truncation`**: `currency-normalizer` v1.8.0 introduced an integer truncation bug, dropping recorded revenue by 68% with zero HTTP or pipeline exceptions.
