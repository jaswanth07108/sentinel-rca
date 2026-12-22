# Usage Declaration

## 1. AI & LLM Usage
- **Optional Synthesis Model:** SentinelRCA supports Google **Gemini 2.5 Flash** via the official `google-genai` SDK (`SentinelRCAAgent._try_gemini_synthesis`) to refine natural-language root cause explanations from pre-collected read-only evidence.
- **Deterministic Offline Fallback:** All anomaly detection, lineage traversal, read-only SQL verification, confidence scoring, and causal synthesis run deterministically without external API calls when `GEMINI_API_KEY` is not set. All submitted reasoning traces in `reasoning_traces/` were generated reproducibly using `--no-llm` deterministic mode and verified by `pytest`.

## 2. Data & Platform Simulation
- All metrics, logs, deployment diffs, lineage graphs, and SQLite warehouse tables are **synthetically generated** by `sentinel_rca/platform_sim.py` for safe, reproducible demonstration. No proprietary or personal user data is used.

## 3. Read-Only Compliance Declaration
- SentinelRCA is **strictly read-only** against every system it investigates.
- Every tool call is gated by `ReadOnlyGuard`, SQL queries are AST-validated via `sqlglot` to permit only single `SELECT` statements, and SQLite connections are opened in `?mode=ro` with `PRAGMA query_only = ON`.
- Remediation actions are never executed automatically; they are emitted solely as `RemediationProposal` objects with `requires_human_approval = True`.

## 4. Third-Party Libraries
- `fastapi`, `uvicorn`, `pydantic`, `sqlglot`, `google-genai`, `rich`, `pytest`, `python-pptx`.
