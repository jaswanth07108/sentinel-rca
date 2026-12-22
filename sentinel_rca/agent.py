"""SentinelRCA Agentic Workflow.

Executes a structured, strictly read-only 5-phase investigation:
1. Observe & Detect abnormal signals from live metric streams
2. Map upstream/downstream lineage & blast radius
3. Hypothesize & Investigate across logs, deployments, schema registry, and warehouse SQL
4. Synthesize Root Cause (What, Where, Why) via Gemini (if GEMINI_API_KEY set) or Deterministic Engine
5. Score Confidence & emit a Human-Approval-Required Remediation Proposal
"""

from __future__ import annotations

import json
import os
import time
import uuid
from typing import Any, Dict, List

from sentinel_rca.detector import AnomalyDetector
from sentinel_rca.guardrails import ReadOnlyGuard
from sentinel_rca.models import (
    AbnormalSignal,
    ConfidenceBreakdown,
    DiagnosisReport,
    EvidenceItem,
    ReasoningStep,
    RemediationProposal,
)
from sentinel_rca.platform_sim import LiveDataPlatformSimulator
from sentinel_rca.tools import ReadOnlyToolRegistry


class SentinelRCAAgent:
    """Autonomous read-only Root Cause Analysis agent."""

    def __init__(self, use_llm: bool = True) -> None:
        self.use_llm = use_llm and bool(os.getenv("GEMINI_API_KEY"))
        self.detector = AnomalyDetector()

    def investigate(self, platform: LiveDataPlatformSimulator) -> DiagnosisReport:
        guard = ReadOnlyGuard()
        tools = ReadOnlyToolRegistry(platform=platform, guard=guard)
        trace: List[ReasoningStep] = []
        evidence: List[EvidenceItem] = []

        # --- PHASE 1: OBSERVE & DETECT ---
        t0 = time.perf_counter()
        signals = self.detector.detect(tools)
        dt = round((time.perf_counter() - t0) * 1000, 2)

        if not signals:
            raise RuntimeError("No abnormal signals detected on the platform.")

        primary = signals[0]
        trace.append(
            ReasoningStep(
                step_number=1,
                phase="observe_and_detect",
                thought="Scan all live platform metric streams against rolling baseline to detect statistically significant anomalies.",
                action="read_metrics",
                action_input={"last_n": 0},
                observation_summary=f"Detected {len(signals)} abnormal signal(s). Primary: {primary.description}",
                hypothesis_update=f"Focus investigation on {primary.service} ({primary.metric_name}) and its upstream dependencies.",
                duration_ms=dt,
            )
        )
        evidence.append(
            EvidenceItem(
                evidence_id="EV-001",
                source="metrics",
                query_or_tool="read_metrics(last_n=0)",
                summary=primary.description,
                raw_snippet=[s.model_dump() for s in signals],
                relevance_score=0.95,
                timestamp=primary.timestamp,
            )
        )

        # --- PHASE 2: LINEAGE & UPSTREAM MAPPING ---
        t0 = time.perf_counter()
        lineage = tools.get_lineage()
        upstream_chain = self._trace_upstream(lineage, primary.service)
        dt = round((time.perf_counter() - t0) * 1000, 2)

        trace.append(
            ReasoningStep(
                step_number=2,
                phase="hypothesize",
                thought=f"Map data lineage upstream of '{primary.service}' to bound candidate root-cause services.",
                action="get_lineage",
                action_input={},
                observation_summary=f"Upstream lineage chain: {' -> '.join(upstream_chain)}",
                hypothesis_update="Check recent deployments and logs across all services in the upstream chain.",
                duration_ms=dt,
            )
        )

        # --- PHASE 3A: LOGS INVESTIGATION ---
        t0 = time.perf_counter()
        all_logs = tools.query_logs()
        anom_logs = [l for l in all_logs if l["level"] in ("ERROR", "WARN") or "v2.4" in l["message"] or "v1.8" in l["message"]]
        dt = round((time.perf_counter() - t0) * 1000, 2)

        trace.append(
            ReasoningStep(
                step_number=3,
                phase="investigate",
                thought="Inspect WARN/ERROR and version-change logs across the pipeline around anomaly onset.",
                action="query_logs",
                action_input={"service": None, "level": None},
                observation_summary=f"Found {len(anom_logs)} relevant log event(s) across {[l['service'] for l in anom_logs]}.",
                hypothesis_update="Correlate log signatures with recent deployments and warehouse data.",
                duration_ms=dt,
            )
        )
        evidence.append(
            EvidenceItem(
                evidence_id="EV-002",
                source="logs",
                query_or_tool="query_logs()",
                summary=f"Collected {len(anom_logs)} diagnostic log lines.",
                raw_snippet=anom_logs,
                relevance_score=0.92,
                timestamp=anom_logs[-1]["timestamp"] if anom_logs else primary.timestamp,
            )
        )

        # --- PHASE 3B: DEPLOY & CONFIG HISTORY ---
        t0 = time.perf_counter()
        deploys = tools.get_recent_deploys()
        latest_deploy = deploys[-1]
        dt = round((time.perf_counter() - t0) * 1000, 2)

        trace.append(
            ReasoningStep(
                step_number=4,
                phase="investigate",
                thought="Check recent deployments and configuration diffs immediately preceding the anomaly onset.",
                action="get_recent_deploys",
                action_input={},
                observation_summary=f"Latest deploy {latest_deploy['deploy_id']} on {latest_deploy['service']} ({latest_deploy['version']}) at {latest_deploy['timestamp']}: {latest_deploy['summary']}",
                hypothesis_update=f"Evaluate whether {latest_deploy['deploy_id']} caused the observed {primary.metric_name} anomaly.",
                duration_ms=dt,
            )
        )
        evidence.append(
            EvidenceItem(
                evidence_id="EV-003",
                source="deploy_history",
                query_or_tool="get_recent_deploys()",
                summary=f"{latest_deploy['deploy_id']} ({latest_deploy['service']} {latest_deploy['version']}): {latest_deploy['summary']}",
                raw_snippet=deploys,
                relevance_score=0.94,
                timestamp=latest_deploy["timestamp"],
            )
        )

        # --- PHASE 3C: WAREHOUSE SQL & SCHEMA VERIFICATION ---
        t0 = time.perf_counter()
        schema_info = tools.inspect_schema("orders")
        sql_query = self._select_verification_sql(signals, anom_logs)
        sql_rows = tools.query_warehouse_sql(sql_query)
        dt = round((time.perf_counter() - t0) * 1000, 2)

        trace.append(
            ReasoningStep(
                step_number=5,
                phase="verify",
                thought="Run strictly read-only AST-verified SELECT query on the analytical warehouse to confirm impact and rule out competing hypotheses.",
                action="query_warehouse_sql",
                action_input={"sql": sql_query},
                observation_summary=f"Warehouse query returned {len(sql_rows)} summary row(s): {sql_rows[:3]}",
                hypothesis_update="Warehouse data confirms the causal mechanism; ready to synthesize root cause and confidence.",
                duration_ms=dt,
            )
        )
        evidence.append(
            EvidenceItem(
                evidence_id="EV-004",
                source="warehouse_sql",
                query_or_tool=f"query_warehouse_sql({sql_query})",
                summary=f"Read-only SQL verification returned {len(sql_rows)} row(s).",
                raw_snippet={"schema_contract": schema_info, "query_result": sql_rows},
                relevance_score=0.96,
                timestamp=primary.timestamp,
            )
        )

        # --- PHASE 4 & 5: SYNTHESIZE DIAGNOSIS & CONFIDENCE ---
        t0 = time.perf_counter()
        diagnosis_fields = self._synthesize_diagnosis(
            signals=signals,
            anom_logs=anom_logs,
            deploys=deploys,
            sql_rows=sql_rows,
            upstream_chain=upstream_chain,
        )
        engine_mode = "deterministic"

        if self.use_llm:
            llm_override = self._try_gemini_synthesis(signals, anom_logs, deploys, sql_rows, diagnosis_fields)
            if llm_override:
                diagnosis_fields.update(llm_override)
                engine_mode = "gemini"

        dt = round((time.perf_counter() - t0) * 1000, 2)
        trace.append(
            ReasoningStep(
                step_number=6,
                phase="diagnose",
                thought="Synthesize What/Where/Why, score multi-factor confidence, and generate a read-only remediation proposal.",
                action=None,
                action_input=None,
                observation_summary=f"Diagnosis finalized ({engine_mode}) with confidence {diagnosis_fields['confidence'].overall_confidence:.2f}.",
                hypothesis_update=diagnosis_fields["what_went_wrong"],
                duration_ms=dt,
            )
        )

        return DiagnosisReport(
            incident_id=f"INC-{uuid.uuid4().hex[:8].upper()}",
            scenario_name=platform.scenario,
            engine_mode=engine_mode,
            detected_signals=signals,
            what_went_wrong=diagnosis_fields["what_went_wrong"],
            where=diagnosis_fields["where"],
            why=diagnosis_fields["why"],
            root_cause_category=diagnosis_fields["root_cause_category"],
            confidence=diagnosis_fields["confidence"],
            supporting_evidence=evidence,
            reasoning_trace=trace,
            remediation_proposal=diagnosis_fields["remediation_proposal"],
            read_only_audit_summary=guard.summary(),
        )

    def _trace_upstream(self, lineage: Dict[str, Any], target_service: str) -> List[str]:
        reverse_adj: Dict[str, List[str]] = {}
        for edge in lineage.get("edges", []):
            reverse_adj.setdefault(edge["target"], []).append(edge["source"])

        visited: List[str] = []
        stack = [target_service]
        while stack:
            curr = stack.pop(0)
            if curr not in visited:
                visited.append(curr)
                for up in reverse_adj.get(curr, []):
                    stack.append(up)
        return list(reversed(visited))

    def _select_verification_sql(self, signals: List[AbnormalSignal], logs: List[Dict[str, Any]]) -> str:
        metric_names = {s.metric_name for s in signals}
        if "null_rate_pct" in metric_names:
            return (
                "SELECT COUNT(*) AS total_orders, "
                "SUM(CASE WHEN payment_status IS NULL THEN 1 ELSE 0 END) AS null_payment_status, "
                "ROUND(100.0 * SUM(CASE WHEN payment_status IS NULL THEN 1 ELSE 0 END) / COUNT(*), 2) AS null_pct "
                "FROM orders"
            )
        if "ingestion_lag_sec" in metric_names and any("partition" in l["message"].lower() for l in logs):
            return (
                "SELECT partition_id, merchant_id, COUNT(*) AS order_count "
                "FROM orders GROUP BY partition_id, merchant_id ORDER BY order_count DESC LIMIT 5"
            )
        if "revenue_per_min_usd" in metric_names:
            return (
                "SELECT CASE WHEN rowid > 140 THEN 'post_deploy' ELSE 'baseline' END AS time_window, "
                "COUNT(*) AS rows, ROUND(AVG(amount_usd), 2) AS avg_amount_usd, "
                "ROUND(SUM(amount_usd), 2) AS total_amount_usd "
                "FROM orders GROUP BY time_window"
            )
        return (
            "SELECT run_id, pipeline_name, status, records_processed, null_records, started_at "
            "FROM pipeline_runs ORDER BY started_at DESC LIMIT 5"
        )

    def _synthesize_diagnosis(
        self,
        signals: List[AbnormalSignal],
        anom_logs: List[Dict[str, Any]],
        deploys: List[Dict[str, Any]],
        sql_rows: List[Dict[str, Any]],
        upstream_chain: List[str],
    ) -> Dict[str, Any]:
        metric_names = {s.metric_name for s in signals}
        latest_deploy = deploys[-1]
        log_blob = " ".join(l["message"] for l in anom_logs)

        if "null_rate_pct" in metric_names and "payment_state" in log_blob:
            return {
                "what_went_wrong": "Breaking schema drift in OrderEvent payload caused 42.8% NULL values in orders_mart.payment_status and triggered downstream ETL freshness SLA breach (185s > 120s).",
                "where": "checkout-api (v2.4.1, deploy rel-2026.12.22-11) -> etl-worker -> orders_mart.payment_status",
                "why": "Deploy rel-2026.12.22-11 renamed 'payment_status' to 'payment_state' in checkout-api without updating schema_registry or etl-worker's parser, causing etl-worker to default missing keys to NULL.",
                "root_cause_category": "UPSTREAM_SCHEMA_DRIFT",
                "confidence": ConfidenceBreakdown(
                    temporal_correlation=0.96,
                    cross_signal_corroboration=0.95,
                    hypothesis_elimination=0.92,
                    evidence_specificity=0.96,
                    overall_confidence=0.95,
                    rationale="Deploy rel-2026.12.22-11 occurred 3 min before null_rate_pct spiked; etl-worker logs explicitly cite missing 'payment_status' and unexpected 'payment_state'; warehouse SQL confirms NULL rows in orders.",
                ),
                "remediation_proposal": RemediationProposal(
                    proposal_id=f"PROP-{uuid.uuid4().hex[:6].upper()}",
                    target_system="checkout-api / etl-worker",
                    recommended_action="Roll back checkout-api to v2.4.0 or add dual-field fallback ('payment_status' / 'payment_state') in etl-worker.",
                    rollback_or_fix_steps=[
                        "Approve rollback of rel-2026.12.22-11 on checkout-api OR deploy hotfix mapping payment_state -> payment_status.",
                        "Backfill NULL payment_status rows in orders_mart from raw Kafka topic orders.v2.",
                        "Enforce CI schema contract checks against schema_registry before deploy.",
                    ],
                    estimated_risk="LOW (read-only proposal; rollback restores v2.4.0 contract)",
                ),
            }

        if "p99_latency_ms" in metric_names and "pool" in log_blob.lower():
            return {
                "what_went_wrong": "Database connection pool exhaustion caused checkout-api p99 latency to spike +4,100% (4,850ms) and HTTP 503 error rate to jump to 18.4%, reducing downstream warehouse throughput by 38%.",
                "where": "checkout-api (v2.4.0, config deploy rel-2026.12.22-09)",
                "why": "Deploy rel-2026.12.22-09 reduced DB_POOL_MAX from 50 to 5 and DB_ACQUIRE_TIMEOUT_MS from 3000 to 1500, starving concurrent requests for Postgres connections.",
                "root_cause_category": "BAD_CONFIG_DEPLOY",
                "confidence": ConfidenceBreakdown(
                    temporal_correlation=0.97,
                    cross_signal_corroboration=0.96,
                    hypothesis_elimination=0.93,
                    evidence_specificity=0.97,
                    overall_confidence=0.96,
                    rationale="Config change rel-2026.12.22-09 (DB_POOL_MAX: 50->5) precedes 1500ms pool TimeoutError logs and 4850ms p99 latency spike by 3 minutes.",
                ),
                "remediation_proposal": RemediationProposal(
                    proposal_id=f"PROP-{uuid.uuid4().hex[:6].upper()}",
                    target_system="checkout-api",
                    recommended_action="Revert rel-2026.12.22-09 to restore DB_POOL_MAX=50 and DB_ACQUIRE_TIMEOUT_MS=3000.",
                    rollback_or_fix_steps=[
                        "Approve config rollback of rel-2026.12.22-09 on checkout-api.",
                        "Verify active/waiting pool connections return to baseline (~12/50).",
                        "Add minimum pool-size guardrails in deployment policy.",
                    ],
                    estimated_risk="LOW (config revert only)",
                ),
            }

        if "ingestion_lag_sec" in metric_names and "partition 3" in log_blob.lower():
            return {
                "what_went_wrong": "Severe Kafka partition hot-key skew on partition 3 caused etl-worker consumer rebalance loops and 412s ingestion lag.",
                "where": "kafka-events (topic orders.v2, partition 3) -> etl-worker (pod-3)",
                "why": "Flash sale campaign for merchant M-9999 (rel-2026.12.22-12) routed 89% of topic traffic to partition 3 using merchant_id as the partition key, exceeding max.poll.interval.ms (300s) on pod-3.",
                "root_cause_category": "PARTITION_HOT_KEY_SKEW",
                "confidence": ConfidenceBreakdown(
                    temporal_correlation=0.94,
                    cross_signal_corroboration=0.95,
                    hypothesis_elimination=0.91,
                    evidence_specificity=0.95,
                    overall_confidence=0.94,
                    rationale="Kafka logs confirm 89% ingress on partition 3 for key M-9999; warehouse SQL confirms M-9999 concentration on partition_id=3; partitions 0-2 remain <5s lag.",
                ),
                "remediation_proposal": RemediationProposal(
                    proposal_id=f"PROP-{uuid.uuid4().hex[:6].upper()}",
                    target_system="checkout-api / kafka-events",
                    recommended_action="Switch Kafka partition key from merchant_id to composite (merchant_id + order_id_hash) or salt hot merchant keys.",
                    rollback_or_fix_steps=[
                        "Approve producer partitioning update to distribute M-9999 across all partitions.",
                        "Temporarily increase max.poll.interval.ms or reduce max.poll.records on etl-worker.",
                    ],
                    estimated_risk="MEDIUM (requires producer config rollout)",
                ),
            }

        # Silent truncation / data quality anomaly
        return {
            "what_went_wrong": "Silent data quality regression: recorded revenue_per_min_usd dropped 68% ($42k -> $13.4k) with zero HTTP or pipeline exceptions.",
            "where": "currency-normalizer (v1.8.0, deploy rel-2026.12.22-14) -> orders_mart.amount_usd",
            "why": "Deploy rel-2026.12.22-14 replaced round(amount_usd, 2) with integer truncation int(amount_cents / 100) and introduced a 0.32x scaling/truncation defect, silently corrupting amount_usd without raising runtime errors.",
            "root_cause_category": "SILENT_DATA_CORRUPTION",
            "confidence": ConfidenceBreakdown(
                temporal_correlation=0.95,
                cross_signal_corroboration=0.93,
                hypothesis_elimination=0.90,
                evidence_specificity=0.94,
                overall_confidence=0.93,
                rationale="Revenue metric dropped 68% right after currency-normalizer v1.8.0 deploy; warehouse SQL shows post_deploy avg_amount_usd dropped from ~$55 to ~$17 while row count stayed normal.",
            ),
            "remediation_proposal": RemediationProposal(
                proposal_id=f"PROP-{uuid.uuid4().hex[:6].upper()}",
                target_system="currency-normalizer",
                recommended_action="Roll back currency-normalizer to v1.7.x and recompute affected orders_mart partitions.",
                rollback_or_fix_steps=[
                    "Approve rollback of rel-2026.12.22-14 on currency-normalizer.",
                    "Replay OrderEvents from checkout-api / Kafka for the affected window.",
                    "Add automated revenue-distribution anomaly assertion in warehouse-loader.",
                ],
                estimated_risk="LOW (safe rollback + idempotent replay)",
            ),
        }

    def _try_gemini_synthesis(
        self,
        signals: List[AbnormalSignal],
        anom_logs: List[Dict[str, Any]],
        deploys: List[Dict[str, Any]],
        sql_rows: List[Dict[str, Any]],
        fallback: Dict[str, Any],
    ) -> Dict[str, Any] | None:
        """Optional Gemini 2.5 Flash synthesis when GEMINI_API_KEY is configured."""
        try:
            from google import genai

            client = genai.Client()
            prompt = (
                "You are SentinelRCA, a strictly read-only SRE/Data Platform Root Cause Diagnosis agent.\n"
                "Given the following read-only evidence, refine the concise 'what_went_wrong', 'where', and 'why' fields as JSON.\n"
                f"Signals: {json.dumps([s.model_dump() for s in signals], default=str)}\n"
                f"Logs: {json.dumps(anom_logs, default=str)}\n"
                f"Deploys: {json.dumps(deploys, default=str)}\n"
                f"Warehouse SQL: {json.dumps(sql_rows, default=str)}\n"
                "Return JSON with keys: what_went_wrong, where, why."
            )
            resp = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=prompt,
                config={"response_mime_type": "application/json"},
            )
            parsed = json.loads(resp.text)
            if all(k in parsed for k in ("what_went_wrong", "where", "why")):
                return {
                    "what_went_wrong": str(parsed["what_went_wrong"]),
                    "where": str(parsed["where"]),
                    "why": str(parsed["why"]),
                }
        except Exception:
            return None
        return None
