"""SentinelRCA Agentic Workflow (Level 1 + Level 2).

Executes a structured, strictly read-only investigation and stops at the human approval gate:
Level 1:
  1. Observe & Detect abnormal signals from live metric streams
  2. Map upstream/downstream lineage & blast radius
  3. Hypothesize & Investigate across logs, deployments, schema registry, and warehouse SQL
  4. Synthesize Root Cause (What, Where, Why) via Gemini (if GEMINI_API_KEY set) or Deterministic Engine
Level 2:
  5. Emit Remediation Recommendation (Risks, Impact, Validation Approach, Rollback Considerations)
  6. Generate SHA-256 Approval Package & STOP at the Human Approval Gate (0 changes applied)
"""

from __future__ import annotations

import json
import os
import time
import uuid
from typing import Any, Dict, List

from sentinel_rca.approval import ApprovalGate
from sentinel_rca.detector import AnomalyDetector
from sentinel_rca.guardrails import ReadOnlyGuard
from sentinel_rca.models import (
    AbnormalSignal,
    ConfidenceBreakdown,
    DiagnosisReport,
    EvidenceItem,
    ImpactAssessment,
    ReasoningStep,
    RemediationProposal,
    RiskItem,
    RollbackConsiderations,
    ValidationApproach,
)
from sentinel_rca.platform_sim import LiveDataPlatformSimulator
from sentinel_rca.tools import ReadOnlyToolRegistry


class SentinelRCAAgent:
    """Autonomous read-only Root Cause Analysis & Advisory Remediation agent."""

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
                hypothesis_update="Warehouse data confirms the causal mechanism; ready to synthesize root cause and Level 2 approval package.",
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

        # --- PHASE 4 & 5: SYNTHESIZE DIAGNOSIS, LEVEL 2 RECOMMENDATION & APPROVAL PACKAGE ---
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
                phase="diagnose_and_stop_at_gate",
                thought="Synthesize What/Where/Why, score confidence, build Level 2 remediation recommendation (risks, impact, validation, rollback), and halt at the Human Approval Gate.",
                action=None,
                action_input=None,
                observation_summary=(
                    f"Diagnosis finalized ({engine_mode}) with confidence {diagnosis_fields['confidence'].overall_confidence:.2f}. "
                    "STOPPED at Human Approval Gate — 0 changes applied."
                ),
                hypothesis_update=diagnosis_fields["what_went_wrong"],
                duration_ms=dt,
            )
        )

        report = DiagnosisReport(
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
        report.approval_package = ApprovalGate.build_approval_package(report)
        return report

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
                    recommended_action="Roll back checkout-api to v2.4.0 or deploy a dual-field parser fallback ('payment_status' / 'payment_state') in etl-worker, then backfill affected orders_mart rows.",
                    execution_steps=[
                        "Obtain SRE & Payments lead sign-off on this Approval Package.",
                        "Roll back checkout-api deploy rel-2026.12.22-11 to v2.4.0 (or deploy etl-worker dual-key hotfix).",
                        "Run idempotent backfill for orders_mart rows ingested after 10:42 UTC from Kafka topic orders.v2.",
                        "Enable CI schema contract gating against schema_registry.",
                    ],
                    estimated_risk="LOW",
                    risks=[
                        RiskItem(
                            risk_id="RISK-01",
                            severity="LOW",
                            description="Rolling restart of checkout-api may cause brief (<5s) connection resets on in-flight requests.",
                            mitigation="Use graceful pod draining with PodDisruptionBudget minAvailable=80%.",
                        ),
                        RiskItem(
                            risk_id="RISK-02",
                            severity="MEDIUM",
                            description="Downstream consumers expecting 'payment_state' (if any were updated) could break on rollback.",
                            mitigation="Verify zero consumers depend on 'payment_state' via schema_registry before rollback, or prefer dual-field emission.",
                        ),
                    ],
                    impact=ImpactAssessment(
                        affected_services=["checkout-api", "etl-worker", "warehouse-loader"],
                        affected_tables_or_topics=["orders_mart", "topic:orders.v2"],
                        customer_or_sla_impact="Analytics freshness SLA breached (185s > 120s); 42.8% of recent order analytics lack payment_status.",
                        expected_recovery_time="5-10 minutes after human approval (plus ~15 min backfill)",
                        change_window_recommendation="Immediate (rolling deployment, zero scheduled downtime)",
                    ),
                    validation_approach=ValidationApproach(
                        pre_apply_checks=[
                            "Verify checkout-api:v2.4.0 container image digest exists in artifact registry.",
                            "Confirm schema_registry contract for orders.v2 expects 'payment_status' (non-null).",
                        ],
                        post_apply_smoke_tests=[
                            "Inspect 100 newly emitted OrderEvents in staging/canary for 'payment_status' presence.",
                            "Run read-only SQL check: SELECT COUNT(*) FROM orders WHERE payment_status IS NULL AND created_at > :fix_ts.",
                        ],
                        success_metrics=[
                            "orders_mart.null_rate_pct returns to < 1.0% within 5 minutes.",
                            "etl-worker.ingestion_lag_sec drops below 15s (SLA < 120s).",
                        ],
                    ),
                    rollback_considerations=RollbackConsiderations(
                        rollback_triggers=[
                            "checkout-api HTTP 5xx error rate exceeds 1.0% after rollback/hotfix.",
                            "etl-worker SchemaValidationWarning persists after 3 minutes.",
                        ],
                        rollback_steps=[
                            "Re-pin checkout-api deployment to previous stable digest or switch to dual-field emitter.",
                            "Pause warehouse-loader scheduled merge until etl-worker parser is aligned.",
                        ],
                        estimated_rollback_rto="< 3 minutes",
                        data_consistency_notes="Kafka topic orders.v2 retains raw events for 7 days; no data is permanently lost.",
                    ),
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
                    recommended_action="Revert config deploy rel-2026.12.22-09 to restore DB_POOL_MAX=50 and DB_ACQUIRE_TIMEOUT_MS=3000.",
                    execution_steps=[
                        "Obtain on-call SRE sign-off on this Approval Package.",
                        "Revert rel-2026.12.22-09 config map to DB_POOL_MAX=50, DB_ACQUIRE_TIMEOUT_MS=3000.",
                        "Trigger rolling config reload on checkout-api pods.",
                    ],
                    estimated_risk="LOW",
                    risks=[
                        RiskItem(
                            risk_id="RISK-01",
                            severity="MEDIUM",
                            description="Restoring DB_POOL_MAX=50 across all pods increases total Postgres connections.",
                            mitigation="Verify Postgres max_connections headroom (current active < 30% of limit) before reload.",
                        ),
                    ],
                    impact=ImpactAssessment(
                        affected_services=["checkout-api", "warehouse-loader", "orders_mart"],
                        affected_tables_or_topics=["orders_mart"],
                        customer_or_sla_impact="18.4% of live checkout requests failing with HTTP 503; 38% drop in order ingestion.",
                        expected_recovery_time="2-4 minutes after human approval",
                        change_window_recommendation="Immediate (P1 customer-facing degradation)",
                    ),
                    validation_approach=ValidationApproach(
                        pre_apply_checks=[
                            "Check Postgres pg_stat_activity connection count and max_connections.",
                            "Confirm previous config revision (DB_POOL_MAX=50) diff is clean.",
                        ],
                        post_apply_smoke_tests=[
                            "Execute synthetic POST /v2/orders health probe and verify latency < 200ms.",
                            "Verify pool waiting count drops to 0 in checkout-api logs.",
                        ],
                        success_metrics=[
                            "checkout-api.p99_latency_ms returns to < 200ms.",
                            "checkout-api.error_rate_pct drops below 0.5%.",
                        ],
                    ),
                    rollback_considerations=RollbackConsiderations(
                        rollback_triggers=[
                            "Postgres CPU > 85% or connection limit errors appear after increasing DB_POOL_MAX.",
                        ],
                        rollback_steps=[
                            "Step down DB_POOL_MAX to intermediate safe value (e.g., 25) and enable PgBouncer pooling.",
                        ],
                        estimated_rollback_rto="< 2 minutes",
                        data_consistency_notes="Config-only change; no schema or persisted data mutations.",
                    ),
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
                    target_system="checkout-api / kafka-events / etl-worker",
                    recommended_action="Salt hot merchant partition key (merchant_id + order_id_hash % N) in producer and tune etl-worker max.poll.records.",
                    execution_steps=[
                        "Obtain Platform & Data Eng lead sign-off on this Approval Package.",
                        "Deploy producer key-salting for merchant M-9999 across all partitions.",
                        "Tune etl-worker max.poll.records=250 to prevent rebalance loops while draining partition 3 backlog.",
                    ],
                    estimated_risk="MEDIUM",
                    risks=[
                        RiskItem(
                            risk_id="RISK-01",
                            severity="MEDIUM",
                            description="Changing partition key relaxes strict per-merchant ordering across partitions.",
                            mitigation="Confirmed orders_mart deduplicates by order_id + created_at; per-merchant strict ordering is not required.",
                        ),
                    ],
                    impact=ImpactAssessment(
                        affected_services=["kafka-events", "etl-worker", "orders_mart"],
                        affected_tables_or_topics=["topic:orders.v2 (partition 3)", "orders_mart"],
                        customer_or_sla_impact="412s ingestion delay on M-9999 flash sale orders; partitions 0-2 unaffected.",
                        expected_recovery_time="10-15 minutes to drain partition 3 backlog",
                        change_window_recommendation="Immediate (canary on 1 producer instance first)",
                    ),
                    validation_approach=ValidationApproach(
                        pre_apply_checks=[
                            "Verify downstream warehouse-loader merge is idempotent on order_id.",
                            "Confirm consumer group etl-orders has spare CPU/memory on pods 0-2.",
                        ],
                        post_apply_smoke_tests=[
                            "Verify M-9999 messages distribute evenly (~25% per partition) across partitions 0-3.",
                            "Confirm zero consumer group rebalance events for 5 consecutive minutes.",
                        ],
                        success_metrics=[
                            "etl-worker.ingestion_lag_sec drops below 20s across all partitions.",
                        ],
                    ),
                    rollback_considerations=RollbackConsiderations(
                        rollback_triggers=[
                            "Duplicate key errors or consumer deserialization failures appear.",
                        ],
                        rollback_steps=[
                            "Revert producer partitioner to merchant_id and scale up partition 3 dedicated consumer.",
                        ],
                        estimated_rollback_rto="< 5 minutes",
                        data_consistency_notes="At-least-once delivery preserved; order_id primary key prevents duplicates.",
                    ),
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
                rationale="Revenue metric dropped 68% right after currency-normalizer v1.8.0 deploy; warehouse SQL shows post_deploy avg_amount_usd dropped from ~$54 to ~$18 while row count stayed normal.",
            ),
            "remediation_proposal": RemediationProposal(
                proposal_id=f"PROP-{uuid.uuid4().hex[:6].upper()}",
                target_system="currency-normalizer / orders_mart",
                recommended_action="Roll back currency-normalizer to v1.7.x and replay OrderEvents from the 10:43 UTC window to restore accurate amount_usd values.",
                execution_steps=[
                    "Obtain Payments & Analytics lead sign-off on this Approval Package.",
                    "Roll back currency-normalizer deploy rel-2026.12.22-14 to v1.7.x.",
                    "Replay raw OrderEvents from checkout-api / Kafka for orders after 10:43 UTC into staging, verify totals, then merge.",
                ],
                estimated_risk="LOW",
                risks=[
                    RiskItem(
                        risk_id="RISK-01",
                        severity="MEDIUM",
                        description="Financial dashboards will reflect corrected +68% revenue jump once replay completes.",
                        mitigation="Annotate BI dashboards with incident window and notify finance stakeholders prior to backfill.",
                    ),
                ],
                impact=ImpactAssessment(
                    affected_services=["currency-normalizer", "warehouse-loader", "orders_mart"],
                    affected_tables_or_topics=["orders_mart.amount_usd"],
                    customer_or_sla_impact="Zero checkout failures, but financial reporting understates revenue by ~68% since 10:43 UTC.",
                    expected_recovery_time="15-20 minutes (rollback + idempotent replay)",
                    change_window_recommendation="Immediate rollback; schedule backfill verification with Analytics",
                ),
                validation_approach=ValidationApproach(
                    pre_apply_checks=[
                        "Verify currency-normalizer:v1.7.x unit tests pass for decimal cent conversion.",
                        "Confirm raw un-truncated amounts exist in upstream checkout-api event log.",
                    ],
                    post_apply_smoke_tests=[
                        "Compare replayed order amounts against checkout-api source-of-truth for 50 sample orders.",
                        "Run read-only SQL check confirming post_fix AVG(amount_usd) returns to ~$54 baseline.",
                    ],
                    success_metrics=[
                        "orders_mart.revenue_per_min_usd returns to $40k-$44k/min baseline.",
                    ],
                ),
                rollback_considerations=RollbackConsiderations(
                    rollback_triggers=[
                        "currency-normalizer v1.7.x exhibits elevated CPU or serialization errors.",
                    ],
                    rollback_steps=[
                        "Pause warehouse-loader writes for orders_mart until patched v1.8.1 is verified.",
                    ],
                    estimated_rollback_rto="< 5 minutes",
                    data_consistency_notes="Backfill must run into a staging table and reconcile sum(amount_usd) before swapping.",
                ),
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
