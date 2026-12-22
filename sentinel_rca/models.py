"""Core data models for SentinelRCA detection, investigation, guardrails, and diagnosis."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class AbnormalSignal(BaseModel):
    """An abnormal signal observed from the live data platform."""

    signal_id: str
    metric_name: str
    service: str
    observed_value: float
    baseline_mean: float
    baseline_std: float
    z_score: float
    pct_change: float
    severity: Severity
    timestamp: str
    description: str


class EvidenceItem(BaseModel):
    """A single piece of read-only supporting evidence gathered during investigation."""

    evidence_id: str
    source: str  # e.g. "metrics", "logs", "warehouse_sql", "deploy_history", "lineage", "schema_registry"
    query_or_tool: str
    summary: str
    raw_snippet: Any
    relevance_score: float = Field(ge=0.0, le=1.0)
    timestamp: str


class ReasoningStep(BaseModel):
    """One step in the agent's ReAct / hypothesis-driven reasoning trace."""

    step_number: int
    phase: str  # "observe", "detect", "hypothesize", "investigate", "verify", "diagnose"
    thought: str
    action: Optional[str] = None
    action_input: Optional[Dict[str, Any]] = None
    observation_summary: Optional[str] = None
    hypothesis_update: Optional[str] = None
    duration_ms: float = 0.0


class ConfidenceBreakdown(BaseModel):
    """Transparent breakdown of how the final confidence score was computed."""

    temporal_correlation: float = Field(ge=0.0, le=1.0)
    cross_signal_corroboration: float = Field(ge=0.0, le=1.0)
    hypothesis_elimination: float = Field(ge=0.0, le=1.0)
    evidence_specificity: float = Field(ge=0.0, le=1.0)
    overall_confidence: float = Field(ge=0.0, le=1.0)
    rationale: str


class RemediationProposal(BaseModel):
    """Read-only advisory remediation proposal requiring human approval."""

    proposal_id: str
    requires_human_approval: bool = True
    target_system: str
    recommended_action: str
    rollback_or_fix_steps: List[str]
    estimated_risk: str


class AuditEntry(BaseModel):
    """Immutable audit log entry for every tool invocation and guardrail check."""

    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tool_name: str
    parameters: Dict[str, Any]
    allowed: bool
    read_only_verified: bool
    reason: str


class DiagnosisReport(BaseModel):
    """Final structured Root Cause Diagnosis produced by SentinelRCA."""

    incident_id: str
    scenario_name: str
    engine_mode: str  # "gemini" or "deterministic"
    detected_signals: List[AbnormalSignal]
    what_went_wrong: str
    where: str
    why: str
    root_cause_category: str
    confidence: ConfidenceBreakdown
    supporting_evidence: List[EvidenceItem]
    reasoning_trace: List[ReasoningStep]
    remediation_proposal: RemediationProposal
    read_only_audit_summary: Dict[str, Any]
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
