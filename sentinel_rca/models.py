"""Core data models for SentinelRCA Level 1 (Detection & RCA) and Level 2 (Remediation & Approval Gate)."""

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
    source: str
    query_or_tool: str
    summary: str
    raw_snippet: Any
    relevance_score: float = Field(ge=0.0, le=1.0)
    timestamp: str


class ReasoningStep(BaseModel):
    """One step in the agent's ReAct / hypothesis-driven reasoning trace."""

    step_number: int
    phase: str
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


class RiskItem(BaseModel):
    """A specific operational or data risk associated with the remediation."""

    risk_id: str
    severity: str  # "LOW", "MEDIUM", "HIGH"
    description: str
    mitigation: str


class ImpactAssessment(BaseModel):
    """Blast radius and business/technical impact of the incident and proposed fix."""

    affected_services: List[str]
    affected_tables_or_topics: List[str]
    customer_or_sla_impact: str
    expected_recovery_time: str
    change_window_recommendation: str


class ValidationApproach(BaseModel):
    """Pre-apply and post-apply validation checks to verify the remediation safely."""

    pre_apply_checks: List[str]
    post_apply_smoke_tests: List[str]
    success_metrics: List[str]


class RollbackConsiderations(BaseModel):
    """Explicit rollback triggers, procedure, and recovery time objective."""

    rollback_triggers: List[str]
    rollback_steps: List[str]
    estimated_rollback_rto: str
    data_consistency_notes: str


class RemediationProposal(BaseModel):
    """Level 2 advisory remediation recommendation — never auto-applied."""

    proposal_id: str
    requires_human_approval: bool = True
    approval_gate_status: str = "STOPPED_AT_HUMAN_APPROVAL_GATE"
    changes_applied: bool = False
    target_system: str
    recommended_action: str
    execution_steps: List[str]
    estimated_risk: str
    risks: List[RiskItem]
    impact: ImpactAssessment
    validation_approach: ValidationApproach
    rollback_considerations: RollbackConsiderations


class ApprovalPackage(BaseModel):
    """Formal, SHA-256 signed Level 2 Approval Package for human sign-off."""

    package_id: str
    incident_id: str
    scenario_name: str
    approval_status: str = "PENDING_HUMAN_APPROVAL"
    changes_applied: bool = False
    human_approver: Optional[str] = None
    approved_at: Optional[str] = None
    diagnosis_summary: Dict[str, Any]
    remediation_proposal: RemediationProposal
    read_only_verified: bool = True
    package_sha256: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AuditEntry(BaseModel):
    """Immutable audit log entry for every tool invocation and guardrail check."""

    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tool_name: str
    parameters: Dict[str, Any]
    allowed: bool
    read_only_verified: bool
    reason: str


class DiagnosisReport(BaseModel):
    """Final structured Level 1 + Level 2 Report produced by SentinelRCA."""

    incident_id: str
    scenario_name: str
    engine_mode: str
    detected_signals: List[AbnormalSignal]
    what_went_wrong: str
    where: str
    why: str
    root_cause_category: str
    confidence: ConfidenceBreakdown
    supporting_evidence: List[EvidenceItem]
    reasoning_trace: List[ReasoningStep]
    remediation_proposal: RemediationProposal
    approval_package: Optional[ApprovalPackage] = None
    read_only_audit_summary: Dict[str, Any]
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
