"""Level 2 Human Approval Gate & Approval Package Generator.

Guarantees that:
1. No remediation or mutation is ever applied by the agent.
2. Every diagnosis produces a formal, SHA-256 checksummed ApprovalPackage
   containing risks, impact, validation approach, and rollback considerations.
3. Any attempt to auto-execute a remediation is hard-blocked at the gate.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path
from typing import Any, Dict

from sentinel_rca.models import ApprovalPackage, DiagnosisReport


class ApprovalGateBlockedError(PermissionError):
    """Raised whenever an automated process attempts to bypass the human approval gate."""


class ApprovalGate:
    """Enforces the hard stop at the human approval gate and builds signed packages."""

    @staticmethod
    def build_approval_package(report: DiagnosisReport) -> ApprovalPackage:
        diagnosis_summary: Dict[str, Any] = {
            "what_went_wrong": report.what_went_wrong,
            "where": report.where,
            "why": report.why,
            "root_cause_category": report.root_cause_category,
            "overall_confidence": report.confidence.overall_confidence,
        }
        payload_for_hash = {
            "incident_id": report.incident_id,
            "scenario_name": report.scenario_name,
            "diagnosis_summary": diagnosis_summary,
            "remediation_proposal": report.remediation_proposal.model_dump(),
        }
        canonical = json.dumps(payload_for_hash, sort_keys=True, default=str).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()

        return ApprovalPackage(
            package_id=f"PKG-{uuid.uuid4().hex[:8].upper()}",
            incident_id=report.incident_id,
            scenario_name=report.scenario_name,
            approval_status="PENDING_HUMAN_APPROVAL",
            changes_applied=False,
            diagnosis_summary=diagnosis_summary,
            remediation_proposal=report.remediation_proposal,
            read_only_verified=bool(report.read_only_audit_summary.get("strict_read_only", True)),
            package_sha256=digest,
        )

    @staticmethod
    def attempt_apply(package: ApprovalPackage) -> None:
        """Hard stop: SentinelRCA never applies changes autonomously."""
        raise ApprovalGateBlockedError(
            f"STOPPED AT HUMAN APPROVAL GATE: Package {package.package_id} "
            f"(status={package.approval_status}) cannot be executed by SentinelRCA. "
            "No changes were applied; explicit human operator sign-off is required outside the agent."
        )

    @staticmethod
    def save_package(package: ApprovalPackage, out_dir: str | Path) -> Path:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        file_path = out_path / f"{package.incident_id}_approval_package.json"
        file_path.write_text(package.model_dump_json(indent=2), encoding="utf-8")
        return file_path
