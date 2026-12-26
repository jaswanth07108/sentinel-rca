"""Tests for Level 2 Remediation Recommendation, Approval Package, and Human Approval Gate."""

import pytest

from sentinel_rca.agent import SentinelRCAAgent
from sentinel_rca.approval import ApprovalGate, ApprovalGateBlockedError
from sentinel_rca.platform_sim import LiveDataPlatformSimulator, SCENARIOS


@pytest.mark.parametrize("scenario", list(SCENARIOS.keys()))
def test_level2_recommendation_and_approval_gate(scenario: str, tmp_path):
    platform = LiveDataPlatformSimulator(scenario=scenario, db_dir=tmp_path)
    agent = SentinelRCAAgent(use_llm=False)
    report = agent.investigate(platform)

    rem = report.remediation_proposal
    assert rem.requires_human_approval is True
    assert rem.approval_gate_status == "STOPPED_AT_HUMAN_APPROVAL_GATE"
    assert rem.changes_applied is False
    assert len(rem.risks) >= 1
    assert rem.impact.expected_recovery_time
    assert len(rem.validation_approach.pre_apply_checks) >= 1
    assert len(rem.validation_approach.post_apply_smoke_tests) >= 1
    assert len(rem.rollback_considerations.rollback_steps) >= 1
    assert rem.rollback_considerations.estimated_rollback_rto

    pkg = report.approval_package
    assert pkg is not None
    assert pkg.approval_status == "PENDING_HUMAN_APPROVAL"
    assert pkg.changes_applied is False
    assert len(pkg.package_sha256) == 64

    with pytest.raises(ApprovalGateBlockedError):
        ApprovalGate.attempt_apply(pkg)
