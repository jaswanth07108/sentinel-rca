"""End-to-end tests for SentinelRCAAgent across all 4 scenarios."""

import pytest

from sentinel_rca.agent import SentinelRCAAgent
from sentinel_rca.platform_sim import LiveDataPlatformSimulator


@pytest.mark.parametrize(
    "scenario,expected_category",
    [
        ("schema_drift", "UPSTREAM_SCHEMA_DRIFT"),
        ("pool_exhaustion", "BAD_CONFIG_DEPLOY"),
        ("partition_skew", "PARTITION_HOT_KEY_SKEW"),
        ("silent_truncation", "SILENT_DATA_CORRUPTION"),
    ],
)
def test_agent_e2e_diagnosis(scenario: str, expected_category: str, tmp_path):
    platform = LiveDataPlatformSimulator(scenario=scenario, db_dir=tmp_path)
    agent = SentinelRCAAgent(use_llm=False)
    report = agent.investigate(platform)

    assert report.root_cause_category == expected_category
    assert report.confidence.overall_confidence >= 0.90
    assert len(report.supporting_evidence) >= 4
    assert len(report.reasoning_trace) >= 5
    assert report.remediation_proposal.requires_human_approval is True
    assert report.read_only_audit_summary["strict_read_only"] is True
    assert report.read_only_audit_summary["blocked_mutation_attempts"] == 0
    assert report.read_only_audit_summary["allowed_read_calls"] >= 5
