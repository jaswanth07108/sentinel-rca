"""Tests for AnomalyDetector across all simulated scenarios."""

import pytest

from sentinel_rca.detector import AnomalyDetector
from sentinel_rca.platform_sim import LiveDataPlatformSimulator, SCENARIOS
from sentinel_rca.tools import ReadOnlyToolRegistry


@pytest.mark.parametrize("scenario", list(SCENARIOS.keys()))
def test_detector_finds_primary_anomaly(scenario: str, tmp_path):
    platform = LiveDataPlatformSimulator(scenario=scenario, db_dir=tmp_path)
    tools = ReadOnlyToolRegistry(platform=platform)
    detector = AnomalyDetector()
    signals = detector.detect(tools)

    assert len(signals) >= 1
    assert abs(signals[0].z_score) >= 3.0
