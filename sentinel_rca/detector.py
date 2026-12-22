"""Anomaly Detector for SentinelRCA.

Observes live streaming metrics from the platform and detects abnormal signals
using rolling baseline z-score and percentage-change analysis.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Dict, List, Tuple

from sentinel_rca.models import AbnormalSignal, Severity
from sentinel_rca.tools import ReadOnlyToolRegistry


class AnomalyDetector:
    """Detects statistically significant anomalies across platform metric streams."""

    def __init__(self, z_threshold: float = 3.0, min_pct_change: float = 25.0) -> None:
        self.z_threshold = z_threshold
        self.min_pct_change = min_pct_change

    def detect(self, tools: ReadOnlyToolRegistry) -> List[AbnormalSignal]:
        """Observe all metric streams via read-only tools and flag abnormal signals."""
        all_metrics = tools.read_metrics(last_n=0)
        grouped: Dict[Tuple[str, str], List[dict]] = defaultdict(list)
        for row in all_metrics:
            grouped[(row["service"], row["metric"])].append(row)

        signals: List[AbnormalSignal] = []
        idx = 1
        for (service, metric_name), series in sorted(grouped.items()):
            if len(series) < 20:
                continue

            # Baseline = first 40 points; recent window = last 10 points
            baseline_vals = [float(p["value"]) for p in series[:-15]]
            recent_points = series[-10:]
            recent_vals = [float(p["value"]) for p in recent_points]

            mean = sum(baseline_vals) / len(baseline_vals)
            variance = sum((x - mean) ** 2 for x in baseline_vals) / max(1, len(baseline_vals) - 1)
            std = math.sqrt(variance) if variance > 1e-9 else 1e-6

            observed = sum(recent_vals) / len(recent_vals)
            z_score = (observed - mean) / std
            pct_change = ((observed - mean) / mean * 100.0) if abs(mean) > 1e-9 else 0.0

            if abs(z_score) >= self.z_threshold and abs(pct_change) >= self.min_pct_change:
                severity = Severity.CRITICAL if abs(z_score) >= 8.0 or abs(pct_change) >= 50.0 else Severity.WARNING
                direction = "spiked" if observed > mean else "dropped"
                signals.append(
                    AbnormalSignal(
                        signal_id=f"SIG-{idx:03d}",
                        metric_name=metric_name,
                        service=service,
                        observed_value=round(observed, 2),
                        baseline_mean=round(mean, 2),
                        baseline_std=round(std, 2),
                        z_score=round(z_score, 2),
                        pct_change=round(pct_change, 2),
                        severity=severity,
                        timestamp=recent_points[-1]["timestamp"],
                        description=(
                            f"{service}.{metric_name} {direction} to {observed:.2f} "
                            f"(baseline {mean:.2f} +/- {std:.2f}, z={z_score:.1f}, {pct_change:+.1f}%)"
                        ),
                    )
                )
                idx += 1

        signals.sort(key=lambda s: abs(s.z_score), reverse=True)
        return signals
