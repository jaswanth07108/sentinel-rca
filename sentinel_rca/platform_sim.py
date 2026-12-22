"""Simulated Live Data Platform for SentinelRCA.

Simulates an interconnected modern data platform with:
1. Analytical SQLite Data Warehouse (orders, payments, pipeline_runs, schema_registry)
2. Streaming Time-Series Metrics (latency, error_rate, null_rate, ingestion_lag, revenue_per_min)
3. Structured Service & Pipeline Logs
4. Data Lineage DAG
5. Deployment & Configuration Change History

Supports 4 realistic production anomaly scenarios:
- schema_drift
- pool_exhaustion
- partition_skew
- silent_truncation
"""

from __future__ import annotations

import copy
import random
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List


SCENARIOS: Dict[str, Dict[str, str]] = {
    "schema_drift": {
        "title": "Upstream Schema Drift (payment_status -> payment_state)",
        "description": "checkout-api v2.4.1 renamed JSON field payment_status to payment_state without updating schema_registry, causing null-rate spike in orders and ETL validation warnings.",
    },
    "pool_exhaustion": {
        "title": "Bad Config Deploy: DB Connection Pool Exhaustion",
        "description": "Deploy rel-2026.12.22-09 lowered DB_POOL_MAX from 50 to 5, causing checkout-api p99 latency spikes and 503 timeouts.",
    },
    "partition_skew": {
        "title": "Kafka Partition Hot-Key Skew & Consumer Rebalance",
        "description": "Merchant M-9999 flash sale flooded partition 3 (89% of traffic), causing 412s ingestion lag and etl-worker rebalance loops.",
    },
    "silent_truncation": {
        "title": "Silent Data Quality Bug: Integer Revenue Truncation",
        "description": "currency-normalizer v1.8.0 cast decimal amounts to int(), causing a 68% drop in recorded revenue with zero HTTP/pipeline errors.",
    },
}


class LiveDataPlatformSimulator:
    """In-memory + SQLite-backed live data platform simulator."""

    def __init__(self, scenario: str = "schema_drift", db_dir: str | Path | None = None) -> None:
        if scenario not in SCENARIOS:
            raise ValueError(f"Unknown scenario '{scenario}'. Valid: {list(SCENARIOS)}")
        self.scenario = scenario
        self.base_time = datetime(2026, 12, 22, 10, 0, 0, tzinfo=timezone.utc)

        if db_dir is None:
            db_dir = Path(__file__).resolve().parent.parent / ".sim_data"
        self.db_dir = Path(db_dir)
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.db_dir / f"warehouse_{scenario}.db"

        self._metrics: List[Dict[str, Any]] = []
        self._logs: List[Dict[str, Any]] = []
        self._deploys: List[Dict[str, Any]] = []
        self._lineage: Dict[str, Any] = {}

        self._build_platform_state()

    def _ts(self, minutes_offset: int) -> str:
        return (self.base_time + timedelta(minutes=minutes_offset)).isoformat()

    def _build_platform_state(self) -> None:
        self._build_lineage()
        self._build_deploys()
        self._build_metrics()
        self._build_logs()
        self._build_warehouse_db()

    def _build_lineage(self) -> None:
        self._lineage = {
            "nodes": [
                {"id": "checkout-api", "type": "microservice", "owner": "team-payments"},
                {"id": "currency-normalizer", "type": "stream-processor", "owner": "team-payments"},
                {"id": "kafka-events", "type": "message-bus", "owner": "team-platform"},
                {"id": "etl-worker", "type": "ingestion-service", "owner": "team-data-eng"},
                {"id": "warehouse-loader", "type": "loader", "owner": "team-data-eng"},
                {"id": "orders_mart", "type": "warehouse-table", "owner": "team-analytics"},
            ],
            "edges": [
                {"source": "checkout-api", "target": "currency-normalizer", "contract": "OrderEvent v2"},
                {"source": "currency-normalizer", "target": "kafka-events", "contract": "topic:orders.v2"},
                {"source": "kafka-events", "target": "etl-worker", "contract": "consumer-group:etl-orders"},
                {"source": "etl-worker", "target": "warehouse-loader", "contract": "parquet-batch"},
                {"source": "warehouse-loader", "target": "orders_mart", "contract": "SLA:120s"},
            ],
        }

    def _build_deploys(self) -> None:
        base_deploys = [
            {
                "deploy_id": "rel-2026.12.22-04",
                "timestamp": self._ts(10),
                "service": "warehouse-loader",
                "version": "v3.1.0",
                "author": "ci-bot",
                "summary": "Bump batch flush interval from 10s to 15s",
                "diff": {"BATCH_FLUSH_SEC": {"old": 10, "new": 15}},
            },
            {
                "deploy_id": "rel-2026.12.22-07",
                "timestamp": self._ts(25),
                "service": "etl-worker",
                "version": "v1.12.4",
                "author": "ananya.k",
                "summary": "Add prometheus histogram for partition lag",
                "diff": {"METRICS_HISTOGRAM": {"old": False, "new": True}},
            },
        ]

        if self.scenario == "schema_drift":
            base_deploys.append(
                {
                    "deploy_id": "rel-2026.12.22-11",
                    "timestamp": self._ts(42),
                    "service": "checkout-api",
                    "version": "v2.4.1",
                    "author": "rohan.m",
                    "summary": "Refactor order payload: rename payment_status -> payment_state",
                    "diff": {"payload_schema": {"removed": "payment_status", "added": "payment_state"}},
                }
            )
        elif self.scenario == "pool_exhaustion":
            base_deploys.append(
                {
                    "deploy_id": "rel-2026.12.22-09",
                    "timestamp": self._ts(41),
                    "service": "checkout-api",
                    "version": "v2.4.0",
                    "author": "dev.ops",
                    "summary": "Tune Postgres connection pool settings for cost reduction",
                    "diff": {"DB_POOL_MAX": {"old": 50, "new": 5}, "DB_ACQUIRE_TIMEOUT_MS": {"old": 3000, "new": 1500}},
                }
            )
        elif self.scenario == "partition_skew":
            base_deploys.append(
                {
                    "deploy_id": "rel-2026.12.22-12",
                    "timestamp": self._ts(40),
                    "service": "checkout-api",
                    "version": "v2.4.0",
                    "author": "promo-engine",
                    "summary": "Enable flash sale campaign for merchant M-9999",
                    "diff": {"FLASH_SALE_MERCHANT": {"old": None, "new": "M-9999"}},
                }
            )
        elif self.scenario == "silent_truncation":
            base_deploys.append(
                {
                    "deploy_id": "rel-2026.12.22-14",
                    "timestamp": self._ts(43),
                    "service": "currency-normalizer",
                    "version": "v1.8.0",
                    "author": "alex.t",
                    "summary": "Optimize USD conversion with integer cents fast-path",
                    "diff": {"conversion_fn": {"old": "round(amount_usd, 2)", "new": "int(amount_cents / 100)"}},
                }
            )

        self._deploys = base_deploys

    def _build_metrics(self) -> None:
        rng = random.Random(42)
        metrics: List[Dict[str, Any]] = []

        # Generate 60 minutes of 1-minute resolution metrics; anomaly starts at minute 45
        for m in range(60):
            ts = self._ts(m)
            is_anom = m >= 45

            null_rate = 0.4 + rng.uniform(-0.15, 0.15)
            p99_lat = 115.0 + rng.uniform(-12.0, 15.0)
            err_rate = 0.2 + rng.uniform(-0.08, 0.08)
            lag_sec = 8.0 + rng.uniform(-2.0, 3.0)
            rev_per_min = 42000.0 + rng.uniform(-1500.0, 1800.0)
            rows_per_min = 850.0 + rng.uniform(-30.0, 35.0)

            if is_anom:
                if self.scenario == "schema_drift":
                    null_rate = 42.8 + rng.uniform(-1.5, 2.0)
                    lag_sec = 185.0 + rng.uniform(-10.0, 15.0)
                elif self.scenario == "pool_exhaustion":
                    p99_lat = 4850.0 + rng.uniform(-250.0, 350.0)
                    err_rate = 18.4 + rng.uniform(-1.2, 1.5)
                    rows_per_min = 520.0 + rng.uniform(-25.0, 20.0)
                elif self.scenario == "partition_skew":
                    lag_sec = 412.0 + rng.uniform(-20.0, 35.0)
                    p99_lat = 890.0 + rng.uniform(-40.0, 60.0)
                    err_rate = 3.8 + rng.uniform(-0.5, 0.6)
                elif self.scenario == "silent_truncation":
                    rev_per_min = 13400.0 + rng.uniform(-600.0, 700.0)

            metrics.extend([
                {"timestamp": ts, "service": "orders_mart", "metric": "null_rate_pct", "value": round(null_rate, 2)},
                {"timestamp": ts, "service": "checkout-api", "metric": "p99_latency_ms", "value": round(p99_lat, 2)},
                {"timestamp": ts, "service": "checkout-api", "metric": "error_rate_pct", "value": round(err_rate, 2)},
                {"timestamp": ts, "service": "etl-worker", "metric": "ingestion_lag_sec", "value": round(lag_sec, 2)},
                {"timestamp": ts, "service": "orders_mart", "metric": "revenue_per_min_usd", "value": round(rev_per_min, 2)},
                {"timestamp": ts, "service": "orders_mart", "metric": "rows_per_min", "value": round(rows_per_min, 2)},
            ])

        self._metrics = metrics

    def _build_logs(self) -> None:
        logs: List[Dict[str, Any]] = [
            {"timestamp": self._ts(30), "service": "etl-worker", "level": "INFO", "message": "Processed batch #1042: 848 records, 0 schema warnings"},
            {"timestamp": self._ts(35), "service": "checkout-api", "level": "INFO", "message": "Healthcheck OK; pool_active=12/50"},
            {"timestamp": self._ts(40), "service": "warehouse-loader", "level": "INFO", "message": "Committed 852 rows to orders_mart in 1.1s"},
        ]

        if self.scenario == "schema_drift":
            logs.extend([
                {"timestamp": self._ts(43), "service": "checkout-api", "level": "INFO", "message": "Started v2.4.1; emitting OrderEvent with field 'payment_state'"},
                {"timestamp": self._ts(45), "service": "etl-worker", "level": "WARN", "message": "Missing expected key 'payment_status' in OrderEvent payload; defaulting to NULL (count=364/850)"},
                {"timestamp": self._ts(47), "service": "etl-worker", "level": "ERROR", "message": "SchemaValidationWarning: field 'payment_state' unexpected; 'payment_status' null rate 42.8% exceeds 5% threshold"},
                {"timestamp": self._ts(50), "service": "warehouse-loader", "level": "WARN", "message": "orders_mart freshness SLA delayed (185s > 120s) due to validation retries"},
            ])
        elif self.scenario == "pool_exhaustion":
            logs.extend([
                {"timestamp": self._ts(42), "service": "checkout-api", "level": "INFO", "message": "Loaded config rel-2026.12.22-09: DB_POOL_MAX=5, DB_ACQUIRE_TIMEOUT_MS=1500"},
                {"timestamp": self._ts(45), "service": "checkout-api", "level": "ERROR", "message": "TimeoutError: Unable to acquire DB connection from pool (active=5/5, waiting=47) after 1500ms"},
                {"timestamp": self._ts(47), "service": "checkout-api", "level": "ERROR", "message": "HTTP 503 Service Unavailable returned on POST /v2/orders (pool exhausted)"},
                {"timestamp": self._ts(49), "service": "warehouse-loader", "level": "WARN", "message": "Upstream order volume dropped 38% due to checkout-api 503s"},
            ])
        elif self.scenario == "partition_skew":
            logs.extend([
                {"timestamp": self._ts(44), "service": "kafka-events", "level": "WARN", "message": "Partition 3 ingress rate 14,200 msg/s (89% of topic orders.v2); key=M-9999"},
                {"timestamp": self._ts(46), "service": "etl-worker", "level": "ERROR", "message": "Consumer pod-3 poll interval exceeded max.poll.interval.ms (300s); triggering consumer group rebalance"},
                {"timestamp": self._ts(48), "service": "etl-worker", "level": "WARN", "message": "Partition 3 lag reached 412s while partitions 0,1,2 remain at <5s"},
            ])
        elif self.scenario == "silent_truncation":
            logs.extend([
                {"timestamp": self._ts(43), "service": "currency-normalizer", "level": "INFO", "message": "Deployed v1.8.0 (fast-path integer cents conversion)"},
                {"timestamp": self._ts(46), "service": "currency-normalizer", "level": "INFO", "message": "Processed 851 events; 0 exceptions"},
                {"timestamp": self._ts(49), "service": "warehouse-loader", "level": "INFO", "message": "Committed 850 rows to orders_mart; mean_order_value=15.76 (prev=49.41)"},
            ])

        self._logs = logs

    def _build_warehouse_db(self) -> None:
        if self.db_path.exists():
            self.db_path.unlink()

        conn = sqlite3.connect(self.db_path)
        cur = conn.cursor()
        cur.executescript(
            """
            CREATE TABLE schema_registry (
                table_name TEXT,
                column_name TEXT,
                data_type TEXT,
                nullable INTEGER,
                expected_version TEXT
            );
            CREATE TABLE orders (
                order_id TEXT PRIMARY KEY,
                merchant_id TEXT,
                amount_usd REAL,
                payment_status TEXT,
                partition_id INTEGER,
                created_at TEXT
            );
            CREATE TABLE pipeline_runs (
                run_id TEXT PRIMARY KEY,
                pipeline_name TEXT,
                status TEXT,
                records_processed INTEGER,
                null_records INTEGER,
                started_at TEXT
            );
            """
        )

        cur.executemany(
            "INSERT INTO schema_registry VALUES (?, ?, ?, ?, ?)",
            [
                ("orders", "order_id", "TEXT", 0, "v2"),
                ("orders", "merchant_id", "TEXT", 0, "v2"),
                ("orders", "amount_usd", "REAL", 0, "v2"),
                ("orders", "payment_status", "TEXT", 0, "v2"),
            ],
        )

        rng = random.Random(101)
        orders_rows = []
        for i in range(200):
            is_anom = i >= 140  # last 60 rows represent post-anomaly window
            ts = self._ts(30 + (i // 4))
            merchant = f"M-{1000 + (i % 12)}"
            amount = round(rng.uniform(18.0, 95.0), 2)
            status = "CAPTURED" if i % 5 != 0 else "AUTHORIZED"
            part = i % 4

            if is_anom:
                if self.scenario == "schema_drift" and i % 2 == 0:
                    status = None
                elif self.scenario == "partition_skew":
                    if i % 10 != 0:
                        merchant = "M-9999"
                        part = 3
                elif self.scenario == "silent_truncation":
                    # Integer truncation bug wipes out fractional/sub-unit precision & drops values
                    amount = float(int(amount * 0.32))

            orders_rows.append((f"ORD-{10000 + i}", merchant, amount, status, part, ts))

        cur.executemany("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?)", orders_rows)

        cur.executemany(
            "INSERT INTO pipeline_runs VALUES (?, ?, ?, ?, ?, ?)",
            [
                ("run-101", "etl-orders", "SUCCESS", 850, 2, self._ts(35)),
                ("run-102", "etl-orders", "SUCCESS", 848, 3, self._ts(40)),
                (
                    "run-103",
                    "etl-orders",
                    "DEGRADED" if self.scenario in ("schema_drift", "partition_skew") else "SUCCESS",
                    520 if self.scenario == "pool_exhaustion" else 850,
                    364 if self.scenario == "schema_drift" else 2,
                    self._ts(50),
                ),
            ],
        )

        conn.commit()
        conn.close()

    # Read-only accessors returning deep copies so callers cannot mutate simulator state
    def get_metrics(self, service: str | None = None, metric: str | None = None) -> List[Dict[str, Any]]:
        rows = self._metrics
        if service:
            rows = [r for r in rows if r["service"] == service]
        if metric:
            rows = [r for r in rows if r["metric"] == metric]
        return copy.deepcopy(rows)

    def get_logs(self, service: str | None = None, level: str | None = None) -> List[Dict[str, Any]]:
        rows = self._logs
        if service:
            rows = [r for r in rows if r["service"] == service]
        if level:
            rows = [r for r in rows if r["level"].upper() == level.upper()]
        return copy.deepcopy(rows)

    def get_deploys(self, service: str | None = None) -> List[Dict[str, Any]]:
        rows = self._deploys
        if service:
            rows = [r for r in rows if r["service"] == service]
        return copy.deepcopy(rows)

    def get_lineage(self) -> Dict[str, Any]:
        return copy.deepcopy(self._lineage)
