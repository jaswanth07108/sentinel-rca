"""Read-Only Investigation Tools for SentinelRCA.

Every tool passes through ReadOnlyGuard before accessing the simulated platform.
SQLite connections are opened in URI read-only mode (?mode=ro) with
PRAGMA query_only = ON as a second layer of defense.
"""

from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from sentinel_rca.guardrails import ReadOnlyGuard
from sentinel_rca.platform_sim import LiveDataPlatformSimulator


class ReadOnlyToolRegistry:
    """Exposes strictly read-only investigation tools over a data platform."""

    def __init__(self, platform: LiveDataPlatformSimulator, guard: ReadOnlyGuard | None = None) -> None:
        self.platform = platform
        self.guard = guard or ReadOnlyGuard()

    def read_metrics(self, service: str | None = None, metric: str | None = None, last_n: int = 20) -> List[Dict[str, Any]]:
        """Read recent time-series metrics for a service or metric name."""
        params = {"service": service, "metric": metric, "last_n": last_n}
        self.guard.validate_tool("read_metrics", params)
        rows = self.platform.get_metrics(service=service, metric=metric)
        return rows[-last_n:] if last_n > 0 else rows

    def query_logs(self, service: str | None = None, level: str | None = None) -> List[Dict[str, Any]]:
        """Query structured service and pipeline logs (read-only)."""
        params = {"service": service, "level": level}
        self.guard.validate_tool("query_logs", params)
        return self.platform.get_logs(service=service, level=level)

    def get_recent_deploys(self, service: str | None = None) -> List[Dict[str, Any]]:
        """Retrieve recent deployments and config changes (read-only)."""
        params = {"service": service}
        self.guard.validate_tool("get_recent_deploys", params)
        return self.platform.get_deploys(service=service)

    def get_lineage(self) -> Dict[str, Any]:
        """Retrieve the upstream/downstream data lineage DAG (read-only)."""
        self.guard.validate_tool("get_lineage", {})
        return self.platform.get_lineage()

    def inspect_schema(self, table_name: str = "orders") -> List[Dict[str, Any]]:
        """Inspect expected schema registry contract for a warehouse table."""
        params = {"table_name": table_name}
        self.guard.validate_tool("inspect_schema", params)
        return self._execute_readonly_sql(
            "SELECT table_name, column_name, data_type, nullable, expected_version "
            "FROM schema_registry WHERE table_name = ?",
            (table_name,),
        )

    def query_warehouse_sql(self, sql: str) -> List[Dict[str, Any]]:
        """Execute an AST-validated, strictly read-only SELECT query on the warehouse."""
        self.guard.validate_tool("query_warehouse_sql", {"sql": sql})
        return self._execute_readonly_sql(sql)

    def _execute_readonly_sql(self, sql: str, args: tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        db_uri = f"{self.platform.db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(db_uri, uri=True)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only = ON;")
            cur = conn.execute(sql, args)
            return [dict(row) for row in cur.fetchall()]
        finally:
            conn.close()
