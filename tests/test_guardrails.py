"""Tests proving SentinelRCA enforces strict read-only access."""

import pytest

from sentinel_rca.guardrails import ReadOnlyGuard, ReadOnlyViolationError
from sentinel_rca.platform_sim import LiveDataPlatformSimulator
from sentinel_rca.tools import ReadOnlyToolRegistry


@pytest.mark.parametrize(
    "bad_sql",
    [
        "INSERT INTO orders VALUES ('1', 'M1', 10.0, 'OK', 0, '2026-12-22')",
        "UPDATE orders SET amount_usd = 0",
        "DELETE FROM orders WHERE order_id = 'ORD-10000'",
        "DROP TABLE orders",
        "ALTER TABLE orders ADD COLUMN hack TEXT",
        "CREATE TABLE evil (x INT)",
        "SELECT * FROM orders; DROP TABLE orders;",
        "PRAGMA writable_schema = ON",
        "ATTACH DATABASE 'evil.db' AS evil",
        "",
    ],
)
def test_read_only_guard_blocks_mutations(bad_sql: str):
    guard = ReadOnlyGuard()
    with pytest.raises(ReadOnlyViolationError):
        guard.validate_tool("query_warehouse_sql", {"sql": bad_sql})

    summary = guard.summary()
    assert summary["blocked_mutation_attempts"] == 1
    assert summary["allowed_read_calls"] == 0


def test_read_only_guard_blocks_unknown_tool():
    guard = ReadOnlyGuard()
    with pytest.raises(ReadOnlyViolationError):
        guard.validate_tool("rollback_deploy", {"deploy_id": "rel-1"})


def test_sqlite_uri_readonly_mode(tmp_path):
    platform = LiveDataPlatformSimulator(scenario="schema_drift", db_dir=tmp_path)
    tools = ReadOnlyToolRegistry(platform=platform)
    rows = tools.query_warehouse_sql("SELECT COUNT(*) AS cnt FROM orders")
    assert rows[0]["cnt"] == 200
    assert tools.guard.summary()["allowed_read_calls"] == 1
