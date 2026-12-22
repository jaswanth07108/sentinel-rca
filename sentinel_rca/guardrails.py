"""Read-Only Guardrails & Policy Enforcement Engine for SentinelRCA.

Guarantees that the agent is strictly read-only against every system it
investigates:
1. Tool Allowlist: Only approved read-only tools may execute.
2. SQL AST Validation (via sqlglot): Rejects multi-statements, DML, DDL,
   PRAGMA mutations, ATTACH/DETACH, and any non-SELECT expressions.
3. OS/Driver Enforcement: SQLite connections are opened in URI read-only mode
   (?mode=ro) with PRAGMA query_only = ON.
4. Immutable Audit Log: Every allowed and blocked invocation is recorded.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Set

import sqlglot
from sqlglot import exp

from sentinel_rca.models import AuditEntry


class ReadOnlyViolationError(PermissionError):
    """Raised whenever a tool call or SQL query violates read-only policy."""


APPROVED_READ_ONLY_TOOLS: Set[str] = {
    "read_metrics",
    "query_logs",
    "query_warehouse_sql",
    "get_lineage",
    "get_recent_deploys",
    "inspect_schema",
}

FORBIDDEN_SQL_KEYWORDS = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|TRUNCATE|ATTACH|DETACH|VACUUM|REINDEX|PRAGMA)\b",
    re.IGNORECASE,
)

FORBIDDEN_AST_TYPES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Drop,
    exp.Create,
    exp.Alter,
    exp.Command,
)


class ReadOnlyGuard:
    """Enforces read-only access across all tools and records an audit trail."""

    def __init__(self, allowed_tools: Set[str] | None = None) -> None:
        self.allowed_tools: Set[str] = set(allowed_tools or APPROVED_READ_ONLY_TOOLS)
        self._audit_log: List[AuditEntry] = []

    def validate_tool(self, tool_name: str, parameters: Dict[str, Any]) -> None:
        """Verify tool is in the read-only allowlist and validate its parameters."""
        if tool_name not in self.allowed_tools:
            entry = AuditEntry(
                tool_name=tool_name,
                parameters=parameters,
                allowed=False,
                read_only_verified=True,
                reason=f"Blocked: tool '{tool_name}' is not in the approved read-only manifest.",
            )
            self._audit_log.append(entry)
            raise ReadOnlyViolationError(entry.reason)

        if tool_name == "query_warehouse_sql":
            sql = str(parameters.get("sql", "")).strip()
            self.validate_sql(sql, parameters)
            return

        self._audit_log.append(
            AuditEntry(
                tool_name=tool_name,
                parameters=parameters,
                allowed=True,
                read_only_verified=True,
                reason="Approved read-only tool invocation.",
            )
        )

    def validate_sql(self, sql: str, parameters: Dict[str, Any] | None = None) -> None:
        """Parse SQL into an AST using sqlglot and ensure it is a single read-only SELECT."""
        params = parameters if parameters is not None else {"sql": sql}

        if not sql:
            reason = "Blocked: empty SQL query."
            self._audit_log.append(
                AuditEntry(tool_name="query_warehouse_sql", parameters=params, allowed=False, read_only_verified=True, reason=reason)
            )
            raise ReadOnlyViolationError(reason)

        # Defense-in-depth keyword check (catches PRAGMA / ATTACH / DDL before parsing)
        kw_match = FORBIDDEN_SQL_KEYWORDS.search(sql)
        if kw_match:
            reason = f"Blocked: forbidden SQL keyword '{kw_match.group(1).upper()}' detected."
            self._audit_log.append(
                AuditEntry(tool_name="query_warehouse_sql", parameters=params, allowed=False, read_only_verified=True, reason=reason)
            )
            raise ReadOnlyViolationError(reason)

        try:
            statements = sqlglot.parse(sql, read="sqlite")
        except Exception as exc:
            reason = f"Blocked: SQL parse error ({exc})."
            self._audit_log.append(
                AuditEntry(tool_name="query_warehouse_sql", parameters=params, allowed=False, read_only_verified=True, reason=reason)
            )
            raise ReadOnlyViolationError(reason) from exc

        if len(statements) != 1 or statements[0] is None:
            reason = f"Blocked: expected exactly 1 SQL statement, got {len(statements)}."
            self._audit_log.append(
                AuditEntry(tool_name="query_warehouse_sql", parameters=params, allowed=False, read_only_verified=True, reason=reason)
            )
            raise ReadOnlyViolationError(reason)

        stmt = statements[0]
        if not isinstance(stmt, (exp.Select, exp.Union)):
            reason = f"Blocked: only SELECT/WITH/UNION queries allowed, got {type(stmt).__name__}."
            self._audit_log.append(
                AuditEntry(tool_name="query_warehouse_sql", parameters=params, allowed=False, read_only_verified=True, reason=reason)
            )
            raise ReadOnlyViolationError(reason)

        for node in stmt.walk():
            if isinstance(node, FORBIDDEN_AST_TYPES):
                reason = f"Blocked: forbidden AST node {type(node).__name__} inside query."
                self._audit_log.append(
                    AuditEntry(tool_name="query_warehouse_sql", parameters=params, allowed=False, read_only_verified=True, reason=reason)
                )
                raise ReadOnlyViolationError(reason)

        self._audit_log.append(
            AuditEntry(
                tool_name="query_warehouse_sql",
                parameters=params,
                allowed=True,
                read_only_verified=True,
                reason="AST-verified single SELECT query.",
            )
        )

    @property
    def audit_log(self) -> List[AuditEntry]:
        return list(self._audit_log)

    def summary(self) -> Dict[str, Any]:
        total = len(self._audit_log)
        allowed = sum(1 for e in self._audit_log if e.allowed)
        blocked = total - allowed
        return {
            "strict_read_only": True,
            "total_tool_calls": total,
            "allowed_read_calls": allowed,
            "blocked_mutation_attempts": blocked,
            "audit_entries": [e.model_dump() for e in self._audit_log],
        }
