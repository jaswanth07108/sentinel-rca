# Approval Packages & Read-Only Governance Policy

SentinelRCA separates **autonomous read-only diagnosis** from **human-approved remediation**:

1. **Read-Only Investigation Manifest (`read_only_policy.json`)**:
   - Defines the exact 6 approved read-only tools.
   - Enforces `sqlglot` AST validation + SQLite `?mode=ro` + `PRAGMA query_only = ON`.
   - Every tool invocation (allowed or blocked) is written to `read_only_audit_summary`.
2. **Human-in-the-Loop Remediation Approval (`remediation_approval_template.json`)**:
   - The agent is **prohibited** from executing rollbacks, config edits, or SQL writes.
   - All suggested fixes are emitted as `RemediationProposal` objects with `requires_human_approval = true` for SRE/platform engineer sign-off.
