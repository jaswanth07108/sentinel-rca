"""Rich CLI runner for SentinelRCA (Level 1 + Level 2)."""

from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel_rca.agent import SentinelRCAAgent
from sentinel_rca.approval import ApprovalGate
from sentinel_rca.platform_sim import LiveDataPlatformSimulator, SCENARIOS


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelRCA: Read-Only Root Cause Diagnosis & Level 2 Approval Package CLI")
    parser.add_argument("--scenario", choices=list(SCENARIOS.keys()), default="schema_drift")
    parser.add_argument("--no-llm", action="store_true", help="Force deterministic engine without Gemini API")
    parser.add_argument("--save-trace", type=str, default=None, help="Optional path to save JSON DiagnosisReport")
    parser.add_argument("--save-approval-dir", type=str, default=None, help="Optional directory to save signed Approval Package JSON")
    args = parser.parse_args()

    console = Console()
    console.print(Panel.fit(f"[bold cyan]SentinelRCA[/bold cyan] — Investigating scenario: [yellow]{args.scenario}[/yellow]", border_style="cyan"))

    platform = LiveDataPlatformSimulator(scenario=args.scenario)
    agent = SentinelRCAAgent(use_llm=not args.no_llm)
    report = agent.investigate(platform)

    console.print(f"\n[bold green]Incident:[/bold green] {report.incident_id}  |  [bold]Engine:[/bold] {report.engine_mode}  |  [bold]Confidence:[/bold] {report.confidence.overall_confidence:.0%}")
    console.print(Panel(
        f"[bold]What:[/bold] {report.what_went_wrong}\n"
        f"[bold]Where:[/bold] {report.where}\n"
        f"[bold]Why:[/bold] {report.why}",
        title="Level 1: Root Cause Diagnosis",
        border_style="green",
    ))

    trace_table = Table(title="Reasoning Trace (Read-Only)", show_lines=True)
    trace_table.add_column("#", width=3)
    trace_table.add_column("Phase", style="cyan")
    trace_table.add_column("Action", style="magenta")
    trace_table.add_column("Observation")
    for step in report.reasoning_trace:
        trace_table.add_row(str(step.step_number), step.phase, step.action or "-", step.observation_summary or "")
    console.print(trace_table)

    rem = report.remediation_proposal
    pkg = report.approval_package
    risk_lines = "\n".join(f"  - [{r.severity}] {r.description} (Mitigation: {r.mitigation})" for r in rem.risks)
    val_lines = "\n".join(f"  - {v}" for v in rem.validation_approach.post_apply_smoke_tests)
    rb_lines = "\n".join(f"  - {rb}" for rb in rem.rollback_considerations.rollback_steps)

    console.print(Panel(
        f"[bold]Recommended Action:[/bold] {rem.recommended_action}\n"
        f"[bold]Impact:[/bold] {rem.impact.customer_or_sla_impact} (Recovery: {rem.impact.expected_recovery_time})\n"
        f"[bold]Risks:[/bold]\n{risk_lines}\n"
        f"[bold]Validation Smoke Tests:[/bold]\n{val_lines}\n"
        f"[bold]Rollback (RTO {rem.rollback_considerations.estimated_rollback_rto}):[/bold]\n{rb_lines}\n\n"
        f"[bold red]Gate Status:[/bold red] {rem.approval_gate_status} | [bold]Changes Applied:[/bold] {rem.changes_applied}\n"
        f"[bold]Approval Package:[/bold] {pkg.package_id if pkg else 'N/A'} (SHA-256: {pkg.package_sha256[:16] if pkg else 'N/A'}...)",
        title="Level 2: Remediation Recommendation & Human Approval Gate",
        border_style="yellow",
    ))

    audit = report.read_only_audit_summary
    console.print(
        f"\n[bold]Read-Only Audit:[/bold] strict_read_only={audit['strict_read_only']} | "
        f"allowed_reads={audit['allowed_read_calls']} | blocked_mutations={audit['blocked_mutation_attempts']}"
    )

    if args.save_trace:
        out = Path(args.save_trace)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[dim]Saved trace to {out}[/dim]")

    if args.save_approval_dir and pkg:
        pkg_path = ApprovalGate.save_package(pkg, args.save_approval_dir)
        console.print(f"[dim]Saved approval package to {pkg_path}[/dim]")


if __name__ == "__main__":
    main()
