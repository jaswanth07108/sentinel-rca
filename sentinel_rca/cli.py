"""Rich CLI runner for SentinelRCA."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from sentinel_rca.agent import SentinelRCAAgent
from sentinel_rca.platform_sim import LiveDataPlatformSimulator, SCENARIOS


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelRCA: Read-Only Root Cause Diagnosis CLI")
    parser.add_argument("--scenario", choices=list(SCENARIOS.keys()), default="schema_drift")
    parser.add_argument("--no-llm", action="store_true", help="Force deterministic engine without Gemini API")
    parser.add_argument("--save-trace", type=str, default=None, help="Optional path to save JSON DiagnosisReport")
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
        title="Root Cause Diagnosis",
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


if __name__ == "__main__":
    main()
