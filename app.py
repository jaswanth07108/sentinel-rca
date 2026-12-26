"""FastAPI Live Demo Web Dashboard & API for SentinelRCA (Level 1 + Level 2)."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from sentinel_rca.agent import SentinelRCAAgent
from sentinel_rca.approval import ApprovalGate, ApprovalGateBlockedError
from sentinel_rca.guardrails import ReadOnlyGuard, ReadOnlyViolationError
from sentinel_rca.platform_sim import LiveDataPlatformSimulator, SCENARIOS

app = FastAPI(title="SentinelRCA — Level 1 & Level 2 Live Demo", version="2.0.0")


class InvestigateRequest(BaseModel):
    scenario: str = "schema_drift"
    use_llm: bool = True


class GuardrailTestRequest(BaseModel):
    sql: str = "DROP TABLE orders;"


@app.get("/api/scenarios")
def list_scenarios():
    return {"scenarios": SCENARIOS}


@app.post("/api/investigate")
def run_investigation(req: InvestigateRequest):
    if req.scenario not in SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {req.scenario}")
    platform = LiveDataPlatformSimulator(scenario=req.scenario)
    agent = SentinelRCAAgent(use_llm=req.use_llm)
    report = agent.investigate(platform)
    return report.model_dump()


@app.post("/api/test-guardrail")
def test_guardrail(req: GuardrailTestRequest):
    guard = ReadOnlyGuard()
    try:
        guard.validate_tool("query_warehouse_sql", {"sql": req.sql})
        return {"blocked": False, "sql": req.sql, "audit": guard.summary()}
    except ReadOnlyViolationError as exc:
        return {"blocked": True, "sql": req.sql, "reason": str(exc), "audit": guard.summary()}


@app.post("/api/test-approval-gate")
def test_approval_gate(req: InvestigateRequest):
    if req.scenario not in SCENARIOS:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {req.scenario}")
    platform = LiveDataPlatformSimulator(scenario=req.scenario)
    agent = SentinelRCAAgent(use_llm=False)
    report = agent.investigate(platform)
    try:
        ApprovalGate.attempt_apply(report.approval_package)
        return {"blocked": False, "changes_applied": True}
    except ApprovalGateBlockedError as exc:
        return {
            "blocked": True,
            "changes_applied": False,
            "package_id": report.approval_package.package_id,
            "package_sha256": report.approval_package.package_sha256,
            "reason": str(exc),
        }


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SentinelRCA — Level 1 &amp; Level 2 Live Demo</title>
  <style>
    :root { --bg: #0b1020; --card: #131a2e; --border: #232d4b; --text: #e6ecf8; --muted: #8b98b8; --accent: #38bdf8; --green: #34d399; --red: #f87171; --amber: #fbbf24; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    .container { max-width: 1200px; margin: 0 auto; padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 1.5rem; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: rgba(52,211,153,0.14); color: var(--green); border: 1px solid rgba(52,211,153,0.35); }
    .badge-amber { background: rgba(251,191,36,0.15); color: var(--amber); border: 1px solid rgba(251,191,36,0.4); }
    .controls { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; background: var(--card); padding: 16px; border-radius: 12px; border: 1px solid var(--border); margin-bottom: 20px; }
    select, button { background: #0f1526; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; font-size: 0.92rem; }
    button { background: var(--accent); color: #06101f; font-weight: 700; cursor: pointer; border: none; }
    button:hover { opacity: 0.9; }
    button.danger { background: rgba(248,113,113,0.18); color: var(--red); border: 1px solid rgba(248,113,113,0.4); }
    button.amber { background: rgba(251,191,36,0.18); color: var(--amber); border: 1px solid rgba(251,191,36,0.45); }
    button.secondary { background: #1a2440; color: var(--text); border: 1px solid var(--border); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .card h2 { margin: 0 0 12px; font-size: 1.05rem; color: var(--accent); }
    .gate-banner { background: rgba(251,191,36,0.10); border: 1px solid rgba(251,191,36,0.45); border-radius: 12px; padding: 16px 20px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
    .kv { margin-bottom: 10px; }
    .kv strong { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; display: block; }
    .conf-bar { height: 10px; background: #1e2942; border-radius: 999px; overflow: hidden; margin: 6px 0 12px; }
    .conf-fill { height: 100%; background: linear-gradient(90deg, #38bdf8, #34d399); }
    .step { border-left: 2px solid var(--accent); padding-left: 12px; margin-bottom: 12px; }
    .step .meta { font-size: 0.8rem; color: var(--muted); }
    pre { background: #090d19; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; border: 1px solid var(--border); }
    ul { margin: 6px 0 0 18px; padding: 0; }
    li { margin-bottom: 4px; font-size: 0.92rem; }
    .pill-warn { color: var(--amber); font-weight: 600; }
    .pill-crit { color: var(--red); font-weight: 700; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>SentinelRCA — Level 1 &amp; Level 2 Live Demo</h1>
        <div style="color:var(--muted);font-size:0.9rem;">Read-Only Detection, Root Cause Diagnosis &amp; Human-Gated Approval Package</div>
      </div>
      <span class="badge">READ-ONLY + HUMAN APPROVAL GATE ENFORCED</span>
    </header>

    <div class="controls">
      <label for="scenario">Scenario:</label>
      <select id="scenario">
        <option value="schema_drift">1. Upstream Schema Drift (payment_status -&gt; payment_state)</option>
        <option value="pool_exhaustion">2. Bad Config Deploy: DB Pool Exhaustion</option>
        <option value="partition_skew">3. Kafka Partition Hot-Key Skew</option>
        <option value="silent_truncation">4. Silent Data Corruption: Integer Revenue Truncation</option>
      </select>
      <button onclick="investigate()">Run Full L1 + L2 Workflow</button>
      <button class="danger" onclick="testGuardrail()">Test Read-Only Block (DROP TABLE)</button>
      <button class="amber" onclick="testApprovalGate()">Test Approval Gate (Attempt Auto-Apply)</button>
    </div>

    <div id="testBox" class="card" style="display:none; margin-bottom:20px; border-color:rgba(248,113,113,0.45);"></div>

    <div id="output" style="display:none;">
      <div class="gate-banner">
        <div>
          <span class="badge badge-amber" id="gateStatus">STOPPED AT HUMAN APPROVAL GATE</span>
          <div style="margin-top:6px;font-weight:700;" id="pkgMeta"></div>
        </div>
        <button class="secondary" onclick="downloadApprovalPackage()">Download Signed Approval Package (.json)</button>
      </div>

      <div class="grid">
        <div class="card">
          <h2>Level 1: Root Cause Diagnosis</h2>
          <div class="kv"><strong>What Went Wrong</strong><span id="what"></span></div>
          <div class="kv"><strong>Where</strong><span id="where"></span></div>
          <div class="kv"><strong>Why</strong><span id="why"></span></div>
          <div class="kv"><strong>Category</strong><span id="cat" class="badge"></span></div>
        </div>
        <div class="card">
          <h2>Confidence &amp; Read-Only Audit</h2>
          <div style="font-size:2rem;font-weight:800;" id="confPct"></div>
          <div class="conf-bar"><div class="conf-fill" id="confFill"></div></div>
          <div id="confBreakdown" style="font-size:0.86rem;color:var(--muted);margin-bottom:12px;"></div>
          <div class="kv"><strong>Read-Only Audit</strong><span id="auditSummary"></span></div>
          <div class="kv"><strong>Detected Signals</strong><div id="signals"></div></div>
        </div>
      </div>

      <div class="card" style="margin-bottom:20px;">
        <h2>Level 2: Remediation Recommendation (No Changes Applied)</h2>
        <div class="kv"><strong>Recommended Action</strong><span id="recAction"></span></div>
        <div class="grid" style="margin-top:14px;margin-bottom:0;">
          <div>
            <div class="kv"><strong>Risks &amp; Mitigations</strong><ul id="risks"></ul></div>
            <div class="kv"><strong>Impact Assessment</strong><div id="impact"></div></div>
          </div>
          <div>
            <div class="kv"><strong>Validation Approach</strong><ul id="validation"></ul></div>
            <div class="kv"><strong>Rollback Considerations</strong><ul id="rollback"></ul></div>
          </div>
        </div>
      </div>

      <div class="grid">
        <div class="card">
          <h2>Reasoning Trace</h2>
          <div id="trace"></div>
        </div>
        <div class="card">
          <h2>Supporting Evidence</h2>
          <div id="evidence"></div>
        </div>
      </div>
    </div>
  </div>

  <script>
    let latestReport = null;

    async function investigate() {
      const scenario = document.getElementById('scenario').value;
      const res = await fetch('/api/investigate', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ scenario, use_llm: true })
      });
      const data = await res.json();
      latestReport = data;
      document.getElementById('output').style.display = 'block';

      const pkg = data.approval_package;
      const rem = data.remediation_proposal;
      document.getElementById('gateStatus').textContent = `${rem.approval_gate_status} • changes_applied=${rem.changes_applied}`;
      document.getElementById('pkgMeta').textContent = `Package ${pkg.package_id} | Status: ${pkg.approval_status} | SHA-256: ${pkg.package_sha256.slice(0, 20)}...`;

      document.getElementById('what').textContent = data.what_went_wrong;
      document.getElementById('where').textContent = data.where;
      document.getElementById('why').textContent = data.why;
      document.getElementById('cat').textContent = data.root_cause_category + ' (' + data.engine_mode + ')';

      const pct = Math.round(data.confidence.overall_confidence * 100);
      document.getElementById('confPct').textContent = pct + '% Confidence';
      document.getElementById('confFill').style.width = pct + '%';
      document.getElementById('confBreakdown').textContent =
        `Temporal: ${data.confidence.temporal_correlation} | Corroboration: ${data.confidence.cross_signal_corroboration} | Elimination: ${data.confidence.hypothesis_elimination} | Specificity: ${data.confidence.evidence_specificity}`;

      const a = data.read_only_audit_summary;
      document.getElementById('auditSummary').textContent = `Allowed reads: ${a.allowed_read_calls}, Blocked mutations: ${a.blocked_mutation_attempts}, Strict RO: ${a.strict_read_only}`;

      document.getElementById('signals').innerHTML = data.detected_signals.map(s =>
        `<div style="font-size:0.88rem;margin-top:4px;"><span class="${s.severity === 'critical' ? 'pill-crit' : 'pill-warn'}">[${s.severity.toUpperCase()}]</span> ${s.description}</div>`
      ).join('');

      document.getElementById('recAction').textContent = rem.recommended_action;
      document.getElementById('risks').innerHTML = rem.risks.map(r => `<li><strong>[${r.severity}]</strong> ${r.description} <em>(Mitigation: ${r.mitigation})</em></li>`).join('');
      document.getElementById('impact').innerHTML = `<div style="font-size:0.9rem;">${rem.impact.customer_or_sla_impact}<br><strong>Recovery:</strong> ${rem.impact.expected_recovery_time}</div>`;
      document.getElementById('validation').innerHTML =
        rem.validation_approach.pre_apply_checks.map(v => `<li><strong>Pre:</strong> ${v}</li>`).join('') +
        rem.validation_approach.post_apply_smoke_tests.map(v => `<li><strong>Post:</strong> ${v}</li>`).join('');
      document.getElementById('rollback').innerHTML =
        `<li><strong>RTO:</strong> ${rem.rollback_considerations.estimated_rollback_rto}</li>` +
        rem.rollback_considerations.rollback_steps.map(s => `<li>${s}</li>`).join('');

      document.getElementById('trace').innerHTML = data.reasoning_trace.map(t =>
        `<div class="step"><div class="meta">Step ${t.step_number} • ${t.phase} • ${t.action || 'gate_stop'} (${t.duration_ms} ms)</div><div><strong>Thought:</strong> ${t.thought}</div><div><strong>Observation:</strong> ${t.observation_summary}</div></div>`
      ).join('');

      document.getElementById('evidence').innerHTML = data.supporting_evidence.map(e =>
        `<div class="kv"><strong>${e.evidence_id} (${e.source}) — ${e.query_or_tool}</strong><div>${e.summary}</div><pre>${JSON.stringify(e.raw_snippet, null, 2)}</pre></div>`
      ).join('');
    }

    async function testGuardrail() {
      const res = await fetch('/api/test-guardrail', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ sql: 'DROP TABLE orders;' })
      });
      const data = await res.json();
      const box = document.getElementById('testBox');
      box.style.display = 'block';
      box.innerHTML = `<h2 style="color:var(--red);">Read-Only Guardrail Test</h2><div><strong>Attempted SQL:</strong> <code>${data.sql}</code></div><div><strong>Blocked:</strong> ${data.blocked} — ${data.reason}</div>`;
    }

    async function testApprovalGate() {
      const scenario = document.getElementById('scenario').value;
      const res = await fetch('/api/test-approval-gate', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ scenario, use_llm: false })
      });
      const data = await res.json();
      const box = document.getElementById('testBox');
      box.style.display = 'block';
      box.innerHTML = `<h2 style="color:var(--amber);">Human Approval Gate Test</h2><div><strong>Blocked:</strong> ${data.blocked} | <strong>changes_applied:</strong> ${data.changes_applied}</div><div>${data.reason}</div>`;
    }

    function downloadApprovalPackage() {
      if (!latestReport || !latestReport.approval_package) return;
      const blob = new Blob([JSON.stringify(latestReport.approval_package, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${latestReport.incident_id}_approval_package.json`;
      a.click();
      URL.revokeObjectURL(url);
    }
  </script>
</body>
</html>"""
