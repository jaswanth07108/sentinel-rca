"""FastAPI Live Demo Web Dashboard & API for SentinelRCA (Level 1 + Level 2)."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from sentinel_rca.agent import SentinelRCAAgent
from sentinel_rca.approval import ApprovalGate, ApprovalGateBlockedError
from sentinel_rca.guardrails import ReadOnlyGuard, ReadOnlyViolationError
from sentinel_rca.platform_sim import LiveDataPlatformSimulator, SCENARIOS

app = FastAPI(title="SentinelRCA — Level 1 & Level 2 Live Demo", version="2.1.0")


class InvestigateRequest(BaseModel):
    scenario: str = "schema_drift"
    use_llm: bool = True


class GuardrailTestRequest(BaseModel):
    sql: str = "DROP TABLE orders;"
    scenario: str = "schema_drift"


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

    primary = report.detected_signals[0]
    series = platform.get_metrics(service=primary.service, metric=primary.metric_name)
    deploys = platform.get_deploys()
    lineage = platform.get_lineage()

    payload = report.model_dump()
    payload["telemetry"] = {
        "service": primary.service,
        "metric": primary.metric_name,
        "points": series,
        "latest_deploy": deploys[-1] if deploys else None,
        "lineage": lineage,
    }
    return payload


@app.post("/api/test-guardrail")
def test_guardrail(req: GuardrailTestRequest):
    platform = LiveDataPlatformSimulator(scenario=req.scenario)
    guard = ReadOnlyGuard()
    try:
        guard.validate_tool("query_warehouse_sql", {"sql": req.sql})
        from sentinel_rca.tools import ReadOnlyToolRegistry

        tools = ReadOnlyToolRegistry(platform=platform, guard=guard)
        rows = tools.query_warehouse_sql(req.sql)
        return {"blocked": False, "sql": req.sql, "rows": rows[:10], "audit": guard.summary()}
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
  <title>SentinelRCA — Autonomous Read-Only RCA &amp; Approval Gate</title>
  <style>
    :root {
      --bg: #070b16; --card: #11182c; --card2: #0d1324; --border: #232f52;
      --text: #eef2ff; --muted: #94a3b8; --accent: #38bdf8; --green: #34d399;
      --red: #f87171; --amber: #fbbf24; --purple: #a78bfa;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
    .container { max-width: 1240px; margin: 0 auto; padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
    h1 { margin: 0; font-size: 1.6rem; letter-spacing: -0.02em; }
    .badge { display: inline-flex; align-items: center; gap: 6px; padding: 5px 12px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; background: rgba(52,211,153,0.14); color: var(--green); border: 1px solid rgba(52,211,153,0.35); }
    .badge-amber { background: rgba(251,191,36,0.15); color: var(--amber); border: 1px solid rgba(251,191,36,0.45); }
    .badge-red { background: rgba(248,113,113,0.15); color: var(--red); border: 1px solid rgba(248,113,113,0.45); }
    .controls { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; background: var(--card); padding: 14px 16px; border-radius: 12px; border: 1px solid var(--border); margin-bottom: 18px; }
    select, button, input { background: #0a1020; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; font-size: 0.92rem; }
    button { background: var(--accent); color: #05101f; font-weight: 700; cursor: pointer; border: none; transition: transform 0.08s; }
    button:hover { opacity: 0.92; }
    button:active { transform: scale(0.98); }
    button.danger { background: rgba(248,113,113,0.16); color: var(--red); border: 1px solid rgba(248,113,113,0.45); }
    button.amber { background: rgba(251,191,36,0.16); color: var(--amber); border: 1px solid rgba(251,191,36,0.45); }
    button.secondary { background: #192442; color: var(--text); border: 1px solid var(--border); }

    .stepper { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 18px; }
    .step-pill { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; text-align: center; font-size: 0.84rem; color: var(--muted); }
    .step-pill.done { border-color: rgba(52,211,153,0.5); color: var(--green); background: rgba(52,211,153,0.07); font-weight: 600; }
    .step-pill.gate { border-color: rgba(251,191,36,0.6); color: var(--amber); background: rgba(251,191,36,0.09); font-weight: 700; }

    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(350px, 1fr)); gap: 16px; margin-bottom: 18px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .card h2 { margin: 0 0 12px; font-size: 1.05rem; color: var(--accent); display: flex; align-items: center; justify-content: space-between; }
    .gate-banner { background: linear-gradient(90deg, rgba(251,191,36,0.14), rgba(56,189,248,0.08)); border: 1px solid rgba(251,191,36,0.5); border-radius: 12px; padding: 16px 20px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }
    .kv { margin-bottom: 12px; }
    .kv strong { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; display: block; margin-bottom: 2px; }
    .conf-bar { height: 10px; background: #1c2645; border-radius: 999px; overflow: hidden; margin: 6px 0 10px; }
    .conf-fill { height: 100%; background: linear-gradient(90deg, #38bdf8, #34d399); }
    .lineage-row { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
    .node { padding: 8px 12px; border-radius: 8px; background: var(--card2); border: 1px solid var(--border); font-size: 0.84rem; font-weight: 600; }
    .node.root { border-color: var(--red); background: rgba(248,113,113,0.14); color: var(--red); }
    .node.affected { border-color: var(--amber); background: rgba(251,191,36,0.12); color: var(--amber); }
    .arrow { color: var(--muted); font-weight: 700; }
    .trace-item { border-left: 3px solid var(--accent); padding-left: 12px; margin-bottom: 12px; }
    .trace-item .meta { font-size: 0.78rem; color: var(--muted); }
    pre { background: #080c18; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.8rem; border: 1px solid var(--border); margin: 6px 0 0; }
    ul { margin: 6px 0 0 18px; padding: 0; }
    li { margin-bottom: 5px; font-size: 0.92rem; }
    details summary { cursor: pointer; color: var(--accent); font-weight: 600; font-size: 0.9rem; margin-top: 6px; }
    @media (max-width: 760px) { .stepper { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>SentinelRCA</h1>
        <div style="color:var(--muted);font-size:0.92rem;">AI Agent for Read-Only Root Cause Diagnosis &amp; Human-Gated Remediation</div>
      </div>
      <span class="badge">STRICT READ-ONLY &bull; 0 CHANGES APPLIED</span>
    </header>

    <div class="controls">
      <label for="scenario" style="font-weight:600;">Live Scenario:</label>
      <select id="scenario">
        <option value="schema_drift">1. Schema Drift (payment_status &rarr; payment_state)</option>
        <option value="pool_exhaustion">2. Bad Config Deploy (DB Pool Exhaustion)</option>
        <option value="partition_skew">3. Kafka Partition Hot-Key Skew</option>
        <option value="silent_truncation">4. Silent Data Bug (Revenue Truncation)</option>
      </select>
      <button onclick="investigate()">Run Full L1 + L2 Diagnosis</button>
      <button class="amber" onclick="testApprovalGate()">Test Approval Gate</button>
    </div>

    <div class="stepper" id="stepper">
      <div class="step-pill" id="st1">1. Observe &amp; Detect</div>
      <div class="step-pill" id="st2">2. Map Lineage</div>
      <div class="step-pill" id="st3">3. Investigate (Read-Only)</div>
      <div class="step-pill" id="st4">4. Diagnose &amp; Score</div>
      <div class="step-pill" id="st5">5. Human Approval Gate</div>
    </div>

    <div id="gateTestBox" class="card" style="display:none; margin-bottom:18px; border-color:rgba(251,191,36,0.5);"></div>

    <div id="output" style="display:none;">
      <div class="gate-banner">
        <div>
          <span class="badge badge-amber" id="gateStatus">STOPPED AT HUMAN APPROVAL GATE</span>
          <div style="margin-top:6px;font-weight:700;" id="pkgMeta"></div>
          <div style="font-size:0.86rem;color:var(--muted);">No infrastructure, config, or database changes were applied. Human sign-off is required to proceed.</div>
        </div>
        <button class="secondary" onclick="downloadApprovalPackage()">Download Approval Package (.json)</button>
      </div>

      <div class="grid">
        <div class="card">
          <h2>Level 1: Root Cause Diagnosis <span id="cat" class="badge"></span></h2>
          <div class="kv"><strong>What Went Wrong</strong><span id="what"></span></div>
          <div class="kv"><strong>Where It Happened</strong><span id="where"></span></div>
          <div class="kv"><strong>Why It Happened</strong><span id="why"></span></div>
          <div class="kv" style="margin-bottom:0;">
            <strong>Data Lineage &amp; Blast Radius</strong>
            <div class="lineage-row" id="lineageMap"></div>
          </div>
        </div>

        <div class="card">
          <h2>Live Anomaly Signal &amp; Confidence</h2>
          <div style="display:flex;justify-content:space-between;align-items:baseline;">
            <div style="font-size:1.8rem;font-weight:800;color:var(--green);" id="confPct"></div>
            <div style="font-size:0.84rem;color:var(--muted);" id="auditSummary"></div>
          </div>
          <div class="conf-bar"><div class="conf-fill" id="confFill"></div></div>
          <div id="confBreakdown" style="font-size:0.82rem;color:var(--muted);margin-bottom:12px;"></div>
          <div id="chartBox"></div>
          <div id="signals" style="font-size:0.86rem;margin-top:8px;"></div>
        </div>
      </div>

      <div class="card" style="margin-bottom:18px;">
        <h2>Level 2: Remediation Recommendation &amp; Safety Analysis <span class="badge badge-amber">ADVISORY ONLY</span></h2>
        <div class="kv"><strong>Recommended Action</strong><span id="recAction"></span></div>
        <div class="grid" style="margin-top:12px;margin-bottom:0;">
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
          <h2>Live Read-Only SQL Guardrail Sandbox</h2>
          <div style="font-size:0.86rem;color:var(--muted);margin-bottom:10px;">Try any SQL query: <code>SELECT</code> runs in read-only mode; mutations like <code>DROP</code>/<code>DELETE</code> are blocked by <code>sqlglot</code> AST.</div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
            <input id="sqlInput" style="flex:1;min-width:220px;" value="SELECT COUNT(*) AS total, SUM(CASE WHEN payment_status IS NULL THEN 1 ELSE 0 END) AS nulls FROM orders" />
            <button onclick="runSqlTest()">Run SQL</button>
            <button class="danger" onclick="document.getElementById('sqlInput').value='DROP TABLE orders;'; runSqlTest();">Try DROP</button>
          </div>
          <div id="sqlResult"></div>
        </div>

        <div class="card">
          <h2>Step-by-Step Reasoning Trace</h2>
          <div id="trace"></div>
        </div>
      </div>

      <div class="card">
        <h2>Supporting Evidence (Metrics, Logs, Deploys, Warehouse SQL)</h2>
        <div id="evidence"></div>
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

      ['st1','st2','st3','st4'].forEach(id => document.getElementById(id).className = 'step-pill done');
      document.getElementById('st5').className = 'step-pill gate';

      const pkg = data.approval_package;
      const rem = data.remediation_proposal;
      document.getElementById('gateStatus').textContent = `${rem.approval_gate_status} • changes_applied=${rem.changes_applied}`;
      document.getElementById('pkgMeta').textContent = `Approval Package ${pkg.package_id} | SHA-256: ${pkg.package_sha256.slice(0, 20)}...`;

      document.getElementById('what').textContent = data.what_went_wrong;
      document.getElementById('where').textContent = data.where;
      document.getElementById('why').textContent = data.why;
      document.getElementById('cat').textContent = `${data.root_cause_category} (${data.engine_mode})`;

      const pct = Math.round(data.confidence.overall_confidence * 100);
      document.getElementById('confPct').textContent = `${pct}% Confidence`;
      document.getElementById('confFill').style.width = `${pct}%`;
      document.getElementById('confBreakdown').textContent =
        `Temporal: ${data.confidence.temporal_correlation} • Corroboration: ${data.confidence.cross_signal_corroboration} • Elimination: ${data.confidence.hypothesis_elimination} • Specificity: ${data.confidence.evidence_specificity}`;

      const a = data.read_only_audit_summary;
      document.getElementById('auditSummary').textContent = `Reads: ${a.allowed_read_calls} | Mutations Blocked: ${a.blocked_mutation_attempts}`;

      renderLineage(data.telemetry.lineage, data.where, rem.impact.affected_services);
      renderChart(data.telemetry);

      document.getElementById('signals').innerHTML = data.detected_signals.map(s =>
        `<div><span class="badge ${s.severity === 'critical' ? 'badge-red' : 'badge-amber'}">${s.severity.toUpperCase()}</span> ${s.description}</div>`
      ).join('');

      document.getElementById('recAction').textContent = rem.recommended_action;
      document.getElementById('risks').innerHTML = rem.risks.map(r => `<li><strong>[${r.severity}]</strong> ${r.description} <em>(Mitigation: ${r.mitigation})</em></li>`).join('');
      document.getElementById('impact').innerHTML = `<div style="font-size:0.9rem;">${rem.impact.customer_or_sla_impact}<br><strong>Expected Recovery:</strong> ${rem.impact.expected_recovery_time}</div>`;
      document.getElementById('validation').innerHTML =
        rem.validation_approach.pre_apply_checks.map(v => `<li><strong>Pre:</strong> ${v}</li>`).join('') +
        rem.validation_approach.post_apply_smoke_tests.map(v => `<li><strong>Post:</strong> ${v}</li>`).join('');
      document.getElementById('rollback').innerHTML =
        `<li><strong>Rollback RTO:</strong> ${rem.rollback_considerations.estimated_rollback_rto}</li>` +
        rem.rollback_considerations.rollback_steps.map(s => `<li>${s}</li>`).join('');

      document.getElementById('trace').innerHTML = data.reasoning_trace.map(t =>
        `<div class="trace-item"><div class="meta">Step ${t.step_number} &bull; ${t.phase} &bull; ${t.action || 'gate_stop'} (${t.duration_ms} ms)</div><div><strong>Thought:</strong> ${t.thought}</div><div><strong>Result:</strong> ${t.observation_summary}</div></div>`
      ).join('');

      document.getElementById('evidence').innerHTML = data.supporting_evidence.map(e =>
        `<div class="kv"><strong>${e.evidence_id} (${e.source}) &mdash; ${e.query_or_tool}</strong><div>${e.summary}</div><details><summary>View raw evidence payload</summary><pre>${JSON.stringify(e.raw_snippet, null, 2)}</pre></details></div>`
      ).join('');
    }

    function renderLineage(lineage, whereText, affected) {
      const nodes = lineage.nodes || [];
      document.getElementById('lineageMap').innerHTML = nodes.map((n, i) => {
        let cls = 'node';
        if (whereText.includes(n.id) && i < 3) cls += ' root';
        else if (affected.includes(n.id) || whereText.includes(n.id)) cls += ' affected';
        return `<span class="${cls}">${n.id}</span>` + (i < nodes.length - 1 ? '<span class="arrow">&rarr;</span>' : '');
      }).join('');
    }

    function renderChart(tel) {
      const pts = tel.points || [];
      if (!pts.length) return;
      const vals = pts.map(p => p.value);
      const minV = Math.min(...vals), maxV = Math.max(...vals);
      const span = (maxV - minV) || 1;
      const w = 500, h = 110, pad = 12;
      const coords = vals.map((v, i) => {
        const x = pad + (i / (vals.length - 1)) * (w - 2 * pad);
        const y = h - pad - ((v - minV) / span) * (h - 2 * pad);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      }).join(' ');
      const anomX = pad + (45 / (vals.length - 1)) * (w - 2 * pad);
      document.getElementById('chartBox').innerHTML = `
        <div style="font-size:0.8rem;color:var(--muted);margin-bottom:4px;">Live Metric: <code>${tel.service}.${tel.metric}</code> (60-min stream, anomaly onset at t=45m)</div>
        <svg viewBox="0 0 ${w} ${h}" style="width:100%;height:110px;background:#080c18;border-radius:8px;border:1px solid var(--border);">
          <line x1="${anomX}" y1="0" x2="${anomX}" y2="${h}" stroke="#fbbf24" stroke-dasharray="4 3" stroke-width="1.5" />
          <polyline fill="none" stroke="#38bdf8" stroke-width="2.2" points="${coords}" />
        </svg>`;
    }

    async function runSqlTest() {
      const sql = document.getElementById('sqlInput').value;
      const scenario = document.getElementById('scenario').value;
      const res = await fetch('/api/test-guardrail', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ sql, scenario })
      });
      const data = await res.json();
      const el = document.getElementById('sqlResult');
      if (data.blocked) {
        el.innerHTML = `<div class="badge badge-red">BLOCKED BY READ-ONLY GUARD</div><pre>${data.reason}</pre>`;
      } else {
        el.innerHTML = `<div class="badge">READ-ONLY SELECT ALLOWED</div><pre>${JSON.stringify(data.rows, null, 2)}</pre>`;
      }
    }

    async function testApprovalGate() {
      const scenario = document.getElementById('scenario').value;
      const res = await fetch('/api/test-approval-gate', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ scenario, use_llm: false })
      });
      const data = await res.json();
      const box = document.getElementById('gateTestBox');
      box.style.display = 'block';
      box.innerHTML = `<h2 style="color:var(--amber);">Human Approval Gate Enforcement Test</h2><div><strong>Blocked:</strong> ${data.blocked} &bull; <strong>changes_applied:</strong> ${data.changes_applied}</div><div style="margin-top:4px;font-size:0.9rem;">${data.reason}</div>`;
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

    window.addEventListener('DOMContentLoaded', investigate);
  </script>
</body>
</html>"""
