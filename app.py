"""FastAPI Web Dashboard & API for SentinelRCA."""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from sentinel_rca.agent import SentinelRCAAgent
from sentinel_rca.guardrails import ReadOnlyGuard, ReadOnlyViolationError
from sentinel_rca.platform_sim import LiveDataPlatformSimulator, SCENARIOS

app = FastAPI(title="SentinelRCA — Read-Only Autonomous Root Cause Diagnosis", version="1.0.0")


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


@app.get("/", response_class=HTMLResponse)
def dashboard():
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>SentinelRCA — Read-Only AI Root Cause Diagnosis</title>
  <style>
    :root { --bg: #0b1020; --card: #131a2e; --border: #232d4b; --text: #e6ecf8; --muted: #8b98b8; --accent: #38bdf8; --green: #34d399; --red: #f87171; --amber: #fbbf24; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }
    .container { max-width: 1180px; margin: 0 auto; padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 1.5rem; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; background: rgba(52,211,153,0.14); color: var(--green); border: 1px solid rgba(52,211,153,0.35); }
    .controls { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; background: var(--card); padding: 16px; border-radius: 12px; border: 1px solid var(--border); margin-bottom: 20px; }
    select, button, input { background: #0f1526; color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; font-size: 0.92rem; }
    button { background: var(--accent); color: #06101f; font-weight: 700; cursor: pointer; border: none; }
    button:hover { opacity: 0.9; }
    button.danger { background: rgba(248,113,113,0.18); color: var(--red); border: 1px solid rgba(248,113,113,0.4); }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; margin-bottom: 20px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .card h2 { margin: 0 0 12px; font-size: 1.05rem; color: var(--accent); }
    .kv { margin-bottom: 10px; }
    .kv strong { color: var(--muted); font-size: 0.82rem; text-transform: uppercase; display: block; }
    .conf-bar { height: 10px; background: #1e2942; border-radius: 999px; overflow: hidden; margin: 6px 0 12px; }
    .conf-fill { height: 100%; background: linear-gradient(90deg, #38bdf8, #34d399); }
    .step { border-left: 2px solid var(--accent); padding-left: 12px; margin-bottom: 12px; }
    .step .meta { font-size: 0.8rem; color: var(--muted); }
    pre { background: #090d19; padding: 12px; border-radius: 8px; overflow-x: auto; font-size: 0.82rem; border: 1px solid var(--border); }
    .pill-warn { color: var(--amber); font-weight: 600; }
    .pill-crit { color: var(--red); font-weight: 700; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>SentinelRCA</h1>
        <div style="color:var(--muted);font-size:0.9rem;">Autonomous Detection &amp; Root Cause Diagnosis Agent</div>
      </div>
      <span class="badge">STRICT READ-ONLY ENFORCED (sqlglot AST + SQLite mode=ro)</span>
    </header>

    <div class="controls">
      <label for="scenario">Anomaly Scenario:</label>
      <select id="scenario">
        <option value="schema_drift">1. Upstream Schema Drift (payment_status -&gt; payment_state)</option>
        <option value="pool_exhaustion">2. Bad Config Deploy: DB Pool Exhaustion</option>
        <option value="partition_skew">3. Kafka Partition Hot-Key Skew</option>
        <option value="silent_truncation">4. Silent Data Corruption: Integer Revenue Truncation</option>
      </select>
      <button onclick="investigate()">Run Read-Only Investigation</button>
      <button class="danger" onclick="testGuardrail()">Test Mutation Block (DROP TABLE)</button>
    </div>

    <div id="guardrailBox" class="card" style="display:none; margin-bottom:20px; border-color:rgba(248,113,113,0.45);"></div>

    <div id="output" style="display:none;">
      <div class="grid">
        <div class="card">
          <h2>Root Cause Diagnosis</h2>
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
          <div class="kv"><strong>Remediation Proposal (Human Approval Required)</strong><span id="remediation"></span></div>
        </div>
      </div>

      <div class="grid">
        <div class="card">
          <h2>Detected Abnormal Signals</h2>
          <div id="signals"></div>
        </div>
        <div class="card">
          <h2>Reasoning Trace</h2>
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
    async function investigate() {
      const scenario = document.getElementById('scenario').value;
      const res = await fetch('/api/investigate', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ scenario, use_llm: true })
      });
      const data = await res.json();
      document.getElementById('output').style.display = 'block';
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
      document.getElementById('remediation').textContent = data.remediation_proposal.recommended_action;

      document.getElementById('signals').innerHTML = data.detected_signals.map(s =>
        `<div class="kv"><span class="${s.severity === 'critical' ? 'pill-crit' : 'pill-warn'}">[${s.severity.toUpperCase()}]</span> ${s.description}</div>`
      ).join('');

      document.getElementById('trace').innerHTML = data.reasoning_trace.map(t =>
        `<div class="step"><div class="meta">Step ${t.step_number} • ${t.phase} • ${t.action || 'synthesis'} (${t.duration_ms} ms)</div><div><strong>Thought:</strong> ${t.thought}</div><div><strong>Observation:</strong> ${t.observation_summary}</div></div>`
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
      const box = document.getElementById('guardrailBox');
      box.style.display = 'block';
      box.innerHTML = `<h2 style="color:var(--red);">Read-Only Guardrail Test</h2><div><strong>Attempted SQL:</strong> <code>${data.sql}</code></div><div><strong>Blocked:</strong> ${data.blocked} — ${data.reason}</div>`;
    }
  </script>
</body>
</html>"""
