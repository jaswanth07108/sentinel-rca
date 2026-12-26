# SentinelRCA — 2-Minute Live Demo Script (Final Stage)

Use this step-by-step walkthrough during your live demo to explain **Level 1 + Level 2** clearly in under 2 minutes:

## 1. Start the Live Demo Server
```powershell
cd C:\Users\jaswa\.gemini\antigravity\scratch\sentinel-rca
python -m uvicorn app:app --reload --port 8000
```
Open **http://127.0.0.1:8000** in your browser (it auto-runs Scenario 1 on load).

---

## 2. Walkthrough Talking Points

1. **Level 1 — Observe & Diagnose (30 sec):**
   - Point to the **Live Anomaly Chart**: *"At minute 45, `orders_mart.null_rate_pct` spiked from 0.4% to 43.5% right after deploy `rel-2026.12.22-11`."*
   - Point to **Data Lineage & Blast Radius** and **What / Where / Why**: *"SentinelRCA traced upstream to `checkout-api v2.4.1`, which renamed `payment_status` to `payment_state` — diagnosed with 95% confidence."*

2. **Strict Read-Only Proof (25 sec):**
   - In the **Live Read-Only SQL Guardrail Sandbox**, click **Try DROP** (`DROP TABLE orders;`).
   - Show the red **BLOCKED BY READ-ONLY GUARD** badge: *"Our `sqlglot` AST parser + SQLite `mode=ro` lock blocks any mutation before it can touch the database."*

3. **Level 2 — Remediation Recommendation & Human Approval Gate (40 sec):**
   - Scroll to **Level 2: Remediation Recommendation**: show **Risks & Mitigations**, **Impact Assessment**, **Validation Approach** (pre-apply & post-apply smoke tests), and **Rollback Considerations** (RTO < 3 min).
   - Click **Test Approval Gate** and **Download Approval Package (.json)**: *"No changes are ever applied (`changes_applied=False`). SentinelRCA produces a SHA-256 signed Approval Package and hard-stops for human sign-off."*

4. **Switch Scenario (25 sec):**
   - Select **4. Silent Data Bug (Revenue Truncation)** and click **Run Full L1 + L2 Diagnosis** to show it catches silent revenue drops with zero HTTP errors!
