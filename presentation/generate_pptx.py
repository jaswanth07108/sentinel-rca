"""Generates SentinelRCA_Presentation.pptx using python-pptx."""

from pathlib import Path
from pptx import Presentation
from pptx.util import Inches, Pt


SLIDES = [
    (
        "SentinelRCA",
        [
            "Autonomous, Strictly Read-Only Detection & Root Cause Diagnosis",
            "Observes abnormal signals -> Investigates across telemetry -> Diagnoses What, Where & Why",
            "Enforces 3-layer read-only guardrails (Allowlist + sqlglot AST + SQLite mode=ro)",
        ],
    ),
    (
        "Problem & Motivation",
        [
            "Data platforms fail across microservices, Kafka, ETL workers, and warehouses.",
            "Silent failures (schema drift, partition skew, truncation) breach SLAs without clear root cause.",
            "Agents investigating live systems must NEVER mutate data or configs.",
        ],
    ),
    (
        "5-Phase Agentic Workflow",
        [
            "1. Observe & Detect: Rolling z-score & % delta anomaly detection on live metrics.",
            "2. Lineage Mapping: Traverse upstream DAG to bound candidate services.",
            "3. Multi-Source Investigation: Correlate logs, deploy/config diffs, and schema contracts.",
            "4. Read-Only SQL Verification: AST-validated SELECT queries confirm warehouse impact.",
            "5. Diagnosis & Approval Proposal: Calibrated 4-factor confidence + human-approved fix.",
        ],
    ),
    (
        "3-Layer Read-Only Guardrails",
        [
            "Layer 1: Approved read-only tool manifest (approval_packages/read_only_policy.json).",
            "Layer 2: sqlglot AST parser blocks INSERT, UPDATE, DELETE, DROP, ALTER, PRAGMA, ATTACH.",
            "Layer 3: SQLite URI ?mode=ro + PRAGMA query_only = ON.",
            "Immutable Audit Log records every allowed read and blocked mutation attempt.",
        ],
    ),
    (
        "Validated Scenarios & Results",
        [
            "Schema Drift (95% confidence): checkout-api v2.4.1 renamed payment_status -> payment_state.",
            "Pool Exhaustion (96% confidence): rel-2026.12.22-09 lowered DB_POOL_MAX from 50 to 5.",
            "Partition Skew (94% confidence): Merchant M-9999 flash sale flooded Kafka partition 3.",
            "Silent Truncation (93% confidence): currency-normalizer v1.8.0 int-cast bug cut revenue 68%.",
            "20/20 automated pytest checks passing; reasoning traces archived in reasoning_traces/.",
        ],
    ),
]


def main() -> None:
    prs = Presentation()
    for title_text, bullets in SLIDES:
        slide = prs.slides.add_slide(prs.slide_layouts[1])
        slide.shapes.title.text = title_text
        tf = slide.placeholders[1].text_frame
        tf.clear()
        for i, b in enumerate(bullets):
            p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
            p.text = b
            p.font.size = Pt(20)
            p.space_after = Pt(10)

    out = Path(__file__).resolve().parent / "SentinelRCA_Presentation.pptx"
    prs.save(out)
    print(f"Generated {out}")


if __name__ == "__main__":
    main()
