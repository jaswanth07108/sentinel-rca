"""Generates SentinelRCA_Presentation.pptx (Level 1 + Level 2 Final Stage) using python-pptx."""

from pathlib import Path
from pptx import Presentation
from pptx.util import Pt


SLIDES = [
    (
        "SentinelRCA — Complete Solution (Level 1 + Level 2)",
        [
            "Autonomous Read-Only Detection, Root Cause Diagnosis & Human-Gated Remediation",
            "Level 1: Observe -> Investigate -> Diagnose What, Where, Why with Confidence & Evidence",
            "Level 2: Remediation Recommendation (Risks, Impact, Validation, Rollback) + Approval Package",
            "Strict Safety: Zero mutations; agent STOPS at the Human Approval Gate (changes_applied = False)",
        ],
    ),
    (
        "End-to-End Architecture",
        [
            "1. Observe & Detect: Rolling z-score & % delta detector on live metric streams.",
            "2. Read-Only Investigate: Lineage DAG, logs, deploy diffs, and sqlglot AST-verified SELECT SQL.",
            "3. Diagnose & Score: 4-factor confidence scoring (93-96%) with supporting evidence.",
            "4. Level 2 Approval Package: SHA-256 signed package with Risks, Impact, Validation, Rollback.",
            "5. Human Approval Gate: Hard-stop via ApprovalGate.attempt_apply() — 0 changes applied.",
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
        "Level 2: Remediation & Human Approval Gate",
        [
            "Risks & Mitigations: Severity-tagged operational/data risks with concrete mitigations.",
            "Impact Assessment: Affected services, tables/topics, SLA impact, and recovery time.",
            "Validation Approach: Pre-apply readiness checks + post-apply smoke tests & success metrics.",
            "Rollback Considerations: Explicit rollback triggers, steps, and RTO (< 2-5 min).",
            "Hard Gate: Agent halts at STOPPED_AT_HUMAN_APPROVAL_GATE; requires human sign-off.",
        ],
    ),
    (
        "Validated Scenarios & Live Demo",
        [
            "Schema Drift (95%): checkout-api v2.4.1 renamed payment_status -> payment_state (RTO < 3m).",
            "Pool Exhaustion (96%): rel-2026.12.22-09 cut DB_POOL_MAX 50 -> 5 (RTO < 2m).",
            "Partition Skew (94%): Merchant M-9999 flooded Kafka partition 3 (RTO < 5m).",
            "Silent Truncation (93%): currency-normalizer v1.8.0 int-cast bug cut revenue 68% (RTO < 5m).",
            "Live Demo: FastAPI Dashboard + Rich CLI + 24/24 passing pytest checks.",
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
            p.font.size = Pt(19)
            p.space_after = Pt(10)

    out = Path(__file__).resolve().parent / "SentinelRCA_Presentation.pptx"
    prs.save(out)
    print(f"Generated {out}")


if __name__ == "__main__":
    main()
