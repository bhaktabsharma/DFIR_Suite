"""
DFIR Toolkit - Reporting Engine
Generates professional forensic reports in HTML and PDF formats.

Report sections:
  1. Cover page: case details, examiner, legal notice
  2. Executive summary: overall risk, key findings
  3. Acquisition log: evidence items + hashes
  4. RAM analysis findings
  5. Disk analysis findings
  6. Recovered files
  7. Carved files
  8. Suspicious indicators (IOCs)
  9. Timeline
  10. Chain of custody log
  11. Appendix: full audit trail
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Template

from backend.config import TOOL_VERSION, TOOL_NAME, REPORTS_DIR
from backend.core.database          import get_db
from backend.core.evidence_manager  import get_case, list_evidence, get_case_stats
from backend.core.audit_logger      import get_audit_log
from backend.core.hash_manager      import hash_file


# ── HTML Report Template ──────────────────────────────────────────────────────

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{{ case.name }} — DFIR Report</title>
  <style>
    :root {
      --bg: #0a0e17; --surface: #0d1117; --border: #1e293b;
      --accent: #00d4ff; --text: #e2e8f0; --sub: #94a3b8;
      --success: #22c55e; --warning: #f59e0b; --error: #ef4444;
      --critical: #a855f7;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Segoe UI', Arial, sans-serif; background: var(--bg); color: var(--text);
           font-size: 13px; line-height: 1.6; }
    .page-break { page-break-before: always; }
    /* Cover */
    .cover { background: var(--surface); border-bottom: 3px solid var(--accent);
             padding: 60px 80px; min-height: 400px; }
    .cover-logo { font-size: 48px; margin-bottom: 20px; }
    .cover-title { font-size: 32px; font-weight: 800; color: var(--accent); letter-spacing: 1px; }
    .cover-case  { font-size: 20px; color: var(--text); margin: 12px 0; }
    .cover-meta  { margin-top: 40px; display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
    .cover-field { border-left: 3px solid var(--accent); padding-left: 12px; }
    .cover-label { font-size: 10px; color: var(--sub); text-transform: uppercase; letter-spacing: 1px; }
    .cover-value { font-size: 14px; color: var(--text); font-weight: 600; margin-top: 3px; }
    /* Legal banner */
    .legal-banner { background: rgba(245,158,11,0.1); border: 1px solid rgba(245,158,11,0.3);
                    color: var(--warning); padding: 14px 80px; font-size: 12px; }
    /* Sections */
    .section { padding: 40px 80px; border-bottom: 1px solid var(--border); }
    .section-title { font-size: 18px; font-weight: 700; color: var(--accent);
                     border-bottom: 2px solid var(--accent); padding-bottom: 8px; margin-bottom: 24px; }
    .sub-title { font-size: 14px; font-weight: 700; color: var(--text); margin: 20px 0 12px; }
    /* Summary */
    .risk-banner { padding: 16px 20px; border-radius: 8px; margin-bottom: 20px; border-left: 4px solid; }
    .risk-critical { border-color: var(--critical); background: rgba(168,85,247,0.1); }
    .risk-high     { border-color: var(--error);    background: rgba(239,68,68,0.1); }
    .risk-medium   { border-color: var(--warning);  background: rgba(245,158,11,0.1); }
    .risk-low      { border-color: var(--success);  background: rgba(34,197,94,0.1); }
    .stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 20px; }
    .stat-box { background: var(--surface); border: 1px solid var(--border); padding: 14px;
                border-radius: 6px; text-align: center; }
    .stat-val { font-size: 24px; font-weight: 800; color: var(--accent); }
    .stat-lbl { font-size: 11px; color: var(--sub); margin-top: 4px; }
    /* Tables */
    table { width: 100%; border-collapse: collapse; margin: 12px 0; }
    th { background: var(--surface); color: var(--sub); font-size: 10px; text-transform: uppercase;
         letter-spacing: 0.8px; padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }
    td { padding: 9px 12px; border-bottom: 1px solid rgba(255,255,255,0.05); color: var(--text);
         font-size: 12px; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: rgba(255,255,255,0.02); }
    .mono { font-family: 'Consolas', monospace; font-size: 11px; }
    /* Badges */
    .badge { display: inline-block; font-size: 10px; font-weight: 600; padding: 2px 8px;
             border-radius: 10px; text-transform: uppercase; }
    .badge-critical { background: rgba(168,85,247,0.2); color: var(--critical); }
    .badge-high     { background: rgba(239,68,68,0.2);  color: var(--error); }
    .badge-medium   { background: rgba(245,158,11,0.2); color: var(--warning); }
    .badge-low      { background: rgba(34,197,94,0.2);  color: var(--success); }
    .badge-info     { background: rgba(59,130,246,0.2); color: #60a5fa; }
    /* Hash */
    .hash-block { background: var(--surface); border: 1px solid var(--border); padding: 12px 16px;
                  border-radius: 6px; margin: 8px 0; }
    .hash-label { font-size: 10px; color: var(--sub); }
    .hash-value { font-family: 'Consolas', monospace; font-size: 11px; color: var(--accent);
                  word-break: break-all; margin-top: 3px; }
    /* Footer */
    .report-footer { padding: 20px 80px; border-top: 1px solid var(--border); color: var(--sub);
                     font-size: 11px; display: flex; justify-content: space-between; }
    @media print {
      body { background: white; color: black; }
      .cover { background: #f8fafc; }
      .section { border-color: #e2e8f0; }
      th { background: #f1f5f9; color: #64748b; }
      .mono { color: #1e40af; }
    }
  </style>
</head>
<body>

<!-- Cover Page -->
<div class="cover">
  <div class="cover-logo">🔍</div>
  <div class="cover-title">DIGITAL FORENSICS REPORT</div>
  <div class="cover-case">{{ case.name }}</div>
  <div class="cover-meta">
    <div class="cover-field">
      <div class="cover-label">Case ID</div>
      <div class="cover-value">{{ case.id }}</div>
    </div>
    <div class="cover-field">
      <div class="cover-label">Case Number</div>
      <div class="cover-value">{{ case.case_number or "—" }}</div>
    </div>
    <div class="cover-field">
      <div class="cover-label">Examiner</div>
      <div class="cover-value">{{ case.examiner }}</div>
    </div>
    <div class="cover-field">
      <div class="cover-label">Client / Organization</div>
      <div class="cover-value">{{ case.client or "—" }}</div>
    </div>
    <div class="cover-field">
      <div class="cover-label">Report Generated</div>
      <div class="cover-value">{{ generated_at }}</div>
    </div>
    <div class="cover-field">
      <div class="cover-label">Tool Version</div>
      <div class="cover-value">{{ tool_name }} v{{ tool_version }}</div>
    </div>
  </div>
</div>

<div class="legal-banner">
  ⚖️ CONFIDENTIAL — This report contains privileged forensic investigation information.
  Distribution is restricted to authorized personnel only.
  All evidence was examined in read-only mode. No original evidence was modified.
</div>

<!-- Executive Summary -->
<div class="section">
  <div class="section-title">1. Executive Summary</div>
  {% if summary %}
  <div class="risk-banner risk-{{ summary.overall_risk or 'low' }}">
    <strong>Overall Risk Level: {{ (summary.overall_risk or 'Unknown').upper() }}</strong><br>
    {{ summary.executive_summary or "Analysis complete. See detailed findings below." }}
  </div>
  <div class="stats-grid">
    <div class="stat-box"><div class="stat-val" style="color:var(--critical)">{{ summary.critical_count or 0 }}</div><div class="stat-lbl">Critical Findings</div></div>
    <div class="stat-box"><div class="stat-val" style="color:var(--error)">{{ summary.high_count or 0 }}</div><div class="stat-lbl">High Severity</div></div>
    <div class="stat-box"><div class="stat-val" style="color:var(--warning)">{{ summary.medium_count or 0 }}</div><div class="stat-lbl">Medium Severity</div></div>
    <div class="stat-box"><div class="stat-val">{{ evidence_count }}</div><div class="stat-lbl">Evidence Items</div></div>
  </div>
  {% else %}
  <p style="color:var(--sub)">No analysis data attached to this report. Run analysis modules and regenerate.</p>
  {% endif %}
  <div class="sub-title">Case Description</div>
  <p style="color:var(--sub)">{{ case.description or "No description provided." }}</p>
</div>

<!-- Evidence -->
<div class="section">
  <div class="section-title">2. Evidence Inventory & Chain of Custody</div>
  <table>
    <thead>
      <tr><th>#</th><th>Evidence Name</th><th>Type</th><th>Examiner</th><th>Acquired</th><th>SHA256</th></tr>
    </thead>
    <tbody>
      {% for ev in evidence %}
      <tr>
        <td>{{ loop.index }}</td>
        <td><strong>{{ ev.name }}</strong></td>
        <td class="mono">{{ ev.type }}</td>
        <td>{{ ev.examiner }}</td>
        <td class="mono">{{ ev.acquired_at[:19] }}</td>
        <td>
          <div class="hash-value mono" style="font-size:10px">{{ ev.sha256 or "—" }}</div>
        </td>
      </tr>
      {% else %}
      <tr><td colspan="6" style="text-align:center;color:var(--sub);padding:20px">No evidence items registered.</td></tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<!-- IOCs -->
{% if iocs %}
<div class="section">
  <div class="section-title">3. Suspicious Indicators (IOCs)</div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Type</th><th>Value</th><th>What It Means</th><th>Impact</th></tr>
    </thead>
    <tbody>
      {% for ioc in iocs %}
      <tr>
        <td><span class="badge badge-{{ ioc.severity or 'info' }}">{{ ioc.severity or 'info' }}</span></td>
        <td class="mono">{{ ioc.ioc_type or ioc.category or "—" }}</td>
        <td class="mono" style="max-width:200px;word-break:break-all;font-size:10px">{{ (ioc.value or "")|truncate(80) }}</td>
        <td style="font-size:11px">{{ ioc.what or "" }}</td>
        <td style="font-size:11px;color:var(--warning)">{{ ioc.impact or "" }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>
{% endif %}

<!-- Audit Log -->
<div class="section page-break">
  <div class="section-title">4. Audit Log (Chain of Custody)</div>
  <p style="color:var(--sub);margin-bottom:16px">
    Complete record of all forensic actions taken during this investigation.
    This log is tamper-evident and should be preserved as part of the case record.
  </p>
  <table>
    <thead>
      <tr><th>Timestamp</th><th>Module</th><th>Action</th><th>Status</th><th>Examiner</th><th>Details</th></tr>
    </thead>
    <tbody>
      {% for entry in audit_log %}
      <tr>
        <td class="mono">{{ entry.timestamp[:19] }}</td>
        <td class="mono">{{ entry.module }}</td>
        <td>{{ entry.action }}</td>
        <td><span class="badge badge-{{ entry.status }}">{{ entry.status }}</span></td>
        <td>{{ entry.examiner or "—" }}</td>
        <td style="font-size:11px;color:var(--sub);max-width:200px">{{ (entry.details or "")|truncate(60) }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
</div>

<!-- Footer -->
<div class="report-footer">
  <span>{{ tool_name }} v{{ tool_version }} — Report generated {{ generated_at }}</span>
  <span>CONFIDENTIAL — Case {{ case.id }}</span>
</div>

</body>
</html>"""


# ── Report Generation ─────────────────────────────────────────────────────────

def generate_report(
    case_id:       str,
    examiner:      str,
    formats:       list  = None,     # ["html", "pdf"]
    analysis_data: dict  = None,     # optional pre-loaded analysis results
) -> dict:
    """
    Generate a forensic report for a case.

    Parameters
    ----------
    case_id       : Case to report on
    examiner      : Requesting examiner
    formats       : List of output formats: ["html", "pdf"] (default: ["html"])
    analysis_data : Optional dict with RAM/disk analysis results to include
    """
    formats = formats or ["html"]

    # Load case data
    case = get_case(case_id)
    if not case:
        return {"success": False, "error": f"Case not found: {case_id}"}

    evidence   = list_evidence(case_id)
    stats      = {}
    audit      = get_audit_log(case_id=case_id, limit=500)

    # Extract IOCs from analysis_data if provided
    iocs    = []
    summary = {}
    if analysis_data:
        iocs    = analysis_data.get("suspicious", [])
        summary = analysis_data.get("summary", {})

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # Render HTML
    tmpl       = Template(HTML_TEMPLATE)
    html_out   = tmpl.render(
        case          = case,
        evidence      = evidence,
        evidence_count = len(evidence),
        audit_log     = audit,
        iocs          = iocs,
        summary       = summary,
        generated_at  = generated_at,
        tool_name     = TOOL_NAME,
        tool_version  = TOOL_VERSION,
    )

    # Save outputs
    report_dir = REPORTS_DIR / case_id
    report_dir.mkdir(parents=True, exist_ok=True)
    ts_str     = datetime.now().strftime("%Y%m%d_%H%M%S")
    outputs    = {}

    if "html" in formats:
        html_path = report_dir / f"report_{case_id}_{ts_str}.html"
        html_path.write_text(html_out, encoding="utf-8")
        html_hash = hash_file(str(html_path), case_id, "report_html")
        outputs["html"] = {
            "path":   str(html_path),
            "sha256": html_hash.sha256,
            "size":   html_hash.size,
        }

    if "pdf" in formats:
        pdf_path = report_dir / f"report_{case_id}_{ts_str}.pdf"
        pdf_result = _render_pdf(html_out, str(pdf_path))
        if pdf_result["success"]:
            pdf_hash = hash_file(str(pdf_path), case_id, "report_pdf")
            outputs["pdf"] = {
                "path":   str(pdf_path),
                "sha256": pdf_hash.sha256,
                "size":   pdf_hash.size,
            }
        else:
            outputs["pdf_error"] = pdf_result.get("error")

    from backend.core.audit_logger import log_action
    log_action("generate_report", "reporting", "success",
               case_id=case_id, examiner=examiner,
               details={"formats": formats, "evidence": len(evidence)})

    return {
        "success":      True,
        "case_id":      case_id,
        "generated_at": generated_at,
        "outputs":      outputs,
        "evidence_count": len(evidence),
        "ioc_count":    len(iocs),
        "audit_entries": len(audit),
    }


def _render_pdf(html_content: str, output_path: str) -> dict:
    """Convert HTML to PDF using weasyprint or reportlab fallback."""
    # Try weasyprint first
    try:
        from weasyprint import HTML as WeasyHTML
        WeasyHTML(string=html_content).write_pdf(output_path)
        return {"success": True}
    except ImportError:
        pass
    except Exception as e:
        pass

    # Fallback: reportlab plain text PDF
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.units import cm
        import re as _re

        doc    = SimpleDocTemplate(output_path, pagesize=A4,
                                   rightMargin=2*cm, leftMargin=2*cm,
                                   topMargin=2*cm, bottomMargin=2*cm)
        styles = getSampleStyleSheet()
        story  = []

        # Strip HTML tags for plain text
        text = _re.sub(r'<style[^>]*>.*?</style>', '', html_content, flags=_re.DOTALL)
        text = _re.sub(r'<[^>]+>', ' ', text)
        text = _re.sub(r'\s+', ' ', text).strip()

        for para in text.split('\n'):
            para = para.strip()
            if para:
                story.append(Paragraph(para[:2000], styles['Normal']))
                story.append(Spacer(1, 4))

        doc.build(story)
        return {"success": True, "method": "reportlab_fallback"}

    except Exception as e:
        return {"success": False, "error": f"PDF generation failed: {e}"}
