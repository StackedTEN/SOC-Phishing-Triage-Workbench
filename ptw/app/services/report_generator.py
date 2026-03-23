"""Markdown and HTML report generation."""
from __future__ import annotations
import html as _html
from datetime import datetime, timezone
from app.models.case import TriageCase
from app.services.scoring import VERDICT_COLORS, VERDICT_LABELS

_NEXT_STEPS: dict[str, list[str]] = {
    "low_concern": [
        "Confirm email is expected by the recipient.",
        "Verify the sender is a known contact via an alternative channel.",
        "Mark as reviewed and close if no further concerns.",
    ],
    "suspicious": [
        "Do NOT click links or open attachments until cleared.",
        "Verify sender via phone or known-good email address.",
        "Check sender domain registration date via WHOIS.",
        "Submit URLs to VirusTotal or URLScan.io for inspection.",
        "Escalate to Tier 2 if sender cannot be verified.",
    ],
    "likely_phishing": [
        "QUARANTINE immediately — do not allow end-user interaction.",
        "Block sender domain and all extracted URLs at the gateway and proxy.",
        "Submit attachment hashes to VirusTotal / MalwareBazaar.",
        "Check if other users received the same email (campaign detection).",
        "Identify any users who clicked links or opened attachments — initiate IR.",
        "Report phishing domain to abuse contacts and threat feeds.",
        "Update detection rules to block similar patterns.",
        "Document all findings and close case with full forensic notes.",
    ],
}


def _safe(v: object) -> str:
    return str(v).strip() if v else "—"


def _auth_md(result: str | None) -> str:
    if not result:
        return "⚠ MISSING"
    r = result.lower()
    if r == "pass":
        return "✅ PASS"
    if r in ("fail", "hardfail"):
        return "❌ FAIL"
    return f"⚠ {result.upper()}"


def generate_markdown_report(case: TriageCase) -> str:
    verdict = case.verdict or "unknown"
    verdict_label = VERDICT_LABELS.get(verdict, verdict)
    next_steps = _NEXT_STEPS.get(verdict, ["Review and escalate as needed."])
    lines = [
        f"# Phishing Triage Report — {case.case_id}",
        "",
        f"> **Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        f"> **Case ID:** `{case.case_id}` | **Source:** {case.source_type.title()}",
        f"> **Ingested:** {case.ingest_timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "---",
        "## Verdict",
        f"**{verdict_label}** — Risk Score: **{case.score}/100**",
        "",
        "---",
        "## Email Metadata",
        "| Field | Value |",
        "|-------|-------|",
        f"| From | `{_safe(case.parsed_from)}` |",
        f"| Reply-To | `{_safe(case.parsed_reply_to)}` |",
        f"| Return-Path | `{_safe(case.parsed_return_path)}` |",
        f"| To | `{_safe(case.parsed_to)}` |",
        f"| Subject | {_safe(case.parsed_subject)} |",
        f"| Date | {_safe(case.parsed_date)} |",
        f"| Message-ID | `{_safe(case.parsed_message_id)}` |",
        "",
        "### Authentication",
        "| Protocol | Result |",
        "|----------|--------|",
        f"| SPF | {_auth_md(case.spf_result)} |",
        f"| DKIM | {_auth_md(case.dkim_result)} |",
        f"| DMARC | {_auth_md(case.dmarc_result)} |",
        "",
        "---",
        "## Findings",
        "",
    ]
    findings = case.findings or []
    if findings:
        lines += ["| Severity | ID | Title | Score | Evidence |",
                  "|----------|----|----|-------|----------|"]
        for f in findings:
            d = f if isinstance(f, dict) else f.model_dump()
            lines.append(f"| {d.get('severity','').upper()} | {d.get('finding_id','')} "
                         f"| {d.get('title','')} | +{d.get('score_delta',0)} "
                         f"| {str(d.get('evidence',''))[:80]} |")
        lines.append("")
        lines.append("### Finding Details")
        for f in findings:
            d = f if isinstance(f, dict) else f.model_dump()
            lines += [f"#### {d.get('finding_id','')}: {d.get('title','')}",
                      f"- **Severity:** {d.get('severity','').upper()} | **Score:** +{d.get('score_delta',0)}",
                      f"- **Evidence:** {d.get('evidence','')}",
                      f"- **Explanation:** {d.get('explanation','')}",
                      ""]
    else:
        lines.append("*No findings triggered.*\n")

    lines += ["---", "## Extracted URLs", ""]
    urls = case.urls or []
    if urls:
        lines += ["| URL | Host | Flags |", "|-----|------|-------|"]
        for u in urls[:50]:
            d = u if isinstance(u, dict) else u.model_dump()
            flags = []
            if d.get("is_raw_ip"): flags.append("RAW-IP")
            if d.get("is_shortened"): flags.append("SHORTENED")
            if d.get("has_anchor_mismatch"): flags.append("ANCHOR-MISMATCH")
            lines.append(f"| `{str(d.get('url',''))[:80]}` | {d.get('host','')} | {', '.join(flags)} |")
        lines.append("")
    else:
        lines.append("*No URLs extracted.*\n")

    lines += ["---", "## Attachments", ""]
    attachments = case.attachments or []
    if attachments:
        lines += ["| Filename | Type | Size | SHA256 | Flags |",
                  "|----------|------|------|--------|-------|"]
        for a in attachments:
            d = a if isinstance(a, dict) else a.model_dump()
            sha256 = d.get("hashes", {}).get("sha256", "")[:16] + "…"
            flags = []
            if d.get("is_executable"): flags.append("EXECUTABLE")
            if d.get("is_macro_enabled"): flags.append("MACRO")
            if d.get("is_archive"): flags.append("ARCHIVE")
            lines.append(f"| `{d.get('filename','')}` | {d.get('content_type','')} "
                         f"| {d.get('size_bytes',0):,}B | `{sha256}` | {', '.join(flags)} |")
        lines.append("")
    else:
        lines.append("*No attachments.*\n")

    lines += ["---", "## Analyst Recommended Next Steps", ""]
    for s in next_steps:
        lines.append(f"- {s}")
    lines.append("")

    if case.analyst_notes:
        lines += ["---", "## Analyst Notes", "", case.analyst_notes, ""]

    return "\n".join(lines)


def generate_html_report(case: TriageCase) -> str:
    verdict = case.verdict or "unknown"
    verdict_label = VERDICT_LABELS.get(verdict, verdict)
    verdict_color_name = VERDICT_COLORS.get(verdict, "gray")
    color_map = {"green": "#16a34a", "amber": "#d97706", "red": "#dc2626", "gray": "#6b7280"}
    color = color_map.get(verdict_color_name, "#6b7280")
    next_steps = _NEXT_STEPS.get(verdict, ["Review and escalate as needed."])

    def esc(v: object) -> str:
        return _html.escape(str(v or "—"))

    findings_rows = ""
    for f in (case.findings or []):
        d = f if isinstance(f, dict) else f.model_dump()
        sev = d.get("severity", "info")
        sev_bg = {"critical": "#fca5a5", "high": "#fcd34d", "medium": "#fdba74",
                  "low": "#86efac", "info": "#c4b5fd"}.get(sev, "#e5e7eb")
        findings_rows += (f'<tr><td style="background:{sev_bg};font-weight:600">'
                          f'{esc(sev.upper())}</td>'
                          f'<td>{esc(d.get("finding_id",""))}</td>'
                          f'<td>{esc(d.get("title",""))}</td>'
                          f'<td>+{esc(d.get("score_delta",0))}</td>'
                          f'<td>{esc(str(d.get("evidence",""))[:120])}</td></tr>\n')

    url_rows = ""
    for u in (case.urls or [])[:50]:
        d = u if isinstance(u, dict) else u.model_dump()
        flags = []
        if d.get("is_raw_ip"): flags.append("RAW-IP")
        if d.get("is_shortened"): flags.append("SHORTENED")
        if d.get("has_anchor_mismatch"): flags.append("ANCHOR-MISMATCH")
        url_rows += (f'<tr><td>{esc(str(d.get("url",""))[:80])}</td>'
                     f'<td>{esc(d.get("host",""))}</td>'
                     f'<td>{esc(", ".join(flags))}</td></tr>\n')

    att_rows = ""
    for a in (case.attachments or []):
        d = a if isinstance(a, dict) else a.model_dump()
        flags = []
        if d.get("is_executable"): flags.append("EXECUTABLE")
        if d.get("is_macro_enabled"): flags.append("MACRO")
        if d.get("is_archive"): flags.append("ARCHIVE")
        att_rows += (f'<tr><td>{esc(d.get("filename",""))}</td>'
                     f'<td>{esc(d.get("content_type",""))}</td>'
                     f'<td>{esc("{:,}".format(d.get("size_bytes",0)))}</td>'
                     f'<td>{esc(", ".join(flags))}</td></tr>\n')

    steps_html = "".join(f"<li>{esc(s)}</li>\n" for s in next_steps)
    notes_html = (f"<h2>Analyst Notes</h2><pre>{esc(case.analyst_notes)}</pre>"
                  if case.analyst_notes else "")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>Phishing Triage Report — {esc(case.case_id)}</title>
<style>
body{{font-family:'Segoe UI',system-ui,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:2rem}}
.c{{max-width:960px;margin:0 auto}}h1{{color:#f1f5f9;border-bottom:2px solid #334155;padding-bottom:.5rem}}
h2{{color:#94a3b8;font-size:.9rem;text-transform:uppercase;letter-spacing:.05em;margin-top:1.75rem}}
.vc{{background:#1e293b;border:2px solid {color};border-radius:.5rem;padding:1.5rem;margin:1.25rem 0}}
.vl{{font-size:1.4rem;font-weight:700;color:{color}}} .vs{{font-size:2.5rem;font-weight:800;color:{color}}}
table{{width:100%;border-collapse:collapse;background:#1e293b;margin:.5rem 0}}
th{{background:#0f172a;color:#94a3b8;text-align:left;padding:.5rem .75rem;font-size:.78rem;text-transform:uppercase}}
td{{padding:.45rem .75rem;border-bottom:1px solid #334155;font-size:.825rem;word-break:break-all}}
tr:last-child td{{border-bottom:none}}
.ml{{color:#64748b;width:130px}} .mo{{font-family:monospace;font-size:.8rem;color:#94a3b8}}
ul{{padding-left:1.5rem}}li{{margin:.25rem 0}}pre{{background:#1e293b;padding:1rem;overflow:auto}}
.f{{margin-top:2rem;color:#475569;font-size:.8rem}}
</style></head><body><div class="c">
<h1>Phishing Triage Report</h1>
<p style="color:#64748b">Case: <strong style="color:#e2e8f0">{esc(case.case_id)}</strong>
&nbsp;|&nbsp; {esc(datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC'))}</p>
<div class="vc"><div class="vl">{esc(verdict_label)}</div>
<div class="vs">{esc(case.score)}<span style="font-size:1rem;color:#64748b">/100</span></div></div>
<h2>Email Metadata</h2>
<table><tr><td class="ml">From</td><td class="mo">{esc(case.parsed_from)}</td></tr>
<tr><td class="ml">Reply-To</td><td class="mo">{esc(case.parsed_reply_to)}</td></tr>
<tr><td class="ml">Return-Path</td><td class="mo">{esc(case.parsed_return_path)}</td></tr>
<tr><td class="ml">To</td><td class="mo">{esc(case.parsed_to)}</td></tr>
<tr><td class="ml">Subject</td><td>{esc(case.parsed_subject)}</td></tr>
<tr><td class="ml">Date</td><td>{esc(case.parsed_date)}</td></tr>
<tr><td class="ml">SPF</td><td class="mo">{esc(case.spf_result or 'MISSING')}</td></tr>
<tr><td class="ml">DKIM</td><td class="mo">{esc(case.dkim_result or 'MISSING')}</td></tr>
<tr><td class="ml">DMARC</td><td class="mo">{esc(case.dmarc_result or 'MISSING')}</td></tr>
</table>
<h2>Findings ({len(case.findings or [])})</h2>
<table><tr><th>Sev</th><th>ID</th><th>Title</th><th>Score</th><th>Evidence</th></tr>
{findings_rows or '<tr><td colspan="5" style="color:#64748b">No findings</td></tr>'}
</table>
<h2>URLs ({len(case.urls or [])})</h2>
<table><tr><th>URL</th><th>Host</th><th>Flags</th></tr>
{url_rows or '<tr><td colspan="3" style="color:#64748b">None</td></tr>'}
</table>
<h2>Attachments ({len(case.attachments or [])})</h2>
<table><tr><th>Filename</th><th>Type</th><th>Size</th><th>Flags</th></tr>
{att_rows or '<tr><td colspan="4" style="color:#64748b">None</td></tr>'}
</table>
<h2>Recommended Next Steps</h2><ul>{steps_html}</ul>
{notes_html}
<div class="f">Generated by SOC Phishing Triage Workbench — FOR INTERNAL USE ONLY</div>
</div></body></html>"""
