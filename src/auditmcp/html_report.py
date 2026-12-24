"""Deterministic, self-contained HTML audit report.

The HTML report is a human-readable view of the same ``report`` mapping and
policy bytes that are written as ``report.json`` and ``verifymcp.yaml``. It
loads no external fonts, scripts, images, or styles so it can be opened from
disk, attached to a ticket, or printed without network access.
"""

from __future__ import annotations

import html
from collections.abc import Mapping
from typing import Any

from .sarif import TOOL_VERSION

SEVERITIES = ("critical", "high", "medium", "low", "info")
STAGE_ORDER = ("schema", "lockfile", "config", "sandbox", "policy")

_SEVERITY_COLORS = {
    "critical": "#b4232c",
    "high": "#c2410c",
    "medium": "#a16207",
    "low": "#2563eb",
    "info": "#64748b",
}

_STATUS_CLASS = {
    "completed": "ok",
    "verified": "ok",
    "emitted": "ok",
    "written": "ok",
    "mismatch": "warn",
    "missing": "warn",
    "skipped_off": "muted",
    "skipped_no_target": "muted",
    "skipped_unavailable": "muted",
    "skipped_no_repository": "muted",
    "skipped_no_tools": "muted",
    "failed": "bad",
    "error": "bad",
}


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _severity(value: Any) -> str:
    severity = str(value or "info").lower()
    return severity if severity in SEVERITIES else "info"


def _status_class(value: Any) -> str:
    return _STATUS_CLASS.get(str(value or "").lower(), "muted")


def _int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _finding_html(finding: Mapping[str, Any]) -> str:
    severity = _severity(finding.get("severity"))
    rule_id = _e(finding.get("rule_id", ""))
    title = _e(finding.get("title", "Finding"))
    message = _e(finding.get("message", ""))
    location = _e(finding.get("path") or "global")
    line = finding.get("line")
    if isinstance(line, int) and line > 0:
        location += f":{line}"
    tool = _e(finding.get("tool") or "")
    confidence = _e(finding.get("confidence") or "static")
    evidence = finding.get("evidence")
    remediation = finding.get("remediation")
    search = " ".join(
        str(finding.get(key, ""))
        for key in ("rule_id", "title", "message", "path", "tool", "evidence")
    ).lower()
    extra = []
    if evidence:
        extra.append(
            "<div class='detail-block'><div class='detail-label'>Evidence</div>"
            f"<pre class='evidence'>{_e(evidence)}</pre></div>"
        )
    if remediation:
        extra.append(
            "<div class='detail-block'><div class='detail-label'>Remediation</div>"
            f"<div class='remediation'>{_e(remediation)}</div></div>"
        )
    if extra:
        detail = (
            "<details class='finding-more'><summary>Evidence and fix</summary>"
            + "".join(extra)
            + "</details>"
        )
    else:
        detail = ""
    tool_badge = f"<span class='meta-chip'>tool: {tool}</span>" if tool else ""
    return (
        f"<article class='finding sev-{severity}' data-severity='{severity}' "
        f"data-search='{_e(search)}'>"
        "<div class='finding-head'>"
        f"<span class='sev sev-{severity}'>{severity}</span>"
        f"<span class='rule-id'>{rule_id}</span>"
        f"<h3>{title}</h3>"
        "</div>"
        f"<p class='finding-message'>{message}</p>"
        "<div class='finding-meta'>"
        f"<span class='meta-chip'>location: {location}</span>"
        f"{tool_badge}"
        f"<span class='meta-chip'>confidence: {confidence}</span>"
        "</div>"
        f"{detail}"
        "</article>"
    )


def _stage_summary(name: str, stage: Mapping[str, Any]) -> str:
    preferred: dict[str, tuple[str, ...]] = {
        "schema": ("source_kind", "tools", "findings", "descriptor_files", "source_files"),
        "lockfile": ("path", "tools_digest", "unchanged", "modified", "added", "removed"),
        "config": ("files_scanned", "registry_status", "registry_checked", "findings"),
        "sandbox": ("image", "probes_run", "probes_exploited", "canary_integrity"),
        "policy": ("validator", "allowed_tools", "excluded_tools", "invariants"),
    }
    rows: list[tuple[str, str]] = []
    for key in preferred.get(name, ()):
        if key not in stage:
            continue
        value = stage[key]
        if isinstance(value, list):
            if not value:
                rendered = "none"
            elif key in {"descriptor_files", "source_files", "files_scanned"}:
                rendered = f"{len(value)} file(s): " + ", ".join(str(item) for item in value[:4])
                if len(value) > 4:
                    rendered += ", ..."
            else:
                rendered = ", ".join(str(item) for item in value[:8])
                if len(value) > 8:
                    rendered += ", ..."
        elif isinstance(value, bool):
            rendered = "yes" if value else "no"
        elif value is None:
            rendered = "none"
        else:
            rendered = str(value)
        rows.append((key.replace("_", " "), rendered))
    error = stage.get("error")
    notes = stage.get("notes")
    body = "".join(
        f"<div class='kv'><span>{_e(label)}</span><strong>{_e(value)}</strong></div>"
        for label, value in rows
    )
    if notes:
        body += "<div class='stage-notes'>" + _e("; ".join(str(item) for item in notes)) + "</div>"
    if error:
        body += f"<div class='stage-error'>{_e(error)}</div>"
    return body


def _stage_html(name: str, stage: Mapping[str, Any], index: int) -> str:
    status = str(stage.get("status", "unknown"))
    return (
        f"<article class='stage {_status_class(status)}'>"
        f"<div class='stage-top'><span class='stage-num'>{index}</span>"
        f"<h3>{_e(name)}</h3><span class='status {_status_class(status)}'>{_e(status)}</span></div>"
        f"<div class='stage-body'>{_stage_summary(name, stage)}</div>"
        "</article>"
    )


def _tool_row(tool: Mapping[str, Any]) -> str:
    digest = str(tool.get("sha256", ""))
    return (
        "<tr>"
        f"<td><strong>{_e(tool.get('name', ''))}</strong></td>"
        f"<td><span class='mono'>{_e(digest[:16])}...</span></td>"
        f"<td>{_e(tool.get('parameters', 0))}</td>"
        f"<td>{_e(tool.get('description_chars', 0))}</td>"
        f"<td>{_e(tool.get('origin', ''))}</td>"
        f"<td><span class='mono small'>{_e(tool.get('path', ''))}</span></td>"
        "</tr>"
    )


def build_html_report(
    *,
    report: Mapping[str, Any],
    policy_yaml: str | None,
) -> str:
    """Render a complete HTML document for one scan report."""

    report = dict(report)
    target = str(report.get("target") or "unknown target")
    generated = str(report.get("generated_at") or "")
    exit_code = report.get("exit_code")
    complete = bool(report.get("complete", False))
    summary_raw = report.get("summary")
    summary: Mapping[str, Any] = summary_raw if isinstance(summary_raw, Mapping) else {}
    findings_raw = report.get("findings")
    findings: list[Mapping[str, Any]] = (
        [item for item in findings_raw if isinstance(item, Mapping)]
        if isinstance(findings_raw, list)
        else []
    )
    stages_raw = report.get("stages")
    stages: dict[str, Mapping[str, Any]] = (
        {str(key): value for key, value in stages_raw.items() if isinstance(value, Mapping)}
        if isinstance(stages_raw, Mapping)
        else {}
    )
    tools_raw = report.get("tools")
    tools: list[Mapping[str, Any]] = (
        [item for item in tools_raw if isinstance(item, Mapping)]
        if isinstance(tools_raw, list)
        else []
    )
    artifacts_raw = report.get("artifacts")
    artifacts: Mapping[str, Any] = artifacts_raw if isinstance(artifacts_raw, Mapping) else {}
    by_severity_raw = summary.get("by_severity")
    by_severity: Mapping[str, Any] = by_severity_raw if isinstance(by_severity_raw, Mapping) else {}
    counts = {severity: _int(by_severity.get(severity, 0)) for severity in SEVERITIES}
    findings_digest = str(summary.get("findings_digest") or "")
    tool_info = report.get("tool")
    tool_version = (
        str(tool_info.get("version", TOOL_VERSION))
        if isinstance(tool_info, Mapping)
        else TOOL_VERSION
    )
    if exit_code == 2:
        verdict, verdict_class = "Fail-closed", "bad"
    elif exit_code == 1:
        verdict, verdict_class = "Action needed", "warn"
    elif exit_code == 0:
        verdict, verdict_class = "Clean", "ok"
    else:
        verdict, verdict_class = "Usage error", "muted"

    severity_cards = "".join(
        f"<div class='sev-card sev-{severity}'><div class='sev-card-count'>{counts[severity]}</div>"
        f"<div class='sev-card-label'>{severity}</div></div>"
        for severity in SEVERITIES
    )
    finding_html = (
        "".join(_finding_html(finding) for finding in findings)
        if findings
        else (
            "<div class='empty-state'><div class='empty-check'>✓</div>"
            "<h3>No findings for this target</h3>"
            "<p>The rule set completed on this artifact without a finding. "
            "Review the stage details below and keep the report with the attestation.</p></div>"
        )
    )
    stage_names = [name for name in STAGE_ORDER if name in stages]
    stage_names += sorted(name for name in stages if name not in STAGE_ORDER)
    stage_html = "".join(
        _stage_html(name, stages[name], index)
        for index, name in enumerate(stage_names, start=1)
        if isinstance(stages[name], Mapping)
    )
    tool_rows = "".join(_tool_row(tool) for tool in tools)
    tool_table = (
        "<table class='tools'><thead><tr><th>Tool</th><th>Definition SHA-256</th><th>Params</th>"
        "<th>Description chars</th><th>Origin</th><th>Source</th></tr></thead>"
        f"<tbody>{tool_rows}</tbody></table>"
        if tools
        else "<div class='empty-state small'><p>No MCP tools were discovered in this target.</p></div>"
    )
    artifact_names = {
        "report": "report.json",
        "sarif": "sarif.json",
        "policy": "verifymcp.yaml",
        "html": "report.html",
        "attestation": "attestation.json",
        "public_key": "ed25519_public.pem",
    }
    artifact_cards = []
    for key, default_name in artifact_names.items():
        name = str(artifacts.get(key, default_name))
        if key in {"attestation", "public_key"} and key not in artifacts:
            continue
        if key == "policy" and policy_yaml is None:
            continue
        icon = {
            "report": "{}",
            "sarif": "SARIF",
            "policy": "YAML",
            "html": "HTML",
            "attestation": "SIG",
            "public_key": "KEY",
        }.get(key, "FILE")
        artifact_cards.append(
            f"<a class='artifact' href='{_e(name)}'><span class='artifact-icon'>{icon}</span>"
            f"<span><strong>{_e(name)}</strong><small>{_e(key)}</small></span></a>"
        )
    artifacts_html = "".join(artifact_cards)
    policy_block = (
        f"<details class='policy'><summary>Show generated verifymcp policy</summary>"
        f"<pre><code>{_e(policy_yaml)}</code></pre></details>"
        if policy_yaml is not None
        else "<div class='empty-state small'><p>No policy was emitted for this scan.</p></div>"
    )
    severity_options = "".join(
        f"<option value='{severity}'>{severity}</option>" for severity in SEVERITIES
    )
    findings_digest_html = _e(findings_digest)
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>auditmcp report | {_e(target)}</title>
<style>
:root {{ --ink:#17212b; --muted:#5d7183; --line:#dbe5ed; --bg:#f5f8fa; --card:#ffffff;
  --navy:#0b2034; --navy2:#123b55; --teal:#0f766e; --teal-soft:#e8f8f5; --red:#b4232c;
  --amber:#a16207; --purple:#6b4fa1; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink);
  font-family:"Inter","DejaVu Sans","Liberation Sans",sans-serif; line-height:1.55; }}
a {{ color:var(--teal); }}
.hero {{ background:linear-gradient(140deg,#06121f 0%,#0b2034 58%,#123b55 100%);
  color:#eef7ff; padding:38px 44px 34px; }}
.brand {{ display:flex; align-items:center; gap:12px; font-weight:800; letter-spacing:.02em; font-size:20px; }}
.brand-mark {{ width:34px; height:34px; border-radius:9px; display:grid; place-items:center;
  background:linear-gradient(135deg,#2dd4bf,#38bdf8); color:#06202f; font-weight:900; }}
.brand small {{ color:#8cabc5; font-weight:500; font-size:12px; margin-left:4px; }}
.eyebrow {{ margin:30px 0 8px; color:#7fd7cd; letter-spacing:.18em; font-size:11px; font-weight:700; }}
.hero h1 {{ margin:0 0 8px; font-size:34px; line-height:1.18; font-weight:750; color:#fff; word-break:break-word; }}
.hero-meta {{ color:#b9d7ef; font-size:13px; }}
.hero-actions {{ margin-top:18px; display:flex; gap:10px; flex-wrap:wrap; }}
.btn {{ border:1px solid rgba(127,215,205,.55); background:transparent; color:#9fe7df;
  padding:8px 14px; border-radius:999px; font-size:12px; font-weight:700; cursor:pointer; }}
.btn:hover {{ background:rgba(45,212,191,.14); }}
main {{ max-width:1120px; margin:0 auto; padding:28px 24px 50px; }}
.grid {{ display:grid; grid-template-columns:repeat(12,1fr); gap:16px; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:16px; padding:20px 22px;
  box-shadow:0 8px 24px rgba(15,36,52,.045); }}
.verdict {{ grid-column:span 4; }}
.verdict h2 {{ margin:0 0 4px; font-size:13px; color:var(--muted); text-transform:uppercase; letter-spacing:.1em; }}
.verdict .big {{ font-size:30px; font-weight:800; margin:4px 0 6px; }}
.verdict.bad .big {{ color:var(--red); }} .verdict.warn .big {{ color:var(--amber); }}
.verdict.ok .big {{ color:var(--teal); }}
.verdict p {{ margin:0; color:var(--muted); font-size:13px; }}
.summary-card {{ grid-column:span 8; }}
.stat-row {{ display:flex; gap:26px; flex-wrap:wrap; }}
.stat {{ min-width:90px; }}
.stat b {{ display:block; font-size:26px; line-height:1.1; }}
.stat span {{ font-size:12px; color:var(--muted); }}
.sev-row {{ display:flex; gap:8px; flex-wrap:wrap; margin-top:14px; }}
.sev-card {{ border-radius:10px; padding:8px 12px; min-width:88px; background:#f7fafc; border:1px solid var(--line); }}
.sev-card-count {{ font-size:19px; font-weight:800; }}
.sev-card-label {{ font-size:11px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); }}
.sev-card.sev-critical {{ border-left:4px solid var(--red); }} .sev-card.sev-high {{ border-left:4px solid #c2410c; }}
.sev-card.sev-medium {{ border-left:4px solid var(--amber); }} .sev-card.sev-low {{ border-left:4px solid #2563eb; }}
.sev-card.sev-info {{ border-left:4px solid #64748b; }}
section {{ margin-top:28px; }}
h2.sec {{ font-size:20px; margin:0 0 12px; color:#0d3b52; display:flex; align-items:center; gap:10px; }}
h2.sec small {{ font-size:12px; font-weight:500; color:var(--muted); letter-spacing:0; }}
.toolbar {{ display:flex; gap:10px; flex-wrap:wrap; align-items:center; margin:0 0 12px; }}
.toolbar input, .toolbar select {{ border:1px solid var(--line); border-radius:9px; padding:8px 11px;
  background:#fff; color:var(--ink); font-size:13px; }}
.toolbar input {{ flex:1; min-width:200px; }}
.finding {{ background:#fff; border:1px solid var(--line); border-left:5px solid #94a3b8;
  border-radius:12px; padding:15px 18px; margin-bottom:10px; }}
.finding.sev-critical {{ border-left-color:var(--red); }} .finding.sev-high {{ border-left-color:#c2410c; }}
.finding.sev-medium {{ border-left-color:var(--amber); }} .finding.sev-low {{ border-left-color:#2563eb; }}
.finding-head {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
.finding h3 {{ margin:0; font-size:15px; }}
.finding-message {{ margin:7px 0; font-size:13.5px; }}
.sev {{ display:inline-block; border-radius:999px; padding:2px 9px; color:#fff; font-size:10.5px;
  text-transform:uppercase; letter-spacing:.07em; font-weight:800; }}
.sev.sev-critical {{ background:var(--red); }} .sev.sev-high {{ background:#c2410c; }}
.sev.sev-medium {{ background:var(--amber); }} .sev.sev-low {{ background:#2563eb; }}
.sev.sev-info {{ background:#64748b; }}
.rule-id {{ font-family:"JetBrains Mono","DejaVu Sans Mono",monospace; font-size:12px; color:#0b5f8a; }}
.finding-meta {{ display:flex; gap:8px; flex-wrap:wrap; margin-top:6px; }}
.meta-chip {{ background:#f1f6f9; border:1px solid var(--line); border-radius:6px; padding:2px 7px;
  font-size:11.5px; color:var(--muted); word-break:break-word; }}
.finding-more {{ margin-top:10px; }}
.finding-more summary {{ cursor:pointer; font-size:12.5px; color:var(--teal); font-weight:700; }}
.detail-block {{ margin-top:9px; }}
.detail-label {{ font-size:10.5px; text-transform:uppercase; letter-spacing:.08em; color:var(--muted); font-weight:700; }}
pre {{ background:#0d1d2b; color:#e6f2f8; border-radius:10px; padding:12px 14px; font-size:11.5px;
  line-height:1.5; overflow-wrap:anywhere; white-space:pre-wrap; }}
.evidence {{ margin:5px 0 0; max-height:180px; overflow:auto; }}
.remediation {{ font-size:13px; margin-top:3px; }}
.stages {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:12px; }}
.stage {{ background:#fff; border:1px solid var(--line); border-radius:12px; overflow:hidden; }}
.stage-top {{ padding:12px 13px; border-bottom:1px solid var(--line); display:flex; gap:8px; align-items:center; }}
.stage-top h3 {{ margin:0; font-size:14px; }} .stage-num {{ width:22px; height:22px; border-radius:50%;
  background:var(--navy); color:#fff; display:grid; place-items:center; font-size:11px; font-weight:800; }}
.status {{ margin-left:auto; font-size:10px; font-weight:800; border-radius:999px; padding:3px 8px;
  text-transform:uppercase; letter-spacing:.05em; }}
.status.ok {{ background:#e7f7ee; color:#166534; }} .status.warn {{ background:#fff7e6; color:#9a5b00; }}
.status.bad {{ background:#fff0f1; color:#9f1c27; }} .status.muted {{ background:#eef2f6; color:#53697a; }}
.stage-body {{ padding:11px 13px 13px; }}
.kv {{ display:flex; justify-content:space-between; gap:10px; font-size:11.5px; padding:3px 0; }}
.kv span {{ color:var(--muted); }} .kv strong {{ text-align:right; word-break:break-word; }}
.stage-notes {{ margin-top:8px; font-size:11px; color:var(--muted); }}
.stage-error {{ margin-top:8px; font-size:11px; color:var(--red); word-break:break-word; }}
table.tools {{ width:100%; border-collapse:collapse; background:#fff; border-radius:12px; overflow:hidden;
  border:1px solid var(--line); font-size:12.5px; }}
table.tools th {{ text-align:left; background:#12314f; color:#fff; padding:9px 10px; font-size:11px; }}
table.tools td {{ padding:9px 10px; border-top:1px solid var(--line); vertical-align:top; }}
.mono {{ font-family:"JetBrains Mono","DejaVu Sans Mono",monospace; font-size:11px; }}
.mono.small {{ font-size:10.5px; }}
.artifact-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:10px; }}
.artifact {{ display:flex; align-items:center; gap:11px; padding:12px 13px; background:#fff;
  border:1px solid var(--line); border-radius:11px; text-decoration:none; color:var(--ink); }}
.artifact:hover {{ border-color:#8eb6d7; box-shadow:0 3px 14px rgba(18,59,85,.08); }}
.artifact-icon {{ width:42px; height:42px; border-radius:9px; display:grid; place-items:center;
  background:var(--teal-soft); color:var(--teal); font-size:10px; font-weight:800; }}
.artifact strong {{ display:block; font-size:12.5px; }}
.artifact small {{ color:var(--muted); font-size:11px; }}
.empty-state {{ background:#fff; border:1px dashed #b9cbd9; border-radius:14px; padding:28px 24px; text-align:center; }}
.empty-state.small {{ padding:16px; text-align:left; }}
.empty-check {{ width:38px; height:38px; margin:0 auto 8px; border-radius:50%; display:grid; place-items:center;
  background:var(--teal-soft); color:var(--teal); font-weight:900; font-size:20px; }}
.empty-state h3 {{ margin:0 0 4px; font-size:16px; }}
.empty-state p {{ margin:0; color:var(--muted); font-size:13px; }}
details.policy {{ background:#fff; border:1px solid var(--line); border-radius:12px; padding:13px 16px; }}
details.policy summary {{ cursor:pointer; font-weight:700; font-size:13px; color:#0d3b52; }}
details.policy pre {{ margin-top:11px; max-height:380px; overflow:auto; }}
footer {{ margin-top:32px; padding-top:16px; border-top:1px solid var(--line); color:var(--muted);
  font-size:11.5px; display:flex; justify-content:space-between; gap:16px; flex-wrap:wrap; }}
.footer-digest {{ font-family:"JetBrains Mono","DejaVu Sans Mono",monospace; word-break:break-all; }}
@media (max-width:760px) {{ .grid {{ grid-template-columns:1fr; }} .verdict, .summary-card {{ grid-column:1/-1; }}
  .hero {{ padding:26px 20px; }} .hero h1 {{ font-size:26px; }} main {{ padding:20px 14px 36px; }} }}
@media print {{ body {{ background:#fff; }} .hero {{ background:#0b2034 !important; -webkit-print-color-adjust:exact; print-color-adjust:exact; }}
  .btn, .toolbar {{ display:none; }} .card, .finding, .stage, .artifact {{ box-shadow:none; break-inside:avoid; }}
  details {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<header class="hero">
  <div class="brand"><span class="brand-mark">a</span> auditmcp <small>v{_e(tool_version)}</small></div>
  <div class="eyebrow">PRE-DEPLOYMENT AUDIT REPORT</div>
  <h1>{_e(target)}</h1>
  <div class="hero-meta">Generated {_e(generated)} · findings digest <span class="mono">{findings_digest_html}</span></div>
  <div class="hero-actions">
    <button class="btn" onclick="window.print()">Print or save as PDF</button>
    <a class="btn" href="#findings">Jump to findings</a>
    <a class="btn" href="#stages">Stage details</a>
  </div>
</header>
<main>
  <div class="grid">
    <section class="card verdict {verdict_class}" aria-label="Overall verdict">
      <h2>Verdict</h2><div class="big">{verdict}</div>
      <p>Exit code {_e(exit_code)} · complete: {"yes" if complete else "no"} · {len(findings)} finding(s)</p>
    </section>
    <section class="card summary-card" aria-label="Summary">
      <h2 class="sec" style="margin-bottom:8px">Summary</h2>
      <div class="stat-row">
        <div class="stat"><b>{_e(summary.get("tools", len(tools)))}</b><span>tools</span></div>
        <div class="stat"><b>{_e(len(findings))}</b><span>findings</span></div>
        <div class="stat"><b>{_e(len(stage_names))}</b><span>stages</span></div>
        <div class="stat"><b>{_e(summary.get("lockfile_status", "unknown"))}</b><span>lockfile</span></div>
        <div class="stat"><b>{_e(summary.get("policy_status", "unknown"))}</b><span>policy</span></div>
      </div>
      <div class="sev-row">{severity_cards}</div>
    </section>
  </div>

  <section id="findings">
    <h2 class="sec">Findings <small>{len(findings)} total, sorted by severity</small></h2>
    <div class="toolbar">
      <input id="finding-search" type="search" placeholder="Search rule, title, file, or evidence..." aria-label="Search findings">
      <select id="finding-severity" aria-label="Filter by severity"><option value="all">all severities</option>{severity_options}</select>
    </div>
    <div id="finding-list">{finding_html}</div>
    <div id="finding-empty" class="empty-state small" style="display:none"><p>No findings match this filter.</p></div>
  </section>

  <section id="stages">
    <h2 class="sec">Stages <small>explicit status for every check</small></h2>
    <div class="stages">{stage_html}</div>
  </section>

  <section id="tools">
    <h2 class="sec">Tools <small>canonical definitions from this scan</small></h2>
    {tool_table}
  </section>

  <section id="artifacts">
    <h2 class="sec">Artifacts <small>relative to this report</small></h2>
    <div class="artifact-grid">{artifacts_html}</div>
  </section>

  <section id="policy">
    <h2 class="sec">Runtime policy <small>review before enforcing</small></h2>
    {policy_block}
  </section>

  <footer>
    <div><strong>auditmcp {_e(tool_version)}</strong> · deterministic, fail-closed pre-deployment audit.<br>
      Findings digest: <span class="footer-digest">{findings_digest_html}</span></div>
    <div>This report is a view of <code>report.json</code> and <code>verifymcp.yaml</code>.<br>
      Verify the signed evidence with <code>auditmcp verify-attestation</code>.</div>
  </footer>
</main>
<script>
(function () {{
  var search = document.getElementById("finding-search");
  var severity = document.getElementById("finding-severity");
  var empty = document.getElementById("finding-empty");
  var items = Array.prototype.slice.call(document.querySelectorAll(".finding"));
  function apply() {{
    var q = (search.value || "").toLowerCase();
    var s = severity.value || "all";
    var shown = 0;
    items.forEach(function (el) {{
      var okSeverity = s === "all" || el.getAttribute("data-severity") === s;
      var okText = !q || (el.getAttribute("data-search") || "").indexOf(q) !== -1;
      var visible = okSeverity && okText;
      el.style.display = visible ? "" : "none";
      if (visible) shown += 1;
    }});
    empty.style.display = items.length > 0 && shown === 0 ? "" : "none";
  }}
  if (search && severity) {{ search.addEventListener("input", apply); severity.addEventListener("change", apply); }}
}})();
</script>
</body>
</html>
"""
    return html_doc


def html_report_bytes(*, report: Mapping[str, Any], policy_yaml: str | None) -> bytes:
    """Return the UTF-8 bytes of the deterministic HTML report."""

    return build_html_report(report=report, policy_yaml=policy_yaml).encode("utf-8")


__all__ = ["build_html_report", "html_report_bytes"]
