"""Self-contained HTML evidence view for the signed call audit chain."""

# ruff: noqa: E501

from __future__ import annotations

import html
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import __version__
from .audit_chain import ChainVerification, verify_chain_dir
from .errors import AuditChainError


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _time(value: Any) -> str:
    try:
        stamp = int(value) / 1000
    except (TypeError, ValueError):
        return ""
    return datetime.fromtimestamp(stamp, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _taint(value: Any) -> str:
    try:
        bits = int(value)
    except (TypeError, ValueError):
        return "none"
    labels = []
    if bits & 1:
        labels.append("untrusted")
    if bits & 2:
        labels.append("secret")
    return "+".join(labels) if labels else "none"


def _read_entries(audit_dir: Path) -> list[dict[str, Any]]:
    path = audit_dir / "calls.jsonl"
    if not path.is_file():
        return []
    entries = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            entries.append(value)
    return entries


def _row(entry: dict[str, Any]) -> str:
    event = str(entry.get("event", ""))
    decision = str(entry.get("decision", ""))
    reason = str(entry.get("reason", ""))
    tool = str(entry.get("tool") or "")
    taint = _taint(entry.get("context_taint"))
    if event == "taint_latch":
        klass = "taint"
        label = "TAINT LATCH"
    elif decision == "allow":
        klass = "allow"
        label = "ALLOW"
    elif decision in {"deny", "failed"}:
        klass = "deny"
        label = "DENY"
    elif decision == "verified":
        klass = "allow"
        label = "VERIFIED"
    else:
        klass = "info"
        label = decision.upper()
    taint_cell = (
        f'<span class="pill taint-{_e(taint)}">{_e(taint)}</span>' if taint != "none" else ""
    )
    return f"""<tr class="row-{klass}">
  <td class="seq">#{_e(entry.get("seq", ""))}</td>
  <td class="mono small">{_e(_time(entry.get("timestamp_ms")))}</td>
  <td><span class="event {klass}">{_e(label)}</span></td>
  <td class="mono">{_e(tool or "—")}</td>
  <td>{taint_cell}</td>
  <td class="mono small">{_e(reason)}</td>
  <td class="mono tiny hash">{_e(str(entry.get("hash", ""))[:16])}…</td>
</tr>"""


def html_report_bytes(
    audit_dir: str | Path,
    *,
    verification: ChainVerification | None = None,
    public_key: str | Path | None = None,
) -> bytes:
    root = Path(audit_dir).expanduser().resolve()
    if verification is None:
        if public_key is None:
            raise AuditChainError(
                "an explicit trusted public key or verification result is required"
            )
        verification = verify_chain_dir(root, public_key)
    result = verification
    entries = _read_entries(root)
    if len(entries) != result.count:
        result = ChainVerification(
            valid=False,
            errors=(
                *result.errors,
                f"entries changed after verification: {len(entries)} != {result.count}",
            ),
            count=result.count,
            last_hash=result.last_hash,
            head=result.head,
        )
    decisions = Counter(str(entry.get("decision", "")) for entry in entries)
    reasons = Counter(
        str(entry.get("reason", "")) for entry in entries if entry.get("event") == "tool_call"
    )
    sessions = sorted(
        {str(entry.get("session_id", "")) for entry in entries if entry.get("session_id")}
    )
    taint_latches = sum(1 for entry in entries if entry.get("event") == "taint_latch")
    allowed = decisions.get("allow", 0)
    denied = decisions.get("deny", 0)
    status = "VERIFIED" if result.valid else "TAMPERED"
    status_class = "ok" if result.valid else "bad"
    errors = "".join(f"<li>{_e(error)}</li>" for error in result.errors)
    rows = "\n".join(_row(entry) for entry in entries) or (
        '<tr><td colspan="7" class="empty">No call entries found.</td></tr>'
    )
    reason_rows = (
        "".join(
            f"<tr><td class='mono'>{_e(reason)}</td><td class='num'>{count}</td></tr>"
            for reason, count in reasons.most_common()
        )
        or "<tr><td colspan='2' class='empty'>No tool calls recorded.</td></tr>"
    )
    errors_block = (
        f'<div class="error-box"><strong>Chain verification failed.</strong><ul>{errors}</ul></div>'
        if result.errors
        else ""
    )
    html_text = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>auditmcp signed call evidence</title>
<style>
:root {{ --ink:#17212b; --muted:#5f6b7a; --line:#d8dee8; --bg:#f4f6fa; --card:#ffffff;
  --green:#0f7b55; --green-bg:#e7f6ef; --red:#b4232c; --red-bg:#fdecee; --amber:#8a5a00;
  --amber-bg:#fff4d6; --blue:#145b9c; --blue-bg:#e8f1fb; --mono:"JetBrains Mono","DejaVu Sans Mono",monospace; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink);
  font-family:"Inter","DejaVu Sans","Liberation Sans",sans-serif; line-height:1.5; }}
.wrap {{ max-width:1180px; margin:0 auto; padding:36px 28px 56px; }}
.hero {{ background:#111827; color:#f8fafc; border-radius:18px; padding:28px 32px;
  display:flex; justify-content:space-between; gap:24px; align-items:flex-start; }}
.hero h1 {{ margin:0 0 6px; font-size:27px; letter-spacing:-.02em; }}
.hero p {{ margin:0; color:#b7c2d4; max-width:700px; }}
.badge {{ border-radius:999px; padding:8px 15px; font-weight:700; letter-spacing:.06em;
  font-size:12px; white-space:nowrap; }}
.badge.ok {{ background:#0f7b55; color:#fff; }}
.badge.bad {{ background:#b4232c; color:#fff; }}
.cards {{ display:grid; grid-template-columns:repeat(5,1fr); gap:14px; margin:22px 0; }}
.card {{ background:var(--card); border:1px solid var(--line); border-radius:14px; padding:17px 19px; }}
.card .label {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.08em; }}
.card .value {{ font-size:28px; font-weight:750; margin-top:6px; }}
.card.good .value {{ color:var(--green); }}
.card.bad .value {{ color:var(--red); }}
.panel {{ background:var(--card); border:1px solid var(--line); border-radius:16px; margin-top:20px; overflow:hidden; }}
.panel-head {{ padding:18px 22px 12px; border-bottom:1px solid var(--line); }}
.panel-head h2 {{ margin:0; font-size:17px; }}
.panel-head p {{ margin:4px 0 0; color:var(--muted); font-size:13px; }}
table {{ width:100%; border-collapse:collapse; }}
th {{ text-align:left; font-size:11px; letter-spacing:.07em; text-transform:uppercase; color:var(--muted);
  padding:11px 14px; background:#fafbfd; border-bottom:1px solid var(--line); }}
td {{ padding:11px 14px; border-bottom:1px solid #edf0f5; vertical-align:top; font-size:13px; }}
tr:last-child td {{ border-bottom:0; }}
.seq {{ color:var(--muted); width:44px; }}
.small {{ font-size:12px; }} .tiny {{ font-size:11px; }} .mono {{ font-family:var(--mono); }}
.hash {{ color:var(--muted); }}
.event {{ display:inline-block; border-radius:6px; padding:2px 8px; font-size:11px; font-weight:700;
  letter-spacing:.04em; }}
.event.allow {{ background:var(--green-bg); color:var(--green); }}
.event.deny {{ background:var(--red-bg); color:var(--red); }}
.event.taint {{ background:var(--amber-bg); color:var(--amber); }}
.event.info {{ background:var(--blue-bg); color:var(--blue); }}
.row-deny {{ background:#fff8f8; }}
.row-taint {{ background:#fffdf5; }}
.pill {{ border-radius:999px; padding:2px 8px; font-size:11px; font-weight:650; }}
.taint-untrusted {{ background:var(--amber-bg); color:var(--amber); }}
.taint-secret {{ background:#f3e8ff; color:#6b21a8; }}
.taint-untrusted\\+secret {{ background:#fde8e8; color:#9b1c1c; }}
.two {{ display:grid; grid-template-columns:1.3fr .7fr; gap:20px; margin-top:20px; }}
.two .panel {{ margin-top:0; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.empty {{ color:var(--muted); padding:18px !important; }}
.error-box {{ background:var(--red-bg); color:#7f1d1d; margin:20px 0; padding:14px 18px; border-radius:12px; }}
.foot {{ color:var(--muted); font-size:12px; margin-top:22px; }}
.foot code {{ font-family:var(--mono); word-break:break-all; }}
@media (max-width:900px) {{ .cards {{ grid-template-columns:repeat(2,1fr); }} .two {{ grid-template-columns:1fr; }}
  .hero {{ flex-direction:column; }} }}
</style>
</head>
<body><div class="wrap">
  <div class="hero">
    <div>
      <h1>Signed call layer evidence</h1>
      <p>Every tool call and taint latch is chained by SHA-256 and anchored to an Ed25519-signed head.
      This page is generated offline from the audit directory.</p>
    </div>
    <div class="badge {status_class}">{status}</div>
  </div>
  {errors_block}
  <div class="cards">
    <div class="card"><div class="label">Chain entries</div><div class="value">{result.count}</div></div>
    <div class="card good"><div class="label">Allowed calls</div><div class="value">{allowed}</div></div>
    <div class="card bad"><div class="label">Denied calls</div><div class="value">{denied}</div></div>
    <div class="card"><div class="label">Taint latches</div><div class="value">{taint_latches}</div></div>
    <div class="card"><div class="label">Sessions</div><div class="value">{len(sessions)}</div></div>
  </div>
  <div class="panel">
    <div class="panel-head"><h2>Session timeline</h2>
      <p>Tool calls, server behavior checks, and taint updates in append order.</p></div>
    <table>
      <thead><tr><th>Seq</th><th>Time</th><th>Event</th><th>Tool</th><th>Taint</th><th>Reason</th><th>Hash</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="two">
    <div class="panel">
      <div class="panel-head"><h2>Why calls were decided</h2>
        <p>Denials are explicit and auditable; the proxy never silently drops a call.</p></div>
      <table><thead><tr><th>Reason</th><th class="num">Count</th></tr></thead><tbody>{reason_rows}</tbody></table>
    </div>
    <div class="panel">
      <div class="panel-head"><h2>Chain integrity</h2>
        <p>Verify again with <code>auditmcp call-verify-chain</code>.</p></div>
      <table><tbody>
        <tr><td>Sequence count</td><td class="mono">{result.count}</td></tr>
        <tr><td>Last hash</td><td class="mono tiny">{_e(result.last_hash)}</td></tr>
        <tr><td>Head signed</td><td>{_e("yes" if result.head and result.head.get("signature") else "no")}</td></tr>
        <tr><td>Status</td><td><span class="event {"allow" if result.valid else "deny"}">{_e(status)}</span></td></tr>
      </tbody></table>
    </div>
  </div>
  <div class="foot">Generated by auditmcp {_e(__version__)} · offline, self-contained HTML · no scripts or external assets.</div>
</div></body></html>
"""
    return html_text.encode("utf-8")


def write_html_report(
    audit_dir: str | Path,
    out: str | Path,
    *,
    verification: ChainVerification | None = None,
    public_key: str | Path | None = None,
) -> ChainVerification:
    if verification is None:
        if public_key is None:
            raise AuditChainError(
                "an explicit trusted public key or verification result is required"
            )
        verification = verify_chain_dir(audit_dir, public_key)
    target = Path(out).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(
        html_report_bytes(audit_dir, verification=verification, public_key=public_key)
    )
    return verification
