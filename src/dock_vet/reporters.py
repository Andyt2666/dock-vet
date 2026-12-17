"""Output formatters (Terminal, JSON, Markdown, SARIF 2.1.0, Interactive HTML)."""

from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path

from .engine import ALL_RULES
from .models import AuditResult, Severity, StageDAG

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_SEV_ANSI = {
    Severity.CRITICAL: "\033[91;1m",
    Severity.HIGH: "\033[31;1m",
    Severity.MEDIUM: "\033[33;1m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[90m",
}
_GRADE_ANSI = {
    "A": "\033[92;1m",
    "B": "\033[36;1m",
    "C": "\033[33;1m",
    "D": "\033[31;1m",
    "F": "\033[91;1m",
}


def _fmt_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if val < 1024.0 or unit == "GiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num} B"


def format_terminal(result: AuditResult, color: bool = True) -> str:
    """Render a clean human-readable terminal audit summary."""
    lines: list[str] = []
    b = _ANSI_BOLD if color else ""
    d = _ANSI_DIM if color else ""
    r = _ANSI_RESET if color else ""
    gc = _GRADE_ANSI.get(result.grade, "") if color else ""

    lines.append(f"{b}dock-vet audit report{r}  {d}({result.target}){r}")
    lines.append(
        f"Score: {gc}{result.score}/100 (Grade {result.grade}){r}  |  "
        f"Findings: {len(result.findings)}  |  Suppressed: {result.suppressed_count}"
    )

    counts = result.severity_counts
    sev_summary = "  ".join(
        f"{_SEV_ANSI[s] if color else ''}{s.value}:{counts[s.value]}{r}"
        for s in Severity
        if counts[s.value] > 0
    )
    if sev_summary:
        lines.append(f"Breakdown: {sev_summary}")

    if result.stage_dags:
        lines.append("")
        lines.append(f"{b}BuildKit Stage DAGs:{r}")
        for df_path, dag in result.stage_dags.items():
            dead_note = f" | dead: {', '.join(dag.dead_stages)}" if dag.dead_stages else ""
            lines.append(
                f"  - {Path(df_path).name}: {len(dag.stages)} stage(s), "
                f"target={dag.target_stage or '-'}{dead_note}"
            )
            for edge in dag.edges:
                lines.append(f"      {edge.source} --[{edge.kind}]--> {edge.target} (L{edge.line})")

    if result.context_report is not None:
        ctx = result.context_report
        lines.append("")
        lines.append(f"{b}Build Context:{r}")
        di_status = "present" if ctx.has_dockerignore else "MISSING"
        lines.append(
            f"  - .dockerignore: {di_status} | "
            f"included: {ctx.included_files} files ({_fmt_bytes(ctx.included_bytes)}) | "
            f"ignored: {ctx.ignored_files} files ({_fmt_bytes(ctx.ignored_bytes)})"
        )

    if not result.findings:
        lines.append("")
        lines.append("No findings detected.")
        return "\n".join(lines)

    lines.append("")
    lines.append(f"{b}Findings:{r}")
    for f in result.findings:
        sc = _SEV_ANSI.get(f.severity, "") if color else ""
        loc = f"{f.file_path}:{f.start_line}"
        if f.end_line > f.start_line:
            loc += f"-{f.end_line}"
        ctx_tag = f" [stage:{f.stage}]" if f.stage else (f" [service:{f.service}]" if f.service else "")
        lines.append(f"  {sc}[{f.severity.value:<8}]{r} {b}{f.rule_id}{r} {loc}{ctx_tag}")
        lines.append(f"             {f.message}")
        if f.remediation:
            lines.append(f"             {d}Fix: {f.remediation}{r}")

    return "\n".join(lines)


def format_json(result: AuditResult) -> str:
    """Serialize AuditResult to formatted JSON."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def format_markdown(result: AuditResult) -> str:
    """Render AuditResult as GitHub-flavored Markdown suitable for PR comments."""
    lines: list[str] = [
        f"# dock-vet Audit Report",
        "",
        f"- **Target:** `{result.target}`",
        f"- **Health Score:** **{result.score}/100** (Grade **{result.grade}**)",
        f"- **Findings:** {len(result.findings)} (Suppressed: {result.suppressed_count})",
        "",
        "## Severity Breakdown",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    counts = result.severity_counts
    for s in Severity:
        lines.append(f"| {s.value} | {counts[s.value]} |")

    if result.stage_dags:
        lines.extend(["", "## Multi-Stage DAG Summary", ""])
        for df_path, dag in result.stage_dags.items():
            lines.append(f"### `{Path(df_path).name}`")
            lines.append(f"- Stages: {', '.join(f'`{s}`' for s in dag.stages) or 'none'}")
            lines.append(f"- Target: `{dag.target_stage}`")
            if dag.dead_stages:
                lines.append(f"- Dead stages: {', '.join(f'`{s}`' for s in dag.dead_stages)}")
            if dag.edges:
                lines.append("- Edges:")
                for e in dag.edges:
                    lines.append(f"  - `{e.source}` -> `{e.target}` ({e.kind}, L{e.line})")

    if result.context_report is not None:
        ctx = result.context_report
        lines.extend(
            [
                "",
                "## Build Context",
                "",
                f"- `.dockerignore`: {'present' if ctx.has_dockerignore else '**MISSING**'}",
                f"- Included: {ctx.included_files} files ({_fmt_bytes(ctx.included_bytes)})",
                f"- Ignored: {ctx.ignored_files} files ({_fmt_bytes(ctx.ignored_bytes)})",
            ]
        )
        if ctx.recommended_ignores:
            lines.append(
                f"- Recommended `.dockerignore` entries: {', '.join(f'`{p}`' for p in ctx.recommended_ignores)}"
            )

    if result.findings:
        lines.extend(
            [
                "",
                "## Findings",
                "",
                "| Severity | Rule | Location | Message |",
                "| --- | --- | --- | --- |",
            ]
        )
        for f in result.findings:
            loc = f"`{Path(f.file_path).name}:{f.start_line}`"
            msg = f.message.replace("|", "\\|")
            lines.append(f"| {f.severity.value} | `{f.rule_id}` | {loc} | {msg} |")
    else:
        lines.extend(["", "No findings detected."])

    return "\n".join(lines)


def format_sarif(result: AuditResult) -> str:
    """Render AuditResult as SARIF 2.1.0 JSON for GitHub Code Scanning."""
    used_rule_ids = sorted({f.rule_id for f in result.findings})
    rules_arr = []
    for rid in used_rule_ids:
        meta = ALL_RULES.get(rid)
        if meta:
            rules_arr.append(
                {
                    "id": meta.rule_id,
                    "name": meta.title,
                    "shortDescription": {"text": meta.title},
                    "fullDescription": {"text": meta.description},
                    "help": {"text": meta.remediation},
                    "defaultConfiguration": {"level": meta.default_severity.sarif_level},
                    "properties": {"category": meta.category.value, "severity": meta.default_severity.value},
                }
            )
        else:
            rules_arr.append(
                {
                    "id": rid,
                    "name": rid,
                    "shortDescription": {"text": rid},
                }
            )

    results_arr = []
    for f in result.findings:
        uri = Path(f.file_path).as_posix()
        fp_hash = hashlib.sha256(
            f"{f.rule_id}|{uri}|{f.start_line}|{f.message}".encode("utf-8")
        ).hexdigest()[:16]
        results_arr.append(
            {
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": max(1, f.start_line),
                                "endLine": max(1, f.end_line),
                            },
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp_hash},
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "dock-vet",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/Andyt2666/dock-vet",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _render_dag_svg(dag: StageDAG) -> str:
    """Generate a clean inline SVG diagram of a BuildKit StageDAG."""
    nodes: list[tuple[str, str]] = []  # (id, kind: ext|stage|dead)
    for img in dag.external_images:
        nodes.append((img, "ext"))
    dead_set = set(dag.dead_stages)
    for stg in dag.stages:
        nodes.append((stg, "dead" if stg in dead_set else ("target" if stg == dag.target_stage else "stage")))

    if not nodes:
        return "<p class='muted'>No stages parsed.</p>"

    box_w = 190
    box_h = 44
    gap_x = 60
    gap_y = 22
    ext_nodes = [n for n in nodes if n[1] == "ext"]
    stg_nodes = [n for n in nodes if n[1] != "ext"]

    cols = 2 if ext_nodes and stg_nodes else 1
    rows = max(len(ext_nodes), len(stg_nodes), 1)
    width = cols * box_w + (cols - 1) * gap_x + 40
    height = rows * box_h + (rows - 1) * gap_y + 40

    positions: dict[str, tuple[int, int]] = {}
    if ext_nodes:
        for i, (name, _) in enumerate(ext_nodes):
            positions[name] = (20, 20 + i * (box_h + gap_y))
    stg_x = 20 + (box_w + gap_x if ext_nodes else 0)
    for i, (name, _) in enumerate(stg_nodes):
        positions[name] = (stg_x, 20 + i * (box_h + gap_y))

    svg_parts = [
        f'<svg viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
        f'style="max-width:100%;height:auto;font-family:ui-monospace,monospace;">',
        "<defs><marker id='arrow' viewBox='0 0 10 10' refX='9' refY='5' markerWidth='6' markerHeight='6' orient='auto-start-reverse'>"
        "<path d='M 0 1 L 10 5 L 0 9 z' fill='#64748b'/></marker></defs>",
    ]

    for edge in dag.edges:
        if edge.source in positions and edge.target in positions:
            sx, sy = positions[edge.source]
            tx, ty = positions[edge.target]
            if sx == tx:
                x1, y1 = sx + box_w, sy + box_h // 2
                x2, y2 = tx + box_w, ty + box_h // 2
                cx = x1 + 36
                d_attr = f"M {x1} {y1} C {cx} {y1}, {cx} {y2}, {x2} {y2}"
            else:
                x1, y1 = sx + box_w, sy + box_h // 2
                x2, y2 = tx, ty + box_h // 2
                mx = (x1 + x2) // 2
                d_attr = f"M {x1} {y1} C {mx} {y1}, {mx} {y2}, {x2} {y2}"
            stroke = "#38bdf8" if edge.kind == "COPY_FROM" else "#94a3b8"
            dash = "4 3" if edge.kind == "COPY_FROM" else ""
            dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
            svg_parts.append(
                f'<path d="{d_attr}" fill="none" stroke="{stroke}" stroke-width="1.8"{dash_attr} marker-end="url(#arrow)"/>'
            )

    palette = {
        "ext": ("#1e293b", "#475569", "#cbd5e1"),
        "stage": ("#0f172a", "#38bdf8", "#f8fafc"),
        "target": ("#064e3b", "#10b981", "#ecfdf5"),
        "dead": ("#450a0a", "#ef4444", "#fecaca"),
    }
    for name, kind in nodes:
        x, y = positions[name]
        fill, border, text_c = palette[kind]
        label = name if len(name) <= 22 else name[:19] + "..."
        badge = "TARGET" if kind == "target" else ("DEAD" if kind == "dead" else ("BASE" if kind == "ext" else "STAGE"))
        svg_parts.append(
            f'<rect x="{x}" y="{y}" width="{box_w}" height="{box_h}" rx="8" fill="{fill}" stroke="{border}" stroke-width="1.5"/>'
        )
        svg_parts.append(
            f'<text x="{x + 10}" y="{y + 18}" fill="{text_c}" font-size="11" font-weight="600">{html.escape(label)}</text>'
        )
        svg_parts.append(
            f'<text x="{x + 10}" y="{y + 34}" fill="{border}" font-size="9">{badge}</text>'
        )

    svg_parts.append("</svg>")
    return "\n".join(svg_parts)


def format_html(result: AuditResult) -> str:
    """Render a self-contained interactive HTML forensic report with inline SVG Stage DAGs."""
    counts = result.severity_counts
    grade_colors = {"A": "#10b981", "B": "#06b6d4", "C": "#f59e0b", "D": "#f97316", "F": "#ef4444"}
    g_color = grade_colors.get(result.grade, "#94a3b8")

    dag_blocks = []
    for df_path, dag in result.stage_dags.items():
        dag_blocks.append(
            f"<div class='card'><h3>{html.escape(Path(df_path).name)}</h3>"
            f"{_render_dag_svg(dag)}</div>"
        )
    dag_section = (
        "<section><h2>BuildKit Stage DAGs</h2><div class='grid'>" + "".join(dag_blocks) + "</div></section>"
        if dag_blocks
        else ""
    )

    ctx_section = ""
    if result.context_report is not None:
        ctx = result.context_report
        notable_rows = "".join(
            f"<tr><td>{html.escape(nf.reason.upper())}</td>"
            f"<td><code>{html.escape(nf.rel_path)}</code></td>"
            f"<td>{_fmt_bytes(nf.size_bytes)}</td></tr>"
            for nf in ctx.notable_files[:25]
        )
        table_html = (
            f"<table><thead><tr><th>Kind</th><th>Path</th><th>Size</th></tr></thead><tbody>{notable_rows}</tbody></table>"
            if notable_rows
            else "<p class='muted'>No bloat or secret files detected in build context.</p>"
        )
        ctx_section = (
            "<section><h2>Build Context Analysis</h2><div class='card'>"
            f"<p><strong>.dockerignore:</strong> {'Present' if ctx.has_dockerignore else 'MISSING'} | "
            f"<strong>Included:</strong> {ctx.included_files} files ({_fmt_bytes(ctx.included_bytes)}) | "
            f"<strong>Ignored:</strong> {ctx.ignored_files} files ({_fmt_bytes(ctx.ignored_bytes)})</p>"
            f"{table_html}</div></section>"
        )

    finding_rows = []
    for f in result.findings:
        sev = f.severity.value
        finding_rows.append(
            f"<tr class='finding-row' data-sev='{sev}' data-cat='{f.category.value}'>"
            f"<td><span class='badge sev-{sev}'>{sev}</span></td>"
            f"<td><code>{html.escape(f.rule_id)}</code></td>"
            f"<td>{html.escape(f.category.value)}</td>"
            f"<td><code>{html.escape(Path(f.file_path).name)}:{f.start_line}</code></td>"
            f"<td><div>{html.escape(f.message)}</div>"
            f"<div class='rem'>Fix: {html.escape(f.remediation)}</div></td>"
            f"</tr>"
        )
    findings_tbody = "".join(finding_rows) if finding_rows else "<tr><td colspan='5'>No findings!</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>dock-vet Forensic Audit Report</title>
<style>
  :root {{ color-scheme: dark; --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; }}
  body {{ margin:0; padding:24px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,sans-serif; }}
  h1,h2,h3 {{ margin:0 0 12px; }}
  .container {{ max-width:1200px; margin:0 auto; }}
  .header {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:16px; margin-bottom:24px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:24px; }}
  .kpi,.card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; }}
  .kpi .val {{ font-size:28px; font-weight:700; }}
  .kpi .lbl {{ font-size:12px; color:var(--muted); text-transform:uppercase; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(420px,1fr)); gap:16px; margin-bottom:24px; }}
  section {{ margin-bottom:28px; }}
  .controls {{ display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px; }}
  input,select {{ background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:8px 10px; }}
  table {{ width:100%; border-collapse:collapse; font-size:14px; }}
  th,td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); vertical-align:top; }}
  th {{ color:var(--muted); font-size:12px; text-transform:uppercase; }}
  .badge {{ padding:3px 8px; border-radius:999px; font-size:11px; font-weight:700; display:inline-block; }}
  .sev-CRITICAL {{ background:#7f1d1d; color:#fecaca; }}
  .sev-HIGH {{ background:#7c2d12; color:#fed7aa; }}
  .sev-MEDIUM {{ background:#78350f; color:#fde68a; }}
  .sev-LOW {{ background:#164e63; color:#a5f3fc; }}
  .sev-INFO {{ background:#1f2937; color:#d1d5db; }}
  .rem {{ color:var(--muted); font-size:12px; margin-top:4px; }}
  .muted {{ color:var(--muted); }}
  code {{ font-family:ui-monospace,Consolas,monospace; font-size:12.5px; color:#93c5fd; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>dock-vet Forensic Audit Report</h1>
      <div class="muted">Target: <code>{html.escape(result.target)}</code></div>
    </div>
    <div style="font-size:22px;font-weight:700;color:{g_color}">Score {result.score}/100 (Grade {result.grade})</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Total Findings</div><div class="val">{len(result.findings)}</div></div>
    <div class="kpi"><div class="lbl">Critical / High</div><div class="val">{counts['CRITICAL'] + counts['HIGH']}</div></div>
    <div class="kpi"><div class="lbl">Medium / Low</div><div class="val">{counts['MEDIUM'] + counts['LOW']}</div></div>
    <div class="kpi"><div class="lbl">Dockerfiles</div><div class="val">{len(result.dockerfiles_scanned)}</div></div>
    <div class="kpi"><div class="lbl">Suppressed</div><div class="val">{result.suppressed_count}</div></div>
  </div>
  {dag_section}
  {ctx_section}
  <section>
    <h2>Findings</h2>
    <div class="controls">
      <input id="q" type="search" placeholder="Filter by rule, file, or message..." oninput="filterRows()"/>
      <select id="sevFilter" onchange="filterRows()">
        <option value="">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
        <option value="INFO">INFO</option>
      </select>
    </div>
    <div class="card" style="padding:0;overflow:auto;">
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Cat</th><th>Location</th><th>Details</th></tr></thead>
        <tbody id="tbody">{findings_tbody}</tbody>
      </table>
    </div>
  </section>
</div>
<script>
function filterRows() {{
  const q = document.getElementById('q').value.toLowerCase();
  const s = document.getElementById('sevFilter').value;
  for (const row of document.querySelectorAll('.finding-row')) {{
    const okSev = !s || row.dataset.sev === s;
    const okText = !q || row.textContent.toLowerCase().includes(q);
    row.style.display = (okSev && okText) ? '' : 'none';
  }}
}}
</script>
</body>
</html>"""
