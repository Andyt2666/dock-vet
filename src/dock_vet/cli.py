"""Command-line interface for dock-vet."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .dag import build_stage_dag
from .dockerignore import scan_build_context
from .dockerfile_parser import parse_dockerfile
from .engine import ALL_RULES, audit_target
from .models import Severity
from .reporters import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_terminal,
)


def _parse_severity(value: str) -> Severity:
    try:
        return Severity[value.strip().upper()]
    except KeyError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid severity '{value}'. Choose from: CRITICAL, HIGH, MEDIUM, LOW, INFO."
        ) from exc


def _write_or_print(text: str, output: str | None) -> None:
    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text + ("\n" if not text.endswith("\n") else ""))


def _cmd_scan(args: argparse.Namespace) -> int:
    ignores = set()
    if args.ignore:
        for item in args.ignore.split(","):
            if item.strip():
                ignores.add(item.strip().upper())

    result = audit_target(
        args.path,
        target_stage=args.target,
        ignore_rules=ignores,
        min_severity=args.min_severity,
        scan_context=not args.no_context,
        context_dir=args.context_dir,
    )

    fmt = args.format
    if fmt == "terminal":
        use_color = (not args.no_color) and (args.output is None) and sys.stdout.isatty()
        rendered = format_terminal(result, color=use_color)
    elif fmt == "json":
        rendered = format_json(result)
    elif fmt == "markdown":
        rendered = format_markdown(result)
    elif fmt == "sarif":
        rendered = format_sarif(result)
    elif fmt == "html":
        rendered = format_html(result)
    else:
        raise ValueError(f"Unsupported format: {fmt}")

    _write_or_print(rendered, args.output)

    if args.fail_on != "NONE":
        threshold = Severity[args.fail_on]
        if any(f.severity.rank >= threshold.rank for f in result.findings):
            return 1
    return 0


def _cmd_context(args: argparse.Namespace) -> int:
    ctx = scan_build_context(args.path)
    if args.format == "json":
        _write_or_print(json.dumps(ctx.to_dict(), indent=2, ensure_ascii=False), args.output)
        return 0

    lines = [
        f"Build Context: {ctx.context_dir}",
        f".dockerignore: {'present (' + ctx.dockerignore_path + ')' if ctx.has_dockerignore and ctx.dockerignore_path else 'MISSING'}",
        f"Included: {ctx.included_files} files ({ctx.included_bytes} bytes)",
        f"Ignored:  {ctx.ignored_files} files ({ctx.ignored_bytes} bytes)",
    ]
    if ctx.notable_files:
        lines.append("\nNotable unignored files:")
        for nf in ctx.notable_files[:40]:
            lines.append(f"  [{nf.reason.upper():<6}] {nf.rel_path} ({nf.size_bytes} bytes)")
    if ctx.recommended_ignores:
        lines.append("\nRecommended .dockerignore entries:")
        for pat in ctx.recommended_ignores:
            lines.append(f"  {pat}")
    _write_or_print("\n".join(lines), args.output)
    return 0


def _cmd_graph(args: argparse.Namespace) -> int:
    ast = parse_dockerfile(args.dockerfile)
    dag = build_stage_dag(ast, target_stage=args.target)
    if args.format == "json":
        _write_or_print(json.dumps(dag.to_dict(), indent=2, ensure_ascii=False), args.output)
        return 0

    lines = [
        f"Dockerfile: {ast.file_path}",
        f"Stages ({len(dag.stages)}): {', '.join(dag.stages) or 'none'}",
        f"Target stage: {dag.target_stage or '-'}",
        f"Reachable: {', '.join(sorted(dag.reachable_stages)) or 'none'}",
        f"Dead stages: {', '.join(dag.dead_stages) or 'none'}",
    ]
    if dag.cycles:
        lines.append(f"Cycles: {'; '.join(' -> '.join(c) for c in dag.cycles)}")
    if dag.edges:
        lines.append("\nStage Edges:")
        for e in dag.edges:
            lines.append(f"  {e.source} --[{e.kind} L{e.line}]--> {e.target}")
    if dag.blast_radius:
        lines.append("\nCache-Invalidation Blast Radius (COPY/ADD):")
        for b in dag.blast_radius:
            flags = []
            if b.is_broad_copy:
                flags.append("BROAD")
            if b.precedes_pkg_install:
                flags.append("CACHE-BUSTER")
            tag = f" [{' '.join(flags)}]" if flags else ""
            lines.append(
                f"  L{b.line} [{b.stage_name}] {b.instruction_summary} -> "
                f"{b.downstream_instructions} downstream instruction(s){tag}"
            )
    _write_or_print("\n".join(lines), args.output)
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        payload = [
            {
                "rule_id": m.rule_id,
                "title": m.title,
                "category": m.category.value,
                "severity": m.default_severity.value,
                "description": m.description,
                "remediation": m.remediation,
            }
            for m in sorted(ALL_RULES.values(), key=lambda x: x.rule_id)
        ]
        _write_or_print(json.dumps(payload, indent=2, ensure_ascii=False), None)
        return 0

    lines = [f"Available dock-vet rules ({len(ALL_RULES)}):"]
    for m in sorted(ALL_RULES.values(), key=lambda x: x.rule_id):
        lines.append(f"  {m.rule_id:<11} [{m.default_severity.value:<8}] ({m.category.value}) {m.title}")
    _write_or_print("\n".join(lines), None)
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    rid = args.rule_id.strip().upper()
    meta = ALL_RULES.get(rid)
    if not meta:
        sys.stderr.write(f"Unknown rule ID: {rid}\n")
        return 2
    lines = [
        f"{meta.rule_id}: {meta.title}",
        f"Category:    {meta.category.value}",
        f"Severity:    {meta.default_severity.value}",
        f"Description: {meta.description}",
        f"Remediation: {meta.remediation}",
    ]
    _write_or_print("\n".join(lines), None)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dock-vet",
        description="Zero-dependency Dockerfile, Compose, BuildKit Stage-DAG, and build-context auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Audit a Dockerfile, Compose file, or project directory.")
    p_scan.add_argument("path", nargs="?", default=".", help="File or directory to audit (default: .)")
    p_scan.add_argument(
        "--format",
        choices=("terminal", "json", "markdown", "sarif", "html"),
        default="terminal",
        help="Output format (default: terminal)",
    )
    p_scan.add_argument("-o", "--output", help="Write report to FILE instead of stdout")
    p_scan.add_argument("--target", help="Explicit BuildKit target stage name")
    p_scan.add_argument("--ignore", help="Comma-separated rule IDs to suppress")
    p_scan.add_argument(
        "--min-severity",
        type=_parse_severity,
        default=Severity.INFO,
        help="Minimum severity to report (default: INFO)",
    )
    p_scan.add_argument(
        "--fail-on",
        choices=("NONE", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
        default="NONE",
        help="Exit non-zero if any finding meets or exceeds this severity (default: NONE)",
    )
    p_scan.add_argument("--no-context", action="store_true", help="Skip build-context .dockerignore scan")
    p_scan.add_argument("--context-dir", help="Override build context directory")
    p_scan.add_argument("--no-color", action="store_true", help="Disable ANSI colors in terminal output")
    p_scan.set_defaults(func=_cmd_scan)

    p_ctx = sub.add_parser("context", help="Inspect build-context bloat, secrets, and .dockerignore coverage.")
    p_ctx.add_argument("path", nargs="?", default=".", help="Build context directory (default: .)")
    p_ctx.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_ctx.add_argument("-o", "--output", help="Write output to FILE")
    p_ctx.set_defaults(func=_cmd_context)

    p_graph = sub.add_parser("graph", help="Analyze BuildKit multi-stage DAG and cache blast radius.")
    p_graph.add_argument("dockerfile", help="Path to Dockerfile / Containerfile")
    p_graph.add_argument("--target", help="Explicit target stage")
    p_graph.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_graph.add_argument("-o", "--output", help="Write output to FILE")
    p_graph.set_defaults(func=_cmd_graph)

    p_rules = sub.add_parser("rules", help="List all built-in audit rules.")
    p_rules.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_rules.set_defaults(func=_cmd_rules)

    p_exp = sub.add_parser("explain", help="Show detailed documentation and remediation for a rule.")
    p_exp.add_argument("rule_id", help="Rule ID (e.g., DV-SEC-001)")
    p_exp.set_defaults(func=_cmd_explain)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
