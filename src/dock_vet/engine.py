"""Unified audit orchestration engine for Dockerfiles, Compose files, and build context."""

from __future__ import annotations

import os
import re
from pathlib import Path

from .dag import build_stage_dag
from .dockerignore import scan_build_context
from .dockerfile_parser import parse_dockerfile
from .models import (
    AuditResult,
    Category,
    ContextReport,
    DockerfileAST,
    Finding,
    RuleMeta,
    Severity,
)
from .rules_compose import COMPOSE_RULES, evaluate_compose
from .rules_dockerfile import DOCKERFILE_RULES, evaluate_dockerfile
from .yaml_mini import YamlParseError, parse_yaml

CONTEXT_RULES: dict[str, RuleMeta] = {
    "DV-CTX-001": RuleMeta(
        rule_id="DV-CTX-001",
        title="Missing .dockerignore file in build context",
        category=Category.CONTEXT,
        default_severity=Severity.MEDIUM,
        description="Without `.dockerignore`, `docker build` sends the entire workspace (including `.git`, caches, and secrets) to the daemon.",
        remediation="Add a `.dockerignore` excluding VCS directories, caches, virtualenvs, and secret files.",
    ),
    "DV-CTX-002": RuleMeta(
        rule_id="DV-CTX-002",
        title="Secret or key file exposed in build context",
        category=Category.CONTEXT,
        default_severity=Severity.CRITICAL,
        description="Unignored `.env`, `.pem`, `.key`, or credential files in the build context can be copied into layers via `COPY . .`.",
        remediation="Exclude sensitive files in `.dockerignore` (e.g., `.env*`, `*.pem`, `*.key`).",
    ),
    "DV-CTX-003": RuleMeta(
        rule_id="DV-CTX-003",
        title="VCS, cache, or large artifact bloat in build context",
        category=Category.CONTEXT,
        default_severity=Severity.MEDIUM,
        description="Sending `.git`, `node_modules`, `.venv`, `__pycache__`, or >10 MiB files slows context transfer and risks cache busting.",
        remediation="Exclude VCS and local cache/dependency folders in `.dockerignore`.",
    ),
}

ALL_RULES: dict[str, RuleMeta] = {
    **DOCKERFILE_RULES,
    **COMPOSE_RULES,
    **CONTEXT_RULES,
}

_SKIP_DISCOVERY_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache"}
)
_YAML_IGNORE_RE = re.compile(r"#\s*dock-vet\s*:\s*ignore\s*(?:=\s*([A-Za-z0-9_,\-\s]+))?", re.IGNORECASE)
_YAML_IGNORE_FILE_RE = re.compile(
    r"#\s*dock-vet\s*:\s*ignore-file\s*=\s*([A-Za-z0-9_,\-\s]+)", re.IGNORECASE
)


def is_dockerfile_name(name: str) -> bool:
    low = name.lower()
    return (
        low == "dockerfile"
        or low.startswith("dockerfile.")
        or low.endswith(".dockerfile")
        or low == "containerfile"
        or low.startswith("containerfile.")
        or low.endswith(".containerfile")
    )


def is_compose_name(name: str) -> bool:
    low = name.lower()
    if not (low.endswith(".yml") or low.endswith(".yaml")):
        return False
    return (
        low in ("compose.yml", "compose.yaml", "docker-compose.yml", "docker-compose.yaml")
        or low.startswith("docker-compose.")
        or low.startswith("compose.")
    )


def _compute_score_and_grade(findings: list[Finding]) -> tuple[int, str]:
    penalty = 0
    seen_per_rule: dict[str, int] = {}
    for f in findings:
        count = seen_per_rule.get(f.rule_id, 0)
        seen_per_rule[f.rule_id] = count + 1
        # Full weight for first 2 occurrences of a rule, half weight afterwards to keep score informative
        w = f.severity.weight
        penalty += w if count < 2 else max(1, w // 2) if w > 0 else 0
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _filter_dockerfile_suppressions(
    ast: DockerfileAST,
    findings: list[Finding],
    cli_ignores: set[str],
) -> tuple[list[Finding], int]:
    """Filter findings suppressed via inline comments or CLI flags."""
    kept: list[Finding] = []
    suppressed = 0

    line_ignores: list[tuple[int, int, set[str]]] = []
    for instr in ast.all_instructions:
        if instr.ignored_rules:
            line_ignores.append((instr.start_line, instr.end_line, instr.ignored_rules))

    for f in findings:
        rid = f.rule_id.upper()
        if rid in cli_ignores or rid in ast.file_ignored_rules or "*" in ast.file_ignored_rules:
            suppressed += 1
            continue
        matched = False
        for s_line, e_line, rules in line_ignores:
            if s_line <= f.start_line <= e_line and (rid in rules or "*" in rules):
                matched = True
                break
        if matched:
            suppressed += 1
        else:
            kept.append(f)
    return kept, suppressed


def _extract_yaml_ignores(text: str) -> tuple[set[str], dict[int, set[str]]]:
    file_ignores: set[str] = set()
    line_ignores: dict[int, set[str]] = {}
    lines = text.splitlines()
    for idx, raw in enumerate(lines, start=1):
        mf = _YAML_IGNORE_FILE_RE.search(raw)
        if mf:
            for item in mf.group(1).split(","):
                if item.strip():
                    file_ignores.add(item.strip().upper())
            continue
        ml = _YAML_IGNORE_RE.search(raw)
        if ml:
            rules = {x.strip().upper() for x in (ml.group(1) or "*").split(",") if x.strip()}
            if not rules:
                rules = {"*"}
            # Applies to this line (trailing comment) and the next line (comment above)
            line_ignores.setdefault(idx, set()).update(rules)
            line_ignores.setdefault(idx + 1, set()).update(rules)
    return file_ignores, line_ignores


def _evaluate_context_findings(ctx: ContextReport) -> list[Finding]:
    findings: list[Finding] = []
    ctx_file = ctx.dockerignore_path or str(Path(ctx.context_dir) / ".dockerignore")

    if not ctx.has_dockerignore:
        meta = CONTEXT_RULES["DV-CTX-001"]
        findings.append(
            Finding(
                rule_id=meta.rule_id,
                title=meta.title,
                category=meta.category,
                severity=meta.default_severity,
                message=f"No .dockerignore found in '{ctx.context_dir}'; {ctx.included_files} files ({_fmt_bytes(ctx.included_bytes)}) will be sent to Docker daemon.",
                file_path=ctx_file,
                start_line=1,
                end_line=1,
                remediation=meta.remediation,
            )
        )

    secrets = [f for f in ctx.notable_files if f.reason == "secret"]
    if secrets:
        meta = CONTEXT_RULES["DV-CTX-002"]
        sample = ", ".join(s.rel_path for s in secrets[:5])
        extra = f" (+{len(secrets) - 5} more)" if len(secrets) > 5 else ""
        findings.append(
            Finding(
                rule_id=meta.rule_id,
                title=meta.title,
                category=meta.category,
                severity=meta.default_severity,
                message=f"{len(secrets)} secret/key file(s) not excluded by .dockerignore: {sample}{extra}.",
                file_path=ctx_file,
                start_line=1,
                end_line=1,
                remediation=meta.remediation,
            )
        )

    bloat = [f for f in ctx.notable_files if f.reason in ("vcs", "cache", "large")]
    if bloat:
        meta = CONTEXT_RULES["DV-CTX-003"]
        total_bloat = sum(b.size_bytes for b in bloat)
        sample = ", ".join(b.rel_path for b in bloat[:5])
        extra = f" (+{len(bloat) - 5} more)" if len(bloat) > 5 else ""
        findings.append(
            Finding(
                rule_id=meta.rule_id,
                title=meta.title,
                category=meta.category,
                severity=meta.default_severity,
                message=f"{len(bloat)} VCS/cache/large artifact(s) ({_fmt_bytes(total_bloat)}) included in build context: {sample}{extra}.",
                file_path=ctx_file,
                start_line=1,
                end_line=1,
                remediation=meta.remediation,
            )
        )

    return findings


def _fmt_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if val < 1024.0 or unit == "GiB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num} B"


def audit_target(
    target: str | Path,
    *,
    target_stage: str | None = None,
    ignore_rules: set[str] | None = None,
    min_severity: Severity = Severity.INFO,
    scan_context: bool = True,
    context_dir: str | Path | None = None,
) -> AuditResult:
    """Audit a Dockerfile, Compose file, or project directory."""
    p = Path(target).resolve()
    cli_ignores = {r.strip().upper() for r in (ignore_rules or set()) if r.strip()}

    dockerfiles: list[Path] = []
    compose_files: list[Path] = []
    resolved_ctx_dir: Path | None = Path(context_dir).resolve() if context_dir else None

    if p.is_file():
        if is_compose_name(p.name):
            compose_files.append(p)
            scan_context = False
        else:
            dockerfiles.append(p)
            if resolved_ctx_dir is None:
                resolved_ctx_dir = p.parent
    elif p.is_dir():
        if resolved_ctx_dir is None:
            resolved_ctx_dir = p
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DISCOVERY_DIRS)
            for fname in sorted(filenames):
                full = Path(dirpath) / fname
                if is_dockerfile_name(fname):
                    dockerfiles.append(full)
                elif is_compose_name(fname):
                    compose_files.append(full)
    else:
        raise FileNotFoundError(f"Target path does not exist: {target}")

    all_findings: list[Finding] = []
    suppressed_total = 0
    stage_dags = {}
    compose_reports = []

    for df in dockerfiles:
        ast = parse_dockerfile(df)
        dag = build_stage_dag(ast, target_stage=target_stage)
        stage_dags[str(df)] = dag
        raw_findings = evaluate_dockerfile(ast, dag)
        kept, sup = _filter_dockerfile_suppressions(ast, raw_findings, cli_ignores)
        all_findings.extend(kept)
        suppressed_total += sup

    for cf in compose_files:
        text = cf.read_text(encoding="utf-8", errors="replace")
        try:
            doc = parse_yaml(text)
        except YamlParseError as exc:
            all_findings.append(
                Finding(
                    rule_id="DV-CMP-000",
                    title="Compose YAML parse error",
                    category=Category.COMPOSE,
                    severity=Severity.HIGH,
                    message=str(exc),
                    file_path=str(cf),
                    start_line=1,
                    end_line=1,
                    remediation="Fix YAML syntax errors in the Compose file.",
                )
            )
            continue

        file_ign, line_ign = _extract_yaml_ignores(text)
        raw_cmp, report = evaluate_compose(doc, str(cf))
        compose_reports.append(report)
        for f in raw_cmp:
            rid = f.rule_id.upper()
            if rid in cli_ignores or rid in file_ign or "*" in file_ign:
                suppressed_total += 1
                continue
            lrules = line_ign.get(f.start_line, set())
            if rid in lrules or "*" in lrules:
                suppressed_total += 1
                continue
            all_findings.append(f)

    ctx_report: ContextReport | None = None
    if scan_context and resolved_ctx_dir is not None and (dockerfiles or context_dir is not None):
        ctx_report = scan_build_context(resolved_ctx_dir)
        for f in _evaluate_context_findings(ctx_report):
            if f.rule_id.upper() in cli_ignores:
                suppressed_total += 1
            else:
                all_findings.append(f)

    # Severity filtering & deterministic sorting
    filtered = [f for f in all_findings if f.severity.rank >= min_severity.rank]
    filtered.sort(key=lambda x: (-x.severity.rank, x.file_path, x.start_line, x.rule_id))

    score, grade = _compute_score_and_grade(filtered)
    return AuditResult(
        target=str(p),
        score=score,
        grade=grade,
        findings=filtered,
        suppressed_count=suppressed_total,
        dockerfiles_scanned=[str(d) for d in dockerfiles],
        stage_dags=stage_dags,
        compose_reports=compose_reports,
        context_report=ctx_report,
    )
