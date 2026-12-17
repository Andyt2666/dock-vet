"""Core data models for dock-vet static analysis and reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from highest to lowest impact."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]

    @property
    def weight(self) -> int:
        """Penalty points deducted from the 100-point health score."""
        return {
            Severity.CRITICAL: 20,
            Severity.HIGH: 12,
            Severity.MEDIUM: 6,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }[self]

    @property
    def sarif_level(self) -> str:
        return {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }[self]


class Category(str, Enum):
    """Rule domain category."""

    SECURITY = "SEC"
    SUPPLY_CHAIN = "SUP"
    CACHE = "CAC"
    BLOAT = "BLT"
    CORRECTNESS = "COR"
    COMPOSE = "CMP"
    CONTEXT = "CTX"


@dataclass(frozen=True)
class RuleMeta:
    """Metadata describing a single lint/audit rule."""

    rule_id: str
    title: str
    category: Category
    default_severity: Severity
    description: str
    remediation: str
    references: tuple[str, ...] = ()


@dataclass
class Finding:
    """A single audit finding anchored to a file and line span."""

    rule_id: str
    title: str
    category: Category
    severity: Severity
    message: str
    file_path: str
    start_line: int = 1
    end_line: int = 1
    remediation: str = ""
    stage: str | None = None
    service: str | None = None
    snippet: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category.value,
            "severity": self.severity.value,
            "message": self.message,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "remediation": self.remediation,
            "stage": self.stage,
            "service": self.service,
            "snippet": self.snippet,
            "metadata": self.metadata,
        }


@dataclass
class Instruction:
    """Parsed Dockerfile instruction with exact source spans and flags."""

    keyword: str
    arguments: str
    raw_text: str
    start_line: int
    end_line: int
    flags: dict[str, str] = field(default_factory=dict)
    mounts: list[dict[str, str]] = field(default_factory=list)
    exec_form: list[str] | None = None
    heredoc_body: str | None = None
    ignored_rules: set[str] = field(default_factory=set)

    @property
    def is_exec_form(self) -> bool:
        return self.exec_form is not None


@dataclass
class Stage:
    """A single FROM build stage inside a Dockerfile."""

    index: int
    base_image: str
    alias: str | None
    platform: str | None
    from_instruction: Instruction
    instructions: list[Instruction] = field(default_factory=list)
    local_args: dict[str, str | None] = field(default_factory=dict)

    @property
    def display_name(self) -> str:
        return self.alias if self.alias else f"stage-{self.index}"

    @property
    def base_tag(self) -> str | None:
        ref = self.base_image.split("@", 1)[0]
        last_slash = ref.rfind("/")
        last_colon = ref.rfind(":")
        if last_colon > last_slash:
            return ref[last_colon + 1 :]
        return None

    @property
    def base_digest(self) -> str | None:
        if "@" in self.base_image:
            return self.base_image.split("@", 1)[1]
        return None


@dataclass
class DockerfileAST:
    """Complete parsed representation of a Dockerfile / Containerfile."""

    file_path: str
    escape_char: str = "\\"
    syntax_directive: str | None = None
    global_args: dict[str, str | None] = field(default_factory=dict)
    preamble_instructions: list[Instruction] = field(default_factory=list)
    stages: list[Stage] = field(default_factory=list)
    file_ignored_rules: set[str] = field(default_factory=set)
    parse_warnings: list[str] = field(default_factory=list)

    @property
    def all_instructions(self) -> list[Instruction]:
        items: list[Instruction] = list(self.preamble_instructions)
        for stage in self.stages:
            items.append(stage.from_instruction)
            items.extend(stage.instructions)
        return items


@dataclass(frozen=True)
class StageEdge:
    """Directed dependency edge in the BuildKit stage DAG."""

    source: str
    target: str
    kind: str  # "FROM_STAGE" | "COPY_FROM" | "MOUNT_FROM" | "EXTERNAL_IMAGE"
    line: int
    detail: str = ""


@dataclass
class BlastRadiusItem:
    """Cache-invalidation blast radius for a COPY/ADD instruction."""

    stage_name: str
    line: int
    instruction_summary: str
    downstream_instructions: int
    downstream_stages: list[str]
    is_broad_copy: bool
    precedes_pkg_install: bool


@dataclass
class StageDAG:
    """Multi-stage dependency graph and cache-invalidation diagnostics."""

    stages: list[str]
    external_images: list[str]
    edges: list[StageEdge]
    target_stage: str | None
    reachable_stages: set[str]
    dead_stages: list[str]
    cycles: list[list[str]]
    undefined_refs: list[tuple[str, str, int]]  # (stage, ref, line)
    blast_radius: list[BlastRadiusItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stages": self.stages,
            "external_images": self.external_images,
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "kind": e.kind,
                    "line": e.line,
                    "detail": e.detail,
                }
                for e in self.edges
            ],
            "target_stage": self.target_stage,
            "reachable_stages": sorted(self.reachable_stages),
            "dead_stages": self.dead_stages,
            "cycles": self.cycles,
            "undefined_refs": [
                {"stage": s, "ref": r, "line": ln} for s, r, ln in self.undefined_refs
            ],
            "blast_radius": [
                {
                    "stage_name": b.stage_name,
                    "line": b.line,
                    "instruction_summary": b.instruction_summary,
                    "downstream_instructions": b.downstream_instructions,
                    "downstream_stages": b.downstream_stages,
                    "is_broad_copy": b.is_broad_copy,
                    "precedes_pkg_install": b.precedes_pkg_install,
                }
                for b in self.blast_radius
            ],
        }


@dataclass
class ContextFileInfo:
    """Metadata for a single notable file in a build context."""

    rel_path: str
    size_bytes: int
    reason: str  # "secret" | "vcs" | "cache" | "large"


@dataclass
class ContextReport:
    """Summary of build-context size, .dockerignore coverage, and bloat."""

    context_dir: str
    has_dockerignore: bool
    dockerignore_path: str | None
    included_files: int
    included_bytes: int
    ignored_files: int
    ignored_bytes: int
    notable_files: list[ContextFileInfo] = field(default_factory=list)
    recommended_ignores: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "context_dir": self.context_dir,
            "has_dockerignore": self.has_dockerignore,
            "dockerignore_path": self.dockerignore_path,
            "included_files": self.included_files,
            "included_bytes": self.included_bytes,
            "ignored_files": self.ignored_files,
            "ignored_bytes": self.ignored_bytes,
            "notable_files": [
                {
                    "rel_path": f.rel_path,
                    "size_bytes": f.size_bytes,
                    "reason": f.reason,
                }
                for f in self.notable_files
            ],
            "recommended_ignores": self.recommended_ignores,
        }


@dataclass
class ComposeReport:
    """Summary of analyzed Compose files."""

    file_path: str
    services: list[str]
    dependency_edges: list[tuple[str, str]]
    cycles: list[list[str]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "services": self.services,
            "dependency_edges": [{"service": s, "depends_on": d} for s, d in self.dependency_edges],
            "cycles": self.cycles,
        }


@dataclass
class AuditResult:
    """Aggregated audit output across Dockerfiles, Compose files, and build context."""

    target: str
    score: int
    grade: str
    findings: list[Finding] = field(default_factory=list)
    suppressed_count: int = 0
    dockerfiles_scanned: list[str] = field(default_factory=list)
    stage_dags: dict[str, StageDAG] = field(default_factory=dict)
    compose_reports: list[ComposeReport] = field(default_factory=list)
    context_report: ContextReport | None = None

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "suppressed_count": self.suppressed_count,
            "severity_counts": self.severity_counts,
            "dockerfiles_scanned": self.dockerfiles_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "stage_dags": {k: v.to_dict() for k, v in self.stage_dags.items()},
            "compose_reports": [c.to_dict() for c in self.compose_reports],
            "context_report": self.context_report.to_dict() if self.context_report else None,
        }
