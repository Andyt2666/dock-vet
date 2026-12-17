"""dock-vet: Zero-dependency Dockerfile, Compose, BuildKit Stage-DAG, and build-context auditor."""

from .dag import build_stage_dag
from .dockerignore import DockerIgnoreMatcher, scan_build_context
from .dockerfile_parser import parse_dockerfile, parse_dockerfile_text
from .engine import ALL_RULES, audit_target
from .models import AuditResult, Category, ContextReport, Finding, Severity, StageDAG
from .yaml_mini import YamlDocument, parse_yaml

__version__ = "0.1.0"

__all__ = [
    "ALL_RULES",
    "AuditResult",
    "Category",
    "ContextReport",
    "DockerIgnoreMatcher",
    "Finding",
    "Severity",
    "StageDAG",
    "YamlDocument",
    "__version__",
    "audit_target",
    "build_stage_dag",
    "parse_dockerfile",
    "parse_dockerfile_text",
    "parse_yaml",
    "scan_build_context",
]
