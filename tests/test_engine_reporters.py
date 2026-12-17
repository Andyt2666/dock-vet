"""Tests for unified audit engine, suppressions, and all 5 output reporters."""

import json

from dock_vet.engine import audit_target
from dock_vet.models import Severity
from dock_vet.reporters import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_terminal,
)


def test_audit_directory_suppressions_and_reporters(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        """FROM python:3.13-slim AS builder
RUN pip install --no-cache-dir wheel

FROM python:3.13-slim AS runtime
# dock-vet: ignore=DV-COR-001
CMD python app.py
""",
        encoding="utf-8",
    )
    (tmp_path / "compose.yaml").write_text(
        """services:
  web:
    build: .
    image: myapp:1.0.0
    read_only: true
    security_opt:
      - no-new-privileges:true
    deploy:
      resources:
        limits:
          memory: 256M
    healthcheck:
      test: ["CMD", "true"]
""",
        encoding="utf-8",
    )
    (tmp_path / ".dockerignore").write_text(".git\n__pycache__\n", encoding="utf-8")

    result = audit_target(
        tmp_path,
        ignore_rules={"DV-SUP-002", "DV-COR-009"},
        min_severity=Severity.LOW,
    )
    rule_ids = {f.rule_id for f in result.findings}
    # Inline suppressed DV-COR-001, CLI ignored DV-SUP-002 and DV-COR-009
    assert "DV-COR-001" not in rule_ids
    assert "DV-SUP-002" not in rule_ids
    assert "DV-COR-009" not in rule_ids
    assert "DV-BLT-007" in rule_ids  # unused builder stage
    assert "DV-SEC-001" in rule_ids  # no USER in runtime
    assert result.suppressed_count >= 2
    assert 0 <= result.score <= 100
    assert result.grade in {"A", "B", "C", "D", "F"}

    term = format_terminal(result, color=False)
    assert "dock-vet audit report" in term
    assert "DV-SEC-001" in term

    jdata = json.loads(format_json(result))
    assert jdata["grade"] == result.grade
    assert len(jdata["findings"]) == len(result.findings)

    md = format_markdown(result)
    assert "# dock-vet Audit Report" in md
    assert "| Severity |" in md

    sarif = json.loads(format_sarif(result))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "dock-vet"
    assert len(sarif["runs"][0]["results"]) == len(result.findings)

    html_out = format_html(result)
    assert "<svg" in html_out
    assert "BuildKit Stage DAGs" in html_out
    assert "DV-SEC-001" in html_out
