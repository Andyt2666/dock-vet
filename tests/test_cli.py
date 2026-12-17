"""Tests for dock-vet CLI commands and exit codes."""

import json

from dock_vet.cli import main


def test_cli_scan_fail_on_and_output(tmp_path):
    df = tmp_path / "Dockerfile"
    df.write_text("FROM alpine:latest\nCMD echo hi\n", encoding="utf-8")
    out_sarif = tmp_path / "out" / "report.sarif"

    rc = main(
        [
            "scan",
            str(tmp_path),
            "--format",
            "sarif",
            "--output",
            str(out_sarif),
            "--fail-on",
            "HIGH",
        ]
    )
    assert rc == 1
    assert out_sarif.is_file()
    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"


def test_cli_context_graph_rules_explain(tmp_path, capsys):
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.13-slim AS build\nCOPY . .\nRUN pip install flask\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET=1\n", encoding="utf-8")

    assert main(["context", str(tmp_path), "--format", "json"]) == 0
    ctx_json = json.loads(capsys.readouterr().out)
    assert ctx_json["has_dockerignore"] is False

    assert main(["graph", str(df), "--format", "json"]) == 0
    graph_json = json.loads(capsys.readouterr().out)
    assert graph_json["stages"] == ["build"]
    assert graph_json["blast_radius"][0]["precedes_pkg_install"] is True

    assert main(["rules"]) == 0
    assert "DV-SEC-001" in capsys.readouterr().out

    assert main(["explain", "DV-SEC-001"]) == 0
    assert "Remediation:" in capsys.readouterr().out

    assert main(["explain", "DV-NOPE-999"]) == 2
