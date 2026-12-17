"""Tests for Dockerfile / Containerfile AST parser."""

from dock_vet.dockerfile_parser import parse_dockerfile_text, split_copy_sources_and_dest


def test_directives_and_backtick_escape():
    df = """# syntax=docker/dockerfile:1.7
# escape=`
FROM mcr.microsoft.com/windows/nanoserver:ltsc2022
RUN echo hello `
    # comment inside continuation
    && echo world
"""
    ast = parse_dockerfile_text(df)
    assert ast.syntax_directive == "docker/dockerfile:1.7"
    assert ast.escape_char == "`"
    assert len(ast.stages) == 1
    run_instr = ast.stages[0].instructions[0]
    assert run_instr.keyword == "RUN"
    assert "echo hello" in run_instr.arguments
    assert "echo world" in run_instr.arguments
    assert run_instr.start_line == 4
    assert run_instr.end_line == 6


def test_heredoc_and_mount_flags():
    df = """FROM python:3.13-slim AS builder
RUN --mount=type=cache,target=/root/.cache/pip <<EOF
pip install flask
EOF
COPY --from=builder --chown=1000:1000 /app /app
CMD ["python", "-m", "app"]
"""
    ast = parse_dockerfile_text(df)
    assert len(ast.stages) == 1
    stg = ast.stages[0]
    assert stg.alias == "builder"
    run_i, copy_i, cmd_i = stg.instructions
    assert run_i.mounts == [{"type": "cache", "target": "/root/.cache/pip"}]
    assert run_i.heredoc_body == "pip install flask"
    assert copy_i.flags["from"] == "builder"
    assert copy_i.flags["chown"] == "1000:1000"
    assert cmd_i.is_exec_form is True
    assert cmd_i.exec_form == ["python", "-m", "app"]


def test_global_args_and_inline_ignores():
    df = """# dock-vet: ignore-file=DV-SUP-002
ARG BASE_TAG=3.13.5-slim
FROM python:${BASE_TAG}
# dock-vet: ignore=DV-COR-001
CMD python app.py
"""
    ast = parse_dockerfile_text(df)
    assert "DV-SUP-002" in ast.file_ignored_rules
    assert ast.global_args == {"BASE_TAG": "3.13.5-slim"}
    cmd = ast.stages[0].instructions[0]
    assert "DV-COR-001" in cmd.ignored_rules


def test_split_copy_sources_and_dest():
    df = """FROM alpine:3.20
COPY requirements.txt pyproject.toml /app/
COPY ["file with space.txt", "/app/dest.txt"]
"""
    ast = parse_dockerfile_text(df)
    s1, d1 = split_copy_sources_and_dest(ast.stages[0].instructions[0])
    assert s1 == ["requirements.txt", "pyproject.toml"]
    assert d1 == "/app/"
    s2, d2 = split_copy_sources_and_dest(ast.stages[0].instructions[1])
    assert s2 == ["file with space.txt"]
    assert d2 == "/app/dest.txt"
