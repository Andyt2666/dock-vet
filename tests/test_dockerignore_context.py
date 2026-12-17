"""Tests for .dockerignore matcher and build-context scanner."""

from dock_vet.dockerignore import DockerIgnoreMatcher, scan_build_context


def test_dockerignore_globs_and_negations():
    rules_text = """
# Ignore everything then re-include src and README
*
!src/**
!README.md
**/__pycache__
*.pyc
!src/keep.pyc
"""
    matcher = DockerIgnoreMatcher.from_text(rules_text)
    assert matcher.is_ignored("secret.env") is True
    assert matcher.is_ignored("README.md") is False
    assert matcher.is_ignored("src/app/main.py") is False
    assert matcher.is_ignored("src/app/__pycache__/main.cpython-313.pyc") is True
    assert matcher.is_ignored("src/keep.pyc") is False


def test_scan_build_context_detects_secrets_vcs_and_cache(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.13-slim\n", encoding="utf-8")
    (tmp_path / ".env").write_text("API_KEY=supersecret\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("API_KEY=changeme\n", encoding="utf-8")
    (tmp_path / "server.key").write_text("PRIVATE KEY\n", encoding="utf-8")
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    cache_dir = tmp_path / "__pycache__"
    cache_dir.mkdir()
    (cache_dir / "mod.pyc").write_bytes(b"\x00" * 64)
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")

    # Without .dockerignore
    rep1 = scan_build_context(tmp_path)
    assert rep1.has_dockerignore is False
    reasons = {nf.rel_path: nf.reason for nf in rep1.notable_files}
    assert reasons[".env"] == "secret"
    assert reasons["server.key"] == "secret"
    assert ".env.example" not in reasons
    assert reasons[".git/HEAD"] == "vcs"
    assert reasons["__pycache__/mod.pyc"] == "cache"

    # With .dockerignore excluding .git, __pycache__, .env*, *.key
    (tmp_path / ".dockerignore").write_text(".git\n__pycache__\n.env*\n*.key\n", encoding="utf-8")
    rep2 = scan_build_context(tmp_path)
    assert rep2.has_dockerignore is True
    assert rep2.notable_files == []
    assert rep2.ignored_files >= 4
