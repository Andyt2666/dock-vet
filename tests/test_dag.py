"""Tests for BuildKit StageDAG, reachability, cycles, and cache blast radius."""

from dock_vet.dag import build_stage_dag
from dock_vet.dockerfile_parser import parse_dockerfile_text


def test_multistage_reachability_and_dead_stage():
    df = """FROM python:3.13-slim AS base
RUN echo base

FROM base AS builder
COPY . .
RUN pip install --no-cache-dir -r requirements.txt

FROM alpine:3.20 AS unused_tools
RUN apk add --no-cache curl

FROM python:3.13-slim AS runtime
COPY --from=builder /usr/local /usr/local
CMD ["python", "-m", "app"]
"""
    ast = parse_dockerfile_text(df)
    dag = build_stage_dag(ast)
    assert dag.target_stage == "runtime"
    assert dag.reachable_stages == {"base", "builder", "runtime"}
    assert dag.dead_stages == ["unused_tools"]
    assert not dag.cycles
    assert not dag.undefined_refs

    # Blast radius: COPY . . in builder precedes pip install
    cache_busters = [b for b in dag.blast_radius if b.is_broad_copy and b.precedes_pkg_install]
    assert len(cache_busters) == 1
    assert cache_busters[0].stage_name == "builder"
    assert "runtime" in cache_busters[0].downstream_stages


def test_target_override_changes_reachability():
    df = """FROM python:3.13-slim AS dev
RUN pip install --no-cache-dir pytest

FROM python:3.13-slim AS prod
CMD ["python"]
"""
    ast = parse_dockerfile_text(df)
    dag = build_stage_dag(ast, target_stage="dev")
    assert dag.target_stage == "dev"
    assert dag.reachable_stages == {"dev"}
    assert dag.dead_stages == ["prod"]


def test_cycle_and_undefined_ref_detection():
    df = """FROM stage_b AS stage_a
RUN echo a

FROM stage_a AS stage_b
COPY --from=ghost /a /b
"""
    ast = parse_dockerfile_text(df)
    dag = build_stage_dag(ast)
    assert len(dag.cycles) >= 1
    assert ("stage_b", "ghost", 5) in dag.undefined_refs
