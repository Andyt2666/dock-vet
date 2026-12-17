"""Multi-stage BuildKit dependency DAG and cache-invalidation blast radius analyzer."""

from __future__ import annotations

from collections import defaultdict

from .dockerfile_parser import split_copy_sources_and_dest
from .models import BlastRadiusItem, DockerfileAST, Stage, StageDAG, StageEdge
from .shell_ast import analyze_run_script

_BROAD_SOURCES = frozenset({".", "./", ".\\", "*", "**", "/"})


def _looks_like_external_image(ref: str) -> bool:
    """Heuristic distinguishing an external OCI image ref from an internal stage name."""
    return "/" in ref or ":" in ref or "@" in ref or "." in ref


def _resolve_stage_ref(ref: str, stages: list[Stage], stage_by_alias: dict[str, Stage]) -> Stage | None:
    key = ref.strip()
    if key in stage_by_alias:
        return stage_by_alias[key]
    if key.lower() in {k.lower(): v for k, v in stage_by_alias.items()}:
        for k, v in stage_by_alias.items():
            if k.lower() == key.lower():
                return v
    if key.isdigit():
        idx = int(key)
        if 0 <= idx < len(stages):
            return stages[idx]
    return None


def build_stage_dag(ast: DockerfileAST, target_stage: str | None = None) -> StageDAG:
    """Construct the BuildKit stage dependency DAG and compute reachability & blast radius."""
    stages = ast.stages
    stage_names = [s.display_name for s in stages]
    stage_by_alias: dict[str, Stage] = {}
    for s in stages:
        if s.alias:
            stage_by_alias[s.alias] = s

    edges: list[StageEdge] = []
    external_images: list[str] = []
    external_seen: set[str] = set()
    undefined_refs: list[tuple[str, str, int]] = []
    adj_reverse: dict[str, list[str]] = defaultdict(list)  # consumer -> dependencies
    adj_forward: dict[str, list[str]] = defaultdict(list)  # dependency -> consumers

    def _add_external(img: str) -> None:
        if img not in external_seen:
            external_seen.add(img)
            external_images.append(img)

    for stage in stages:
        cur_name = stage.display_name
        # 1. FROM dependency
        base_ref = stage.base_image
        if base_ref and not base_ref.startswith("$"):
            dep_stage = _resolve_stage_ref(base_ref, stages, stage_by_alias)
            if dep_stage is not None:
                dep_name = dep_stage.display_name
                edges.append(
                    StageEdge(
                        source=dep_name,
                        target=cur_name,
                        kind="FROM_STAGE",
                        line=stage.from_instruction.start_line,
                        detail=f"FROM {base_ref}",
                    )
                )
                adj_reverse[cur_name].append(dep_name)
                adj_forward[dep_name].append(cur_name)
            else:
                if base_ref.lower() != "scratch":
                    _add_external(base_ref)
                    edges.append(
                        StageEdge(
                            source=base_ref,
                            target=cur_name,
                            kind="EXTERNAL_IMAGE",
                            line=stage.from_instruction.start_line,
                            detail=f"FROM {base_ref}",
                        )
                    )

        # 2. COPY --from / RUN --mount=...,from=...
        for instr in stage.instructions:
            if instr.keyword in ("COPY", "ADD") and "from" in instr.flags:
                from_ref = instr.flags["from"]
                dep_stage = _resolve_stage_ref(from_ref, stages, stage_by_alias)
                if dep_stage is not None:
                    dep_name = dep_stage.display_name
                    edges.append(
                        StageEdge(
                            source=dep_name,
                            target=cur_name,
                            kind="COPY_FROM",
                            line=instr.start_line,
                            detail=f"COPY --from={from_ref}",
                        )
                    )
                    adj_reverse[cur_name].append(dep_name)
                    adj_forward[dep_name].append(cur_name)
                elif _looks_like_external_image(from_ref):
                    _add_external(from_ref)
                    edges.append(
                        StageEdge(
                            source=from_ref,
                            target=cur_name,
                            kind="EXTERNAL_IMAGE",
                            line=instr.start_line,
                            detail=f"COPY --from={from_ref}",
                        )
                    )
                else:
                    undefined_refs.append((cur_name, from_ref, instr.start_line))

            for m in instr.mounts:
                if "from" in m:
                    from_ref = m["from"]
                    dep_stage = _resolve_stage_ref(from_ref, stages, stage_by_alias)
                    if dep_stage is not None:
                        dep_name = dep_stage.display_name
                        edges.append(
                            StageEdge(
                                source=dep_name,
                                target=cur_name,
                                kind="MOUNT_FROM",
                                line=instr.start_line,
                                detail=f"--mount=from={from_ref}",
                            )
                        )
                        adj_reverse[cur_name].append(dep_name)
                        adj_forward[dep_name].append(cur_name)
                    elif _looks_like_external_image(from_ref):
                        _add_external(from_ref)
                    else:
                        undefined_refs.append((cur_name, from_ref, instr.start_line))

    # Determine target stage (explicit --target or final stage)
    resolved_target: str | None = None
    if stages:
        if target_stage:
            found = _resolve_stage_ref(target_stage, stages, stage_by_alias)
            resolved_target = found.display_name if found else stages[-1].display_name
        else:
            resolved_target = stages[-1].display_name

    # Reachability BFS backwards from target stage
    reachable: set[str] = set()
    if resolved_target:
        stack = [resolved_target]
        while stack:
            node = stack.pop()
            if node in reachable:
                continue
            reachable.add(node)
            for dep in adj_reverse.get(node, []):
                if dep not in reachable:
                    stack.append(dep)

    dead_stages = [name for name in stage_names if name not in reachable]

    # Cycle detection (3-color DFS on stage-to-stage forward graph)
    cycles: list[list[str]] = []
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    path: list[str] = []

    def _dfs(node: str) -> None:
        state[node] = 1
        path.append(node)
        for nxt in adj_forward.get(node, []):
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                idx = path.index(nxt)
                cycles.append(path[idx:] + [nxt])
            elif nxt_state == 0:
                _dfs(nxt)
        path.pop()
        state[node] = 2

    for name in stage_names:
        if state.get(name, 0) == 0:
            _dfs(name)

    # Transitive downstream stages for blast-radius analysis
    def _downstream_stages(start: str) -> list[str]:
        seen: set[str] = set()
        q = list(adj_forward.get(start, []))
        order: list[str] = []
        while q:
            cur = q.pop(0)
            if cur in seen or cur == start:
                continue
            seen.add(cur)
            order.append(cur)
            q.extend(adj_forward.get(cur, []))
        return order

    # Blast radius for COPY / ADD instructions
    blast_items: list[BlastRadiusItem] = []
    for stage in stages:
        stage_name = stage.display_name
        downstream_stgs = _downstream_stages(stage_name)
        instrs = stage.instructions
        for i, instr in enumerate(instrs):
            if instr.keyword not in ("COPY", "ADD"):
                continue
            if "from" in instr.flags:
                # Copy from another stage is already bounded by that stage's artifacts
                continue
            sources, _ = split_copy_sources_and_dest(instr)
            is_broad = any(s.strip() in _BROAD_SOURCES for s in sources)
            precedes_pkg = False
            for later in instrs[i + 1 :]:
                if later.keyword == "RUN":
                    script = later.heredoc_body if later.heredoc_body is not None else later.arguments
                    if analyze_run_script(script).has_pkg_install:
                        precedes_pkg = True
                        break
            downstream_count = len(instrs) - i - 1
            blast_items.append(
                BlastRadiusItem(
                    stage_name=stage_name,
                    line=instr.start_line,
                    instruction_summary=f"{instr.keyword} {' '.join(sources)}",
                    downstream_instructions=downstream_count,
                    downstream_stages=downstream_stgs,
                    is_broad_copy=is_broad,
                    precedes_pkg_install=precedes_pkg,
                )
            )

    return StageDAG(
        stages=stage_names,
        external_images=external_images,
        edges=edges,
        target_stage=resolved_target,
        reachable_stages=reachable,
        dead_stages=dead_stages,
        cycles=cycles,
        undefined_refs=undefined_refs,
        blast_radius=blast_items,
    )
