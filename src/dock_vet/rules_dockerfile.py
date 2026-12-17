"""Deterministic Dockerfile / Containerfile audit rules."""

from __future__ import annotations

import re

from .dockerfile_parser import split_copy_sources_and_dest
from .models import Category, DockerfileAST, Finding, RuleMeta, Severity, Stage, StageDAG
from .shell_ast import analyze_run_script

_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|"
    r"TOKEN|AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|PYPI_TOKEN|PAT)(?:$|_)",
    re.IGNORECASE,
)
_URL_CRED_RE = re.compile(r"https?://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE)
_ARCHIVE_EXTS = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar.zst")

DOCKERFILE_RULES: dict[str, RuleMeta] = {
    "DV-SEC-001": RuleMeta(
        rule_id="DV-SEC-001",
        title="Container runs as root user",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description="The final runtime stage does not switch to a non-root USER (or switches back to root).",
        remediation="Create a dedicated system user and add `USER <non-root-user>` before CMD/ENTRYPOINT.",
    ),
    "DV-SEC-002": RuleMeta(
        rule_id="DV-SEC-002",
        title="Potential secret exposed in ENV or ARG",
        category=Category.SECURITY,
        default_severity=Severity.CRITICAL,
        description="ENV or ARG values are baked into image metadata/history and visible via `docker inspect` or `docker history`.",
        remediation="Remove hardcoded secrets from ENV/ARG and use BuildKit `--mount=type=secret` at build time or runtime env injection.",
    ),
    "DV-SEC-003": RuleMeta(
        rule_id="DV-SEC-003",
        title="Potential secret embedded in RUN command",
        category=Category.SECURITY,
        default_severity=Severity.CRITICAL,
        description="Inline credentials or bearer tokens in RUN commands persist in the layer history.",
        remediation="Use BuildKit `--mount=type=secret` instead of passing tokens inline.",
    ),
    "DV-SEC-004": RuleMeta(
        rule_id="DV-SEC-004",
        title="Remote script piped directly to shell",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description="Piping `curl` or `wget` directly into `sh`/`bash` executes unverified remote code.",
        remediation="Download the artifact, verify its SHA-256 checksum, then execute it.",
    ),
    "DV-SEC-005": RuleMeta(
        rule_id="DV-SEC-005",
        title="ADD used with remote URL",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        description="`ADD <url>` fetches remote content without checksum verification and prevents cleanup in the same layer.",
        remediation="Use `curl -fsSL` + `sha256sum -c` inside a RUN instruction instead.",
    ),
    "DV-SEC-006": RuleMeta(
        rule_id="DV-SEC-006",
        title="sudo invoked inside RUN",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        description="Using `sudo` in a Dockerfile produces unpredictable UID/TTY behavior and unnecessary privilege wrappers.",
        remediation="Run privileged setup commands as root before switching to `USER <non-root>`.",
    ),
    "DV-SEC-007": RuleMeta(
        rule_id="DV-SEC-007",
        title="World-writable permissions (777 / a+rwx)",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description="Granting 777 or world-writable permissions weakens container isolation.",
        remediation="Use least-privilege permissions (e.g., 755 for executables, 644 for files) with `--chown`.",
    ),
    "DV-SEC-008": RuleMeta(
        rule_id="DV-SEC-008",
        title="SSH daemon or port 22 exposed",
        category=Category.SECURITY,
        default_severity=Severity.MEDIUM,
        description="Running SSH inside containers violates single-process container hygiene and widens attack surface.",
        remediation="Remove openssh-server / EXPOSE 22 and use `docker exec` or orchestrator debug tools.",
    ),
    "DV-SEC-009": RuleMeta(
        rule_id="DV-SEC-009",
        title="TLS or package signature verification disabled",
        category=Category.SECURITY,
        default_severity=Severity.HIGH,
        description="Flags such as `-k/--insecure`, `--no-check-certificate`, `--allow-unauthenticated`, or `--trusted-host` allow MITM tampering.",
        remediation="Install the proper CA certificates instead of bypassing TLS or signature verification.",
    ),
    "DV-SUP-001": RuleMeta(
        rule_id="DV-SUP-001",
        title="Unpinned base image tag (:latest or missing tag)",
        category=Category.SUPPLY_CHAIN,
        default_severity=Severity.MEDIUM,
        description="Using `:latest` or omitting a tag makes builds non-reproducible across time.",
        remediation="Pin an explicit version tag (e.g. `python:3.13.5-slim`) and preferably a `@sha256:...` digest.",
    ),
    "DV-SUP-002": RuleMeta(
        rule_id="DV-SUP-002",
        title="Base image not pinned to immutable @sha256 digest",
        category=Category.SUPPLY_CHAIN,
        default_severity=Severity.LOW,
        description="Mutable tags can be overwritten upstream in registries.",
        remediation="Pin the image with `@sha256:<digest>` for supply-chain immutability.",
    ),
    "DV-SUP-003": RuleMeta(
        rule_id="DV-SUP-003",
        title="Deprecated MAINTAINER instruction",
        category=Category.SUPPLY_CHAIN,
        default_severity=Severity.LOW,
        description="MAINTAINER is deprecated in favor of OCI labels.",
        remediation="Replace with `LABEL org.opencontainers.image.authors=\"...\"`.",
    ),
    "DV-SUP-004": RuleMeta(
        rule_id="DV-SUP-004",
        title="Unpinned external image in COPY --from",
        category=Category.SUPPLY_CHAIN,
        default_severity=Severity.MEDIUM,
        description="Copying binaries from an external image using `:latest` or no tag is non-reproducible.",
        remediation="Pin the external `--from` image to an explicit version tag or `@sha256` digest.",
    ),
    "DV-CAC-001": RuleMeta(
        rule_id="DV-CAC-001",
        title="Broad COPY/ADD precedes dependency installation (cache buster)",
        category=Category.CACHE,
        default_severity=Severity.HIGH,
        description="Copying the entire context (`.`) before installing dependencies invalidates the package-install layer on every code edit.",
        remediation="Copy only lockfiles/manifests first, install dependencies, then `COPY . .` afterwards.",
    ),
    "DV-CAC-002": RuleMeta(
        rule_id="DV-CAC-002",
        title="apt-get update and install in separate RUN layers",
        category=Category.CACHE,
        default_severity=Severity.HIGH,
        description="Splitting `apt-get update` and `apt-get install` caches stale package lists and causes 404 failures later.",
        remediation="Combine into `RUN apt-get update && apt-get install -y --no-install-recommends ... && rm -rf /var/lib/apt/lists/*`.",
    ),
    "DV-CAC-003": RuleMeta(
        rule_id="DV-CAC-003",
        title="Standalone apt-get update without install",
        category=Category.CACHE,
        default_severity=Severity.MEDIUM,
        description="Running `apt-get update` alone bloats the image with package lists that may become stale.",
        remediation="Run `apt-get update` only in the same RUN instruction as `apt-get install`.",
    ),
    "DV-CAC-004": RuleMeta(
        rule_id="DV-CAC-004",
        title="Excessive consecutive RUN instructions",
        category=Category.CACHE,
        default_severity=Severity.LOW,
        description="Multiple consecutive RUN steps increase layer count and prevent cross-step cleanup.",
        remediation="Consolidate related shell setup steps with `&&` or use BuildKit heredocs.",
    ),
    "DV-CAC-005": RuleMeta(
        rule_id="DV-CAC-005",
        title="ADD used instead of COPY for local files",
        category=Category.CACHE,
        default_severity=Severity.LOW,
        description="`ADD` has implicit tar extraction and URL fetch semantics; `COPY` is explicit and preferred for local files.",
        remediation="Use `COPY` unless intentionally auto-extracting a local tar archive.",
    ),
    "DV-BLT-001": RuleMeta(
        rule_id="DV-BLT-001",
        title="apt-get install missing --no-install-recommends",
        category=Category.BLOAT,
        default_severity=Severity.MEDIUM,
        description="Without `--no-install-recommends`, apt pulls large optional packages into the image.",
        remediation="Pass `--no-install-recommends` (and `-y`) to `apt-get install`.",
    ),
    "DV-BLT-002": RuleMeta(
        rule_id="DV-BLT-002",
        title="apt package lists not cleaned in layer",
        category=Category.BLOAT,
        default_severity=Severity.MEDIUM,
        description="`/var/lib/apt/lists/*` remains baked into the layer unless deleted or mounted as cache.",
        remediation="Append `&& rm -rf /var/lib/apt/lists/*` or use `--mount=type=cache,target=/var/lib/apt/lists`.",
    ),
    "DV-BLT-003": RuleMeta(
        rule_id="DV-BLT-003",
        title="apk add missing --no-cache",
        category=Category.BLOAT,
        default_severity=Severity.MEDIUM,
        description="Without `--no-cache` (or cache cleanup), Alpine caches package indexes in `/var/cache/apk`.",
        remediation="Use `apk add --no-cache ...` or BuildKit cache mount.",
    ),
    "DV-BLT-004": RuleMeta(
        rule_id="DV-BLT-004",
        title="pip install missing --no-cache-dir",
        category=Category.BLOAT,
        default_severity=Severity.LOW,
        description="pip caches downloaded wheels inside the layer unless `--no-cache-dir` or a cache mount is used.",
        remediation="Use `pip install --no-cache-dir` or `--mount=type=cache,target=/root/.cache/pip`.",
    ),
    "DV-BLT-005": RuleMeta(
        rule_id="DV-BLT-005",
        title="conda/mamba install without cache cleanup",
        category=Category.BLOAT,
        default_severity=Severity.MEDIUM,
        description="Conda tarballs and package caches add hundreds of MBs unless cleaned in the same RUN layer.",
        remediation="Append `&& conda clean -afy` (or use `--mount=type=cache`).",
    ),
    "DV-BLT-006": RuleMeta(
        rule_id="DV-BLT-006",
        title="npm install used instead of npm ci",
        category=Category.BLOAT,
        default_severity=Severity.LOW,
        description="`npm install` can mutate lockfiles and is slower/less deterministic than `npm ci`.",
        remediation="Use `npm ci --omit=dev` (or `npm ci`) for reproducible container builds.",
    ),
    "DV-BLT-007": RuleMeta(
        rule_id="DV-BLT-007",
        title="Unreachable / dead build stage",
        category=Category.BLOAT,
        default_severity=Severity.MEDIUM,
        description="A defined build stage is never referenced by the target stage or any intermediate stage.",
        remediation="Remove unused stages or wire their artifacts into the runtime stage via `COPY --from`.",
    ),
    "DV-BLT-008": RuleMeta(
        rule_id="DV-BLT-008",
        title="Compiler/build toolchain installed in final stage",
        category=Category.BLOAT,
        default_severity=Severity.MEDIUM,
        description="Installing gcc/build-essential/cmake/rustc in the final runtime stage increases image size and attack surface.",
        remediation="Compile dependencies in a builder stage and copy only runtime artifacts into a slim final stage.",
    ),
    "DV-COR-001": RuleMeta(
        rule_id="DV-COR-001",
        title="CMD or ENTRYPOINT uses shell form instead of JSON exec form",
        category=Category.CORRECTNESS,
        default_severity=Severity.MEDIUM,
        description="Shell form wraps the command in `/bin/sh -c`, preventing PID 1 signal forwarding (SIGTERM).",
        remediation='Use JSON array exec form, e.g. `CMD ["python", "-m", "app"]`.',
    ),
    "DV-COR-002": RuleMeta(
        rule_id="DV-COR-002",
        title="WORKDIR uses relative path",
        category=Category.CORRECTNESS,
        default_severity=Severity.MEDIUM,
        description="Relative WORKDIR paths depend on prior WORKDIR state and easily drift.",
        remediation="Always use an absolute path such as `WORKDIR /app`.",
    ),
    "DV-COR-003": RuleMeta(
        rule_id="DV-COR-003",
        title="`cd` used inside RUN instead of WORKDIR",
        category=Category.CORRECTNESS,
        default_severity=Severity.LOW,
        description="`cd` only affects the current RUN subshell and harms readability.",
        remediation="Use `WORKDIR /path` to set directory context cleanly.",
    ),
    "DV-COR-004": RuleMeta(
        rule_id="DV-COR-004",
        title="Duplicate CMD or ENTRYPOINT in same stage",
        category=Category.CORRECTNESS,
        default_severity=Severity.MEDIUM,
        description="Only the last CMD (or ENTRYPOINT) in a stage takes effect; earlier ones are silently ignored.",
        remediation="Keep only one CMD and one ENTRYPOINT in the stage.",
    ),
    "DV-COR-005": RuleMeta(
        rule_id="DV-COR-005",
        title="Multi-source COPY/ADD destination missing trailing slash",
        category=Category.CORRECTNESS,
        default_severity=Severity.HIGH,
        description="When copying multiple sources, Docker requires the destination path to end with `/`.",
        remediation="Append `/` to the destination directory path.",
    ),
    "DV-COR-006": RuleMeta(
        rule_id="DV-COR-006",
        title="Undefined stage reference or cyclic stage dependency",
        category=Category.CORRECTNESS,
        default_severity=Severity.CRITICAL,
        description="Stage dependencies must form a valid DAG and reference existing stage aliases/indices.",
        remediation="Fix the `--from` stage alias or break the cyclic reference.",
    ),
    "DV-COR-007": RuleMeta(
        rule_id="DV-COR-007",
        title="Invalid EXPOSE port or protocol",
        category=Category.CORRECTNESS,
        default_severity=Severity.HIGH,
        description="EXPOSE ports must be integers in 1..65535 with optional `/tcp`, `/udp`, or `/sctp`.",
        remediation="Correct the EXPOSE port specification.",
    ),
    "DV-COR-008": RuleMeta(
        rule_id="DV-COR-008",
        title="Legacy whitespace ENV syntax",
        category=Category.CORRECTNESS,
        default_severity=Severity.INFO,
        description="`ENV KEY value` is legacy; `ENV KEY=value` avoids whitespace ambiguity and allows multi-key declarations.",
        remediation="Rewrite as `ENV KEY=value`.",
    ),
    "DV-COR-009": RuleMeta(
        rule_id="DV-COR-009",
        title="Missing HEALTHCHECK in final service stage",
        category=Category.CORRECTNESS,
        default_severity=Severity.INFO,
        description="Defining HEALTHCHECK enables container runtimes and orchestrators to detect hung processes.",
        remediation="Add a lightweight `HEALTHCHECK` instruction if this image runs a long-lived service.",
    ),
}


def _make_finding(
    rule_id: str,
    message: str,
    file_path: str,
    start_line: int,
    end_line: int,
    stage: str | None = None,
    snippet: str = "",
    severity_override: Severity | None = None,
) -> Finding:
    meta = DOCKERFILE_RULES[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        category=meta.category,
        severity=severity_override or meta.default_severity,
        message=message,
        file_path=file_path,
        start_line=start_line,
        end_line=end_line,
        remediation=meta.remediation,
        stage=stage,
        snippet=snippet,
    )


def _is_nonroot_base(image: str) -> bool:
    low = image.lower()
    return (
        low == "scratch"
        or ":nonroot" in low
        or "-nonroot" in low
        or "distroless" in low
        and "debug" not in low
        and "root" not in low
    )


def _resolve_arg_ref(image: str, global_args: dict[str, str | None]) -> str:
    m = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", image.strip())
    if m:
        val = global_args.get(m.group(1))
        if val:
            return val
    return image


def _parse_env_pairs(arguments: str) -> list[tuple[str, str, bool]]:
    """Return list of (key, value, used_equals_syntax)."""
    stripped = arguments.strip()
    if not stripped:
        return []
    # Check legacy `ENV KEY value` (no `=` in first token)
    first_tok = stripped.split(None, 1)[0]
    if "=" not in first_tok:
        parts = stripped.split(None, 1)
        return [(parts[0], parts[1].strip() if len(parts) > 1 else "", False)]

    pairs: list[tuple[str, str, bool]] = []
    # Tokenize KEY=VAL pairs respecting quotes
    i = 0
    n = len(stripped)
    while i < n:
        while i < n and stripped[i].isspace():
            i += 1
        if i >= n:
            break
        eq = stripped.find("=", i)
        if eq == -1:
            break
        key = stripped[i:eq].strip()
        i = eq + 1
        val_buf: list[str] = []
        in_quote: str | None = None
        while i < n:
            ch = stripped[i]
            if in_quote:
                if ch == "\\" and in_quote == '"' and i + 1 < n:
                    val_buf.append(stripped[i + 1])
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = None
                else:
                    val_buf.append(ch)
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch.isspace():
                    break
                else:
                    val_buf.append(ch)
            i += 1
        pairs.append((key, "".join(val_buf), True))
    return pairs


def _has_cache_mount(mounts: list[dict[str, str]], target_substr: str) -> bool:
    for m in mounts:
        if m.get("type") == "cache" and target_substr in m.get("target", ""):
            return True
    return False


def evaluate_dockerfile(ast: DockerfileAST, dag: StageDAG) -> list[Finding]:
    """Run all deterministic Dockerfile rules against a parsed AST and StageDAG."""
    findings: list[Finding] = []
    fp = ast.file_path

    # Build lookup of stage_name -> effective USER (tracking inheritance across FROM <stage>)
    stage_by_name = {s.display_name: s for s in ast.stages}
    stage_by_alias = {s.alias: s for s in ast.stages if s.alias}

    def _effective_user(stage: Stage, seen: set[str] | None = None) -> str | None:
        seen = seen or set()
        if stage.display_name in seen:
            return None
        seen.add(stage.display_name)
        user: str | None = None
        if stage.base_image in stage_by_alias:
            user = _effective_user(stage_by_alias[stage.base_image], seen)
        elif _is_nonroot_base(stage.base_image):
            user = "nonroot"
        for instr in stage.instructions:
            if instr.keyword == "USER":
                tok = instr.arguments.strip().split()[0] if instr.arguments.strip() else ""
                if tok:
                    user = tok
        return user

    # 1. DAG-level structural issues
    for stg_name, ref, line in dag.undefined_refs:
        findings.append(
            _make_finding(
                "DV-COR-006",
                f"Stage '{stg_name}' references undefined build stage '{ref}'.",
                fp,
                line,
                line,
                stage=stg_name,
            )
        )
    for cycle in dag.cycles:
        cyc_str = " -> ".join(cycle)
        stg = stage_by_name.get(cycle[0])
        line = stg.from_instruction.start_line if stg else 1
        findings.append(
            _make_finding(
                "DV-COR-006",
                f"Cyclic stage dependency detected: {cyc_str}.",
                fp,
                line,
                line,
                stage=cycle[0],
            )
        )
    for dead in dag.dead_stages:
        stg = stage_by_name.get(dead)
        line = stg.from_instruction.start_line if stg else 1
        findings.append(
            _make_finding(
                "DV-BLT-007",
                f"Build stage '{dead}' is never used by target stage '{dag.target_stage}'.",
                fp,
                line,
                line,
                stage=dead,
            )
        )

    # Map blast radius cache-busters by (stage, line)
    cache_busters = {
        (b.stage_name, b.line): b
        for b in dag.blast_radius
        if b.is_broad_copy and b.precedes_pkg_install
    }

    # Global preamble checks (e.g. ARG secrets)
    for instr in ast.preamble_instructions:
        if instr.keyword == "ARG":
            name = instr.arguments.split("=", 1)[0].strip()
            if _SECRET_KEY_RE.search(name):
                findings.append(
                    _make_finding(
                        "DV-SEC-002",
                        f"Global ARG '{name}' looks like a secret; ARG values leak into image history.",
                        fp,
                        instr.start_line,
                        instr.end_line,
                        snippet=instr.raw_text,
                        severity_override=Severity.HIGH,
                    )
                )

    final_stage = stage_by_name.get(dag.target_stage) if dag.target_stage else (ast.stages[-1] if ast.stages else None)

    for stage in ast.stages:
        sname = stage.display_name
        is_final = final_stage is not None and stage.display_name == final_stage.display_name
        resolved_base = _resolve_arg_ref(stage.base_image, ast.global_args)
        is_internal_from = stage.base_image in stage_by_alias

        # Base image supply-chain checks
        if resolved_base.lower() != "scratch" and not is_internal_from and not resolved_base.startswith("$"):
            has_digest = "@sha256:" in resolved_base
            ref_no_digest = resolved_base.split("@", 1)[0]
            last_slash = ref_no_digest.rfind("/")
            last_colon = ref_no_digest.rfind(":")
            tag = ref_no_digest[last_colon + 1 :] if last_colon > last_slash else None
            if not has_digest and (tag is None or tag.lower() == "latest"):
                findings.append(
                    _make_finding(
                        "DV-SUP-001",
                        f"Base image '{resolved_base}' uses ':latest' or omits an explicit version tag.",
                        fp,
                        stage.from_instruction.start_line,
                        stage.from_instruction.end_line,
                        stage=sname,
                        snippet=stage.from_instruction.raw_text,
                    )
                )
            elif not has_digest:
                findings.append(
                    _make_finding(
                        "DV-SUP-002",
                        f"Base image '{resolved_base}' is not pinned to an immutable @sha256 digest.",
                        fp,
                        stage.from_instruction.start_line,
                        stage.from_instruction.end_line,
                        stage=sname,
                        snippet=stage.from_instruction.raw_text,
                    )
                )

        # Stage-level state trackers
        apt_update_without_install_lines: list[int] = []
        apt_install_lines: list[int] = []
        consecutive_runs: list[int] = []
        cmd_lines: list[int] = []
        entrypoint_lines: list[int] = []
        has_healthcheck = False
        has_expose_or_cmd = False

        for instr in stage.instructions:
            kw = instr.keyword

            if kw != "RUN":
                if len(consecutive_runs) >= 3:
                    findings.append(
                        _make_finding(
                            "DV-CAC-004",
                            f"{len(consecutive_runs)} consecutive RUN instructions (lines {consecutive_runs[0]}-{consecutive_runs[-1]}) can be merged to reduce layers.",
                            fp,
                            consecutive_runs[0],
                            consecutive_runs[-1],
                            stage=sname,
                        )
                    )
                consecutive_runs.clear()

            if kw == "MAINTAINER":
                findings.append(
                    _make_finding(
                        "DV-SUP-003",
                        "MAINTAINER instruction is deprecated.",
                        fp,
                        instr.start_line,
                        instr.end_line,
                        stage=sname,
                        snippet=instr.raw_text,
                    )
                )

            elif kw == "ARG":
                name = instr.arguments.split("=", 1)[0].strip()
                if _SECRET_KEY_RE.search(name):
                    findings.append(
                        _make_finding(
                            "DV-SEC-002",
                            f"ARG '{name}' looks like a secret; build args persist in image history.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                            snippet=instr.raw_text,
                            severity_override=Severity.HIGH,
                        )
                    )

            elif kw == "ENV":
                pairs = _parse_env_pairs(instr.arguments)
                for key, val, used_eq in pairs:
                    if not used_eq:
                        findings.append(
                            _make_finding(
                                "DV-COR-008",
                                f"ENV '{key}' uses legacy whitespace syntax instead of `ENV {key}=...`.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                                snippet=instr.raw_text,
                            )
                        )
                    is_var_ref = val.startswith("$")
                    if (_SECRET_KEY_RE.search(key) and val and not is_var_ref) or _URL_CRED_RE.search(val):
                        findings.append(
                            _make_finding(
                                "DV-SEC-002",
                                f"ENV '{key}' contains a hardcoded credential or sensitive value.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                                snippet=f"ENV {key}=***",
                            )
                        )

            elif kw == "WORKDIR":
                wdir = instr.arguments.strip().strip("\"'")
                if wdir and not (
                    wdir.startswith("/")
                    or wdir.startswith("$")
                    or re.match(r"^[A-Za-z]:[/\\]", wdir)
                ):
                    findings.append(
                        _make_finding(
                            "DV-COR-002",
                            f"Relative WORKDIR '{wdir}' depends on prior directory state.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                            snippet=instr.raw_text,
                        )
                    )

            elif kw == "EXPOSE":
                has_expose_or_cmd = True
                for tok in instr.arguments.split():
                    port_str = tok
                    proto = "tcp"
                    if "/" in tok:
                        port_str, proto = tok.split("/", 1)
                    if proto.lower() not in ("tcp", "udp", "sctp"):
                        findings.append(
                            _make_finding(
                                "DV-COR-007",
                                f"Unknown EXPOSE protocol '{proto}' in '{tok}'.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                            )
                        )
                        continue
                    if not port_str.startswith("$"):
                        try:
                            port_num = int(port_str)
                            if not (1 <= port_num <= 65535):
                                raise ValueError
                            if port_num == 22:
                                findings.append(
                                    _make_finding(
                                        "DV-SEC-008",
                                        "Port 22 (SSH) exposed in Dockerfile.",
                                        fp,
                                        instr.start_line,
                                        instr.end_line,
                                        stage=sname,
                                    )
                                )
                        except ValueError:
                            findings.append(
                                _make_finding(
                                    "DV-COR-007",
                                    f"Invalid EXPOSE port '{tok}'.",
                                    fp,
                                    instr.start_line,
                                    instr.end_line,
                                    stage=sname,
                                )
                            )

            elif kw == "HEALTHCHECK":
                if not instr.arguments.strip().upper().startswith("NONE"):
                    has_healthcheck = True

            elif kw in ("CMD", "ENTRYPOINT"):
                has_expose_or_cmd = True
                if kw == "CMD":
                    cmd_lines.append(instr.start_line)
                else:
                    entrypoint_lines.append(instr.start_line)
                if not instr.is_exec_form:
                    findings.append(
                        _make_finding(
                            "DV-COR-001",
                            f"{kw} uses shell form (`{instr.arguments[:48]}`) which wraps PID 1 in `/bin/sh -c`.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                            snippet=instr.raw_text,
                        )
                    )

            elif kw in ("COPY", "ADD"):
                sources, dest = split_copy_sources_and_dest(instr)
                chmod_flag = instr.flags.get("chmod", "")
                if chmod_flag in ("777", "0777", "666", "0666", "a+rwx"):
                    findings.append(
                        _make_finding(
                            "DV-SEC-007",
                            f"{kw} sets overly permissive --chmod={chmod_flag}.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                            snippet=instr.raw_text,
                        )
                    )

                if len(sources) > 1 and dest and not dest.endswith("/") and not dest.endswith("\\"):
                    findings.append(
                        _make_finding(
                            "DV-COR-005",
                            f"{kw} has {len(sources)} sources but destination '{dest}' does not end with '/'.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                            snippet=instr.raw_text,
                        )
                    )

                if "from" in instr.flags:
                    from_ref = instr.flags["from"]
                    if (
                        from_ref not in stage_by_alias
                        and not from_ref.isdigit()
                        and ("/" in from_ref or ":" in from_ref or "." in from_ref)
                        and "@sha256:" not in from_ref
                    ):
                        ref_no_dig = from_ref.split("@", 1)[0]
                        ls = ref_no_dig.rfind("/")
                        lc = ref_no_dig.rfind(":")
                        tag = ref_no_dig[lc + 1 :] if lc > ls else None
                        if tag is None or tag.lower() == "latest":
                            findings.append(
                                _make_finding(
                                    "DV-SUP-004",
                                    f"External image '{from_ref}' in {kw} --from uses ':latest' or no tag.",
                                    fp,
                                    instr.start_line,
                                    instr.end_line,
                                    stage=sname,
                                )
                            )

                if kw == "ADD":
                    has_url = any(s.startswith(("http://", "https://")) for s in sources)
                    if has_url:
                        findings.append(
                            _make_finding(
                                "DV-SEC-005",
                                "ADD fetches a remote URL without checksum verification.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                                snippet=instr.raw_text,
                            )
                        )
                    elif not any(s.lower().endswith(_ARCHIVE_EXTS) for s in sources):
                        findings.append(
                            _make_finding(
                                "DV-CAC-005",
                                "ADD used for non-archive local path; prefer COPY for clarity.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                                snippet=instr.raw_text,
                            )
                        )

                if (sname, instr.start_line) in cache_busters:
                    b = cache_busters[(sname, instr.start_line)]
                    findings.append(
                        _make_finding(
                            "DV-CAC-001",
                            f"Broad `{b.instruction_summary}` precedes package installation; every source change busts dependency cache ({b.downstream_instructions} downstream instructions).",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                            snippet=instr.raw_text,
                        )
                    )

            elif kw == "RUN":
                consecutive_runs.append(instr.start_line)
                if instr.is_exec_form:
                    script = " ".join(instr.exec_form or [])
                elif instr.heredoc_body is not None:
                    script = instr.heredoc_body
                else:
                    script = instr.arguments

                summary = analyze_run_script(script)

                if summary.leaked_secrets:
                    findings.append(
                        _make_finding(
                            "DV-SEC-003",
                            f"Hardcoded secret/token pattern ({', '.join(summary.leaked_secrets)}) inside RUN.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )
                if summary.has_pipe_to_shell:
                    findings.append(
                        _make_finding(
                            "DV-SEC-004",
                            "Remote script downloaded and piped directly to a shell interpreter.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )
                if summary.has_sudo:
                    findings.append(
                        _make_finding(
                            "DV-SEC-006",
                            "`sudo` invoked inside RUN command.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )
                if summary.has_chmod_777:
                    findings.append(
                        _make_finding(
                            "DV-SEC-007",
                            "World-writable permissions (`chmod 777` / `a+rwx`) applied in RUN.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )
                if summary.has_openssh_server:
                    findings.append(
                        _make_finding(
                            "DV-SEC-008",
                            "SSH server package installed inside container image.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )
                if summary.has_insecure_tls or summary.has_apt_allow_unauth or summary.pip_trusted_host:
                    findings.append(
                        _make_finding(
                            "DV-SEC-009",
                            "TLS certificate or package signature verification bypassed inside RUN.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )
                if summary.has_cd:
                    findings.append(
                        _make_finding(
                            "DV-COR-003",
                            "`cd` used inside RUN; prefer `WORKDIR` for directory transitions.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )

                # apt-get checks
                if summary.has_apt_update and not summary.has_apt_install:
                    apt_update_without_install_lines.append(instr.start_line)
                if summary.has_apt_install:
                    apt_install_lines.append(instr.start_line)
                    if summary.apt_missing_no_install_recommends:
                        findings.append(
                            _make_finding(
                                "DV-BLT-001",
                                "`apt-get install` is missing `--no-install-recommends`.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                            )
                        )
                    if not summary.cleans_apt_lists and not _has_cache_mount(instr.mounts, "/var/lib/apt"):
                        findings.append(
                            _make_finding(
                                "DV-BLT-002",
                                "`apt-get install` does not clean `/var/lib/apt/lists/*` or use a cache mount.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                            )
                        )

                # apk checks
                if summary.has_apk_add and summary.apk_missing_no_cache and not summary.cleans_apk_cache:
                    if not _has_cache_mount(instr.mounts, "/var/cache/apk"):
                        findings.append(
                            _make_finding(
                                "DV-BLT-003",
                                "`apk add` is missing `--no-cache`.",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                            )
                        )

                # pip checks
                if summary.has_pip_install and summary.pip_missing_no_cache_dir:
                    if not _has_cache_mount(instr.mounts, "pip"):
                        findings.append(
                            _make_finding(
                                "DV-BLT-004",
                                "`pip install` is missing `--no-cache-dir` (or BuildKit cache mount).",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                            )
                        )

                # conda checks
                if summary.has_conda_install and not summary.cleans_conda:
                    if not _has_cache_mount(instr.mounts, "conda"):
                        findings.append(
                            _make_finding(
                                "DV-BLT-005",
                                "`conda`/`mamba` install does not clean caches (`conda clean -afy`).",
                                fp,
                                instr.start_line,
                                instr.end_line,
                                stage=sname,
                            )
                        )

                # npm checks
                if summary.has_npm_install:
                    findings.append(
                        _make_finding(
                            "DV-BLT-006",
                            "`npm install` used instead of deterministic `npm ci`.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )

                # Heavy build tools in final stage
                if is_final and summary.installed_build_tools:
                    findings.append(
                        _make_finding(
                            "DV-BLT-008",
                            f"Compiler/build packages ({', '.join(summary.installed_build_tools)}) installed in final stage '{sname}'.",
                            fp,
                            instr.start_line,
                            instr.end_line,
                            stage=sname,
                        )
                    )

        # End-of-stage checks
        if len(consecutive_runs) >= 3:
            findings.append(
                _make_finding(
                    "DV-CAC-004",
                    f"{len(consecutive_runs)} consecutive RUN instructions (lines {consecutive_runs[0]}-{consecutive_runs[-1]}) can be merged to reduce layers.",
                    fp,
                    consecutive_runs[0],
                    consecutive_runs[-1],
                    stage=sname,
                )
            )

        if apt_update_without_install_lines:
            if apt_install_lines and apt_update_without_install_lines[0] < apt_install_lines[0]:
                findings.append(
                    _make_finding(
                        "DV-CAC-002",
                        f"`apt-get update` (line {apt_update_without_install_lines[0]}) is separated from `apt-get install` (line {apt_install_lines[0]}).",
                        fp,
                        apt_update_without_install_lines[0],
                        apt_install_lines[0],
                        stage=sname,
                    )
                )
            else:
                for uline in apt_update_without_install_lines:
                    findings.append(
                        _make_finding(
                            "DV-CAC-003",
                            "Standalone `apt-get update` without `apt-get install` in the same RUN layer.",
                            fp,
                            uline,
                            uline,
                            stage=sname,
                        )
                    )

        if len(cmd_lines) > 1:
            findings.append(
                _make_finding(
                    "DV-COR-004",
                    f"Multiple CMD instructions in stage '{sname}' (lines {', '.join(map(str, cmd_lines))}); only the last applies.",
                    fp,
                    cmd_lines[0],
                    cmd_lines[-1],
                    stage=sname,
                )
            )
        if len(entrypoint_lines) > 1:
            findings.append(
                _make_finding(
                    "DV-COR-004",
                    f"Multiple ENTRYPOINT instructions in stage '{sname}' (lines {', '.join(map(str, entrypoint_lines))}); only the last applies.",
                    fp,
                    entrypoint_lines[0],
                    entrypoint_lines[-1],
                    stage=sname,
                )
            )

        if is_final:
            eff_user = _effective_user(stage)
            if stage.base_image.lower() != "scratch" and (
                eff_user is None or eff_user.lower() in ("root", "0", "0:0")
            ):
                findings.append(
                    _make_finding(
                        "DV-SEC-001",
                        f"Final stage '{sname}' runs as root (no non-root USER set).",
                        fp,
                        stage.from_instruction.start_line,
                        stage.from_instruction.end_line,
                        stage=sname,
                    )
                )
            if has_expose_or_cmd and not has_healthcheck and stage.base_image.lower() != "scratch":
                findings.append(
                    _make_finding(
                        "DV-COR-009",
                        f"Final service stage '{sname}' defines no HEALTHCHECK instruction.",
                        fp,
                        stage.from_instruction.start_line,
                        stage.from_instruction.end_line,
                        stage=sname,
                    )
                )

    return findings
