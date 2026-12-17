"""Deterministic Docker Compose / Compose specification security and reliability rules."""

from __future__ import annotations

import re
from typing import Any

from .models import Category, ComposeReport, Finding, RuleMeta, Severity
from .yaml_mini import YamlDocument

_DANGEROUS_CAPS = frozenset(
    {
        "ALL",
        "SYS_ADMIN",
        "NET_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "DAC_OVERRIDE",
        "DAC_READ_SEARCH",
        "SYS_RAWIO",
        "SYS_CHROOT",
    }
)
_HOST_MODES = frozenset({"host"})
_SENSITIVE_HOST_PATHS = frozenset({"/", "/etc", "/proc", "/sys", "/dev", "/root", "/boot"})
_SENSITIVE_DB_PORTS = frozenset({2375, 2376, 3306, 5432, 6379, 9200, 27017, 5672, 9092})
_SECRET_KEY_RE = re.compile(
    r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|SECRET_KEY|PRIVATE_KEY|"
    r"TOKEN|AUTH_TOKEN|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|DB_PASS)(?:$|_)",
    re.IGNORECASE,
)

COMPOSE_RULES: dict[str, RuleMeta] = {
    "DV-CMP-001": RuleMeta(
        rule_id="DV-CMP-001",
        title="Compose service runs in privileged mode",
        category=Category.COMPOSE,
        default_severity=Severity.CRITICAL,
        description="`privileged: true` disables container isolation and grants almost full host kernel capabilities.",
        remediation="Remove `privileged: true` and grant only specific minimal `cap_add` capabilities if needed.",
    ),
    "DV-CMP-002": RuleMeta(
        rule_id="DV-CMP-002",
        title="Dangerous Linux capability granted",
        category=Category.COMPOSE,
        default_severity=Severity.HIGH,
        description="Adding capabilities such as SYS_ADMIN, NET_ADMIN, SYS_PTRACE, or ALL enables container escape.",
        remediation="Drop all capabilities (`cap_drop: [ALL]`) and add only minimal required capabilities.",
    ),
    "DV-CMP-003": RuleMeta(
        rule_id="DV-CMP-003",
        title="Host namespace shared with container",
        category=Category.COMPOSE,
        default_severity=Severity.HIGH,
        description="Setting `network_mode: host`, `pid: host`, or `ipc: host` breaks namespace isolation.",
        remediation="Use explicit bridge networks and isolated PID/IPC namespaces.",
    ),
    "DV-CMP-004": RuleMeta(
        rule_id="DV-CMP-004",
        title="Docker socket mounted into container",
        category=Category.COMPOSE,
        default_severity=Severity.CRITICAL,
        description="Mounting `/var/run/docker.sock` gives the container root-equivalent control over the host.",
        remediation="Avoid mounting the Docker socket; use a rootless proxy or scoped API if indispensable.",
    ),
    "DV-CMP-005": RuleMeta(
        rule_id="DV-CMP-005",
        title="Sensitive host filesystem path mounted",
        category=Category.COMPOSE,
        default_severity=Severity.HIGH,
        description="Bind-mounting `/`, `/etc`, `/proc`, `/sys`, `/root`, or SSH keys exposes host secrets/internals.",
        remediation="Mount only dedicated application subdirectories or named Docker volumes.",
    ),
    "DV-CMP-006": RuleMeta(
        rule_id="DV-CMP-006",
        title="Hardcoded secret in Compose environment",
        category=Category.COMPOSE,
        default_severity=Severity.HIGH,
        description="Plaintext credentials in Compose YAML are easily committed to version control.",
        remediation="Use `${VAR}` interpolation from `.env` or Docker `secrets:`.",
    ),
    "DV-CMP-007": RuleMeta(
        rule_id="DV-CMP-007",
        title="Missing no-new-privileges security option",
        category=Category.COMPOSE,
        default_severity=Severity.LOW,
        description="Without `no-new-privileges:true`, setuid binaries inside the container can escalate privileges.",
        remediation="Add `security_opt: ['no-new-privileges:true']`.",
    ),
    "DV-CMP-008": RuleMeta(
        rule_id="DV-CMP-008",
        title="Root filesystem is writable",
        category=Category.COMPOSE,
        default_severity=Severity.INFO,
        description="Allowing writes to the container rootfs increases persistence surface for attackers.",
        remediation="Set `read_only: true` and mount `tmpfs:` for writable scratch paths.",
    ),
    "DV-CMP-009": RuleMeta(
        rule_id="DV-CMP-009",
        title="Missing CPU or memory resource limits",
        category=Category.COMPOSE,
        default_severity=Severity.LOW,
        description="Unbounded services can exhaust host memory/CPU under traffic spikes or memory leaks.",
        remediation="Configure `deploy.resources.limits` (or `mem_limit` / `cpus`).",
    ),
    "DV-CMP-010": RuleMeta(
        rule_id="DV-CMP-010",
        title="Service missing healthcheck",
        category=Category.COMPOSE,
        default_severity=Severity.INFO,
        description="Without a `healthcheck`, Compose cannot determine readiness for `condition: service_healthy`.",
        remediation="Define a `healthcheck` block on long-running services.",
    ),
    "DV-CMP-011": RuleMeta(
        rule_id="DV-CMP-011",
        title="Service image uses :latest or no tag",
        category=Category.COMPOSE,
        default_severity=Severity.MEDIUM,
        description="Floating image tags lead to inconsistent deployments across hosts.",
        remediation="Pin an explicit image version tag or `@sha256` digest.",
    ),
    "DV-CMP-012": RuleMeta(
        rule_id="DV-CMP-012",
        title="Sensitive database/admin port exposed on all interfaces",
        category=Category.COMPOSE,
        default_severity=Severity.MEDIUM,
        description="Publishing DB/admin ports without `127.0.0.1:` binds them on `0.0.0.0` across external networks.",
        remediation="Bind internal services to localhost (`127.0.0.1:5432:5432`) or keep them on internal networks without `ports:`.",
    ),
    "DV-CMP-013": RuleMeta(
        rule_id="DV-CMP-013",
        title="Invalid or cyclic depends_on service graph",
        category=Category.COMPOSE,
        default_severity=Severity.CRITICAL,
        description="`depends_on` must reference defined services and form an acyclic graph.",
        remediation="Fix undefined service references or break circular `depends_on` edges.",
    ),
}


def _make_cmp_finding(
    rule_id: str,
    message: str,
    file_path: str,
    line: int,
    service: str | None = None,
) -> Finding:
    meta = COMPOSE_RULES[rule_id]
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        category=meta.category,
        severity=meta.default_severity,
        message=message,
        file_path=file_path,
        start_line=line,
        end_line=line,
        remediation=meta.remediation,
        service=service,
    )


def _extract_bind_source(vol: Any) -> str | None:
    if isinstance(vol, str):
        # Handle Windows C:\path:/app vs Unix /var/run/docker.sock:/var/run/docker.sock
        parts = vol.split(":")
        if len(parts) >= 2:
            if len(parts[0]) == 1 and parts[1].startswith(("\\", "/")):
                return f"{parts[0]}:{parts[1]}"
            return parts[0]
        return None
    if isinstance(vol, dict):
        if vol.get("type", "bind") == "bind" and "source" in vol:
            return str(vol["source"])
    return None


def _parse_port_binding(port_entry: Any) -> tuple[str | None, int | None]:
    """Return (host_ip, host_port_or_container_port)."""
    if isinstance(port_entry, int):
        return None, port_entry
    if isinstance(port_entry, str):
        cleaned = port_entry.split("/", 1)[0].strip()
        parts = cleaned.split(":")
        if len(parts) == 1:
            return None, int(parts[0]) if parts[0].isdigit() else None
        if len(parts) == 2:
            p = parts[0] if parts[0].isdigit() else parts[1]
            return None, int(p) if p.isdigit() else None
        if len(parts) >= 3:
            ip = parts[0]
            p = parts[1] if parts[1].isdigit() else parts[2]
            return ip, int(p) if p.isdigit() else None
    if isinstance(port_entry, dict):
        host_ip = port_entry.get("host_ip")
        pub = port_entry.get("published") or port_entry.get("target")
        try:
            return (str(host_ip) if host_ip else None), int(pub) if pub is not None else None
        except (TypeError, ValueError):
            return None, None
    return None, None


def evaluate_compose(doc: YamlDocument, file_path: str) -> tuple[list[Finding], ComposeReport]:
    """Audit a parsed Compose YamlDocument and return findings + dependency report."""
    findings: list[Finding] = []
    root = doc.data if isinstance(doc.data, dict) else {}
    services_raw = root.get("services")
    if not isinstance(services_raw, dict):
        return findings, ComposeReport(
            file_path=file_path, services=[], dependency_edges=[], cycles=[]
        )

    service_names = [str(k) for k in services_raw.keys()]
    service_set = set(service_names)
    dep_edges: list[tuple[str, str]] = []
    adj: dict[str, list[str]] = {s: [] for s in service_names}

    for svc_name, svc_cfg in services_raw.items():
        svc = str(svc_name)
        svc_line = doc.line_of(f"services.{svc}", 1)
        if not isinstance(svc_cfg, dict):
            continue

        # 1. privileged
        if svc_cfg.get("privileged") is True:
            findings.append(
                _make_cmp_finding(
                    "DV-CMP-001",
                    f"Service '{svc}' sets `privileged: true`.",
                    file_path,
                    doc.line_of(f"services.{svc}.privileged", svc_line),
                    service=svc,
                )
            )

        # 2. cap_add
        cap_add = svc_cfg.get("cap_add")
        if isinstance(cap_add, list):
            cap_line = doc.line_of(f"services.{svc}.cap_add", svc_line)
            for cap in cap_add:
                cap_norm = str(cap).upper().removeprefix("CAP_")
                if cap_norm in _DANGEROUS_CAPS:
                    findings.append(
                        _make_cmp_finding(
                            "DV-CMP-002",
                            f"Service '{svc}' adds dangerous capability '{cap}'.",
                            file_path,
                            cap_line,
                            service=svc,
                        )
                    )

        # 3. host namespaces
        for ns_key in ("network_mode", "pid", "ipc", "userns_mode"):
            val = svc_cfg.get(ns_key)
            if isinstance(val, str) and val.strip().lower() in _HOST_MODES:
                findings.append(
                    _make_cmp_finding(
                        "DV-CMP-003",
                        f"Service '{svc}' shares host namespace via `{ns_key}: {val}`.",
                        file_path,
                        doc.line_of(f"services.{svc}.{ns_key}", svc_line),
                        service=svc,
                    )
                )

        # 4 & 5. volumes (docker.sock & sensitive host paths)
        vols = svc_cfg.get("volumes")
        if isinstance(vols, list):
            vols_line = doc.line_of(f"services.{svc}.volumes", svc_line)
            for idx, vol in enumerate(vols):
                src = _extract_bind_source(vol)
                if not src:
                    continue
                src_norm = src.rstrip("/") or "/"
                vline = doc.line_of(f"services.{svc}.volumes.{idx}", vols_line)
                if "docker.sock" in src_norm:
                    findings.append(
                        _make_cmp_finding(
                            "DV-CMP-004",
                            f"Service '{svc}' mounts Docker socket '{src}'.",
                            file_path,
                            vline,
                            service=svc,
                        )
                    )
                elif src_norm in _SENSITIVE_HOST_PATHS or src_norm.endswith("/.ssh"):
                    findings.append(
                        _make_cmp_finding(
                            "DV-CMP-005",
                            f"Service '{svc}' mounts sensitive host path '{src}'.",
                            file_path,
                            vline,
                            service=svc,
                        )
                    )

        # 6. environment secrets
        env = svc_cfg.get("environment")
        env_line = doc.line_of(f"services.{svc}.environment", svc_line)
        env_items: list[tuple[str, str, int]] = []
        if isinstance(env, dict):
            for k, v in env.items():
                if v is not None:
                    env_items.append(
                        (str(k), str(v), doc.line_of(f"services.{svc}.environment.{k}", env_line))
                    )
        elif isinstance(env, list):
            for idx, entry in enumerate(env):
                if isinstance(entry, str) and "=" in entry:
                    k, v = entry.split("=", 1)
                    env_items.append(
                        (k.strip(), v.strip(), doc.line_of(f"services.{svc}.environment.{idx}", env_line))
                    )
        for k, v, eline in env_items:
            if _SECRET_KEY_RE.search(k) and v and not v.startswith("$"):
                findings.append(
                    _make_cmp_finding(
                        "DV-CMP-006",
                        f"Service '{svc}' defines hardcoded secret in `environment.{k}`.",
                        file_path,
                        eline,
                        service=svc,
                    )
                )

        # 7. no-new-privileges
        sec_opt = svc_cfg.get("security_opt")
        has_nnp = False
        if isinstance(sec_opt, list):
            has_nnp = any("no-new-privileges:true" in str(x).replace(" ", "") for x in sec_opt)
        if not has_nnp:
            findings.append(
                _make_cmp_finding(
                    "DV-CMP-007",
                    f"Service '{svc}' does not set `security_opt: ['no-new-privileges:true']`.",
                    file_path,
                    svc_line,
                    service=svc,
                )
            )

        # 8. read_only
        if svc_cfg.get("read_only") is not True:
            findings.append(
                _make_cmp_finding(
                    "DV-CMP-008",
                    f"Service '{svc}' does not enforce `read_only: true` root filesystem.",
                    file_path,
                    svc_line,
                    service=svc,
                )
            )

        # 9. resource limits
        deploy = svc_cfg.get("deploy")
        has_limits = bool(svc_cfg.get("mem_limit") or svc_cfg.get("cpus"))
        if isinstance(deploy, dict):
            res = deploy.get("resources")
            if isinstance(res, dict) and isinstance(res.get("limits"), dict) and res["limits"]:
                has_limits = True
        if not has_limits:
            findings.append(
                _make_cmp_finding(
                    "DV-CMP-009",
                    f"Service '{svc}' defines no memory/CPU resource limits.",
                    file_path,
                    svc_line,
                    service=svc,
                )
            )

        # 10. healthcheck
        if "healthcheck" not in svc_cfg:
            findings.append(
                _make_cmp_finding(
                    "DV-CMP-010",
                    f"Service '{svc}' defines no `healthcheck`.",
                    file_path,
                    svc_line,
                    service=svc,
                )
            )

        # 11. image tag pinning
        img = svc_cfg.get("image")
        if isinstance(img, str) and img.strip() and not img.strip().startswith("$"):
            img_s = img.strip()
            if "@sha256:" not in img_s:
                last_slash = img_s.rfind("/")
                last_colon = img_s.rfind(":")
                tag = img_s[last_colon + 1 :] if last_colon > last_slash else None
                if tag is None or tag.lower() == "latest":
                    findings.append(
                        _make_cmp_finding(
                            "DV-CMP-011",
                            f"Service '{svc}' image '{img_s}' uses ':latest' or omits a tag.",
                            file_path,
                            doc.line_of(f"services.{svc}.image", svc_line),
                            service=svc,
                        )
                    )

        # 12. sensitive DB/admin port exposed on 0.0.0.0
        ports = svc_cfg.get("ports")
        if isinstance(ports, list):
            ports_line = doc.line_of(f"services.{svc}.ports", svc_line)
            for idx, pentry in enumerate(ports):
                host_ip, port_num = _parse_port_binding(pentry)
                if port_num in _SENSITIVE_DB_PORTS and (host_ip is None or host_ip == "0.0.0.0"):
                    findings.append(
                        _make_cmp_finding(
                            "DV-CMP-012",
                            f"Service '{svc}' binds sensitive port {port_num} on all interfaces (missing `127.0.0.1:` bind).",
                            file_path,
                            doc.line_of(f"services.{svc}.ports.{idx}", ports_line),
                            service=svc,
                        )
                    )

        # 13. depends_on validation
        deps = svc_cfg.get("depends_on")
        dep_line = doc.line_of(f"services.{svc}.depends_on", svc_line)
        dep_names: list[str] = []
        if isinstance(deps, list):
            dep_names = [str(d) for d in deps]
        elif isinstance(deps, dict):
            dep_names = [str(d) for d in deps.keys()]
        for d in dep_names:
            if d not in service_set:
                findings.append(
                    _make_cmp_finding(
                        "DV-CMP-013",
                        f"Service '{svc}' depends_on undefined service '{d}'.",
                        file_path,
                        dep_line,
                        service=svc,
                    )
                )
            else:
                dep_edges.append((svc, d))
                adj[svc].append(d)

    # Cycle detection on depends_on graph
    cycles: list[list[str]] = []
    state: dict[str, int] = {}
    path: list[str] = []

    def _dfs(node: str) -> None:
        state[node] = 1
        path.append(node)
        for nxt in adj.get(node, []):
            st = state.get(nxt, 0)
            if st == 1:
                idx = path.index(nxt)
                cycles.append(path[idx:] + [nxt])
            elif st == 0:
                _dfs(nxt)
        path.pop()
        state[node] = 2

    for s in service_names:
        if state.get(s, 0) == 0:
            _dfs(s)

    for cyc in cycles:
        svc = cyc[0]
        findings.append(
            _make_cmp_finding(
                "DV-CMP-013",
                f"Circular `depends_on` dependency detected: {' -> '.join(cyc)}.",
                file_path,
                doc.line_of(f"services.{svc}.depends_on", doc.line_of(f"services.{svc}", 1)),
                service=svc,
            )
        )

    return findings, ComposeReport(
        file_path=file_path,
        services=service_names,
        dependency_edges=dep_edges,
        cycles=cycles,
    )
