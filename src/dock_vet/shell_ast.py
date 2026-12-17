"""Lightweight POSIX shell command tokenizer and analyzer for RUN instructions."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SECRET_ASSIGN_RE = re.compile(
    r"\b(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|SECRET_KEY|TOKEN|AUTH_TOKEN|PRIVATE_KEY|"
    r"AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|NPM_TOKEN|PYPI_TOKEN)\s*=\s*['\"]?([A-Za-z0-9/+_.=\-]{4,})['\"]?",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"Authorization\s*:\s*Bearer\s+[A-Za-z0-9._\-]{8,}", re.IGNORECASE)
_INSECURE_CURL_RE = re.compile(r"(?:^|\s)(?:-k|--insecure)(?:\s|$)")
_INSECURE_WGET_RE = re.compile(r"--no-check-certificate")
_DANGEROUS_CHMOD_RE = re.compile(r"^(?:0?777|a\+rwx|ugo\+rwx|o\+w)$")

_BUILD_TOOL_PACKAGES = frozenset(
    {
        "gcc",
        "g++",
        "clang",
        "build-essential",
        "base-devel",
        "make",
        "cmake",
        "autoconf",
        "automake",
        "cargo",
        "rustc",
        "python3-dev",
        "python-dev",
        "musl-dev",
        "libc6-dev",
        "linux-headers",
    }
)


@dataclass
class ShellCommand:
    """Single command segment extracted from a shell pipeline or chain."""

    raw: str
    tokens: list[str]
    env_prefixes: dict[str, str] = field(default_factory=dict)
    executable: str = ""
    args: list[str] = field(default_factory=list)
    piped_to_next: bool = False


def split_shell_commands(script: str) -> list[ShellCommand]:
    """Split a shell script into sequential/piped ShellCommand segments."""
    segments: list[tuple[str, bool]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(script)

    def _flush(piped: bool) -> None:
        text = "".join(buf).strip()
        buf.clear()
        if text:
            segments.append((text, piped))

    while i < n:
        ch = script[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue

        if in_double:
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(script[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(script[i + 1])
            i += 2
            continue

        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue

        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue

        if ch == "#":
            # Comment until end of line
            while i < n and script[i] != "\n":
                i += 1
            continue

        two = script[i : i + 2]
        if two in ("&&", "||"):
            _flush(False)
            i += 2
            continue

        if ch in (";", "\n"):
            _flush(False)
            i += 1
            continue

        if ch == "|":
            _flush(True)
            i += 1
            continue

        buf.append(ch)
        i += 1

    _flush(False)

    commands: list[ShellCommand] = []
    for raw_seg, piped in segments:
        tokens = _tokenize_segment(raw_seg)
        if not tokens:
            continue
        envs: dict[str, str] = {}
        idx = 0
        while idx < len(tokens) and _ENV_ASSIGN_RE.match(tokens[idx]):
            k, v = tokens[idx].split("=", 1)
            envs[k] = v
            idx += 1
        # Unwrap leading `env`
        if idx < len(tokens) and tokens[idx] == "env":
            idx += 1
            while idx < len(tokens) and (
                tokens[idx].startswith("-") or _ENV_ASSIGN_RE.match(tokens[idx])
            ):
                if _ENV_ASSIGN_RE.match(tokens[idx]):
                    k, v = tokens[idx].split("=", 1)
                    envs[k] = v
                idx += 1
        exe = tokens[idx] if idx < len(tokens) else ""
        # Strip path prefix like /usr/bin/apt-get -> apt-get
        exe_base = exe.rsplit("/", 1)[-1] if exe else ""
        args = tokens[idx + 1 :] if idx + 1 <= len(tokens) else []
        commands.append(
            ShellCommand(
                raw=raw_seg,
                tokens=tokens,
                env_prefixes=envs,
                executable=exe_base,
                args=args,
                piped_to_next=piped,
            )
        )
    return commands


def _tokenize_segment(seg: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    in_tok = False
    i = 0
    n = len(seg)

    while i < n:
        ch = seg[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                buf.append(seg[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            else:
                buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(seg[i + 1])
            in_tok = True
            i += 2
            continue
        if ch == "'":
            in_single = True
            in_tok = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            in_tok = True
            i += 1
            continue
        if ch.isspace():
            if in_tok:
                tokens.append("".join(buf))
                buf.clear()
                in_tok = False
            i += 1
            continue
        buf.append(ch)
        in_tok = True
        i += 1

    if in_tok:
        tokens.append("".join(buf))
    return tokens


@dataclass
class RunShellSummary:
    """Aggregated security, cache, and bloat signals extracted from a RUN instruction."""

    commands: list[ShellCommand]
    has_apt_update: bool = False
    has_apt_install: bool = False
    apt_missing_no_install_recommends: bool = False
    apt_missing_yes: bool = False
    cleans_apt_lists: bool = False
    has_apk_add: bool = False
    apk_missing_no_cache: bool = False
    cleans_apk_cache: bool = False
    has_pip_install: bool = False
    pip_missing_no_cache_dir: bool = False
    pip_trusted_host: bool = False
    has_conda_install: bool = False
    cleans_conda: bool = False
    has_npm_install: bool = False
    has_pkg_install: bool = False
    has_pipe_to_shell: bool = False
    has_sudo: bool = False
    has_cd: bool = False
    has_chmod_777: bool = False
    has_insecure_tls: bool = False
    has_apt_allow_unauth: bool = False
    has_openssh_server: bool = False
    installed_build_tools: list[str] = field(default_factory=list)
    leaked_secrets: list[str] = field(default_factory=list)


def analyze_run_script(script: str) -> RunShellSummary:
    """Analyze a RUN shell script for package-manager, security, and bloat patterns."""
    commands = split_shell_commands(script)
    summary = RunShellSummary(commands=commands)

    for m in _SECRET_ASSIGN_RE.finditer(script):
        val = m.group(1)
        if not val.startswith("$"):
            summary.leaked_secrets.append(m.group(0).split("=", 1)[0].strip())
    if _BEARER_RE.search(script):
        summary.leaked_secrets.append("Authorization: Bearer")

    if "rm -rf /var/lib/apt/lists" in script or "rm -rf /var/lib/apt/lists/*" in script:
        summary.cleans_apt_lists = True
    if "rm -rf /var/cache/apk" in script:
        summary.cleans_apk_cache = True

    for i, cmd in enumerate(commands):
        exe = cmd.executable
        args = cmd.args
        args_lower = [a.lower() for a in args]

        # Pipe to shell detection
        if cmd.piped_to_next and exe in ("curl", "wget") and i + 1 < len(commands):
            nxt = commands[i + 1]
            if nxt.executable in ("sh", "bash", "zsh", "dash", "ash", "python", "python3"):
                summary.has_pipe_to_shell = True

        # Also handle `sh -c "$(curl ...)"` or `bash <(curl ...)`
        if exe in ("sh", "bash") and any(("curl " in a or "wget " in a) for a in args):
            summary.has_pipe_to_shell = True

        if exe == "sudo":
            summary.has_sudo = True
            # Analyze inner command too
            if args:
                inner_exe = args[0].rsplit("/", 1)[-1]
                exe = inner_exe
                args = args[1:]
                args_lower = [a.lower() for a in args]

        if exe == "cd":
            summary.has_cd = True

        if exe == "chmod":
            for a in args:
                if _DANGEROUS_CHMOD_RE.match(a):
                    summary.has_chmod_777 = True

        if exe == "curl" and _INSECURE_CURL_RE.search(" " + " ".join(args) + " "):
            summary.has_insecure_tls = True
        if exe == "wget" and _INSECURE_WGET_RE.search(" ".join(args)):
            summary.has_insecure_tls = True

        # apt / apt-get
        if exe in ("apt-get", "apt"):
            if "update" in args_lower:
                summary.has_apt_update = True
            if "install" in args_lower:
                summary.has_apt_install = True
                summary.has_pkg_install = True
                if "--no-install-recommends" not in args_lower:
                    summary.apt_missing_no_install_recommends = True
                if not any(f in args_lower for f in ("-y", "--yes", "--assume-yes")) and not any(
                    a.startswith("-") and "y" in a[1:] and not a.startswith("--") for a in args_lower
                ):
                    summary.apt_missing_yes = True
                if "--allow-unauthenticated" in args_lower:
                    summary.has_apt_allow_unauth = True
                _collect_build_tools(args_lower, summary)
                if "openssh-server" in args_lower:
                    summary.has_openssh_server = True

        # apk
        elif exe == "apk":
            if "add" in args_lower:
                summary.has_apk_add = True
                summary.has_pkg_install = True
                if "--no-cache" not in args_lower:
                    summary.apk_missing_no_cache = True
                if "--allow-untrusted" in args_lower:
                    summary.has_apt_allow_unauth = True
                _collect_build_tools(args_lower, summary)
                if "openssh" in args_lower or "openssh-server" in args_lower:
                    summary.has_openssh_server = True

        # pip / pip3 / python -m pip
        elif exe in ("pip", "pip3") or (
            exe in ("python", "python3") and len(args_lower) >= 2 and args_lower[0] == "-m" and args_lower[1] == "pip"
        ):
            pip_args = args_lower[2:] if exe in ("python", "python3") else args_lower
            if "install" in pip_args:
                summary.has_pip_install = True
                summary.has_pkg_install = True
                if "--no-cache-dir" not in pip_args:
                    summary.pip_missing_no_cache_dir = True
                if "--trusted-host" in pip_args or any(a.startswith("--trusted-host=") for a in pip_args):
                    summary.pip_trusted_host = True

        # uv / poetry
        elif exe in ("uv", "poetry"):
            if "install" in args_lower or "sync" in args_lower or "pip" in args_lower:
                summary.has_pkg_install = True

        # conda / mamba / micromamba
        elif exe in ("conda", "mamba", "micromamba"):
            if any(sub in args_lower for sub in ("install", "create", "update")):
                summary.has_conda_install = True
                summary.has_pkg_install = True
            if "clean" in args_lower:
                summary.cleans_conda = True

        # npm / yarn / pnpm
        elif exe in ("npm", "yarn", "pnpm"):
            if exe == "npm" and "install" in args_lower:
                summary.has_npm_install = True
                summary.has_pkg_install = True
            elif any(sub in args_lower for sub in ("ci", "install", "add")):
                summary.has_pkg_install = True

        # go / cargo
        elif exe == "go" and len(args_lower) >= 2 and args_lower[0] == "mod" and args_lower[1] == "download":
            summary.has_pkg_install = True
        elif exe == "cargo" and any(sub in args_lower for sub in ("build", "fetch", "install")):
            summary.has_pkg_install = True

    return summary


def _collect_build_tools(args_lower: list[str], summary: RunShellSummary) -> None:
    for tok in args_lower:
        if tok.startswith("-"):
            continue
        pkg = tok.split("=", 1)[0]
        if pkg in _BUILD_TOOL_PACKAGES and pkg not in summary.installed_build_tools:
            summary.installed_build_tools.append(pkg)
