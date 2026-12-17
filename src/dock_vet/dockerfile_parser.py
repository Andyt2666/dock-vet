"""Lossless Dockerfile / Containerfile AST parser with BuildKit heredoc and directive support."""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

from .models import DockerfileAST, Instruction, Stage

_DIRECTIVE_RE = re.compile(r"^\s*#\s*(syntax|escape)\s*=\s*(.+?)\s*$", re.IGNORECASE)
_IGNORE_LINE_RE = re.compile(r"#\s*dock-vet\s*:\s*ignore\s*(?:=\s*([A-Za-z0-9_,\-\s]+))?", re.IGNORECASE)
_IGNORE_FILE_RE = re.compile(
    r"#\s*dock-vet\s*:\s*ignore-file\s*=\s*([A-Za-z0-9_,\-\s]+)", re.IGNORECASE
)
_HEREDOC_START_RE = re.compile(r"<<(-)?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\2")
_FROM_RE = re.compile(
    r"^(?P<image>\S+)(?:\s+AS\s+(?P<alias>[A-Za-z0-9._-]+))?\s*$",
    re.IGNORECASE,
)

_FLAG_INSTRUCTIONS = frozenset({"FROM", "RUN", "COPY", "ADD", "HEALTHCHECK"})
_JSON_FORM_INSTRUCTIONS = frozenset({"RUN", "CMD", "ENTRYPOINT", "COPY", "ADD", "SHELL", "VOLUME"})


def _parse_rule_list(raw: str | None) -> set[str]:
    if not raw:
        return {"*"}
    return {item.strip().upper() for item in raw.split(",") if item.strip()}


def _parse_leading_flags(rest: str) -> tuple[dict[str, str], list[dict[str, str]], str]:
    """Extract BuildKit/Docker leading `--key=val` or `--flag` tokens from instruction arguments."""
    flags: dict[str, str] = {}
    mounts: list[dict[str, str]] = []
    pos = 0
    length = len(rest)

    while pos < length:
        while pos < length and rest[pos].isspace():
            pos += 1
        if not rest[pos:].startswith("--"):
            break

        # Read one token respecting quotes
        start = pos
        in_quote: str | None = None
        while pos < length:
            ch = rest[pos]
            if in_quote:
                if ch == "\\" and in_quote == '"' and pos + 1 < length:
                    pos += 2
                    continue
                if ch == in_quote:
                    in_quote = None
            else:
                if ch in ('"', "'"):
                    in_quote = ch
                elif ch.isspace():
                    break
            pos += 1

        token = rest[start:pos]
        if token == "--":
            # Explicit end-of-flags separator
            while pos < length and rest[pos].isspace():
                pos += 1
            break

        body = token[2:]
        if "=" in body:
            k, v = body.split("=", 1)
            key = k.lower()
            val = v.strip("\"'")
            if key == "mount":
                mount_spec: dict[str, str] = {}
                for part in val.split(","):
                    if "=" in part:
                        mk, mv = part.split("=", 1)
                        mount_spec[mk.strip().lower()] = mv.strip()
                    elif part.strip():
                        mount_spec[part.strip().lower()] = "true"
                mounts.append(mount_spec)
            flags[key] = val
        else:
            flags[body.lower()] = "true"

    while pos < length and rest[pos].isspace():
        pos += 1
    return flags, mounts, rest[pos:]


def _try_parse_json_exec(text: str) -> list[str] | None:
    stripped = text.strip()
    if not (stripped.startswith("[") and stripped.endswith("]")):
        return None
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if isinstance(parsed, list) and all(isinstance(x, str) for x in parsed):
        return parsed
    return None


def _parse_arg_decl(arguments: str) -> tuple[str, str | None]:
    trimmed = arguments.strip()
    if "=" in trimmed:
        name, default = trimmed.split("=", 1)
        return name.strip(), default.strip()
    return trimmed, None


def parse_dockerfile_text(text: str, file_path: str = "Dockerfile") -> DockerfileAST:
    """Parse Dockerfile text into a structured DockerfileAST."""
    ast = DockerfileAST(file_path=file_path)
    lines = text.splitlines()
    n = len(lines)
    idx = 0

    # 1. Parser directives at top of file
    while idx < n:
        line = lines[idx]
        m = _DIRECTIVE_RE.match(line)
        if not m:
            break
        key = m.group(1).lower()
        val = m.group(2).strip()
        if key == "escape" and len(val) == 1 and val in ("\\", "`"):
            ast.escape_char = val
        elif key == "syntax":
            ast.syntax_directive = val
        idx += 1

    escape = ast.escape_char
    pending_ignores: set[str] = set()
    current_stage: Stage | None = None

    while idx < n:
        raw_line = lines[idx]
        stripped = raw_line.strip()

        if not stripped:
            pending_ignores.clear()
            idx += 1
            continue

        if stripped.startswith("#"):
            m_file = _IGNORE_FILE_RE.search(stripped)
            if m_file:
                ast.file_ignored_rules |= _parse_rule_list(m_file.group(1))
            m_line = _IGNORE_LINE_RE.search(stripped)
            if m_line and not m_file:
                pending_ignores |= _parse_rule_list(m_line.group(1))
            idx += 1
            continue

        start_line = idx + 1
        logical_parts: list[str] = []
        raw_parts: list[str] = []

        while idx < n:
            cur = lines[idx]
            cur_stripped = cur.strip()
            raw_parts.append(cur)

            if logical_parts and cur_stripped.startswith("#"):
                # Comments inside multi-line continuation are ignored by Dockerfile parser
                idx += 1
                continue

            if logical_parts and not cur_stripped:
                idx += 1
                continue

            rstripped = cur.rstrip(" \t")
            if rstripped.endswith(escape):
                if cur != rstripped:
                    ast.parse_warnings.append(
                        f"Line {idx + 1}: trailing whitespace after escape character '{escape}'."
                    )
                logical_parts.append(rstripped[:-1])
                idx += 1
                continue

            logical_parts.append(cur)
            idx += 1
            break

        end_line = idx  # 1-based inclusive
        logical_text = " ".join(part.strip() for part in logical_parts if part.strip())
        if not logical_text:
            pending_ignores.clear()
            continue

        # Split keyword + rest
        parts = logical_text.split(None, 1)
        keyword = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""

        # Check for BuildKit heredoc start on RUN / COPY
        heredoc_body: str | None = None
        if keyword in ("RUN", "COPY"):
            hm = _HEREDOC_START_RE.search(rest)
            if hm:
                strip_tabs = hm.group(1) == "-"
                delim = hm.group(3)
                body_lines: list[str] = []
                while idx < n:
                    hline = lines[idx]
                    raw_parts.append(hline)
                    idx += 1
                    if hline.strip() == delim:
                        break
                    body_lines.append(hline.lstrip("\t") if strip_tabs else hline)
                end_line = idx
                heredoc_body = "\n".join(body_lines)

        flags: dict[str, str] = {}
        mounts: list[dict[str, str]] = []
        args_text = rest
        if keyword in _FLAG_INSTRUCTIONS:
            flags, mounts, args_text = _parse_leading_flags(rest)

        exec_form = None
        if keyword in _JSON_FORM_INSTRUCTIONS and heredoc_body is None:
            exec_form = _try_parse_json_exec(args_text)

        instr = Instruction(
            keyword=keyword,
            arguments=args_text,
            raw_text="\n".join(raw_parts),
            start_line=start_line,
            end_line=end_line,
            flags=flags,
            mounts=mounts,
            exec_form=exec_form,
            heredoc_body=heredoc_body,
            ignored_rules=set(pending_ignores),
        )
        pending_ignores.clear()

        if keyword == "FROM":
            fm = _FROM_RE.match(args_text.strip())
            if fm:
                base_image = fm.group("image")
                alias = fm.group("alias")
            else:
                tokens = args_text.split()
                base_image = tokens[0] if tokens else ""
                alias = None
                if len(tokens) >= 3 and tokens[1].upper() == "AS":
                    alias = tokens[2]
            stage = Stage(
                index=len(ast.stages),
                base_image=base_image,
                alias=alias,
                platform=flags.get("platform"),
                from_instruction=instr,
            )
            ast.stages.append(stage)
            current_stage = stage
        elif current_stage is None:
            ast.preamble_instructions.append(instr)
            if keyword == "ARG":
                name, default = _parse_arg_decl(args_text)
                if name:
                    ast.global_args[name] = default
        else:
            current_stage.instructions.append(instr)
            if keyword == "ARG":
                name, default = _parse_arg_decl(args_text)
                if name:
                    current_stage.local_args[name] = default

    return ast


def parse_dockerfile(path: str | Path) -> DockerfileAST:
    """Read and parse a Dockerfile from disk."""
    p = Path(path)
    text = p.read_text(encoding="utf-8", errors="replace")
    return parse_dockerfile_text(text, file_path=str(p))


def split_copy_sources_and_dest(instr: Instruction) -> tuple[list[str], str]:
    """Extract source paths and destination path from a COPY or ADD instruction."""
    if instr.exec_form:
        if len(instr.exec_form) < 2:
            return [], ""
        return instr.exec_form[:-1], instr.exec_form[-1]
    if instr.heredoc_body is not None:
        # e.g. COPY <<EOF /app/file
        tokens = instr.arguments.split()
        dest = tokens[-1] if tokens else ""
        return ["<<heredoc>>"], dest
    try:
        tokens = shlex.split(instr.arguments)
    except ValueError:
        tokens = instr.arguments.split()
    if len(tokens) < 2:
        return [], tokens[0] if tokens else ""
    return tokens[:-1], tokens[-1]
