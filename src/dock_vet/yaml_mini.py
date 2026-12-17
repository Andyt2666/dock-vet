"""Pure-Python YAML 1.2 subset parser with line tracking and anchor/merge support."""

from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

_ANCHOR_PREFIX_RE = re.compile(r"^&([A-Za-z0-9_\-]+)(?:\s+(.*))?$")
_ALIAS_RE = re.compile(r"^\*([A-Za-z0-9_\-]+)$")


class YamlParseError(ValueError):
    """Raised when YAML input cannot be parsed."""


@dataclass
class YamlDocument:
    """Parsed YAML root plus a dot-path -> 1-based line number index."""

    data: Any
    line_map: dict[str, int] = field(default_factory=dict)

    def line_of(self, path: str, default: int = 1) -> int:
        return self.line_map.get(path, default)


@dataclass
class _Line:
    lineno: int
    indent: int
    content: str
    raw: str


def _strip_comment(text: str) -> str:
    """Strip unquoted `# ...` comments from a YAML line."""
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or text[i - 1].isspace()):
                return text[:i].rstrip()
        i += 1
    return text.rstrip()


def _find_mapping_colon(text: str) -> int:
    """Return index of key-value `: ` (or trailing `:`) outside quotes/brackets, or -1."""
    in_single = False
    in_double = False
    bracket_depth = 0
    brace_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'" and i + 1 < n and text[i + 1] == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            elif ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth = max(0, brace_depth - 1)
            elif ch == ":" and bracket_depth == 0 and brace_depth == 0:
                if i + 1 == n or text[i + 1].isspace():
                    return i
        i += 1
    return -1


def _parse_scalar(raw: str, anchors: dict[str, Any]) -> Any:
    val = raw.strip()
    if not val:
        return None

    m_alias = _ALIAS_RE.match(val)
    if m_alias:
        name = m_alias.group(1)
        if name not in anchors:
            raise YamlParseError(f"Unknown YAML alias '*{name}'")
        return copy.deepcopy(anchors[name])

    if val.startswith("[") and val.endswith("]"):
        return _parse_flow_seq(val[1:-1], anchors)
    if val.startswith("{") and val.endswith("}"):
        return _parse_flow_map(val[1:-1], anchors)

    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        inner = val[1:-1]
        return (
            inner.replace('\\"', '"')
            .replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\\\", "\\")
        )
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")

    low = val.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False

    if re.fullmatch(r"[+-]?[0-9]+", val):
        try:
            return int(val)
        except ValueError:
            pass
    if re.fullmatch(r"[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", val):
        try:
            return float(val)
        except ValueError:
            pass
    return val


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if in_single:
            buf.append(ch)
            if ch == "'" and i + 1 < n and inner[i + 1] == "'":
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = False
        elif in_double:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
                buf.append(ch)
            elif ch == '"':
                in_double = True
                buf.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                buf.append(ch)
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
                buf.append(ch)
            elif ch == "," and depth == 0:
                item = "".join(buf).strip()
                if item:
                    items.append(item)
                buf.clear()
                i += 1
                continue
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_flow_seq(inner: str, anchors: dict[str, Any]) -> list[Any]:
    return [_parse_scalar(item, anchors) for item in _split_flow_items(inner)]


def _parse_flow_map(inner: str, anchors: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in _split_flow_items(inner):
        colon = _find_mapping_colon(item)
        if colon == -1:
            continue
        k = str(_parse_scalar(item[:colon], anchors) or "")
        v = _parse_scalar(item[colon + 1 :], anchors)
        out[k] = v
    return out


def parse_yaml(text: str) -> YamlDocument:
    """Parse YAML text into a YamlDocument with line-number mapping."""
    preprocessed: list[_Line] = []
    raw_lines = text.splitlines()
    for idx, raw in enumerate(raw_lines, start=1):
        stripped_comment = _strip_comment(raw)
        if not stripped_comment.strip():
            continue
        if stripped_comment.strip() in ("---", "..."):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        preprocessed.append(
            _Line(
                lineno=idx,
                indent=indent,
                content=stripped_comment.lstrip(" "),
                raw=raw,
            )
        )

    line_map: dict[str, int] = {}
    anchors: dict[str, Any] = {}
    if not preprocessed:
        return YamlDocument(data={}, line_map=line_map)

    data, _ = _parse_block(preprocessed, 0, preprocessed[0].indent, "", line_map, anchors, raw_lines)
    return YamlDocument(data=data, line_map=line_map)


def _join_path(prefix: str, key: str) -> str:
    return f"{prefix}.{key}" if prefix else key


def _parse_block_scalar(
    lines: list[_Line],
    pos: int,
    parent_indent: int,
    raw_lines: list[str],
    indicator: str,
) -> tuple[str, int]:
    """Parse `|` or `>` multiline block scalar using original raw lines."""
    start_lineno = lines[pos - 1].lineno
    collected: list[str] = []
    block_indent: int | None = None
    cur_lineno = start_lineno + 1
    total_raw = len(raw_lines)

    while cur_lineno <= total_raw:
        raw = raw_lines[cur_lineno - 1]
        if not raw.strip():
            collected.append("")
            cur_lineno += 1
            continue
        cur_indent = len(raw) - len(raw.lstrip(" "))
        if cur_indent <= parent_indent:
            break
        if block_indent is None:
            block_indent = cur_indent
        collected.append(raw[block_indent:] if len(raw) >= block_indent else raw.lstrip(" "))
        cur_lineno += 1

    # Advance preprocessed index past lines consumed by block scalar
    while pos < len(lines) and lines[pos].lineno < cur_lineno:
        pos += 1

    while collected and collected[-1] == "":
        collected.pop()

    if indicator.startswith(">"):
        text = " ".join(part.strip() for part in collected)
    else:
        text = "\n".join(collected)
    if not indicator.endswith("-") and text:
        text += "\n"
    return text, pos


def _parse_block(
    lines: list[_Line],
    pos: int,
    expected_indent: int,
    path: str,
    line_map: dict[str, int],
    anchors: dict[str, Any],
    raw_lines: list[str],
) -> tuple[Any, int]:
    if pos >= len(lines):
        return None, pos
    cur = lines[pos]
    if cur.content == "-" or cur.content.startswith("- "):
        return _parse_sequence(lines, pos, cur.indent, path, line_map, anchors, raw_lines)
    return _parse_mapping(lines, pos, cur.indent, path, line_map, anchors, raw_lines)


def _parse_sequence(
    lines: list[_Line],
    pos: int,
    seq_indent: int,
    path: str,
    line_map: dict[str, int],
    anchors: dict[str, Any],
    raw_lines: list[str],
) -> tuple[list[Any], int]:
    result: list[Any] = []
    while pos < len(lines):
        cur = lines[pos]
        if cur.indent < seq_indent:
            break
        if cur.indent > seq_indent:
            break
        if not (cur.content == "-" or cur.content.startswith("- ")):
            break

        item_idx = len(result)
        item_path = _join_path(path, str(item_idx))
        line_map[item_path] = cur.lineno
        rest = cur.content[1:].lstrip(" ")
        pos += 1

        if not rest:
            if pos < len(lines) and lines[pos].indent > seq_indent:
                val, pos = _parse_block(
                    lines, pos, lines[pos].indent, item_path, line_map, anchors, raw_lines
                )
            else:
                val = None
            result.append(val)
            continue

        # Check anchor on sequence item
        anchor_name: str | None = None
        m_anc = _ANCHOR_PREFIX_RE.match(rest)
        if m_anc:
            anchor_name = m_anc.group(1)
            rest = (m_anc.group(2) or "").strip()

        if rest in ("|", "|-", "|+", ">", ">-", ">+"):
            val, pos = _parse_block_scalar(lines, pos, seq_indent, raw_lines, rest)
        else:
            colon = _find_mapping_colon(rest)
            if colon != -1:
                # Compact mapping inside sequence item: `- key: val`
                virtual_indent = seq_indent + 2
                synthetic = _Line(
                    lineno=cur.lineno,
                    indent=virtual_indent,
                    content=rest,
                    raw=cur.raw,
                )
                temp_lines = [synthetic] + lines[pos:]
                val, sub_pos = _parse_mapping(
                    temp_lines, 0, virtual_indent, item_path, line_map, anchors, raw_lines
                )
                pos = pos + (sub_pos - 1)
            else:
                val = _parse_scalar(rest, anchors)

        if anchor_name:
            anchors[anchor_name] = copy.deepcopy(val)
        result.append(val)
    return result, pos


def _parse_mapping(
    lines: list[_Line],
    pos: int,
    map_indent: int,
    path: str,
    line_map: dict[str, int],
    anchors: dict[str, Any],
    raw_lines: list[str],
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    while pos < len(lines):
        cur = lines[pos]
        if cur.indent < map_indent:
            break
        if cur.indent > map_indent:
            # Unexpected over-indented line: skip safely
            pos += 1
            continue
        if cur.content == "-" or cur.content.startswith("- "):
            break

        colon = _find_mapping_colon(cur.content)
        if colon == -1:
            pos += 1
            continue

        raw_key = cur.content[:colon].strip()
        key_val = _parse_scalar(raw_key, anchors)
        key = str(key_val) if key_val is not None else ""
        key_path = _join_path(path, key)
        line_map[key_path] = cur.lineno

        rest = cur.content[colon + 1 :].strip()
        pos += 1

        anchor_name: str | None = None
        if rest:
            m_anc = _ANCHOR_PREFIX_RE.match(rest)
            if m_anc:
                anchor_name = m_anc.group(1)
                rest = (m_anc.group(2) or "").strip()

        if not rest:
            if pos < len(lines) and (
                lines[pos].indent > map_indent
                or (
                    lines[pos].indent == map_indent
                    and (lines[pos].content == "-" or lines[pos].content.startswith("- "))
                )
            ):
                val, pos = _parse_block(
                    lines, pos, lines[pos].indent, key_path, line_map, anchors, raw_lines
                )
            else:
                val = None
        elif rest in ("|", "|-", "|+", ">", ">-", ">+"):
            val, pos = _parse_block_scalar(lines, pos, map_indent, raw_lines, rest)
        else:
            val = _parse_scalar(rest, anchors)

        if anchor_name:
            anchors[anchor_name] = copy.deepcopy(val)

        if key == "<<":
            # YAML merge key (`<<: *base` or `<<: [*a, *b]`)
            merges = val if isinstance(val, list) else [val]
            for m in merges:
                if isinstance(m, dict):
                    for mk, mv in m.items():
                        if mk not in result:
                            result[mk] = copy.deepcopy(mv)
            continue

        result[key] = val
    return result, pos
