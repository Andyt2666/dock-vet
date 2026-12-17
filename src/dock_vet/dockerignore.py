"""Docker .dockerignore pattern matcher and build-context bloat/secret scanner."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .models import ContextFileInfo, ContextReport

_LARGE_FILE_THRESHOLD = 10 * 1024 * 1024  # 10 MiB

_SECRET_FILENAMES = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        ".env.staging",
        ".env.development",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".htpasswd",
        "credentials.json",
        "service-account.json",
        "secrets.yaml",
        "secrets.yml",
    }
)
_SECRET_EXTENSIONS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx"})
_VCS_DIRS = frozenset({".git", ".hg", ".svn"})
_CACHE_DIRS = frozenset(
    {
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        "target",
    }
)


@dataclass(frozen=True)
class IgnoreRule:
    """Single compiled rule from a .dockerignore file."""

    raw: str
    negated: bool
    pattern: str
    regex: re.Pattern[str]


def _clean_pattern(pattern: str) -> str:
    p = pattern.replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    p = p.rstrip("/")
    return p


def _pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a Docker .dockerignore pattern (supporting **, *, ?, []) into a regex."""
    # Split into path segments to handle ** properly
    # Match either the path itself or any descendant under it (prefix match on directory)
    parts = [seg for seg in pattern.split("/") if seg]
    if not parts:
        return re.compile(r"^$")

    regex_parts: list[str] = []
    for idx, seg in enumerate(parts):
        if seg == "**":
            if idx == len(parts) - 1:
                regex_parts.append(r".*")
            else:
                regex_parts.append(r"(?:.+/)?")
            continue
        seg_re = _glob_segment_to_regex(seg)
        if idx > 0 and parts[idx - 1] != "**":
            regex_parts.append("/" + seg_re)
        else:
            regex_parts.append(seg_re)

    joined = "".join(regex_parts)
    # In Docker .dockerignore, matching a directory path also excludes everything inside it
    return re.compile(f"^(?:{joined})(?:/.*)?$")


def _glob_segment_to_regex(seg: str) -> str:
    out: list[str] = []
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if ch == "*":
            out.append(r"[^/]*")
        elif ch == "?":
            out.append(r"[^/]")
        elif ch == "[":
            j = i + 1
            if j < n and seg[j] in ("!", "^"):
                j += 1
            if j < n and seg[j] == "]":
                j += 1
            while j < n and seg[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(ch))
            else:
                content = seg[i + 1 : j]
                if content.startswith("!"):
                    content = "^" + content[1:]
                out.append(f"[{content}]")
                i = j
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


class DockerIgnoreMatcher:
    """Evaluates relative POSIX paths against Docker .dockerignore rules."""

    def __init__(self, rules: list[IgnoreRule]) -> None:
        self.rules = rules
        self._negation_rules = [r for r in rules if r.negated]

    @classmethod
    def from_text(cls, text: str) -> DockerIgnoreMatcher:
        rules: list[IgnoreRule] = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            pat_raw = line[1:].strip() if negated else line
            cleaned = _clean_pattern(pat_raw)
            if not cleaned:
                continue
            rules.append(
                IgnoreRule(
                    raw=raw_line,
                    negated=negated,
                    pattern=cleaned,
                    regex=_pattern_to_regex(cleaned),
                )
            )
        return cls(rules)

    @classmethod
    def from_file(cls, path: str | Path) -> DockerIgnoreMatcher:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        return cls.from_text(text)

    def is_ignored(self, rel_path: str) -> bool:
        """Return True if rel_path (POSIX style) is excluded by the rules."""
        norm = _clean_pattern(rel_path)
        if not norm:
            return False
        if norm == ".dockerignore":
            # Docker always sends .dockerignore itself or handles it specially; treat rule-matched only
            pass
        ignored = False
        for rule in self.rules:
            if rule.regex.match(norm):
                ignored = not rule.negated
        return ignored

    def can_prune_dir(self, rel_dir: str) -> bool:
        """Return True if rel_dir is ignored and no negation rule can re-include descendants."""
        if not self.is_ignored(rel_dir):
            return False
        norm = _clean_pattern(rel_dir)
        for neg in self._negation_rules:
            pat = neg.pattern
            if pat.startswith("**") or pat.startswith(norm + "/") or norm.startswith(pat.split("*")[0]):
                return False
            if neg.regex.match(norm):
                return False
        return True


def _classify_notable_file(rel_posix: str, size_bytes: int) -> str | None:
    parts = rel_posix.split("/")
    name = parts[-1]
    name_low = name.lower()

    # Check VCS
    if any(p in _VCS_DIRS for p in parts[:-1]) or name in _VCS_DIRS:
        return "vcs"

    # Check Secrets (skip .env.example / .env.template / .env.sample)
    if name_low in _SECRET_FILENAMES or (
        name_low.startswith(".env.")
        and not any(s in name_low for s in ("example", "template", "sample"))
    ):
        return "secret"
    for ext in _SECRET_EXTENSIONS:
        if name_low.endswith(ext):
            return "secret"
    if len(parts) >= 2 and parts[-2] == ".aws" and name_low == "credentials":
        return "secret"

    # Check Cache/Build artifacts
    if any(p in _CACHE_DIRS for p in parts[:-1]) or name_low.endswith((".pyc", ".pyo")):
        return "cache"

    if size_bytes >= _LARGE_FILE_THRESHOLD:
        return "large"
    return None


def _count_dir_stats(dir_path: Path, budget: int) -> tuple[int, int]:
    """Quickly tally files and bytes inside a pruned ignored directory up to budget."""
    files = 0
    total_bytes = 0
    stack = [dir_path]
    while stack and files < budget:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        files += 1
                        try:
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            pass
                        if files >= budget:
                            break
        except OSError:
            continue
    return files, total_bytes


def scan_build_context(
    context_dir: str | Path,
    large_file_bytes: int = _LARGE_FILE_THRESHOLD,
    max_files: int = 50000,
) -> ContextReport:
    """Scan a Docker build-context directory using its .dockerignore (if present)."""
    root = Path(context_dir).resolve()
    di_path = root / ".dockerignore"
    has_di = di_path.is_file()
    matcher = DockerIgnoreMatcher.from_file(di_path) if has_di else DockerIgnoreMatcher([])

    included_files = 0
    included_bytes = 0
    ignored_files = 0
    ignored_bytes = 0
    notable: list[ContextFileInfo] = []
    seen_recommend: list[str] = []
    recommend_set: set[str] = set()

    def _add_rec(pattern: str) -> None:
        if pattern not in recommend_set:
            recommend_set.add(pattern)
            seen_recommend.append(pattern)

    scanned_count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir_path = Path(dirpath).relative_to(root)
        rel_dir_posix = "" if str(rel_dir_path) == "." else rel_dir_path.as_posix()

        # Check directory pruning
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            sub_rel = f"{rel_dir_posix}/{d}" if rel_dir_posix else d
            if has_di and matcher.can_prune_dir(sub_rel):
                budget = max(0, max_files - scanned_count)
                if budget > 0:
                    f_cnt, b_cnt = _count_dir_stats(Path(dirpath) / d, budget)
                    ignored_files += f_cnt
                    ignored_bytes += b_cnt
                    scanned_count += f_cnt
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            scanned_count += 1
            if scanned_count > max_files:
                break
            full = Path(dirpath) / fname
            rel_posix = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
            try:
                size = full.stat().st_size
            except OSError:
                continue

            if rel_posix == ".dockerignore":
                continue

            if has_di and matcher.is_ignored(rel_posix):
                ignored_files += 1
                ignored_bytes += size
                continue

            included_files += 1
            included_bytes += size

            reason = _classify_notable_file(rel_posix, size)
            if reason is None and size >= large_file_bytes:
                reason = "large"
            if reason is not None:
                notable.append(ContextFileInfo(rel_path=rel_posix, size_bytes=size, reason=reason))
                parts = rel_posix.split("/")
                if reason == "vcs":
                    for p in parts:
                        if p in _VCS_DIRS:
                            _add_rec(p)
                            break
                elif reason == "cache":
                    for p in parts[:-1]:
                        if p in _CACHE_DIRS:
                            _add_rec(p)
                            break
                    if fname.endswith((".pyc", ".pyo")):
                        _add_rec("*.pyc")
                elif reason == "secret":
                    if fname.startswith(".env"):
                        _add_rec(".env*")
                        _add_rec("!.env.example")
                    else:
                        _add_rec(rel_posix if "/" not in rel_posix else f"*{Path(fname).suffix}" if Path(fname).suffix else fname)

        if scanned_count > max_files:
            break

    # Sort notable files: secrets first, then largest size
    priority = {"secret": 0, "vcs": 1, "large": 2, "cache": 3}
    notable.sort(key=lambda x: (priority.get(x.reason, 9), -x.size_bytes, x.rel_path))

    return ContextReport(
        context_dir=str(root),
        has_dockerignore=has_di,
        dockerignore_path=str(di_path) if has_di else None,
        included_files=included_files,
        included_bytes=included_bytes,
        ignored_files=ignored_files,
        ignored_bytes=ignored_bytes,
        notable_files=notable,
        recommended_ignores=seen_recommend,
    )
