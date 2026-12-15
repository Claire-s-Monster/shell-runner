"""gitignore-style globs for ``[[protected]] paths`` (repo-relative POSIX).

Port of mcp-git's ``mcp_server_git/identity/agent_gate/globs.py`` (compile_glob,
matches_any, normalize_repo_path; the policy-loading check is agent_gate._check_rel_glob).
Keep the semantics identical:

* ``*`` / ``?`` / ``[...]`` never cross a ``/``; matching is case-sensitive.
* ``**`` as a whole segment: leading ``**/`` and middle ``/**/`` match zero or more
  directories; a trailing ``/**`` matches everything inside.
* Patterns are anchored at the repo root (a leading ``/`` is optional).
* A pattern that matches a directory covers everything beneath it (matches_any tests
  every prefix of the path), so ``.github/workflows`` protects ``.github/workflows/ci.yml``.
* ``!`` negation is not supported.

Public API:
    compile_glob(pattern) -> re.Pattern[str]
    matches_any(patterns, path) -> bool
    normalize_repo_path(path) -> str
"""

from __future__ import annotations

import re

__all__ = ["compile_glob", "matches_any", "normalize_repo_path"]


def _class_regex(segment: str, start: int) -> tuple[str, int] | None:
    """Regex and next index for the ``[...]`` at `start`, None when unclosed."""
    end = segment.find("]", start + 2)
    if end == -1:
        return None
    body = segment[start + 1 : end]
    negate = body[:1] in ("!", "^")
    body = body[1:] if negate else body
    return "[" + ("^" if negate else "") + body.replace("\\", "\\\\") + "]", end + 1


def _segment_regex(segment: str) -> str:
    """One path segment as a regex that cannot cross ``/``."""
    out: list[str] = []
    i = 0
    while i < len(segment):
        char = segment[i]
        klass = _class_regex(segment, i) if char == "[" else None
        if klass:
            out.append(klass[0])
            i = klass[1]
            continue
        out.append({"*": "[^/]*", "?": "[^/]"}.get(char) or re.escape(char))
        i += 1
    return "".join(out)


def compile_glob(pattern: str) -> re.Pattern[str]:
    """Compile `pattern`; ValueError for an empty or negated pattern or an invalid class."""
    body = pattern.strip().lstrip("/").rstrip("/")
    if not body or body.startswith("!"):
        raise ValueError(f"unsupported glob {pattern!r}")
    # `./src/**` and `src//x` name the same paths as `src/**` / `src/x`; candidate paths are
    # normalised the same way (normalize_repo_path), so an unnormalised pattern never matched.
    segments = [s for s in body.split("/") if s not in ("", ".")]
    if not segments:
        raise ValueError(f"unsupported glob {pattern!r}")
    parts: list[str] = []
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            parts.append(".+" if last else "(?:[^/]+/)*")
        else:
            parts.append(_segment_regex(segment) + ("" if last else "/"))
    try:
        return re.compile("".join(parts))
    except re.error as exc:
        raise ValueError(f"invalid glob {pattern!r}: {exc}") from exc


def normalize_repo_path(path: str) -> str:
    """Repo-relative POSIX form: no ``./``, no leading or trailing ``/``."""
    parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".")]
    return "/".join(parts)


def _prefixes(path: str) -> list[str]:
    parts = path.split("/")
    return ["/".join(parts[: i + 1]) for i in range(len(parts))]


def matches_any(patterns: tuple[re.Pattern[str], ...], path: str) -> bool:
    """Whether `path` (or one of its parent directories) matches a pattern."""
    candidates = _prefixes(normalize_repo_path(path))
    return any(p.fullmatch(c) for p in patterns for c in candidates)
