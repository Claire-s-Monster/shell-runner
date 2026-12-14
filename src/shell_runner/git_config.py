"""In-process reader of git config files for the agent gate (no git subprocess).

Reads the files git itself would for a repository, using the SERVER environment:

    $GIT_CONFIG_GLOBAL                       when set (replaces the next two, as in git)
    ~/.gitconfig
    ${XDG_CONFIG_HOME:-~/.config}/git/config
    <common git dir>/config                  (a linked worktree's `commondir`)
    <git dir>/config.worktree                when extensions.worktreeConfig is true

The system file (/etc/gitconfig) is not read. Parsing follows git's syntax (sections,
`[section "sub"]`, legacy `[section.sub]`, quoted values, escapes, `\\` continuation,
`#`/`;` comments, a bare key meaning true). Any syntax error raises GitConfigError.

include.path / includeIf.<cond>.path entries are recorded in GitConfig.includes. With
follow_includes=True every included file is read too, whatever its condition (a superset
of what git would read); a missing included file is ignored, as git does.

Public API:
    load(git_dir, *, follow_includes) -> GitConfig
    is_true(value) -> bool
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

_MAX_INCLUDE_DEPTH = 10
_HEADER_RE = re.compile(r'\[\s*([A-Za-z0-9.-]+)\s*(?:"((?:[^"\\\n]|\\.)*)"\s*)?\]')
_KEY_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_UNESCAPE_RE = re.compile(r"\\(.)")
_ESCAPES = {"n": "\n", "t": "\t", "b": "\b", "\\": "\\", '"': '"'}
_FALSE = frozenset({"false", "no", "off", "0", ""})


class GitConfigError(Exception):
    """A git config file is unreadable or not valid git config syntax."""


@dataclass(frozen=True)
class GitConfig:
    # (key, value) in read order; key is "section.key" or "section.<sub>.key" with the
    # section and key lowercased and the subsection as written
    entries: tuple[tuple[str, str], ...] = ()
    includes: tuple[str, ...] = ()  # files that hold include.path / includeIf.*.path

    def get_all(self, key: str) -> list[str]:
        canon = _canonical(key)
        return [v for k, v in self.entries if k == canon]

    def get(self, key: str) -> str | None:
        values = self.get_all(key)
        return values[-1] if values else None


def is_true(value: str) -> bool:
    """git's boolean; anything that is not a recognised false value counts as true."""
    return value.strip().lower() not in _FALSE


def _canonical(key: str) -> str:
    section, _, rest = key.partition(".")
    sub, dot, name = rest.rpartition(".")
    return f"{section.lower()}.{sub}.{name.lower()}" if dot else f"{section.lower()}.{rest.lower()}"


def _section(match: re.Match[str]) -> str:
    name, sub = match.group(1), match.group(2)
    if sub is not None:
        return name.lower() + "." + _UNESCAPE_RE.sub(r"\1", sub)
    if "." in name:  # legacy [section.sub]: the subsection is case-insensitive
        head, _, tail = name.partition(".")
        return f"{head.lower()}.{tail.lower()}"
    return name.lower()


def _parse_value(text: str, lines: list[str], i: int, where: str) -> tuple[str, int]:
    """A value starting at `text` (after `=`); continuation lines are taken from lines[i:]."""
    out: list[str] = []
    space = False
    quoted = False
    s, j = text.lstrip(), 0
    while True:
        if j >= len(s):
            if quoted:
                raise GitConfigError(f"{where}: unterminated quote")
            return "".join(out), i
        c = s[j]
        if c == "\\":
            if j + 1 >= len(s):  # backslash-newline: the value continues on the next line
                if i >= len(lines):
                    raise GitConfigError(f"{where}: continuation at end of file")
                s, j, i = lines[i], 0, i + 1
                continue
            if s[j + 1] not in _ESCAPES:
                raise GitConfigError(f"{where}: bad escape \\{s[j + 1]}")
            c, j = _ESCAPES[s[j + 1]], j + 1
        elif c == '"':
            quoted = not quoted
            j += 1
            continue
        elif not quoted and c in "#;":
            return "".join(out), i
        elif not quoted and c in " \t":
            space = bool(out)
            j += 1
            continue
        if space:
            out.append(" ")
            space = False
        out.append(c)
        j += 1


def parse(text: str, source: str) -> list[tuple[str, str]]:
    """(key, value) entries of one config file's text. Raises GitConfigError."""
    lines = text.lstrip("﻿").splitlines()
    out: list[tuple[str, str]] = []
    section: str | None = None
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        where = f"{source}:{i}"
        if line.startswith("["):
            header = _HEADER_RE.match(line)
            if header is None:
                raise GitConfigError(f"{where}: bad section header")
            section = _section(header)
            line = line[header.end() :].strip()
        if not line or line[0] in "#;":
            continue
        key = _KEY_RE.match(line)
        if section is None or key is None:
            raise GitConfigError(f"{where}: expected a section or a key")
        rest = line[key.end() :].lstrip()
        if not rest or rest[0] in "#;":
            value = "true"
        elif rest[0] == "=":
            value, i = _parse_value(rest[1:], lines, i, where)
        else:
            raise GitConfigError(f"{where}: expected '=' after {key.group()!r}")
        out.append((f"{section}.{key.group().lower()}", value))
    return out


def _read(path: Path) -> list[tuple[str, str]] | None:
    """Entries of `path`, or None when it does not exist."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError) as exc:
        raise GitConfigError(f"{path}: {exc}") from exc
    return parse(text, str(path))


def _is_include(key: str) -> bool:
    return (key.startswith("include.") or key.startswith("includeif.")) and key.endswith(".path")


def global_files() -> list[Path]:
    override = os.environ.get("GIT_CONFIG_GLOBAL")
    if override is not None:
        return [Path(override)] if override else []
    home = Path(os.path.expanduser("~"))
    xdg = os.environ.get("XDG_CONFIG_HOME") or str(home / ".config")
    return [home / ".gitconfig", Path(xdg) / "git" / "config"]


def _common_dir(git_dir: Path) -> Path:
    try:
        common = (git_dir / "commondir").read_text().splitlines()[0].strip()
    except (OSError, IndexError):
        return git_dir
    return Path(os.path.join(git_dir, common))


def _include_target(value: str, including: Path) -> Path:
    expanded = os.path.expanduser(value)
    return Path(os.path.join(including.parent, expanded))


class _Loader:
    def __init__(self, follow_includes: bool) -> None:
        self.follow = follow_includes
        self.entries: list[tuple[str, str]] = []
        self.includes: list[str] = []

    def add(self, path: Path, depth: int = 0) -> None:
        entries = _read(path)
        if entries is None:
            return
        for key, value in entries:
            self.entries.append((key, value))
            if not _is_include(key):
                continue
            if str(path) not in self.includes:
                self.includes.append(str(path))
            if self.follow:
                if depth >= _MAX_INCLUDE_DEPTH:
                    raise GitConfigError(f"{path}: includes nested too deeply")
                self.add(_include_target(value, path), depth + 1)


def load(git_dir: Path | None, *, follow_includes: bool) -> GitConfig:
    """Global config plus, for a repo, its config (and config.worktree when enabled)."""
    loader = _Loader(follow_includes)
    for path in global_files():
        loader.add(path)
    if git_dir is not None:
        loader.add(_common_dir(git_dir) / "config")
        worktree = GitConfig(tuple(loader.entries)).get("extensions.worktreeConfig")
        if worktree is not None and is_true(worktree):
            loader.add(git_dir / "config.worktree")
    return GitConfig(tuple(loader.entries), tuple(loader.includes))
