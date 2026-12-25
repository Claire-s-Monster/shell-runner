"""Agent gate (agent-gate PR1): a v1 policy reader and two hard refusals (T0).

The gate dir is $MCP_GIT_AGENT_GATE_DIR from the SERVER process environment (never the
request env), else ~/.config/agent-gate. It holds:

    policy.toml     version = 1 (required); optional [gated] repos ("owner/repo") and
                    ruleset_names; [[protected]] repo / mode ("deny" | "flag") / paths
                    (non-empty, repo-relative POSIX globs)
    detected.toml   [repos."owner/repo"] detected_at = "<str>"  (add-only)

PR1 loads and validates both files (current_state(), for the PR2/PR3 enforcement) and
refuses, on every repo:

* agent_gate_write: any command that writes under the gate dir, whether or not
  policy.toml exists (reads stay allowed);
* agent_gate_push: a push to refs/heads/main or refs/heads/development (git push in all
  its forms, and gh api / curl / wget / httpie writes to the GitHub git/refs API);
* agent_gate_config_error: policy.toml is invalid, so every push is refused; or the gate
  itself raised, so the command is refused.

PR3 adds agent_gate_protected_commit: a git command that writes history / the index
(commit, merge, rebase, reset, checkout, ...) in a repo that has a mode = "deny"
[[protected]] entry, in a repo whose slug cannot be determined while a deny rule exists,
and in every repo while policy.toml is invalid. The slug is read in-process (resolve_slugs:
no subprocess, no network).

PR2 adds three more T0 categories:

* agent_gate_gated_merge: every merge route into any base (gh pr merge with every flag,
  the REST merge endpoints with any method, the GraphQL merge mutations) when the target
  repo is gated ([gated].repos plus detected.toml), or unknown while the gated set is
  non-empty, or the gate state cannot be trusted;
* agent_gate_gated_ref: gh api / curl / wget / httpie writes to git/refs, branch
  protection and rulesets of a gated repo (same unknown-repo rule); GraphQL ref mutations;
* agent_gate_protected_write: a shell write into a mode = "deny" [[protected]] path, or
  into the .git dir, of a deny repo (policy_globs; unknown repos refuse).

PR2 follow-ups add two more T0 categories:

* agent_gate_gated_approve: a PR approval (gh pr review --approve, the REST / GraphQL review
  routes) when the target repo is gated (same unknown-repo rule as merges);
* agent_gate_gh_alias: `gh alias set|import|delete` and writes to a gh config.yml on every
  repo (an alias can hide a gated merge or approval); in a gated setup also (fail closed,
  aliases are never resolved) a `gh <word>` whose word is not a gh root command, and dynamic
  dispatch that may run gh (a command name from a variable / substitution, `eval` / `sh -c`
  of non-literal text) when the command line names gh.

FAIL CLOSED: evaluate() never raises and never passes on an error. Like rules.py this is
best-effort shell parsing (an accident guardrail, not a sandbox); see README "Agent gate".

Public API:
    gate_dir() -> Path
    current_state() -> GateState
    evaluate(command, cwd, env=None) -> GateVerdict | None
    deny_repos(policy) -> frozenset[str]
    resolve_slugs(git_dir) -> frozenset[str] | None
"""

from __future__ import annotations

import glob
import itertools
import os
import re
import threading
import tomllib
import urllib.parse
from bisect import bisect_left
from collections import Counter, deque
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from . import git_config, policy_globs
from .path_guard import _DYNAMIC_PIECE_RE, _PURE_VAR_RE, _is_git_structure, _read_first_line
from .shellprep import _find_substitutions
from .write_targets import (
    CommandPaths,
    _cd_directory,
    _is_punct,
    _positional,
    _split,
    _strip_prefix,
    _target_dir,
    _tokenize,
    analyze,
)

GATE_DIR_ENV = "MCP_GIT_AGENT_GATE_DIR"
POLICY_FILE = "policy.toml"
DETECTED_FILE = "detected.toml"

CATEGORY_WRITE = "agent_gate_write"
CATEGORY_PUSH = "agent_gate_push"
CATEGORY_CONFIG = "agent_gate_config_error"
CATEGORY_PROTECTED_COMMIT = "agent_gate_protected_commit"
CATEGORY_GATED_MERGE = "agent_gate_gated_merge"
CATEGORY_GATED_REF = "agent_gate_gated_ref"
CATEGORY_GATED_APPROVE = "agent_gate_gated_approve"
CATEGORY_PROTECTED_WRITE = "agent_gate_protected_write"
CATEGORY_GH_ALIAS = "agent_gate_gh_alias"

PROTECTED_BRANCHES = frozenset({"main", "development"})


# ---------------------------------------------------------------------------
# Loader: policy.toml / detected.toml
# ---------------------------------------------------------------------------

_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_TOP_KEYS = {"version", "gated", "protected"}
_GATED_KEYS = {"repos", "ruleset_names"}
_PROTECTED_KEYS = {"repo", "mode", "paths"}
_DETECTED_TOP_KEYS = {"version", "repos"}
_DETECTED_ENTRY_KEYS = {"detected_at"}
_MODES = ("deny", "flag")


class PolicyError(Exception):
    """policy.toml is unreadable or invalid."""


@dataclass(frozen=True)
class ProtectedPaths:
    repo: str
    mode: str  # "deny" | "flag"
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Policy:
    gated_repos: tuple[str, ...] = ()
    ruleset_names: tuple[str, ...] = ()
    protected: tuple[ProtectedPaths, ...] = ()


@dataclass(frozen=True)
class GateState:
    gate_dir: str
    policy: Policy | None  # None: policy.toml is invalid (see policy_error)
    policy_error: str | None  # "<file>: <error>"
    detected: frozenset[str]  # repo slugs from detected.toml (last good, add-only)
    # "<file>: <error>": detected.toml exists but never loaded in this process, so
    # `detected` is unknown (not empty); gated_repos() refuses
    detected_error: str | None = None


def gate_dir() -> Path:
    """$MCP_GIT_AGENT_GATE_DIR from the server's own environment, else ~/.config/agent-gate."""
    override = os.environ.get(GATE_DIR_ENV)
    if override:
        return Path(os.path.abspath(os.path.expanduser(override)))
    return Path.home() / ".config" / "agent-gate"


def _read_toml(path: Path) -> dict[str, Any] | None:
    """The parsed file, or None when it does not exist."""
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot parse: {exc}") from exc


def _check_keys(table: dict[str, Any], allowed: set[str], what: str) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise PolicyError(f"unknown key(s) {unknown} in {what}")


def _str_list(value: Any, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise PolicyError(f"{what} must be a list of strings")
    return tuple(value)


def normalize_slug(value: str) -> str:
    """The comparison form of a repo slug or ruleset name: stripped and lowercased."""
    return value.strip().lower()


def _slug(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _SLUG_RE.fullmatch(value.strip()):
        raise PolicyError(f'{what} must be an "owner/repo" string, got {value!r}')
    return normalize_slug(value)


def _check_version(data: dict[str, Any]) -> None:
    if "version" not in data:
        raise PolicyError("missing required key 'version'")
    version = data["version"]
    if isinstance(version, bool) or not isinstance(version, int):
        raise PolicyError(f"'version' must be an integer, got {version!r}")
    if version != 1:
        raise PolicyError(f"unsupported version {version} (this reader understands 1)")


def _parse_gated(data: dict[str, Any]) -> tuple[tuple[str, ...], tuple[str, ...]]:
    gated = data.get("gated", {})
    if not isinstance(gated, dict):
        raise PolicyError("[gated] must be a table")
    _check_keys(gated, _GATED_KEYS, "[gated]")
    repos = tuple(
        _slug(r, "[gated] repos entry") for r in _str_list(gated.get("repos", []), "[gated] repos")
    )
    names = _str_list(gated.get("ruleset_names", []), "[gated] ruleset_names")
    return repos, tuple(normalize_slug(n) for n in names)


def _check_rel_glob(path: str, what: str) -> None:
    if not path:
        raise PolicyError(f"{what}: empty path")
    if path.startswith(("/", "~")):
        raise PolicyError(f"{what}: {path!r} must be repo-relative, not absolute")
    if ".." in path.split("/"):
        raise PolicyError(f"{what}: {path!r} must not contain '..'")


def _parse_protected_entry(entry: dict[str, Any], what: str) -> ProtectedPaths:
    _check_keys(entry, _PROTECTED_KEYS, what)
    missing = sorted(_PROTECTED_KEYS - set(entry))
    if missing:
        raise PolicyError(f"{what} is missing required key(s) {missing}")
    repo = _slug(entry["repo"], f"{what} repo")
    mode = entry["mode"]
    if not isinstance(mode, str) or mode not in _MODES:
        raise PolicyError(f"{what} mode must be 'deny' or 'flag', got {mode!r}")
    paths = _str_list(entry["paths"], f"{what} paths")
    if not paths:
        raise PolicyError(f"{what} paths must not be empty")
    for p in paths:
        _check_rel_glob(p, f"{what} paths")
    return ProtectedPaths(repo, mode, paths)


def _parse_protected(data: dict[str, Any]) -> tuple[ProtectedPaths, ...]:
    raw = data.get("protected", [])
    if not isinstance(raw, list) or not all(isinstance(e, dict) for e in raw):
        raise PolicyError("[[protected]] must be an array of tables")
    return tuple(_parse_protected_entry(e, f"[[protected]] #{i + 1}") for i, e in enumerate(raw))


def _parse_policy(path: Path) -> Policy:
    """The v1 policy; a missing file is an empty (valid) policy. Raises PolicyError."""
    data = _read_toml(path)
    if data is None:
        return Policy()
    _check_keys(data, _TOP_KEYS, "top level")
    _check_version(data)
    repos, names = _parse_gated(data)
    return Policy(repos, names, _parse_protected(data))


def _parse_detected(path: Path) -> frozenset[str] | None:
    """Slugs in detected.toml (as mcp-git writes it: optional `version = 1`, then
    [repos."owner/repo"] detected_at = "<str>"); None when the file is missing.
    Raises PolicyError when it is unreadable, empty or invalid."""
    data = _read_toml(path)
    if data is None:
        return None
    if not data:
        raise PolicyError("empty file")
    _check_keys(data, _DETECTED_TOP_KEYS, "top level")
    if "version" in data:  # absent only in older files that hold just [repos]
        _check_version(data)
    if "repos" not in data:  # a file without [repos] would silently drop every detected repo
        raise PolicyError("missing required table [repos]")
    repos = data["repos"]
    if not isinstance(repos, dict):
        raise PolicyError("[repos] must be a table")
    slugs: set[str] = set()
    for slug, entry in repos.items():
        if not isinstance(entry, dict):
            raise PolicyError(f"[repos.{slug!r}] must be a table")
        _check_keys(entry, _DETECTED_ENTRY_KEYS, f"[repos.{slug!r}]")
        if not isinstance(entry.get("detected_at"), str):
            raise PolicyError(f"[repos.{slug!r}] detected_at must be a string")
        slugs.add(_slug(slug, "[repos] key"))
    return frozenset(slugs)


# Reload by stat signature on every evaluate (thread-safe), like rules.py.
_cache_lock = threading.Lock()
_cache: dict[str, tuple[tuple[Any, ...], GateState]] = {}
_last_detected: dict[str, frozenset[str]] = {}


def _stat_sig(path: Path) -> tuple[Any, ...] | None:
    try:
        st = path.stat()
    except FileNotFoundError:
        return None
    except OSError as exc:  # unreadable: the parse reports it
        return ("error", str(exc))
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _load(base: Path) -> GateState:
    policy_path = base / POLICY_FILE
    policy: Policy | None
    try:
        policy, error = _parse_policy(policy_path), None
    except PolicyError as exc:
        policy, error = None, f"{policy_path}: {exc}"
    key = str(base)
    previous = _last_detected.get(key)
    detected_error: str | None = None
    try:
        parsed = _parse_detected(base / DETECTED_FILE)
    except PolicyError as exc:
        parsed = None
        if previous is None:  # corrupt and never loaded: the detected set is unknown
            detected_error = f"{base / DETECTED_FILE}: {exc}"
    # add-only: a parse that drops a known slug is a truncated write, not a removal
    if parsed is not None and (previous is None or previous <= parsed):
        _last_detected[key] = detected = parsed
    else:
        detected = previous if previous is not None else frozenset()
    return GateState(key, policy, error, detected, detected_error)


class GateStateError(Exception):
    """The gate state cannot be trusted: callers must treat it as DENY."""


def gated_repos() -> frozenset[str]:
    """Normalised slugs of gated repos: [gated].repos plus detected.toml.

    Raises GateStateError when policy.toml is invalid or detected.toml is corrupt with no
    last-good set; callers must refuse (DENY) rather than treat the set as empty."""
    state = current_state()
    if state.policy is None:
        raise GateStateError(state.policy_error or "policy.toml is invalid")
    if state.detected_error is not None:
        raise GateStateError(state.detected_error)
    return frozenset(state.policy.gated_repos) | state.detected


def current_state() -> GateState:
    """The loaded gate state, reloaded when policy.toml or detected.toml changes."""
    base = gate_dir()
    key = str(base)
    sig = (_stat_sig(base / POLICY_FILE), _stat_sig(base / DETECTED_FILE))
    with _cache_lock:
        hit = _cache.get(key)
        if hit is not None and hit[0] == sig:
            return hit[1]
        state = _load(base)
        _cache[key] = (sig, state)
        return state


# ---------------------------------------------------------------------------
# Command scan
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateVerdict:
    category: str
    reason: str


_MAX_DEPTH = 4
_DYNAMIC_CHARS = "$`*?[{"
_ASSIGN_RE = re.compile(r"^([A-Za-z_]\w*)=(.*)$", re.DOTALL)
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_SUBST_MARKERS = ("$(", "`")
_GIT_HINT_RE = re.compile(r"\bgit\b")
_PUSH_HINT_RE = re.compile(r"\bpush\b")

# Verbs that only read their path arguments (their redirects are still checked).
_READ_ONLY_VERBS = frozenset(
    {
        "cat", "ls", "head", "tail", "grep", "egrep", "fgrep", "rg", "stat", "less", "more",
        "wc", "file", "sha256sum", "sha1sum", "sha512sum", "md5sum", "b2sum", "cksum", "diff",
        "cmp", "du", "realpath", "readlink", "tree", "bat", "od", "xxd", "hexdump", "strings",
        "nl", "basename", "dirname", "test", "[", "echo", "printf", "pwd", "jq", "cd", "pushd",
        "popd",
    }
)  # fmt: skip
# Writing to an ANCESTOR of the gate dir: these remove/alter it as a whole...
_DESTRUCTIVE_VERBS = frozenset({"rm", "rmdir", "unlink", "shred", "chmod", "chown", "chgrp", "mv"})
# ...these may create/replace it (when a source is named like it, or copies contents).
_COPY_INTO_VERBS = frozenset({"cp", "install", "ln", "rsync", "mv"})


@dataclass(frozen=True)
class _RepoInfo:
    root: str  # the work-tree root (the directory holding .git)
    git_dir: Path | None  # None: a .git file that cannot be followed
    slugs: frozenset[str] | None  # resolve_slugs(); None is UNKNOWN


@dataclass
class _Ctx:
    cwd: str
    env: dict[str, str]
    gate_paths: tuple[str, ...]  # normpath and realpath of the gate dir
    forms: tuple[str, ...]  # strings that name the gate dir (absolute, ~, $HOME)
    homes: tuple[str, ...]
    gate_name: str
    findings: dict[str, str] = field(default_factory=dict)
    any_push: str | None = None
    deny_repos: frozenset[str] = frozenset()  # repos with a mode = "deny" [[protected]] entry
    policy_error: str | None = None  # policy.toml is invalid
    config_touched: str | None = None  # an earlier part of the command may change git config
    gated: frozenset[str] = frozenset()  # gated_repos(): [gated].repos plus detected.toml
    gate_error: str | None = None  # the gated set is unknown (invalid policy, corrupt detected)
    deny_globs: dict[str, tuple[re.Pattern[str], ...]] = field(default_factory=dict)
    deny_prefixes: dict[str, tuple[tuple[str, ...], ...]] = field(default_factory=dict)
    flag_globs: dict[str, tuple[re.Pattern[str], ...]] = field(default_factory=dict)
    flag_prefixes: dict[str, tuple[tuple[str, ...], ...]] = field(default_factory=dict)
    flag_notes: list[str] = field(default_factory=list)  # advisory only, never a verdict
    dir_roots: dict[str, str | None] = field(default_factory=dict)  # dir -> work-tree root
    repos: dict[str, _RepoInfo] = field(default_factory=dict)  # root -> repo info
    gh_named: bool = False  # the command line has a `gh` word (dynamic dispatch may run gh)
    gh_guessing: int = 0  # > 0: scanning text only guessed to be code (a hint word)
    gh_config_dirs: frozenset[str] = frozenset()  # GH_CONFIG_DIR values (env, command text)
    # gh calls parsed + judged, per (argv, target) key: occurrence counts (round 4, H7)
    gh_parsed: Counter[tuple[Any, ...]] = field(default_factory=Counter)
    # gh calls recovered from text, per (argv, target) key: [argv, contexts, occurrences];
    # contexts: every distinct (dirs, GH_REPO view) the call was recovered in
    gh_recovered: dict[tuple[Any, ...], list[Any]] = field(default_factory=dict)
    # the GH_REPO views the variables had at earlier points of the command a whole-text walk
    # is judging (the walk itself sees the variables as the command left them)
    gh_walk_sessions: list[dict[str, str]] = field(default_factory=list)
    gh_walk_total: int = 0  # recovered occurrences seen, repeats included
    gh_walk_overflow: bool = False  # more distinct recovered calls than are remembered
    cwd_stable: bool = True  # the request never changes directory (_CWD_CHANGE_RE)
    exemption_poisoned: str | None = None  # why interpreter scripts are not exempt (#242)

    @property
    def commit_gated(self) -> bool:
        """Protected git verbs can be refused: a deny rule exists or the policy is invalid."""
        return bool(self.deny_repos) or self.policy_error is not None

    @property
    def merge_gated(self) -> bool:
        """Merge / ref routes can be refused: a gated repo exists or the state is untrusted."""
        return bool(self.gated) or self.gate_error is not None

    def hit(self, category: str, reason: str) -> None:
        self.findings.setdefault(category, reason)

    def inside(self, path: str) -> bool:
        return any(path == g or path.startswith(g.rstrip("/") + "/") for g in self.gate_paths)

    def child_under(self, path: str) -> str | None:
        """The gate path component directly below `path`, when `path` is an ancestor."""
        prefix = path.rstrip("/") + "/"
        for g in self.gate_paths:
            if g.startswith(prefix):
                return g[len(prefix) :].split("/")[0]
        return None

    def mentions(self, text: str) -> bool:
        return any(f in text for f in self.forms)

    @property
    def gate(self) -> str:
        return self.gate_paths[0]


def _make_ctx(cwd: str, env: dict[str, str], base: Path) -> _Ctx:
    absolute = os.path.normpath(os.path.abspath(base))
    paths = tuple(dict.fromkeys((absolute, os.path.realpath(absolute))))
    homes = tuple(dict.fromkeys(h for h in (env.get("HOME"), os.path.expanduser("~")) if h))
    forms = list(paths)
    for home in homes:
        for h in dict.fromkeys((os.path.normpath(home), os.path.realpath(home))):
            prefix = h.rstrip("/") + "/"
            for g in paths:
                if g.startswith(prefix):
                    rel = g[len(prefix) :]
                    forms += [f"~/{rel}", f"$HOME/{rel}", f"${{HOME}}/{rel}"]
    return _Ctx(
        cwd=os.path.normpath(os.path.abspath(cwd)),
        env=env,
        gate_paths=paths,
        forms=tuple(dict.fromkeys(forms)),
        homes=homes,
        gate_name=os.path.basename(absolute),
    )


def _is_dynamic(word: str) -> bool:
    return any(c in word for c in _DYNAMIC_CHARS)


def _expansions(word: str, ctx: _Ctx) -> list[str]:
    """`word` with a leading ~ / $HOME / ${HOME} expanded (one form per known home)."""
    for prefix in ("${HOME}", "$HOME", "~"):
        if word == prefix or word.startswith(prefix + "/"):
            return [h + word[len(prefix) :] for h in ctx.homes]
    if word.startswith("~"):
        return [os.path.expanduser(word)]
    return [word]


def _expand_one(word: str, ctx: _Ctx) -> str:
    return _expansions(word, ctx)[0]


def _abs_forms(word: str, roots: list[str]) -> list[str]:
    joined = [word] if word.startswith("/") else [os.path.join(r, word) for r in roots]
    out: list[str] = []
    for j in joined:
        out.append(os.path.normpath(j))
        try:
            out.append(os.path.realpath(j))
        except (ValueError, OSError):
            continue
    return out


def _could_land(word: str, roots: list[str], unknown_dir: bool, ctx: _Ctx) -> bool:
    """A target that cannot be resolved statically may still land in the gate dir.

    A literal gate-dir component counts; so does a shape whose expansions could spell the
    gate dir or its policy/detected files. A bare `$F` / `$(..)` could be anything and is
    left to path_guard (T3, approval-proof)."""
    if ctx.gate_name in [c for c in word.split("/") if c]:
        return True
    if _PURE_VAR_RE.fullmatch(word) or _DYNAMIC_PIECE_RE.fullmatch(word):
        return False
    parts = _DYNAMIC_PIECE_RE.split(word)
    body = "".join(".*" if i % 2 else re.escape(p) for i, p in enumerate(parts))
    if word.startswith("/") or _DYNAMIC_PIECE_RE.match(word):
        prefixes = [""]
    elif any(ctx.inside(r) for r in roots):
        return True
    else:
        prefixes = [re.escape(r.rstrip("/") + "/") for r in roots]
        if unknown_dir:
            prefixes.append(".*/")
    probes = [p for g in ctx.gate_paths for p in (g, f"{g}/{POLICY_FILE}", f"{g}/{DETECTED_FILE}")]
    return any(re.fullmatch(pre + body, p, re.DOTALL) for pre in prefixes for p in probes)


def _lands(target: str, roots: list[str], unknown_dir: bool, ctx: _Ctx) -> bool:
    """True when `target` (relative to any root) resolves into the gate dir, or could."""
    if not target:
        return False
    for word in _expansions(target, ctx):
        if _is_dynamic(word) or (unknown_dir and not word.startswith("/")):
            if _could_land(word, roots, unknown_dir, ctx):
                return True
            continue
        if any(ctx.inside(p) for p in _abs_forms(word, roots)):
            return True
    return False


def _ancestor_child(target: str, roots: list[str], ctx: _Ctx) -> str | None:
    for word in _expansions(target, ctx):
        if _is_dynamic(word):
            continue
        for p in _abs_forms(word, roots):
            child = ctx.child_under(p)
            if child is not None:
                return child
    return None


def _source_could_be(source: str, child: str, verb: str) -> bool:
    """A copy source that would create/replace `child` in the destination directory."""
    if source in (".", "./") or source.endswith("/.") or (verb == "rsync" and source.endswith("/")):
        return True  # copies the directory's contents
    name = os.path.basename(source.rstrip("/"))
    if _is_dynamic(name):
        parts = _DYNAMIC_PIECE_RE.split(name)
        rx = "".join(".*" if i % 2 else re.escape(p) for i, p in enumerate(parts))
        return re.fullmatch(rx, child) is not None
    return name == child


def _ancestor_reason(cp: CommandPaths, roots: list[str], ctx: _Ctx) -> str | None:
    """A write to an ancestor of the gate dir that removes, alters or replaces it."""
    verb = cp.verb
    if verb not in _DESTRUCTIVE_VERBS | _COPY_INTO_VERBS:
        return None
    pos = _positional(cp.words)
    dest = _target_dir(cp.words) or (pos[-1] if pos else None)
    targets = list(cp.writes[len(cp.redirects) :])
    if dest is not None and verb in _COPY_INTO_VERBS:
        targets.append(dest)
    for t in dict.fromkeys(targets):
        child = _ancestor_child(t, roots, ctx)
        if child is None:
            continue
        if verb in _DESTRUCTIVE_VERBS and not (verb == "mv" and t == dest):
            return f"{verb} {t!r} removes or alters the agent gate dir {ctx.gate} (an ancestor)"
        if any(_source_could_be(s, child, verb) for s in pos if s != dest):
            return f"{verb} into {t!r} could create or replace the agent gate dir {ctx.gate}"
    return None


def _tar_extracts(words: list[str]) -> bool:
    if words and re.fullmatch(r"[A-Za-z]+", words[0]) and "x" in words[0]:
        return True  # old-style bundled letters: `tar xf a.tar`
    return any(
        w in ("--extract", "--get") or (w.startswith("-") and not w.startswith("--") and "x" in w)
        for w in words
    )


def _extract_reason(cp: CommandPaths, roots: list[str], ctx: _Ctx) -> str | None:
    """tar -x / unzip into (or above) the gate dir: archive members are not known."""
    if cp.verb in ("tar", "bsdtar"):
        if not _tar_extracts(cp.words):
            return None
        dests = list(cp.writes[len(cp.redirects) :])
    elif cp.verb == "unzip":
        dests = [cp.words[i + 1] for i, w in enumerate(cp.words[:-1]) if w == "-d"]
    else:
        return None
    if dests:
        paths = [p for d in dests for w in _expansions(d, ctx) for p in _abs_forms(w, roots)]
    else:
        paths = list(roots)
    for p in paths:
        if ctx.inside(p) or ctx.child_under(p) is not None:
            return f"{cp.verb} extracts into {p}, which holds the agent gate dir {ctx.gate}"
    return None


def _word_candidates(word: str) -> list[str]:
    """Path-like parts of an argument word: itself, or the value of opt=value / of=path."""
    out = [] if word.startswith("-") else [word]
    if "=" in word:
        out.append(word.split("=", 1)[1])
    return out


def _check_write(
    cp: CommandPaths, words: list[str], roots: list[str], unknown_dir: bool, ctx: _Ctx
) -> None:
    label = cp.verb or "redirect"
    for t in cp.writes:
        if _lands(t, roots, unknown_dir, ctx):
            ctx.hit(CATEGORY_WRITE, f"{label} writes {t!r} under the agent gate dir {ctx.gate}")
            return
    reason = _ancestor_reason(cp, roots, ctx) or _extract_reason(cp, roots, ctx)
    if reason:
        ctx.hit(CATEGORY_WRITE, reason)
        return
    substituted = any(m in w for w in words for m in _SUBST_MARKERS)
    if cp.verb in _READ_ONLY_VERBS and not substituted:
        return
    for w in words:
        if ctx.mentions(w) or any(_lands(c, roots, unknown_dir, ctx) for c in _word_candidates(w)):
            ctx.hit(
                CATEGORY_WRITE,
                f"{label} (not a read-only verb) names {w!r} under the agent gate dir {ctx.gate}",
            )
            return


# --- protected shell writes (agent-gate PR2) -----------------------------------

_MERGE_HINT = "; the owner merges gated repos by hand"
_WRITE_HINT = (
    "; protected by ~/.config/agent-gate/policy.toml, break-glass is the owner editing it by hand"
)
_MATCH_ALL = re.compile(r".+")
# verbs whose directory target also receives or loses everything beneath it
_PROBE_VERBS = _DESTRUCTIVE_VERBS | _COPY_INTO_VERBS | {"unzip", "tar", "bsdtar"}
_PROBE = "__gate_probe__"  # a hypothetical child: a directory target covers what lands in it
# writers that cp.writes does not model: a literal path they name is a write target
_EDITOR_VERBS = frozenset(
    {"vim", "vi", "nvim", "nano", "emacs", "ed", "ex", "pico", "micro", "joe", "gedit", "kate"}
)
_WILDCARD_CAP = 5000  # expansions examined per wildcard word
_PATH_TOKEN_RE = re.compile(r"[^\s'\"`()\[\],;=<>|&:]+")
_QUOTED_CODE_CHARS = frozenset(" \t\n'\"()")


def _deny_globs(policy: Policy) -> dict[str, tuple[re.Pattern[str], ...]]:
    """Compiled globs of the mode = "deny" entries, pooled per repo. A glob that cannot be
    compiled protects the whole repo (fail closed)."""
    out: dict[str, list[re.Pattern[str]]] = {}
    for entry in policy.protected:
        if entry.mode != "deny":
            continue
        compiled = out.setdefault(entry.repo, [])
        for path in entry.paths:
            try:
                compiled.append(policy_globs.compile_glob(path))
            except ValueError:
                compiled.append(_MATCH_ALL)
    return {repo: tuple(pats) for repo, pats in out.items()}


def _flag_globs(policy: Policy) -> dict[str, tuple[re.Pattern[str], ...]]:
    """Compiled globs of the policy.toml mode = "flag" entries, pooled per repo. Advisory
    only: a glob that cannot be compiled is skipped (it never blocks anything)."""
    out: dict[str, list[re.Pattern[str]]] = {}
    for entry in policy.protected:
        if entry.mode != "flag":
            continue
        for path in entry.paths:
            try:
                out.setdefault(entry.repo, []).append(policy_globs.compile_glob(path))
            except ValueError:
                continue
    return {repo: tuple(pats) for repo, pats in out.items()}


def _work_tree_root(directory: str) -> str | None:
    """The nearest ancestor (or `directory`) holding a .git dir or .git file."""
    for cand in (Path(directory), *Path(directory).parents):
        dot = cand / ".git"
        if dot.is_dir() or dot.is_file():
            return str(cand)
    return None


def _git_dir_of(root: str) -> Path | None:
    dot = Path(root) / ".git"
    if dot.is_dir():
        return dot
    line = _read_first_line(dot)  # a worktree / submodule .git file
    if line and line.startswith("gitdir:"):
        return Path(os.path.normpath(os.path.join(root, line[len("gitdir:") :].strip())))
    return None


def _repo_info(path: str, ctx: _Ctx) -> _RepoInfo | None:
    """The repo holding `path` (which may not exist yet): found from the deepest existing
    directory, cached per directory and per root for the whole evaluate call."""
    directory = path
    while not os.path.isdir(directory):
        parent = os.path.dirname(directory)
        if parent == directory:
            return None
        directory = parent
    if directory not in ctx.dir_roots:
        ctx.dir_roots[directory] = _work_tree_root(directory)
    root = ctx.dir_roots[directory]
    if root is None:
        return None
    if root not in ctx.repos:
        git_dir = _git_dir_of(root)
        ctx.repos[root] = _RepoInfo(root, git_dir, resolve_slugs(git_dir))
    return ctx.repos[root]


def _in_git_dir(path: str, rel: str, info: _RepoInfo) -> bool:
    if rel == ".git" or rel.startswith(".git/"):
        return True
    if info.git_dir is None:
        return False
    real, git = os.path.realpath(path), os.path.realpath(info.git_dir)
    return real == git or real.startswith(git.rstrip("/") + "/")


def _deny_prefixes(policy: Policy, mode: str = "deny") -> dict[str, tuple[tuple[str, ...], ...]]:
    """Per repo of the given mode: the normalised segments of every glob (wildcard segments
    kept). An uncompilable glob is ("**",): it covers the whole repo."""
    out: dict[str, list[tuple[str, ...]]] = {}
    for entry in policy.protected:
        if entry.mode != mode:
            continue
        items = out.setdefault(entry.repo, [])
        for path in entry.paths:
            try:
                policy_globs.compile_glob(path)
            except ValueError:
                items.append(("**",))
                continue
            items.append(tuple(policy_globs.normalize_repo_path(path).split("/")))
    return {repo: tuple(v) for repo, v in out.items()}


def _segment_matches(pattern: str, part: str) -> bool:
    try:
        return policy_globs.compile_glob(pattern).fullmatch(part) is not None
    except ValueError:
        return True  # cannot tell: assume it matches (fail closed)


def _above_glob(globs: tuple[tuple[str, ...], ...], rel: str) -> bool:
    """Some deny glob could match a path at or beneath the directory `rel` (the repo root
    included): destroying or overwriting `rel` as a whole destroys protected files. Each
    directory segment of `rel` is matched against the glob's segment (wildcards included)."""
    parts = [s for s in policy_globs.normalize_repo_path(rel).split("/") if s]
    if not parts:
        return bool(globs)
    for segs in globs:
        for i, part in enumerate(parts):
            if i >= len(segs):
                break  # the glob matched an ancestor of rel: the direct match covers it
            if segs[i] == "**":
                return True
            if not _segment_matches(segs[i], part):
                break
        else:
            return True
    return False


def _protected_path(
    path: str, ctx: _Ctx, *, probe: bool, strict: bool, above: bool = False
) -> str | None:
    """Why a write to the absolute `path` is refused (None: allowed). `strict` also refuses
    a path inside a repo whose slug is unknown (a write target; a mere word is not).
    `above` marks a destructive / overwriting target: a directory over protected paths."""
    info = _repo_info(path, ctx)
    if info is None:
        return None
    if info.slugs is None:
        if strict:
            return f"{path!r} in a repo whose slug is unknown while deny rules exist"
        return None
    rel = os.path.relpath(path, info.root)
    for slug in sorted(info.slugs & ctx.deny_globs.keys()):
        if _in_git_dir(path, rel, info):
            return f"{path!r} in the .git dir of protected repo {slug}"
        globs = ctx.deny_globs[slug]
        if policy_globs.matches_any(globs, rel) or (
            probe and policy_globs.matches_any(globs, f"{rel}/{_PROBE}")
        ):
            return f"{path!r} matching a protected path of protected repo {slug}"
        if above and _above_glob(ctx.deny_prefixes.get(slug, ()), rel):
            return f"{path!r} is a directory over protected paths of protected repo {slug}"
    return None


def _probe_forms(word: str) -> list[str]:
    """The word itself, or with `*` / `?` standing in for a name; other dynamic words
    (variables, substitutions, braces, classes) are left to path_guard."""
    if not _is_dynamic(word):
        return [word]
    if any(c in word for c in "$`[{"):
        return []
    return [word.replace("*", "x").replace("?", "x")]


def _protected_target(
    word: str, roots: list[str], ctx: _Ctx, *, probe: bool, strict: bool, above: bool = False
) -> str | None:
    if not word:
        return None
    for expanded in _expansions(word, ctx):
        forms = [*_probe_forms(expanded), *_wildcard_matches(expanded, roots)]
        for form in forms:
            for path in _abs_forms(form, roots):  # lexical and realpath
                why = _protected_path(path, ctx, probe=probe, strict=strict, above=above)
                if why:
                    return why
    return None


def _wildcard_matches(word: str, roots: list[str]) -> list[str]:
    """The existing paths a `*` / `?` / `[..]` word expands to (as the shell would, in-process
    and without running anything), so a protected file the `x` stand-in misses is still seen."""
    if not any(c in word for c in "*?[") or any(c in word for c in "$`{"):
        return []
    out: list[str] = []
    for base in [word] if word.startswith("/") else [os.path.join(r, word) for r in roots]:
        try:
            out.extend(itertools.islice(glob.iglob(base), _WILDCARD_CAP))
        except (OSError, ValueError):
            continue
    return out


def _word_paths(word: str) -> list[str]:
    """Path-like parts of an argument word; code (-c one-liners) is split into tokens."""
    if _QUOTED_CODE_CHARS & set(word):
        return _PATH_TOKEN_RE.findall(word)
    return _word_candidates(word)


def _has_flag(options: list[str], letters: str, longs: tuple[str, ...]) -> bool:
    return any(
        o in longs or (not o.startswith("--") and any(c in o[1:] for c in letters)) for o in options
    )


def _find_roots(words: list[str]) -> list[str]:
    """The start points of a destructive `find` (`-delete`, `-exec rm|mv ...`); [] if not."""
    destructive = "-delete" in words or any(
        w in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(words)
        and words[i + 1].rsplit("/", 1)[-1] in ("rm", "mv", "shred", "unlink", "rmdir")
        for i, w in enumerate(words)
    )  # fmt: skip
    if not destructive:
        return []
    roots: list[str] = []
    i = 0
    while i < len(words):
        w = words[i]
        if w in ("-H", "-L", "-P") or re.fullmatch(r"-O\d?", w):  # global options
            i += 1
            continue
        if w == "-D" and i + 1 < len(words):  # -D debugopts
            i += 2
            continue
        if w.startswith(("-", "(", "!")) and w != "-":
            break
        roots.append(w)
        i += 1
    return roots or ["."]


def _destructive_targets(cp: CommandPaths) -> list[str]:
    """Targets the command destroys or overwrites as a whole directory: rm -r, mv (sources
    and destination), chmod/chown -R, cp -r / rsync --delete / tar -x / unzip destinations,
    `find ... -delete`."""
    verb, opts = cp.verb, cp.options
    own = cp.writes[len(cp.redirects) :]
    if verb == "mv":
        return own
    if verb == "rm":
        return own if _has_flag(opts, "rR", ("--recursive",)) else []
    if verb in ("chmod", "chown", "chgrp"):
        return own if _has_flag(opts, "R", ("--recursive",)) else []
    if verb in ("cp", "install"):
        return own if _has_flag(opts, "rRa", ("--recursive", "--archive")) else []
    if verb == "rsync":
        delete = any(w.startswith("--delete") for w in cp.words)
        return _positional(cp.words)[-1:] if delete else []
    if verb == "unzip":
        return own
    if verb in ("tar", "bsdtar"):
        return (own or ["."]) if _tar_extracts(cp.words) else []
    if verb == "find":
        return _find_roots(cp.words)
    return []


def _copy_children(cp: CommandPaths) -> list[str]:
    """`dest/<source name>` for a copy-like verb: a source copied into a directory creates a
    child there, which a protected glob may match although it does not match the probe."""
    if cp.verb not in _COPY_INTO_VERBS:
        return []
    pos = _positional(cp.words)
    dest = _target_dir(cp.words) or (pos[-1] if pos else None)
    if dest is None:
        return []
    out: list[str] = []
    for source in pos:
        name = os.path.basename(source.rstrip("/"))
        if source != dest and name not in ("", ".", ".."):
            out.append(f"{dest.rstrip('/') or '/'}/{name}")
    return out


def _note_flagged(
    target: str, roots: list[str], ctx: _Ctx, *, probe: bool, above: bool = False
) -> None:
    """Record an advisory note when the write `target` is in a mode = "flag" protected path
    (policy.toml). Only actual write targets come here, never a path a verb merely names."""
    for expanded in _expansions(target, ctx):
        forms = [*_probe_forms(expanded), *_wildcard_matches(expanded, roots)]
        for form in forms:
            for path in _abs_forms(form, roots):
                info = _repo_info(path, ctx)
                if info is None or info.slugs is None:
                    continue
                rel = os.path.relpath(path, info.root)
                for slug in sorted(info.slugs & ctx.flag_globs.keys()):
                    globs = ctx.flag_globs[slug]
                    if (
                        policy_globs.matches_any(globs, rel)
                        or (probe and policy_globs.matches_any(globs, f"{rel}/{_PROBE}"))
                        or (above and _above_glob(ctx.flag_prefixes.get(slug, ()), rel))
                    ):
                        note = (
                            f"agent-gate: {rel} in {slug} is a flagged protected path (mode=flag)"
                        )
                        if note not in ctx.flag_notes:
                            ctx.flag_notes.append(note)
                        return


@dataclass(frozen=True)
class _InterpreterOpts:
    """The options an interpreter accepts before its script operand. Anything not listed
    (-c, -e, -m, -r, -i, -p, -n, ... and every unknown option) means no script is identified."""

    zero: frozenset[str]  # single-letter flags without a value (may be bundled)
    value: frozenset[str]  # single-letter options taking a value (attached or next word)
    long_zero: frozenset[str] = frozenset()
    long_value: frozenset[str] = frozenset()


def _opts(
    zero: str, value: str = "", long_zero: str = "", long_value: str = ""
) -> _InterpreterOpts:
    return _InterpreterOpts(
        frozenset(zero),
        frozenset(value),
        frozenset(long_zero.split()),
        frozenset(long_value.split()),
    )


_PYTHON_OPTS = _opts("BdEIOPqRsSuvxb", "WX")
_SHELL_OPTS = _opts(
    "euxvfBCnhl", "oO", "--norc --noprofile --posix --login --noediting", "--rcfile --init-file"
)
_INTERPRETER_OPTS: dict[str, _InterpreterOpts] = {
    "node": _opts(
        "",
        "r",
        "--no-warnings --trace-warnings --enable-source-maps --use-strict",
        "--require --import --loader",
    ),
    "perl": _opts("wWXTt", "I"),
    "ruby": _opts("wWdv0123", "Ir"),
    "php": _opts("nqC", "dc"),
    "lua": _opts("EW"),
    **dict.fromkeys(("bash", "sh", "zsh", "dash"), _SHELL_OPTS),
}
_PYTHON_VERB_RE = re.compile(r"python(?:3(?:\.\d+)?)?$")


def _option_step(opts: _InterpreterOpts, word: str) -> int | None:
    """Words consumed by the option `word` (1, or 2 when its value is the next word); None
    when it is not a known option."""
    if word.startswith("--"):
        name = word.split("=", 1)[0]
        if word in opts.long_zero:
            return 1
        if name in opts.long_value:
            return 1 if "=" in word else 2
        return None
    for j, letter in enumerate(word[1:], start=1):
        if letter in opts.value:
            return 1 if j + 1 < len(word) else 2
        if letter not in opts.zero:
            return None
    return 1


_SCRIPT_TRUSTED_DIRS = frozenset({"/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin"})
_BARE_WORD_RE = re.compile(r"[A-Za-z0-9_.+-]+")


def _trusted_interpreter_word(word: str) -> bool:
    """The command word as written names a PATH-resolved bare interpreter or one literally in
    a system bin dir. Symlinks are not followed; relative, `..`, expansion and other-dir
    forms are not trusted (a basename alone proves nothing: `/tmp/python3` may be tee)."""
    if "/" not in word:
        return _BARE_WORD_RE.fullmatch(word) is not None
    if not word.startswith("/") or ".." in word.split("/"):
        return False
    directory, _, name = word.rpartition("/")
    directory = re.sub(r"/{2,}", "/", directory).rstrip("/") or "/"
    return (
        bool(name)
        and _BARE_WORD_RE.fullmatch(name) is not None
        and (directory in _SCRIPT_TRUSTED_DIRS)
    )


def _script_operand_index(verb: str, words: list[str], verb_word: str = "") -> int | None:
    """Index in `words` of the script an interpreter runs (its first non-option operand), or
    None when `verb` is no known interpreter, `verb_word` (the command word as written) is
    not a trusted interpreter path, the script comes from stdin / -c / -e / -m, or an option
    is unknown (fail closed: nothing is exempted)."""
    if not _trusted_interpreter_word(verb_word):
        return None
    opts = _PYTHON_OPTS if _PYTHON_VERB_RE.match(verb) else _INTERPRETER_OPTS.get(verb)
    if opts is None:
        return None
    i = 0
    while i < len(words):
        word = words[i]
        if word == "-":
            return None
        if not word.startswith("-"):
            return i
        step = _option_step(opts, word)
        if step is None:
            return None
        i += step
    return None


_INJECTION_NAMES = [
    *("PATH", "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "IFS"),
    *("PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "PYTHONINSPECT", "PYTHONUSERBASE"),
    *("PYTHONSAFEPATH", "PERL5OPT", "PERL5LIB", "PERLLIB", "PERL5DB", "RUBYOPT", "RUBYLIB"),
    *("NODE_OPTIONS", "NODE_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"),
    *("PYTHONPYCACHEPREFIX", "NODE_V8_COVERAGE", "PHPRC", "PHP_INI_SCAN_DIR", "LUA_INIT"),
    *("LUA_INIT_5_[0-9]", "LUA_PATH", "LUA_CPATH"),
]
# variables that make an interpreter run code at startup; one present in the request env
# poisons the exemption (PATH-like search variables are not checked there: always set)
_ENV_INJECTION_NAMES = frozenset(
    {
        *("BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND"),
        *("PYTHONSTARTUP", "PYTHONHOME", "PYTHONINSPECT", "PERL5OPT", "PERL5DB", "RUBYOPT"),
        *("NODE_OPTIONS", "LD_PRELOAD", "LD_AUDIT", "PHPRC", "PHP_INI_SCAN_DIR", "LUA_INIT"),
    }
)
# indirect assignment: `read PATH`, `printf -v PATH`, `mapfile PATH`, `unset PATH`, `${PATH:=x}`
_INDIRECT_ASSIGN_RE = re.compile(
    r"(?<![\w$./-])(?:read|printf|mapfile|readarray|getopts|unset)(?![\w./-])[^;|&\n]*"
    r"(?<![\w$])(?:" + "|".join(_INJECTION_NAMES) + r")(?!\w)"
    r"|\$\{(?:" + "|".join(_INJECTION_NAMES) + r")(?::?[=])"
)
# any assignment (prefix, export, declare, env VAR=, nested in quotes) of an injection name, or
# of a name built by expansion (`$N=x`)
_INJECTION_ASSIGN_RE = re.compile(
    r"(?<![\w$])(?:" + "|".join(_INJECTION_NAMES) + r"|BASH_FUNC_\w*)\+?=|[$`][^\s=;|&]*="
)
_FUNC_DEF_RE = re.compile(r"[\w.:@+-]+\s*\(\s*\)|(?<![\w./-])function\s")
_REBIND_RE = re.compile(
    r"(?<![\w./$-])(?:alias|unalias|hash|enable|builtin|source|eval)(?![\w./-])"
)
_REBIND_VERBS = frozenset({".", "set"})
_DECLARE_VERBS = frozenset({"declare", "typeset", "local", "readonly"})


def _env_resets(words: list[str]) -> bool:
    """`env -i` / `env -u` / `env --unset` (before the command it runs)."""
    for k, word in enumerate(words):
        if word.rsplit("/", 1)[-1] != "env":
            continue
        for opt in words[k + 1 :]:
            if not opt.startswith("-") and "=" not in opt:
                break
            if re.match(r"-[A-Za-z]*[iu]|--(?:ignore-environment|unset)", opt):
                return True
    return False


def _exemption_poisoned(command: str, env: dict[str, str] | None = None) -> str | None:
    """Why the script-operand exemption must be off for the whole command: something in it
    (or in the request env) can rebind command lookup or inject code into an interpreter
    (functions, aliases, PATH or loader / interpreter variables). Unparseable text counts as
    poisoned."""
    if env:
        for name in sorted(_ENV_INJECTION_NAMES.intersection(env)):
            if env[name]:
                return f"the environment sets {name}"
    tokens = _tokenize(command)
    if tokens is None:
        return "the command could not be parsed"
    if _FUNC_DEF_RE.search(command):
        return "it defines a shell function"
    if _REBIND_RE.search(command):
        return "it can rebind command lookup (alias, hash, source, eval, ...)"
    if _INJECTION_ASSIGN_RE.search(command):
        return "it assigns PATH or an interpreter / loader variable"
    if _INDIRECT_ASSIGN_RE.search(command):
        return "it can assign PATH or an interpreter / loader variable indirectly"
    for words, _ in _split(tokens):
        if _env_resets(words):
            return "it resets the environment (env -i / -u)"
        stripped = _strip_prefix(words)
        verb = stripped[0].rsplit("/", 1)[-1] if stripped else ""
        if verb in _REBIND_VERBS:
            return f"it runs `{verb}`"
        if verb in _DECLARE_VERBS and any(
            w.startswith("-") and not w.startswith("--") and "f" in w for w in stripped[1:]
        ):
            return f"it runs `{verb} -f`"
    return None


def _check_protected_write(cp: CommandPaths, roots: list[str], ctx: _Ctx) -> None:
    """A write target in a deny repo's protected path or .git dir (an unknown repo too), or a
    non-read-only verb naming such a path (python -c, editors, rsync, patch, ...). Write
    targets in a mode = "flag" path only add an advisory note."""
    if not ctx.deny_globs and not ctx.flag_globs:
        return
    label = cp.verb or "redirect"
    probe = cp.verb in _PROBE_VERBS
    destructive = _destructive_targets(cp)
    extra = [t for t in (*destructive, *_copy_children(cp)) if t not in cp.writes]
    for target in [*cp.writes, *dict.fromkeys(extra)]:
        if ctx.deny_globs:
            why = _protected_target(
                target, roots, ctx, probe=probe, strict=True, above=target in destructive
            )
            if why:
                ctx.hit(CATEGORY_PROTECTED_WRITE, f"{label} writes {why}{_WRITE_HINT}")
                return
        if ctx.flag_globs:
            _note_flagged(target, roots, ctx, probe=probe, above=target in destructive)
    if not ctx.deny_globs:
        return
    if cp.verb in _READ_ONLY_VERBS or cp.verb == "git":  # git: PR3 verbs and analyze() targets
        return
    script_at = (
        None if ctx.exemption_poisoned else _script_operand_index(cp.verb, cp.words, cp.verb_word)
    )
    for index, word in enumerate(cp.words):
        if index == script_at:  # running a script is not a write to it
            continue
        for candidate in _word_paths(word):
            why = _protected_target(
                candidate, roots, ctx, probe=False, strict=cp.verb in _EDITOR_VERBS
            )
            if why:
                ctx.hit(
                    CATEGORY_PROTECTED_WRITE,
                    f"{label} (not a read-only verb) names {why}{_WRITE_HINT}",
                )
                return


# --- git push ---------------------------------------------------------------

# Global options that take a separate value (`--git-dir X`; the `=` form is handled apart).
_GIT_SEP_VALUE = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix"}
)
_PUSH_VALUE_OPTS = frozenset({"--repo", "--receive-pack", "--exec", "-o", "--push-option"})
_PUSH_ALL_OPTS = ("--all", "--mirror", "--branches")
_PUSH_CFG_RE = re.compile(r"^(?:push\.default|remote\..+\.(?:push|mirror))=", re.IGNORECASE)


@dataclass
class _GitInvocation:
    c_dirs: list[str] = field(default_factory=list)
    git_dir: str | None = None
    work_tree: str | None = None
    configs: list[str] = field(default_factory=list)
    config_envs: list[str] = field(default_factory=list)  # --config-env name=ENVVAR
    sub: str | None = None
    args: list[str] = field(default_factory=list)


def _record_git_opt(inv: _GitInvocation, name: str, value: str) -> None:
    if name == "-C":
        inv.c_dirs.append(value)
    elif name == "-c":
        inv.configs.append(value)
    elif name == "--config-env":
        inv.config_envs.append(value)
    elif name == "--git-dir":
        inv.git_dir = value
    elif name == "--work-tree":
        inv.work_tree = value


def _parse_git(args: list[str]) -> _GitInvocation:
    """git's global options (-C, --git-dir[=], --work-tree[=], -c k=v, --namespace[=],
    --exec-path=, ...) up to the subcommand. A missing value leaves sub None."""
    inv = _GitInvocation()
    i = 0
    while i < len(args):
        a = args[i]
        if a in _GIT_SEP_VALUE:
            if i + 1 >= len(args):
                return inv
            _record_git_opt(inv, a, args[i + 1])
            i += 2
            continue
        if a.startswith("--") and "=" in a:
            name, value = a.split("=", 1)
            _record_git_opt(inv, name, value)
        elif not (a.startswith("-") and len(a) > 1):
            inv.sub, inv.args = a, args[i + 1 :]
            return inv
        i += 1
    return inv


@dataclass
class _PushArgs:
    positionals: list[str] = field(default_factory=list)
    all_option: str | None = None
    repo: str | None = None  # the remote named by --repo (then every positional is a refspec)


def _is_repo_opt(name: str) -> bool:
    """`--repo`, or a unique prefix of it (git accepts --rep, --repo)."""
    return len(name) >= 5 and "--repo".startswith(name)


def _parse_push(args: list[str]) -> _PushArgs:
    out = _PushArgs()
    i, after_dd = 0, False
    while i < len(args):
        a = args[i]
        if after_dd or a == "-" or not a.startswith("-"):
            out.positionals.append(a)
        elif a == "--":
            after_dd = True
        elif a in _PUSH_VALUE_OPTS or (a.startswith("--") and "=" not in a and _is_repo_opt(a)):
            if _is_repo_opt(a) and i + 1 < len(args):
                out.repo = args[i + 1]
            i += 1
        elif a.startswith("--"):
            name = a.split("=", 1)[0]  # git accepts unique prefixes: --mir, --al
            if "=" in a and _is_repo_opt(name):
                out.repo = a.split("=", 1)[1]
            hit = next((o for o in _PUSH_ALL_OPTS if len(name) >= 4 and o.startswith(name)), None)
            out.all_option = out.all_option or hit
        elif a.endswith("o"):  # -o VALUE / -fo VALUE
            i += 1
        i += 1
    return out


def _refspec_dst(refspec: str) -> str | None:
    """The destination ref a refspec updates (None: a negative refspec)."""
    if refspec.startswith("^"):
        return None
    spec = refspec[1:] if refspec.startswith("+") else refspec
    if spec == ":":
        return ":"  # matching: every branch that exists on both sides
    if ":" in spec:
        src, dst = spec.split(":", 1)
        return dst or src
    return spec


def _protected_name(dst: str) -> str | None:
    name = dst
    if name.startswith("refs/heads/"):
        name = name[len("refs/heads/") :]
    elif name.startswith("heads/"):
        name = name[len("heads/") :]
    elif name.startswith("refs/"):
        return None
    return name if name in PROTECTED_BRANCHES else None


def _branch_from_git_dir(git_dir: Path) -> str | None:
    head = git_dir / "HEAD"
    if not head.is_file():
        common = _read_first_line(git_dir / "commondir")
        if not common:
            return None
        head = Path(os.path.join(git_dir, common)) / "HEAD"
    line = _read_first_line(head)
    if line and line.startswith("ref:"):
        ref = line[len("ref:") :].strip()
        if ref.startswith("refs/heads/"):
            return ref[len("refs/heads/") :]
    return None  # detached, unreadable or not a branch


def _git_dir_for_work_dir(start: str) -> Path | None:
    """The git dir of the repo holding `start`, found in-process (no git subprocess)."""
    if not os.path.isdir(start):
        return None
    real = Path(os.path.realpath(start))
    for d in (real, *real.parents):
        dot = d / ".git"
        if dot.is_dir():
            return dot
        if dot.is_file():
            line = _read_first_line(dot)
            if not line or not line.startswith("gitdir:"):
                return None
            return Path(os.path.join(d, line[len("gitdir:") :].strip()))
        if _is_git_structure(d):
            return d
    return None


def _resolve_git_dirs(
    inv: _GitInvocation, git_dir: str | None, dirs: list[str] | None, ctx: _Ctx
) -> list[Path | None] | None:
    """The git dir for every candidate repo dir (None inside: no repo there); None
    overall when the directory cannot be determined statically."""
    if dirs is None or any(_is_dynamic(c) for c in inv.c_dirs):
        return None
    if git_dir is not None and _is_dynamic(git_dir):
        return None
    out: list[Path | None] = []
    for d in dirs:
        repo = d
        for c in inv.c_dirs:
            repo = os.path.join(repo, _expand_one(c, ctx))
        if git_dir is None:
            out.append(_git_dir_for_work_dir(repo))
        else:
            out.append(Path(os.path.join(repo, _expand_one(git_dir, ctx))))
    return out


def _current_branches(
    inv: _GitInvocation, git_dir: str | None, dirs: list[str] | None, ctx: _Ctx
) -> list[str | None]:
    """The current branch for every candidate repo dir (None: cannot be determined)."""
    git_dirs = _resolve_git_dirs(inv, git_dir, dirs, ctx)
    if git_dirs is None:
        return [None]
    return [_branch_from_git_dir(g) if g is not None else None for g in git_dirs]


@dataclass
class _GitEnv:
    prefix: dict[str, str]  # VAR=value words before `git`
    session: dict[str, str]  # exported earlier in the command
    request: dict[str, str]  # the request env

    def get(self, name: str) -> str | None:
        for source in (self.prefix, self.session, self.request):
            if name in source:
                return source[name]
        return None


def _branch_reason(
    what: str, inv: _GitInvocation, genv: _GitEnv, dirs: list[str] | None, ctx: _Ctx
) -> str | None:
    git_dir = inv.git_dir if inv.git_dir is not None else genv.get("GIT_DIR")
    for branch in _current_branches(inv, git_dir, dirs, ctx):
        if branch is None:
            return f"{what}: the current branch cannot be determined (fail closed)"
        if branch in PROTECTED_BRANCHES:
            return f"{what} on branch {branch!r} pushes refs/heads/{branch}"
    return None


def _config_override(inv: _GitInvocation, genv: _GitEnv) -> str | None:
    for c in inv.configs:
        if _PUSH_CFG_RE.match(c):
            return f"-c {c}"
    for c in inv.config_envs:  # the value comes from an environment variable: not known
        return f"--config-env {c}"
    for name in (
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
    ):
        if genv.get(name) is not None:
            return f"{name} in the environment"
    return None


def _push_reason(
    inv: _GitInvocation, genv: _GitEnv, dirs: list[str] | None, ctx: _Ctx
) -> str | None:
    p = _parse_push(inv.args)
    if p.all_option:
        return f"git push {p.all_option} pushes every branch, including main/development"
    dynamic = [a for a in p.positionals if _is_dynamic(a)]
    if dynamic:
        return (
            f"git push argument {dynamic[0]!r} is not statically known (may name main/development)"
        )
    # with --repo the remote is already named, so every positional is a refspec
    refspecs = p.positionals if p.repo is not None else p.positionals[1:]
    remote = p.repo if p.repo is not None else (p.positionals[0] if p.positionals else None)
    for r in refspecs:
        dst = _refspec_dst(r)
        if dst == ":":
            return f"git push refspec {r!r} pushes every matching branch"
        if dst in ("HEAD", "@"):
            why = _branch_reason(f"git push {r}", inv, genv, dirs, ctx)
            if why:
                return why
        elif dst is not None and _protected_name(dst):
            return f"git push refspec {r!r} targets refs/heads/{_protected_name(dst)}"
    if refspecs:
        return None
    override = _config_override(inv, genv)
    if override:
        return f"git push without a refspec under {override} may push main/development"
    what = "git push without a refspec"
    return _branch_reason(what, inv, genv, dirs, ctx) or _bare_config_reason(
        what, inv, genv, dirs, ctx, remote
    )


_PUSH_DEFAULTS = frozenset({"", "simple", "current", "upstream", "tracking", "nothing"})
# push.default values under which branch.<cur>.merge decides the destination (unset = simple)
_UPSTREAM_DEFAULTS = frozenset({"", "simple", "upstream", "tracking"})


def _remote_push_risk(cfg: git_config.GitConfig, remote: str | None = None) -> str | None:
    """Risky remote.<name>.push / .mirror settings; only those of `remote` when the command
    names one (None: any remote may be the target)."""
    for key, value in cfg.entries:
        if not key.startswith("remote."):
            continue
        if remote is not None and key[len("remote.") :].rpartition(".")[0] != remote:
            continue
        name = key.rpartition(".")[2]
        if name == "mirror" and git_config.is_true(value):
            return f"{key} = {value!r} mirrors every branch"
        if name != "push":
            continue
        dst = _refspec_dst(value)
        if dst is not None and (dst == ":" or "*" in dst or _protected_name(dst)):
            return f"{key} = {value!r} may push main/development"
    return None


def _config_push_risk(
    cfg: git_config.GitConfig, branch: str | None, remote: str | None = None
) -> str | None:
    """Why the git config makes a bare push reach main/development (None: it does not)."""
    default = (cfg.get("push.default") or "").strip().lower()
    if default == "matching":
        return "push.default = matching pushes every matching branch"
    if default not in _PUSH_DEFAULTS:
        return f"push.default = {default!r} is not understood"
    risk = _remote_push_risk(cfg, remote)
    if risk:
        return risk
    merge = cfg.get(f"branch.{branch}.merge") if branch else None
    if merge and _protected_name(merge.strip()) and default in _UPSTREAM_DEFAULTS:
        return f"branch.{branch}.merge = {merge} with push.default {default or 'unset'}"
    return None


def _bare_config_reason(
    what: str,
    inv: _GitInvocation,
    genv: _GitEnv,
    dirs: list[str] | None,
    ctx: _Ctx,
    remote: str | None = None,
) -> str | None:
    """Repo / user git config that makes a bare push reach main/development (or an
    include / a config that cannot be parsed: fail closed)."""
    git_dir = inv.git_dir if inv.git_dir is not None else genv.get("GIT_DIR")
    git_dirs = _resolve_git_dirs(inv, git_dir, dirs, ctx)
    for gd in git_dirs or [None]:
        try:
            cfg = git_config.load(gd, follow_includes=False)
        except git_config.GitConfigError as exc:
            return f"{what}: git config cannot be read ({exc}); fail closed"
        if cfg.includes:
            return f"{what}: {cfg.includes[0]} uses include/includeIf (not followed; fail closed)"
        branch = _branch_from_git_dir(gd) if gd is not None else None
        risk = _config_push_risk(cfg, branch, remote)
        if risk:
            return f"{what}: {risk}"
    return None


# git's builtin commands: aliases never shadow them, so they are not looked up.
_GIT_BUILTINS = frozenset(
    [
        "add",
        "am",
        "annotate",
        "apply",
        "archive",
        "backfill",
        "bisect",
        "blame",
        "branch",
        "bugreport",
        "bundle",
        "cat-file",
        "check-attr",
        "check-ignore",
        "check-mailmap",
        "check-ref-format",
        "checkout",
        "checkout-index",
        "cherry",
        "cherry-pick",
        "citool",
        "clean",
        "clone",
        "column",
        "commit",
        "commit-graph",
        "commit-tree",
        "config",
        "count-objects",
        "credential",
        "credential-cache",
        "credential-store",
        "describe",
        "diagnose",
        "diff",
        "diff-files",
        "diff-index",
        "diff-pairs",
        "diff-tree",
        "difftool",
        "fast-export",
        "fast-import",
        "fetch",
        "fetch-pack",
        "filter-branch",
        "fmt-merge-msg",
        "for-each-ref",
        "for-each-repo",
        "format-patch",
        "fsck",
        "fsmonitor--daemon",
        "gc",
        "get-tar-commit-id",
        "grep",
        "gui",
        "hash-object",
        "help",
        "hook",
        "http-backend",
        "imap-send",
        "index-pack",
        "init",
        "init-db",
        "instaweb",
        "interpret-trailers",
        "last-modified",
        "log",
        "ls-files",
        "ls-remote",
        "ls-tree",
        "mailinfo",
        "mailsplit",
        "maintenance",
        "merge",
        "merge-base",
        "merge-file",
        "merge-index",
        "merge-one-file",
        "merge-tree",
        "mergetool",
        "mktag",
        "mktree",
        "multi-pack-index",
        "mv",
        "name-rev",
        "notes",
        "pack-objects",
        "pack-redundant",
        "pack-refs",
        "patch-id",
        "prune",
        "prune-packed",
        "pull",
        "push",
        "range-diff",
        "read-tree",
        "rebase",
        "reflog",
        "refs",
        "remote",
        "repack",
        "replace",
        "replay",
        "repo",
        "request-pull",
        "rerere",
        "reset",
        "restore",
        "rev-list",
        "rev-parse",
        "revert",
        "rm",
        "send-email",
        "send-pack",
        "sh-i18n",
        "sh-setup",
        "shortlog",
        "show",
        "show-branch",
        "show-index",
        "show-ref",
        "sparse-checkout",
        "stage",
        "stash",
        "status",
        "stripspace",
        "submodule",
        "survey",
        "switch",
        "symbolic-ref",
        "tag",
        "unpack-file",
        "unpack-objects",
        "update-index",
        "update-ref",
        "update-server-info",
        "upload-archive",
        "upload-pack",
        "var",
        "verify-commit",
        "verify-pack",
        "verify-tag",
        "version",
        "web--browse",
        "whatchanged",
        "worktree",
        "write-tree",
    ]
)
_MAX_ALIAS_DEPTH = 8


def _command_line_aliases(configs: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for c in configs:
        key, eq, value = c.partition("=")
        if key.lower().startswith("alias.") and eq:
            out[key[len("alias.") :].lower()] = value
    return out


def _alias_bodies(
    name: str, cmdline: dict[str, str], cfgs: list[git_config.GitConfig]
) -> list[str]:
    if name in cmdline:
        return [cmdline[name]]
    return [b for cfg in cfgs for b in cfg.get_all(f"alias.{name}")]


@dataclass(frozen=True)
class _AliasResult:
    reason: str | None = None  # a shell alias, a push, or an alias that cannot be read
    verb: str | None = None  # the protected verb the alias resolves to


def _alias_body_reason(sub: str, name: str, text: str) -> str | None:
    if text.startswith("!"):
        return f"git {sub}: alias.{name} is a shell alias ({text!r})"
    if _PUSH_HINT_RE.search(text):
        return f"git {sub}: alias.{name} = {text!r} runs push"
    return None


def _alias_reason(
    inv: _GitInvocation, genv: _GitEnv, dirs: list[str] | None, ctx: _Ctx
) -> _AliasResult:
    """A non-builtin subcommand that is (through aliases) a shell alias or a push, or that
    resolves to a protected verb (commit, merge, ...)."""
    sub = (inv.sub or "").lower()
    if sub in _GIT_BUILTINS:
        return _AliasResult()
    override = _config_override(inv, genv)
    if not override and _cmdline_config_unknown(inv, genv):
        override = "per-invocation config (include / HOME / ...)"  # may include alias files
    if override and not _command_line_aliases(inv.configs).get(sub):
        # per-invocation config (env / --config-env) may define the alias: not readable here
        return _AliasResult(f"git {sub}: not a builtin, and {override} may define its alias")
    if ctx.config_touched and not _command_line_aliases(inv.configs).get(sub):
        return _AliasResult(
            f"git {sub}: not a builtin, and {ctx.config_touched} may define its alias"
        )
    git_dir = inv.git_dir if inv.git_dir is not None else genv.get("GIT_DIR")
    git_dirs = _resolve_git_dirs(inv, git_dir, dirs, ctx)
    if git_dirs is None:
        return _AliasResult(
            f"git {sub}: not a builtin, and the repo holding its aliases is not known"
        )
    try:
        cfgs = [git_config.load(gd, follow_includes=True) for gd in git_dirs or [None]]
    except git_config.GitConfigError as exc:
        return _AliasResult(f"git {sub}: not a builtin, and git config cannot be read ({exc})")
    cmdline = _command_line_aliases(inv.configs)
    todo: list[str] = [sub]
    seen: set[str] = set()
    verb: str | None = None
    while todo and len(seen) < _MAX_ALIAS_DEPTH:
        name = todo.pop()
        seen.add(name)
        for body in _alias_bodies(name, cmdline, cfgs):
            text = body.strip()
            reason = _alias_body_reason(sub, name, text)
            if reason:
                return _AliasResult(reason, verb)
            parsed = _parse_git(text.split())
            verb = verb or _protected_verb(parsed.sub, parsed.args)
            first = (parsed.sub or "").lower()
            if first and first not in _GIT_BUILTINS and first not in seen:
                todo.append(first)
    if todo:
        return _AliasResult(f"git {sub}: alias chain too deep to follow", verb)
    return _AliasResult(None, verb)


# --- protected git verbs (agent-gate PR3) -------------------------------------

_COMMIT_HINT = "use mcp-git git_merge/git_rebase (reviewed-tip exemption)"
# git verbs that write history / the index / the work tree, in every form
_PROTECTED_VERBS = frozenset(
    {
        "commit", "merge", "rebase", "cherry-pick", "am", "apply", "reset", "checkout",
        "switch", "restore", "update-ref", "symbolic-ref", "revert", "pull", "commit-tree",
        "read-tree", "update-index", "fast-import",
    }
)  # fmt: skip
_PROTECTED_SUB_VERBS = {
    "stash": frozenset({"pop", "apply", "branch", "drop", "clear"}),
    "worktree": frozenset({"add"}),
}
# branch / tag write forms: force, delete, move, copy (plain list and create forms are not)
_REF_WRITE_LONG = {
    "branch": frozenset({"--force", "--delete", "--move", "--copy"}),
    "tag": frozenset({"--force", "--delete"}),
}
_REF_WRITE_SHORT = {"branch": "fdDmMcC", "tag": "fd"}
_PROTECTED_VERB_RE = re.compile(
    r"\b(?:"
    + "|".join(sorted(_PROTECTED_VERBS))
    + r"|stash\s+(?:pop|apply|branch|drop|clear)|worktree\s+add"
    + r"|branch\s+(?:-[A-Za-z]*[fdDmMcC]|--[fdmc]\w*)"
    + r"|tag\s+(?:-[A-Za-z]*[fd]|--[fd]\w*)"
    + r")\b"
)
# the GitHub remote URL forms mcp-git recognises (mcp_server_git.identity.resolve)
_GITHUB_URL_RE = re.compile(
    r"^(?:https?://(?:[^@/]+@)?|ssh://(?:[^@/]+@)?|git@)"
    r"github\.com(?::\d+(?=/))?[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)
_URL_REWRITE_SUFFIXES = (".insteadof", ".pushinsteadof")
_CMDLINE_CONFIG_PREFIXES = ("url.", "remote.", "include.", "includeif.", "extensions.")
_GIT_CONFIG_ENV = (
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG",
    "GIT_CONFIG_NOSYSTEM",
)


def genv_config_unknown(genv: _GitEnv) -> bool:
    """Git's environment picks other config files / values than the gate process reads:
    a GIT_CONFIG_* variable, or a HOME / XDG_CONFIG_HOME that differs from the process's."""
    if any(genv.get(key) is not None for key in _GIT_CONFIG_ENV):
        return True
    # command-scoped (`HOME=x git ...`, `export HOME=x; git ...`): the request env is the
    # gate's own environment by contract, so only these sources can diverge from it
    return any(
        source.get(key) is not None and source[key] != genv.request.get(key, os.environ.get(key))
        for source in (genv.prefix, genv.session)
        for key in ("HOME", "XDG_CONFIG_HOME")
    )


def deny_repos(policy: Policy) -> frozenset[str]:
    """Slugs of the repos with a mode = "deny" [[protected]] entry (flag entries, [gated]
    and detected.toml do not count)."""
    return frozenset(p.repo for p in policy.protected if p.mode == "deny")


def _slug_from_url(url: str) -> str | None:
    match = _GITHUB_URL_RE.match(url.strip())
    return normalize_slug(f"{match.group(1)}/{match.group(2)}") if match else None


def _remote_slugs(cfg: git_config.GitConfig) -> frozenset[str]:
    """GitHub slugs of every remote.<name>.url / .pushurl value (others are skipped)."""
    slugs = {
        _slug_from_url(value)
        for key, value in cfg.entries
        if key.startswith("remote.") and key.rpartition(".")[2] in ("url", "pushurl")
    }
    return frozenset(s for s in slugs if s is not None)


def _rewrites_urls(cfg: git_config.GitConfig) -> bool:
    return any(k.startswith("url.") and k.endswith(_URL_REWRITE_SUFFIXES) for k, _ in cfg.entries)


def resolve_slugs(git_dir: Path | None) -> frozenset[str] | None:
    """The "owner/repo" GitHub slugs of every remote url / pushurl of the repo with git dir
    `git_dir`, pooled (mcp-git parity), read in-process from its (and the global) git
    config: no subprocess, no network, no local refs. Non-GitHub urls are skipped.

    None means UNKNOWN: no git dir, a bare repo, any url.<base>.insteadOf / pushInsteadOf,
    any include / includeIf, a config that cannot be read, or no remote url that parses
    as a GitHub URL (an empty pool)."""
    if git_dir is None:
        return None
    try:
        cfg = git_config.load(git_dir, follow_includes=False)
    except git_config.GitConfigError:
        return None
    bare = cfg.get("core.bare")
    worktree_cfg = cfg.get("extensions.worktreeconfig")  # config.worktree is not read here
    if (
        cfg.includes
        or _rewrites_urls(cfg)
        or (bare is not None and git_config.is_true(bare))
        or (worktree_cfg is not None and git_config.is_true(worktree_cfg))
    ):
        return None
    return _remote_slugs(cfg) or None


def _protected_verb(sub: str | None, args: list[str]) -> str | None:
    """The protected verb a git subcommand (with its arguments) is, e.g. "commit",
    "stash pop"; None for read-only and non-history verbs."""
    name = (sub or "").lower()
    if name in _PROTECTED_VERBS:
        return name
    first = args[0].lower() if args else ""
    if first in _PROTECTED_SUB_VERBS.get(name, ()):
        return f"{name} {first}"
    if name in _REF_WRITE_LONG:
        for a in args:
            if a == "--":
                break
            # git accepts unambiguous abbreviations (--del, --forc): match any prefix
            long_hit = (
                a.startswith("--")
                and len(a) > 2
                and any(w.startswith(a.lower().split("=", 1)[0]) for w in _REF_WRITE_LONG[name])
            )
            if long_hit or (
                a.startswith("-")
                and not a.startswith("--")
                and any(c in _REF_WRITE_SHORT[name] for c in a[1:])
            ):
                return f"{name} {a}"
    return None


def _cmdline_config_unknown(inv: _GitInvocation, genv: _GitEnv) -> bool:
    """Per-invocation config that can change where a remote points (or add includes)."""
    if inv.config_envs or genv_config_unknown(genv):
        return True
    return any(c.lower().startswith(_CMDLINE_CONFIG_PREFIXES) for c in inv.configs)


def _protected_git_dirs(
    inv: _GitInvocation, genv: _GitEnv, dirs: list[str] | None, ctx: _Ctx
) -> list[Path | None] | None:
    """The git dir of every repo the command may write (None inside: no repo found; None
    overall: not statically known). An explicit git dir wins; otherwise a --work-tree /
    GIT_WORK_TREE adds the repo holding it to the one found from the directory."""
    git_dir = inv.git_dir if inv.git_dir is not None else (genv.get("GIT_DIR") or None)
    git_dirs = _resolve_git_dirs(inv, git_dir, dirs, ctx)
    if git_dirs is None:
        return git_dirs
    # an explicit git dir does not stop --work-tree from writing a different repo's files
    work_tree = inv.work_tree if inv.work_tree is not None else (genv.get("GIT_WORK_TREE") or None)
    if work_tree is None:
        return git_dirs
    if _is_dynamic(work_tree):
        return None
    extra: list[Path | None] = []
    for d in dirs or []:
        repo = d
        for c in inv.c_dirs:
            repo = os.path.join(repo, _expand_one(c, ctx))
        extra.append(_git_dir_for_work_dir(os.path.join(repo, _expand_one(work_tree, ctx))))
    return [*git_dirs, *extra]


def _commit_reason(
    verb: str, inv: _GitInvocation, genv: _GitEnv, dirs: list[str] | None, ctx: _Ctx
) -> str | None:
    """Why the protected `verb` is refused here (None: allowed)."""
    if ctx.policy_error is not None:
        return (
            f"git {verb} refused: agent gate policy is invalid ({ctx.policy_error}); {_COMMIT_HINT}"
        )
    if not ctx.deny_repos:
        return None
    git_dirs = _protected_git_dirs(inv, genv, dirs, ctx)
    if not git_dirs or _cmdline_config_unknown(inv, genv) or ctx.config_touched:
        pools: list[frozenset[str] | None] = [None]
    else:
        pools = [resolve_slugs(gd) for gd in git_dirs]
    for pool in pools:
        if pool is None:
            return f"git {verb} with unknown repo while deny rules exist; {_COMMIT_HINT}"
        hit = sorted(pool & ctx.deny_repos)
        if hit:
            return f"git {verb} in protected repo {hit[0]}; {_COMMIT_HINT}"
    return None


def _check_non_push(inv: _GitInvocation, genv: _GitEnv, dirs: list[str] | None, ctx: _Ctx) -> None:
    alias = _alias_reason(inv, genv, dirs, ctx)
    if alias.reason:
        ctx.any_push = ctx.any_push or f"git {inv.sub} (alias)"
        ctx.hit(CATEGORY_PUSH, alias.reason)
    verb = _protected_verb(inv.sub, inv.args) or alias.verb
    if verb:
        why = _commit_reason(verb, inv, genv, dirs, ctx)
        if why:
            ctx.hit(CATEGORY_PROTECTED_COMMIT, why)


def _clean(word: str) -> str:
    """Drop backtick / `$(` / paren debris that shlex leaves on unquoted substitutions."""
    w = word
    while w.startswith(("`", "$(", "(")):
        w = w[2:] if w.startswith("$(") else w[1:]
    return w.rstrip("`)") or word


def _check_git(
    words: list[str], dirs: list[str] | None, session: dict[str, str], ctx: _Ctx
) -> None:
    gi = next((i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == "git"), None)
    if gi is None:
        exe = next((w for w in words if not _ASSIGN_RE.match(w)), None)
        if exe is not None and _is_dynamic(exe) and "push" in words:
            # `$G push ...` with G unknown: the executable may be git
            ctx.any_push = ctx.any_push or "git push (variable executable)"
            ctx.hit(CATEGORY_PUSH, f"{exe!r} is not statically known and runs push (may be git)")
        return
    inv = _parse_git(words[gi + 1 :])
    if inv.sub is None:
        return
    if _is_dynamic(inv.sub):
        ctx.any_push = ctx.any_push or "git with a dynamic subcommand"
        ctx.hit(CATEGORY_PUSH, f"git subcommand {inv.sub!r} is not statically known (may be push)")
        return
    prefix = {m.group(1): m.group(2) for w in words[:gi] if (m := _ASSIGN_RE.match(w))}
    genv = _GitEnv(prefix, session, ctx.env)
    if inv.sub != "push":
        _check_non_push(inv, genv, dirs, ctx)
        if (inv.sub or "").lower() in ("config", "remote") and not ctx.config_touched:
            # later git commands in this command line see aliases / remotes changed here
            ctx.config_touched = f"an earlier `git {inv.sub}` in this command"
        return
    ctx.any_push = ctx.any_push or "git push"
    if any(w.rsplit("/", 1)[-1] in ("xargs", "parallel") for w in words[:gi]):
        ctx.hit(CATEGORY_PUSH, "git push through xargs/parallel: its refspecs are not known")
        return
    reason = _push_reason(inv, genv, dirs, ctx)
    if reason:
        ctx.hit(CATEGORY_PUSH, reason)


# --- GitHub API ref writes --------------------------------------------------

_API_REFS_RE = re.compile(r"git/refs(?:/|$|[?\"'\s])")
_PROTECTED_REF_RE = re.compile(
    r"(?:^|[/=:\s\"'])(?:refs/)?heads/(main|development)(?:$|[/?#&\s\"'])"
)
_GH_FIELD_OPTS = frozenset({"-f", "-F", "--field", "--raw-field", "--input"})
_CURL_DATA_OPTS = frozenset(
    {
        "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
        "-F", "--form", "--form-string", "--json", "-T", "--upload-file",
    }
)  # fmt: skip
_WGET_DATA_OPTS = ("--post-data", "--post-file", "--body-data", "--body-file")
_HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
_HTTPIE = frozenset({"http", "https", "xh", "xhs"})
_HTTPIE_VALUE_OPTS = frozenset(
    {
        "-a", "--auth", "-A", "--auth-type", "-o", "--output", "-s", "--style", "-p", "--print",
        "-P", "--history-print", "--session", "--session-read-only", "--pretty", "--proxy",
        "--verify", "--cert", "--cert-key", "--cert-key-pass", "--timeout", "--max-redirects",
        "--default-scheme", "--ssl", "--ciphers", "--format-options", "--response-charset",
        "--response-mime", "--max-headers", "--boundary", "--raw",
    }
)  # fmt: skip
_BODY_FILE_OPTS = frozenset({"--input", "-T", "--upload-file", "--post-file", "--body-file"})
_DATA_VALUE_OPTS = _CURL_DATA_OPTS | frozenset({"--post-data", "--body-data"})
_GH_GLOBAL_VALUE_OPTS = frozenset({"-R", "--repo", "--hostname"})


def _norm_arg(text: str) -> str:
    """Undo JSON / URL escaping that hides a ref: `refs\\/heads\\/main`, `refs%2Fheads%2Fmain`,
    `\\u006dain`."""
    out = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
    out = out.replace("\\/", "/")
    return urllib.parse.unquote(out) if "%" in out else out


def _is_ref_collection(arg: str) -> bool:
    return arg.split("?", 1)[0].split("#", 1)[0].rstrip("/").endswith("git/refs")


def _data_values(args: list[str]) -> Iterator[str]:
    """Values given to body options (-d V, -dV, --data=V, --post-data V, ...)."""
    for i, a in enumerate(args):
        if a in _DATA_VALUE_OPTS:
            if i + 1 < len(args):
                yield args[i + 1]
        elif a.startswith("--") and "=" in a and a.split("=", 1)[0] in _DATA_VALUE_OPTS:
            yield a.split("=", 1)[1]
        elif a.startswith("-d") and not a.startswith("--") and len(a) > 2:
            yield a[2:]


def _gh_after_globals(words: list[str], gi: int) -> list[str]:
    """The arguments after `gh` and its global options (-R o/r, --repo=o/r, ...)."""
    args = words[gi + 1 :]
    i = 0
    while i < len(args) and args[i].startswith("-"):
        i += 2 if args[i] in _GH_GLOBAL_VALUE_OPTS else 1
    return args[i:]


def _opt_value(args: list[str], i: int, short: str, long: str) -> str | None:
    """Value of `-X V`, `-XV`, `--long V` or `--long=V` at args[i] (None: not this option)."""
    a = args[i]
    if a in (short, long):
        return args[i + 1] if i + 1 < len(args) else ""
    if a.startswith(long + "="):
        return a.split("=", 1)[1]
    if a.startswith(short) and len(a) > len(short) and not a.startswith("--"):
        value = a[len(short) :]
        return value[1:] if value.startswith("=") else value  # `-R=o/r` (pflag drops the `=`)
    return None


def _gh_method(args: list[str]) -> str:
    method, fields = None, False
    for i, a in enumerate(args):
        value = _opt_value(args, i, "-X", "--method")
        if value is not None:
            method = value
        elif (
            a in _GH_FIELD_OPTS
            or a.startswith(("--field=", "--raw-field=", "--input="))
            or (a[:2] in ("-f", "-F") and len(a) > 2)
        ):
            fields = True
    if method:
        return method.upper()
    return "POST" if fields else "GET"


def _curl_method(args: list[str]) -> str:
    method, data, get = None, False, False
    for i, a in enumerate(args):
        value = _opt_value(args, i, "-X", "--request")
        if value is not None:
            method = value
        elif a in ("-G", "--get"):
            get = True
        elif a in ("-I", "--head"):
            method = method or "HEAD"
        elif a.split("=", 1)[0] in _CURL_DATA_OPTS or (
            a.startswith("-d") and not a.startswith("--")
        ):
            data = True
    if method:
        return method.upper()
    return "POST" if data and not get else "GET"


def _wget_method(args: list[str]) -> str:
    for i, a in enumerate(args):
        if a == "--method" and i + 1 < len(args):
            return args[i + 1].upper()
        if a.startswith("--method="):
            return a.split("=", 1)[1].upper()
    return "POST" if any(a.startswith(_WGET_DATA_OPTS) for a in args) else "GET"


def _httpie_positionals(args: list[str]) -> list[str]:
    """Positional words of an HTTPie call: option values (-a user:pass) are not positionals."""
    pos: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos += args[i + 1 :]
            break
        if a in _HTTPIE_VALUE_OPTS:
            i += 2
        elif a.startswith("-") and a != "-":
            i += 1
        else:
            pos.append(a)
            i += 1
    return pos


def _httpie_method(args: list[str]) -> str:
    pos = _httpie_positionals(args)
    if pos and pos[0].upper() in _HTTP_METHODS:
        return pos[0].upper()
    items = pos[1:]
    data = any("==" not in it and re.search(r"=|:=|@", it) is not None for it in items) or any(
        a in ("-f", "--form", "--raw") for a in args
    )
    return "POST" if data else "GET"


def _curl_transfers(args: list[str]) -> list[list[str]]:
    """curl's arguments split at --next / -: (each transfer has its own method and URL)."""
    out: list[list[str]] = [[]]
    for a in args:
        if a in ("--next", "-:"):
            out.append([])
        else:
            out[-1].append(a)
    return out


def _curl_config_files(args: list[str]) -> list[str]:
    out: list[str] = []
    for i in range(len(args)):
        value = _opt_value(args, i, "-K", "--config")
        if value is not None:
            out.append(value)
    return out


_CURL_CFG_LINE_RE = re.compile(r"^\s*(-{0,2}[A-Za-z][\w-]*)\s*(?:[=:]\s*|\s+)(.*?)\s*$")


def _curl_config_args(text: str) -> list[str]:
    """A curl config file as command-line arguments (`request = "PATCH"` -> --request PATCH)."""
    out: list[str] = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _CURL_CFG_LINE_RE.match(line)
        if not m:
            out.append(line.strip())
            continue
        key, value = m.group(1), m.group(2)
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        if not key.startswith("-"):
            key = ("-" if len(key) == 1 else "--") + key
        out += [key, value] if value else [key]
    return out


def _api_calls(words: list[str], roots: list[str], ctx: _Ctx) -> list[tuple[str, str, list[str]]]:
    """(tool, effective method, args) for each gh api / curl transfer / wget / httpie call."""
    for i, w in enumerate(words):
        base = w.rsplit("/", 1)[-1]
        args = words[i + 1 :]
        if base == "gh":
            rest = _gh_after_globals(words, i)
            if rest[:1] == ["api"]:
                return [("gh api", _gh_method(rest[1:]), rest[1:])]
        elif base == "curl":
            calls = []
            for transfer in _curl_transfers(args):
                for name in _curl_config_files(transfer):
                    text = _read_body(name, roots)
                    if text is None:
                        ctx.any_push = ctx.any_push or "curl config"
                        ctx.hit(
                            CATEGORY_PUSH,
                            f"curl config file {name!r} cannot be read (may hold a ref write)",
                        )
                    else:
                        transfer = [*transfer, *_curl_config_args(text)]
                calls.append((base, _curl_method(transfer), transfer))
            return calls
        elif base == "wget":
            return [(base, _wget_method(args), args)]
        elif base in _HTTPIE:
            return [(base, _httpie_method(args), args)]
    return []


_GRAPHQL_WRITE_RE = re.compile(r"\b(updateRefs?|deleteRef|createRef|mergePullRequest)\b")
_MAX_BODY_BYTES = 1 << 20


def _is_graphql(tool: str, args: list[str]) -> bool:
    if tool == "gh api":
        return "graphql" in args
    return any(a.split("?", 1)[0].rstrip("/").endswith("/graphql") for a in args)


def _body_files(args: list[str]) -> list[str]:
    """Files a request reads its body / fields from: --input F, -T F, -d@F, @F, k=@F."""
    out: list[str] = []
    for i, a in enumerate(args):
        if a in _BODY_FILE_OPTS:
            if i + 1 < len(args):
                out.append(args[i + 1])
        elif a.startswith("--") and "=" in a and a.split("=", 1)[0] in _BODY_FILE_OPTS:
            out.append(a.split("=", 1)[1])
        elif a.startswith("-d@"):
            out.append(a[3:])
        elif a.startswith("@"):
            out.append(a[1:])
        elif "=@" in a:
            out.append(a.split("=@", 1)[1])
    return out


def _read_body(name: str, roots: list[str]) -> str | None:
    """The text of a body file (None: stdin, dynamic, or unreadable)."""
    if not name or name == "-" or _is_dynamic(name):
        return None
    for path in _abs_forms(os.path.expanduser(name), roots):
        try:
            with open(path, "rb") as fh:
                data = fh.read(_MAX_BODY_BYTES + 1)
            # a body past the limit is not read in full: unreadable, never silently truncated
            return None if len(data) > _MAX_BODY_BYTES else data.decode("utf-8", errors="replace")
        except OSError:
            continue
    return None


def _check_graphql(tool: str, args: list[str], roots: list[str], ctx: _Ctx) -> None:
    """A GraphQL ref mutation (or merge) can move main/development like a push."""
    texts = list(args)
    unreadable: str | None = None
    for name in _body_files(args):
        body = _read_body(name, roots)
        if body is None:
            unreadable = name
            break
        texts.append(body)
    _check_graphql_gated(tool, args, texts, unreadable, ctx)
    _check_graphql_approve(tool, texts, unreadable, ctx)
    if unreadable is not None:
        ctx.any_push = ctx.any_push or f"{tool} graphql"
        ctx.hit(
            CATEGORY_PUSH,
            f"{tool} graphql body {unreadable!r} cannot be read (may hold a ref mutation)",
        )
        return
    match = next((m for t in texts if (m := _GRAPHQL_WRITE_RE.search(_norm_arg(t)))), None)
    if match:
        ctx.any_push = ctx.any_push or f"{tool} graphql {match.group(1)}"
        ctx.hit(
            CATEGORY_PUSH, f"{tool} graphql mutation {match.group(1)} can move main/development"
        )


def _check_gh(words: list[str], ctx: _Ctx) -> None:
    """`gh repo sync` updates a branch of the target repo: main/development, or the default
    branch when --branch is not given (an unknown default counts as main)."""
    gi = next((i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == "gh"), None)
    if gi is None:
        return
    rest = _gh_after_globals(words, gi)
    if rest[:2] != ["repo", "sync"]:
        return
    args = rest[2:]
    branch = None
    for i in range(len(args)):
        value = _opt_value(args, i, "-b", "--branch")
        if value is not None:
            branch = value
    ctx.any_push = ctx.any_push or "gh repo sync"
    if branch is None:
        ctx.hit(CATEGORY_PUSH, "gh repo sync without --branch updates the default branch (main)")
    elif _is_dynamic(branch) or _protected_name(branch):
        ctx.hit(CATEGORY_PUSH, f"gh repo sync --branch {branch!r} updates main/development")


def _check_api(words: list[str], roots: list[str], ctx: _Ctx) -> None:
    for tool, method, raw_args in _api_calls(words, roots, ctx):
        args = [_norm_arg(a) for a in raw_args]
        if _is_graphql(tool, args):
            _check_graphql(tool, args, roots, ctx)
        else:
            _check_ref_write(tool, method, args, roots, ctx)
            _check_gated_routes(tool, method, args, ctx)
            _check_review_routes(tool, method, args, roots, ctx)


def _check_ref_write(tool: str, method: str, args: list[str], roots: list[str], ctx: _Ctx) -> None:
    if method in ("GET", "HEAD") or not any(_API_REFS_RE.search(a) for a in args):
        return
    ctx.any_push = ctx.any_push or f"{tool} {method} to git/refs"
    texts = list(args)
    unreadable: str | None = None
    for name in _body_files(args):
        body = _read_body(name, roots)
        if body is None:
            unreadable = name
            break
        texts.append(_norm_arg(body))
    collection = any(_is_ref_collection(a) for a in args)
    match = next((m for t in texts if (m := _PROTECTED_REF_RE.search(t))), None)
    if match:
        ctx.hit(
            CATEGORY_PUSH, f"{tool} {method} writes refs/heads/{match.group(1)} via the GitHub API"
        )
    elif any(_is_dynamic(a) and ("heads/" in a or a.startswith("ref=")) for a in args):
        ctx.hit(CATEGORY_PUSH, f"{tool} {method} to git/refs with a ref that is not static")
    elif collection and unreadable is not None:
        ctx.hit(CATEGORY_PUSH, f"{tool} {method} creates a ref from a body that is not visible")
    elif collection and any(_is_dynamic(v) for v in _data_values(args)):
        ctx.hit(CATEGORY_PUSH, f"{tool} {method} creates a ref from a body that is not static")


# --- gated repos: merges, refs, protection (agent-gate PR2) -----------------

_GRAPHQL_MERGE_RE = re.compile(
    r"\b(mergePullRequest|enablePullRequestAutoMerge|enqueuePullRequest|mergeBranch)\b"
)
_GRAPHQL_REF_RE = re.compile(r"\b(createRef|updateRefs?|deleteRef)\b")
_SEG = r"([^/]+)"
_MERGE_ROUTE_RE = re.compile(
    rf"(?:^|/)repos/{_SEG}/{_SEG}/(?:pulls/[^/]+/merge|merges)/?$", re.IGNORECASE
)
_LOOSE_MERGE_RE = re.compile(r"(?:^|/)(?:pulls/[^/]+/merge|merges)/?$", re.IGNORECASE)
# (kind, repo-scoped route, the same without the repo: repositories/ID/..., orgs/O/rulesets)
_WRITE_ROUTES = tuple(
    (kind, re.compile(rf"(?:^|/)repos/{_SEG}/{_SEG}/{tail}", re.I), re.compile(loose, re.I))
    for kind, tail, loose in (
        ("git/refs", r"git/refs(?:/|$)", r"(?:^|/)git/refs(?:/|$)"),
        (
            "branch protection",
            r"branches/.+/protection(?:/|$)",
            r"(?:^|/)branches/.+/protection(?:/|$)",
        ),
        ("rulesets", r"rulesets(?:/|$)", r"(?:^|/)rulesets(?:/|$)"),
    )
)
_URL_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/]*")
_PR_URL_RE = re.compile(r"https?://[^/\s]+/([^/\s]+)/([^/\s]+)/pull/\d+", re.IGNORECASE)
# Merge / approve hints (#232). The old single regexes
# `\bgh\b[^\n]*\bpr\b[^\n]*\bmerge\b|...` backtracked polynomially (every `gh` rescanned the
# line). Chosen approach: a linear token walk, not rewritten patterns. Each line is tokenised
# once with a regex whose alternatives are single whole words (mutually exclusive, no
# quantifier over overlapping classes); the ordered chain gh -> pr -> merge is then resolved
# on the token lists with bisect (O(log n) per match), and the leftmost-first, non-overlapping
# match counts of the old regex are reproduced exactly. The remaining alternatives
# (`pulls/X/merge`, GraphQL names) have no unbounded gap and stay plain regexes.
_MERGE_TOKEN_RE = re.compile(r"\b(?:(?P<gh>gh)|(?P<pr>pr)|(?P<end>merge))\b")
_MERGE_REST_RE = re.compile(
    r"\bpulls/[^/\s\"']+/merge\b|/merges\b"
    r"|\b(?:mergePullRequest|enablePullRequestAutoMerge|enqueuePullRequest|mergeBranch)\b"
)
_Tokens = dict[str, tuple[list[int], list[int]]]


def _chain_match(tokens: _Tokens, stages: tuple[str, ...], pos: int) -> tuple[int, int] | None:
    """Leftmost chain match (start, end) at or after `pos`: the first `stages[0]` token, then the
    first token of each middle stage after it, then the last `stages[-1]` token after those
    (what `A[^\\n]*B[^\\n]*C` matches greedily)."""
    starts, ends = tokens[stages[0]]
    i = bisect_left(starts, pos)
    if i == len(starts):
        return None
    start, bound = starts[i], ends[i]
    for kind in stages[1:-1]:
        starts, ends = tokens[kind]
        i = bisect_left(starts, bound)
        if i == len(starts):
            return None
        bound = ends[i]
    starts, ends = tokens[stages[-1]]
    if not starts or starts[-1] < bound:
        return None
    return start, ends[-1]


def _count_line_hints(
    line: str,
    token_re: re.Pattern[str],
    stages: tuple[str, ...],
    rest_re: re.Pattern[str],
    newline_end: bool = False,
) -> int:
    tokens: _Tokens = {kind: ([], []) for kind in stages}
    for tok in token_re.finditer(line):
        starts, ends = tokens[tok.lastgroup or ""]
        starts.append(tok.start())
        ends.append(tok.end())
    if newline_end:
        # the old `\s-flag` end alternative could take the line break itself as its `\s`
        starts, ends = tokens[stages[-1]]
        starts.append(len(line))
        ends.append(len(line) + 1)
    count = pos = 0
    chain = rest = None
    chain_set = rest_set = False
    while True:
        if not chain_set or (chain is not None and chain[0] < pos):
            chain, chain_set = _chain_match(tokens, stages, pos), True
        if not rest_set or (rest is not None and rest[0] < pos):
            found = rest_re.search(line, pos)
            rest, rest_set = (found.span() if found else None), True
        if chain is None and rest is None:
            return count
        # leftmost wins; the chain alternative is listed first, so it wins a tie
        if rest is None or (chain is not None and chain[0] <= rest[0]):
            pos = chain[1] if chain else pos
        else:
            pos = rest[1]
        count += 1


def _count_hints(
    text: str,
    token_re: re.Pattern[str],
    stages: tuple[str, ...],
    rest_re: re.Pattern[str],
    next_line_end: re.Pattern[str] | None = None,
) -> int:
    """`next_line_end`: a pattern that, matched at the start of the NEXT line, lets the chain end
    across the line break (the old approve regex's `\\s-a` took the newline as its `\\s`)."""
    lines = text.split("\n")
    return sum(
        _count_line_hints(
            line,
            token_re,
            stages,
            rest_re,
            bool(next_line_end and i + 1 < len(lines) and next_line_end.match(lines[i + 1])),
        )
        for i, line in enumerate(lines)
    )


def _count_merge_hints(text: str) -> int:
    """Non-overlapping merge-route hints in `text` (a hint never spans a newline)."""
    return _count_hints(text, _MERGE_TOKEN_RE, ("gh", "pr", "end"), _MERGE_REST_RE)


def _gated_why(ctx: _Ctx, slugs: frozenset[str] | None) -> str | None:
    """Why a merge / ref write aimed at `slugs` is refused (None: allowed). `slugs` None is
    UNKNOWN: it refuses while the gated set is non-empty."""
    if ctx.gate_error is not None:
        return f"the agent gate state is invalid ({ctx.gate_error})"
    if not ctx.gated:
        return None
    if slugs is None:
        return "the target repo is unknown while gated repos exist"
    hit = sorted(slugs & ctx.gated)
    return f"{hit[0]} is a gated repo" if hit else None


def _hit_merge(ctx: _Ctx, what: str, slugs: frozenset[str] | None) -> None:
    why = _gated_why(ctx, slugs)
    if why:
        ctx.hit(CATEGORY_GATED_MERGE, f"{what} refused: {why}{_MERGE_HINT}")


def _hit_ref(ctx: _Ctx, what: str, slugs: frozenset[str] | None) -> None:
    why = _gated_why(ctx, slugs)
    if why:
        ctx.hit(CATEGORY_GATED_REF, f"{what} refused: {why}{_WRITE_HINT}")


def _owner_repo_slugs(owner: str, repo: str) -> frozenset[str] | None:
    """The slug of a route's owner / repo; None (UNKNOWN) for placeholders and variables."""
    if any(_is_dynamic(p) or p.startswith(":") for p in (owner, repo)):
        return None
    return frozenset({normalize_slug(f"{owner}/{repo}")})


def _repo_value_slugs(value: str) -> frozenset[str] | None:
    """`[HOST/]OWNER/REPO` (-R, GH_REPO) as a slug set; None when it is not static."""
    parts = [p for p in value.strip().split("/") if p]
    if len(parts) not in (2, 3) or _is_dynamic(value):
        return None
    return _owner_repo_slugs(parts[-2], parts[-1])


def _api_path(arg: str) -> str:
    """The URL path (or gh api endpoint) of `arg`, without scheme, host, query or fragment."""
    return _URL_PREFIX_RE.sub("", arg).split("?", 1)[0].split("#", 1)[0]


def _arg_paths(args: list[str]) -> Iterator[str]:
    for arg in args:
        yield _api_path(arg)
        if arg.startswith("-") and "=" in arg:  # --url=https://...
            yield _api_path(arg.split("=", 1)[1])


def _check_gated_routes(tool: str, method: str, args: list[str], ctx: _Ctx) -> None:
    """REST calls into a gated repo: a merge route with any method; a non-GET/HEAD write to
    git/refs, branch protection or rulesets."""
    if not ctx.merge_gated:
        return
    write = method not in ("GET", "HEAD")
    for path in _arg_paths(args):
        found = _MERGE_ROUTE_RE.search(path)
        if found:
            _hit_merge(
                ctx, f"{tool} {method} {path}", _owner_repo_slugs(found.group(1), found.group(2))
            )
        elif _LOOSE_MERGE_RE.search(path):
            _hit_merge(ctx, f"{tool} {method} {path}", None)
        if not write:
            continue
        for kind, strict, loose in _WRITE_ROUTES:
            found = strict.search(path)
            if found:
                _hit_ref(
                    ctx,
                    f"{tool} {method} to {kind}",
                    _owner_repo_slugs(found.group(1), found.group(2)),
                )
            elif loose.search(path):
                _hit_ref(ctx, f"{tool} {method} to {kind}", None)


def _check_graphql_gated(
    tool: str, args: list[str], texts: list[str], unreadable: str | None, ctx: _Ctx
) -> None:
    """GraphQL names pull requests and refs by node id: the repo is always UNKNOWN. A
    `gh api graphql` document read from a file or stdin counts as a merge (mcp-git parity)."""
    if not ctx.merge_gated:
        return
    normalized = [_norm_arg(t) for t in texts]
    merge = next((m for t in normalized if (m := _GRAPHQL_MERGE_RE.search(t))), None)
    ref = next((m for t in normalized if (m := _GRAPHQL_REF_RE.search(t))), None)
    if merge:
        _hit_merge(ctx, f"{tool} graphql mutation {merge.group(1)}", None)
    elif unreadable is not None or (tool == "gh api" and _body_files(args)):
        _hit_merge(ctx, f"{tool} graphql with a body from a file or stdin", None)
    if ref:
        _hit_ref(ctx, f"{tool} graphql mutation {ref.group(1)}", None)


def _gh_positionals(args: list[str], limit: int) -> list[str]:
    """The first `limit` non-option words (the -R/--repo/--hostname values are skipped)."""
    out: list[str] = []
    i = 0
    while i < len(args) and len(out) < limit:
        if args[i] in _GH_GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if not args[i].startswith("-"):
            out.append(args[i])
        i += 1
    return out


def _cwd_slugs(dirs: list[str] | None, ctx: _Ctx) -> frozenset[str] | None:
    """The pooled slugs of the repos holding the working directories; None when any is
    unknown (no repo, a config that cannot be read, a directory that is not tracked)."""
    if dirs is None or ctx.config_touched:
        return None
    pooled: set[str] = set()
    for d in dirs:
        info = _repo_info(d, ctx)
        if info is None or info.slugs is None:
            return None
        pooled |= info.slugs
    return frozenset(pooled)


def _gh_merge_targets(
    args: list[str], gh_repo: str | None, dirs: list[str] | None, ctx: _Ctx
) -> frozenset[str] | None:
    """The repos a `gh pr merge` may target: -R/--repo, a PR URL, GH_REPO, else the cwd's."""
    values: list[frozenset[str] | None] = []
    for i, arg in enumerate(args):
        flag = _opt_value(args, i, "-R", "--repo")
        url = _PR_URL_RE.match(arg)
        if flag is not None:
            values.append(_repo_value_slugs(flag))
        elif url:
            values.append(_owner_repo_slugs(url.group(1), url.group(2)))
    if gh_repo:
        values.append(_repo_value_slugs(gh_repo))
    if not values:
        return _cwd_slugs(dirs, ctx)
    if any(v is None for v in values):
        return None
    return frozenset().union(*(v for v in values if v is not None))


def _check_gh_merge(
    words: list[str], dirs: list[str] | None, session: dict[str, str], ctx: _Ctx
) -> None:
    """`gh pr merge` (every flag, --auto and --admin included) into a gated repo."""
    if not ctx.merge_gated:
        return
    gi = next((i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == "gh"), None)
    if gi is None or _gh_positionals(words[gi + 1 :], 2) != ["pr", "merge"]:
        return
    prefix = {m.group(1): m.group(2) for w in words[:gi] if (m := _ASSIGN_RE.match(w))}
    gh_repo = _GitEnv(prefix, session, ctx.env).get("GH_REPO")
    _hit_merge(ctx, "gh pr merge", _gh_merge_targets(words[gi + 1 :], gh_repo, dirs, ctx))


# --- gated repos: PR approvals ------------------------------------------------

_APPROVE_HINT = "; the owner approves gated repos by hand"
_REVIEW_ROUTE_TAIL = r"pulls/[^/]+/reviews(?:/[^/]+/events)?/?$"
_REVIEW_ROUTE_RE = re.compile(rf"(?:^|/)repos/{_SEG}/{_SEG}/{_REVIEW_ROUTE_TAIL}", re.IGNORECASE)
_LOOSE_REVIEW_RE = re.compile(rf"(?:^|/){_REVIEW_ROUTE_TAIL}", re.IGNORECASE)
_GRAPHQL_REVIEW_RE = re.compile(r"\b(addPullRequestReview|submitPullRequestReview)\b")
# linear token walk, see the merge hints above (#232): gh -> pr -> review -> approve flag
_APPROVE_TOKEN_RE = re.compile(
    r"\b(?:(?P<gh>gh)|(?P<pr>pr)|(?P<review>review))\b"
    r"|(?P<end>--approve\b|\s-[A-Za-z]*a[A-Za-z]*\b)"
)
_APPROVE_NEXT_LINE_RE = re.compile(r"-[A-Za-z]*a[A-Za-z]*\b")
_APPROVE_REST_RE = re.compile(
    r"\bpulls/[^/\s\"']+/reviews\b|\b(?:addPullRequestReview|submitPullRequestReview)\b"
)


def _count_approve_hints(text: str) -> int:
    """Non-overlapping approve-route hints in `text` (only a short `-a` flag opening the next
    line can continue a hint across a newline, as `\\s-a` did)."""
    return _count_hints(
        text,
        _APPROVE_TOKEN_RE,
        ("gh", "pr", "review", "end"),
        _APPROVE_REST_RE,
        _APPROVE_NEXT_LINE_RE,
    )


_SAFE_EVENT_RE = re.compile(r"\bevent\W+(?:comment|request_changes)\b", re.IGNORECASE)
# `event=V`, `event: V`, JSON `"event":"V"`, HTTPie raw JSON `event:='"V"'`
_EVENT_RE = re.compile(r"event\b[\"']?\s*(?::=|[=:])\s*[\"']*([^\s\"'&,})]*)", re.IGNORECASE)
_APPROVE_WORD_RE = re.compile(r"\bapprove\b", re.IGNORECASE)
_SHELL_DYN_RE = re.compile(r"[$`]")
_GH_VALUE_SHORTS = "bFR"  # `gh pr review` short flags that take a value


def _hit_approve(ctx: _Ctx, what: str, slugs: frozenset[str] | None) -> None:
    why = _gated_why(ctx, slugs)
    if why:
        ctx.hit(CATEGORY_GATED_APPROVE, f"{what} refused: {why}{_APPROVE_HINT}")


def _flag_approves(arg: str) -> bool:
    """`--approve`, or `-a` alone or in a short-flag cluster (`-ab TEXT`, `-aRo/r`)."""
    if arg.startswith("--"):
        return arg == "--approve" or arg.startswith("--approve=")
    if not arg.startswith("-") or len(arg) < 2:
        return False
    for char in arg[1:]:
        if char == "a":
            return True
        if char in _GH_VALUE_SHORTS:
            return False
    return False


def _check_gh_approve(
    words: list[str], dirs: list[str] | None, session: dict[str, str], ctx: _Ctx
) -> None:
    """`gh pr review --approve` (-a) in a gated repo."""
    if not ctx.merge_gated:
        return
    gi = next((i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == "gh"), None)
    if gi is None or _gh_positionals(words[gi + 1 :], 2) != ["pr", "review"]:
        return
    if not any(_flag_approves(a) for a in words[gi + 1 :]):
        return
    prefix = {m.group(1): m.group(2) for w in words[:gi] if (m := _ASSIGN_RE.match(w))}
    gh_repo = _GitEnv(prefix, session, ctx.env).get("GH_REPO")
    targets = _gh_merge_targets(words[gi + 1 :], gh_repo, dirs, ctx)
    _hit_approve(ctx, "gh pr review --approve", targets)


def _review_args(args: list[str]) -> list[str]:
    """`args` without `key=@FILE` fields of other keys (a review body file is not the event)."""
    return [a for a in args if "=@" not in a or a.startswith("-") or a.startswith("event=@")]


def _var_values(name: str, texts: list[str]) -> list[str]:
    """Values given to the GraphQL variable `name` (`-f name=V`, `"name": "V"`); the
    `$name: Type` declaration is not a value."""
    pattern = re.compile(rf"(?<![\w$]){re.escape(name)}\b\W{{0,3}}[=:]\s*[\"']?([^\s\"'&,}})]*)")
    return [m.group(1) for t in texts for m in pattern.finditer(t)]


def _event_values(texts: list[str], graphql: bool) -> list[str]:
    """The review events named in `texts`; a GraphQL `event: $var` is resolved to its value."""
    out: list[str] = []
    for text in texts:
        for match in _EVENT_RE.finditer(text):
            value = match.group(1)
            if graphql and re.fullmatch(r"\$\w+", value):
                out += _var_values(value[1:], texts) or [value]
            else:
                out.append(value)
    return out


def _review_problem(args: list[str], roots: list[str], graphql: bool) -> str | None:
    """Why a review create / submit call cannot be allowed (None: it is not an approval)."""
    texts = [a.replace('\\"', '"') for a in args]
    unreadable = False
    for name in _body_files(_review_args(args)):
        body = _read_body(name, roots)
        if body is None:
            unreadable = True
        else:
            texts.append(_norm_arg(body).replace('\\"', '"'))
    values = _event_values(texts, graphql)
    word = any(_APPROVE_WORD_RE.search(t) for t in texts)
    if any(v.upper() == "APPROVE" for v in values) or (word and (graphql or not values)):
        return "approves the pull request"
    if unreadable:
        return "has a body that is not visible, so its event is unknown"
    if any(not v or _is_dynamic(v) for v in values):
        return "has an event that is not static"
    if not values and (graphql or any(_SHELL_DYN_RE.search(t) for t in texts)):
        return "has no static event"
    return None


def _check_review_routes(
    tool: str, method: str, args: list[str], roots: list[str], ctx: _Ctx
) -> None:
    """REST review create / submit (`pulls/N/reviews`, `.../reviews/ID/events`) approving a
    gated repo, or whose event cannot be determined."""
    if not ctx.merge_gated or method in ("GET", "HEAD"):
        return
    for path in _arg_paths(args):
        found = _REVIEW_ROUTE_RE.search(path)
        if found:
            slugs = _owner_repo_slugs(found.group(1), found.group(2))
        elif _LOOSE_REVIEW_RE.search(path):
            slugs = None
        else:
            continue
        if _gated_why(ctx, slugs) is None:
            continue
        problem = _review_problem(args, roots, graphql=False)
        if problem:
            _hit_approve(ctx, f"{tool} {method} {path} ({problem})", slugs)


def _check_graphql_approve(tool: str, texts: list[str], unreadable: str | None, ctx: _Ctx) -> None:
    """GraphQL review mutations name the pull request by node id: the repo is always unknown,
    so an approval (or an event that cannot be read) is refused whenever the gated set is
    non-empty."""
    if not ctx.merge_gated:
        return
    normalized = [_norm_arg(t) for t in texts]
    match = next((m for t in normalized if (m := _GRAPHQL_REVIEW_RE.search(t))), None)
    if match is None:
        return
    problem = "has a body that is not visible, so its event is unknown" if unreadable else None
    problem = problem or _review_problem(normalized, [], graphql=True)
    if problem:
        _hit_approve(ctx, f"{tool} graphql mutation {match.group(1)} ({problem})", None)


def _hints_approve(text: str, ctx: _Ctx) -> bool:
    """`text` may approve a pull request and the gate would refuse it (a review route whose
    event is a literal COMMENT / REQUEST_CHANGES is not a hint)."""
    if not ctx.merge_gated or not _count_approve_hints(text):
        return False
    return bool(_APPROVE_WORD_RE.search(text) or not _SAFE_EVENT_RE.search(text))


# --- gh aliases and extensions (#228) ---------------------------------------------
#
# FAIL CLOSED. The gate never reads the gh config and never expands an alias. When a gh
# call's target (-R / PR URL / GH_REPO / the directory's repo, pooled; _gh_target) is gated,
# or UNKNOWN while the gated set is non-empty, or the state is untrusted, a gh call whose
# command word is not a gh root command (an alias, an installed extension, a typo) is
# refused as a gated operation, and so are dynamic dispatch (a command name taken from a
# variable or a substitution, `eval` / `sh -c` with text that is not literal) and feeders
# whose command is not statically resolvable. A plain target is unaffected (round 4, R1). `gh alias set|import|delete` and writes to a gh config.yml are refused in every
# repo. Text is read by one linear walk (_gh_spans, no regex rescans) and every span is
# judged on its own (no aggregate match counts).
# Known residual: a gh binary under another name (a renamed copy, a symlink, a wrapper
# script, a name assembled at run time with no literal `gh` in the command line) cannot be
# recognised statically and is not.

_ALIAS_HINT = "; the owner manages gh aliases by hand"
_GH_GATED = "so it is treated as a gated operation (gh aliases and extensions are not resolved)"
_GH_ALIAS_WRITES = frozenset({"set", "import", "delete"})
# the root commands of gh (v2.108, pkg/cmd/root/root.go; an alias cannot shadow one); `co` is
# a default alias, not a command. Anything else is an alias, an installed extension or a
# typo: unknown, so refused while the gated set is non-empty
_GH_BUILTINS = frozenset(
    {
        "agent-task", "alias", "api", "attestation", "auth", "browse", "cache", "codespace",
        "completion", "config", "copilot", "extension", "gist", "gpg-key", "help", "issue",
        "label", "licenses", "org", "pr", "preview", "project", "release", "repo", "ruleset",
        "run", "search", "secret", "skills", "ssh-key", "status", "variable", "version",
        "workflow",
    }
)  # fmt: skip
# verbs that never execute their arguments: `gh` after them is only a name
_GH_PRINTERS = frozenset({"echo", "printf", "which", "whereis", "type", "man", "whatis", "apropos"})
_GH_PKG_MANAGERS = frozenset(
    {
        "apt", "apt-get", "apt-cache", "brew", "dnf", "yum", "apk", "pacman", "snap", "pixi",
        "conda", "mamba", "micromamba", "pip", "pip3",
    }
)  # fmt: skip
_GH_PKG_VERBS = frozenset({"install", "add", "search", "info", "show", "remove", "uninstall"})
# words that run the command after them; their options and numeric arguments are skipped
_GH_LAUNCHERS = frozenset(
    {
        "env", "sudo", "doas", "nohup", "time", "nice", "ionice", "timeout", "stdbuf", "setsid",
        "exec", "command", "builtin", "xargs", "chrt", "taskset", "unbuffer", "coproc", "!",
        "{", "if", "then", "do", "else", "elif", "while", "until",
    }
)  # fmt: skip
# a `gh` word in text (fixed-width lookarounds only: linear)
_GH_TOKEN_RE = re.compile(r"(?<![\w.])gh(?![\w.-])")
_GH_SPAN_BREAKS = frozenset(";&|()\n")
_GH_WORD_BREAKS = frozenset(" \t\r")  # `<` / `>` start a redirection (_gh_spans)
_GH_CODE_CHARS = frozenset(" \t\n;&|()`")  # a word holding one of these may be code
_GH_MAX_DEPTH = 3  # quoted code inside quoted code ...
_GH_MAX_CALLS = 16  # gh words judged per simple command (bounds the work); more fail closed
_GH_SUBST = "$(…)"  # stands for a `$(..)` / backtick substitution in a walked word
_GH_ROOT_FLAGS = frozenset({"-h", "--help", "--version"})  # take no value
_GH_ATTACHED_VALUE_OPTS = ("-R", "--repo=", "--hostname=")  # `-Ro/r`, `-R=o/r`, `--repo=o/r`


# launchers that take the command's arguments from their input (H3, round 3): the argv gh
# runs is not static, so gh after one is refused while gated
_GH_ARG_FEEDERS = frozenset({"xargs", "parallel", "rush"})
_GH_EXEC_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir", "--exec", "--exec-batch"})
# env options that take the next word as their value (`env -u NAME`, `env -C DIR`)
_GH_ENV_VALUE_OPTS = frozenset({"-u", "--unset", "-C", "--chdir"})
# options of the launchers the gate knows: (options with a separate value, options without
# one). A launcher or option missing here is "unknown": its value may hide the command
# (round 5, H3; the review of #240)
_GH_LAUNCHER_OPTS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "env": (_GH_ENV_VALUE_OPTS, frozenset({"-i", "-0", "-v", "--ignore-environment", "--null"})),
    "sudo": (
        frozenset({"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "--user", "--group"}),
        frozenset({"-b", "-E", "-H", "-i", "-k", "-n", "-P", "-S", "-s", "-A", "--login"}),
    ),
    "doas": (frozenset({"-u", "-C"}), frozenset({"-n", "-s"})),
    "timeout": (
        frozenset({"-s", "-k", "--signal", "--kill-after"}),
        frozenset({"-f", "-p", "-v", "--foreground", "--preserve-status", "--verbose"}),
    ),
    "nice": (frozenset({"-n", "--adjustment"}), frozenset()),
    "ionice": (frozenset({"-c", "-n", "-p", "-P", "-u"}), frozenset({"-t"})),
    "stdbuf": (frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}), frozenset()),
    "nohup": (frozenset(), frozenset()),
    "setsid": (frozenset(), frozenset({"-c", "-f", "-w", "--ctty", "--fork", "--wait"})),
}  # fmt: skip
# split work allowed per character of the words (nested `-S-S-S...` rescans a suffix at
# each level: past the budget the text counts as not static; round 4, R5)
_GH_SPLIT_BUDGET = 16
# GNU env -S escapes (outside single quotes); `\_` is a separator (a space in "..."), `\c`
# ends the text; any other escape is an env error and counts as not static (round 4, H2)
_GNU_SPLIT_ESCAPES = {
    "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
    "\\": "\\", "'": "'", '"': '"', "#": "#", "$": "$",
}  # fmt: skip
_GH_CONFIG_FILES = frozenset({"config.yml", "hosts.yml"})
_GH_MAX_RECOVERED = 64  # recovered gh calls judged with the full policy; more fail closed
_GH_MAX_WALKED = 4096  # distinct recovered calls remembered; more fail closed while gated
_GH_MAX_CONTEXTS = 8  # distinct (directories, GH_REPO) contexts kept per recovered call
# a directory change anywhere in the request (cd, pushd, chdir, cwd=, -C, GIT_DIR): text
# recovered from heredocs / stdin / inline code then runs in an UNKNOWN directory (R1)
_CWD_CHANGE_RE = re.compile(
    r"\b(?:cd|pushd|popd|chdir|fchdir|cwd|GIT_DIR|GIT_WORK_TREE)\b|--chdir|(?<![\w-])-C"
)
# verbs whose quoted arguments run somewhere else (another host, a container)
_GH_REMOTE_VERBS = frozenset(
    {"ssh", "mosh", "docker", "podman", "kubectl", "lxc", "incus", "nsenter", "chroot"}
)
# non-shell interpreters: a string literal printed by them is data, not code (round 4, R4)
_GH_INTERPRETER_RE = re.compile(
    r"^(?:python[\d.]*|pypy[\d.]*|perl|ruby|node|nodejs|deno|bun|php|lua|luajit|Rscript|julia)$"
)
_GH_PRINT_CALL_RE = re.compile(
    r"\b(?:print|printf|println|puts|say|echo|warn|console\.(?:log|error|warn|info)"
    r"|std(?:out|err)\.write)\s*(?:\(\s*)?([rRbBfFuU]{0,2})(['\"])"
)
# a printed literal that may interpolate or run code: `{..}` (Python f-string, Ruby `#{..}`,
# JS `${..}`, Perl `@{[ .. ]}`), `$var` / `@var` (Perl, PHP), a backtick (round 5, R4)
_GH_LITERAL_MARKERS = frozenset("{$@`")
# feeder options that take the next word as their value (xargs; parallel / rush)
_XARGS_VALUE_OPTS = frozenset(
    {
        "-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--eof",
        "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars",
        "--process-slot-var",
    }
)  # fmt: skip
_PARALLEL_VALUE_OPTS = frozenset(
    {
        "-a", "-j", "-S", "-P", "-I", "-C", "-d", "-E", "-n", "-N", "-L", "--jobs",
        "--arg-file", "--sshlogin", "--sshloginfile", "--slf", "--colsep", "--delimiter",
        "--tmpdir", "--results", "--joblog", "--max-args", "--max-lines", "--timeout",
        "--retries", "--env", "--workdir", "--wd", "--basefile", "--bf", "--return",
        "--transfer-file", "--tf", "--memfree", "--load", "--delay", "--tagstring", "--header",
        "--rpl",
    }
)  # fmt: skip
# feeder options that take no value
_FEEDER_FLAGS = frozenset(
    {
        "-0", "-r", "-t", "-p", "-x", "-X", "-i", "-l", "-e", "-o", "-k", "-q", "-u", "-v",
        "-g", "-m", "--null", "--no-run-if-empty", "--verbose", "--interactive", "--exit",
        "--open-tty", "--show-limits", "--keep-order", "--tag", "--bar", "--eta", "--progress",
        "--dry-run", "--quote", "--ungroup", "--line-buffer", "--group", "--pipe", "--xargs",
    }
)  # fmt: skip
_ANSI_C_SIMPLE = {
    "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
    "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?",
}  # fmt: skip
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


@dataclass
class _GhSpan:
    words: list[str]
    complete: bool = True  # False: an unterminated quote ended the text
    redirects: list[str] = field(default_factory=list)  # redirection operands (`>f`, `<<<s`)


def _gh_base(word: str) -> str:
    return word.rsplit("/", 1)[-1]


def _ansi_c(text: str, i: int) -> tuple[int, str]:
    """(index of the closing quote, or -1; the decoded text) for the bash ANSI-C quote body
    `$'...'` starting at text[i]: \\xHH, \\NNN, \\uHHHH, \\UHHHHHHHH, \\cX and the standard
    escapes. Bash truncates the word at the first NUL (`\\0`, `\\x00`, `\\u0000`, `\\400`,
    `\\c@` ...): the NUL and the rest of the quoted segment are dropped, the closing quote is
    still found (round 5, H4). One pass: linear."""
    out: list[str] = []
    cut: int | None = None  # index in `out` of the first NUL piece
    n = len(text)
    while i < n:
        if cut is None and out and out[-1] == "\0":
            cut = len(out) - 1
        c = text[i]
        if c == "'":
            break
        if c != "\\" or i + 1 >= n:
            out.append(c)
            i += 1
            continue
        e = text[i + 1]
        if e in _ANSI_C_SIMPLE:
            out.append(_ANSI_C_SIMPLE[e])
            i += 2
        elif e in "01234567":
            j = i + 1
            while j < n and j < i + 4 and text[j] in "01234567":
                j += 1
            out.append(chr(int(text[i + 1 : j], 8) & 0xFF))
            i = j
        elif e in "xuU":
            limit = {"x": 2, "u": 4, "U": 8}[e]
            j = i + 2
            while j < n and j < i + 2 + limit and text[j] in _HEX_DIGITS:
                j += 1
            if j == i + 2:
                out.append("\\" + e)
            else:
                value = int(text[i + 2 : j], 16)
                out.append(chr(value) if value <= 0x10FFFF else "�")
            i = max(j, i + 2)
        elif e == "c" and i + 2 < n:
            ctl = text[i + 2].upper() if text[i + 2].isascii() else text[i + 2]
            out.append("\x7f" if ctl == "?" else chr(ord(ctl) & 0x1F))
            i += 3
        else:
            out.append("\\" + e)
            i += 2
    if cut is None and out and out[-1] == "\0":
        cut = len(out) - 1
    kept = out if cut is None else out[:cut]
    return (i if i < n else -1), "".join(kept)


def _ansi_c_decoded(text: str) -> str:
    """`text` with every `$'...'` replaced by its decoded body (linear)."""
    out: list[str] = []
    i = 0
    while True:
        j = text.find("$'", i)
        if j < 0:
            out.append(text[i:])
            break
        out.append(text[i:j])
        end, body = _ansi_c(text, j + 2)
        out.append(body)
        if end < 0:
            break
        i = end + 1
    return "".join(out)


def _gh_flat(text: str) -> str:
    return text.replace("\\\n", "").replace("'", "").replace('"', "").replace("\\", "")


def _gh_named_in(text: str) -> bool:
    """`text` may name gh once the shell removes quotes, backslashes and line continuations
    (`g''h`, `"g"h`, `g\\h`, `g\\<newline>h`) and decodes ANSI-C quotes (`$'\\x67h'`): a
    linear, shell-aware prefilter."""
    if _GH_TOKEN_RE.search(text):
        return True
    if not any(c in text for c in "'\"\\"):
        return False
    if _GH_TOKEN_RE.search(_gh_flat(text)):
        return True
    return "$'" in text and bool(_GH_TOKEN_RE.search(_gh_flat(_ansi_c_decoded(text))))


def _stdin_operand(word: str) -> bool:
    """`word` names stdin or another fd once normalised (`/dev/stdin`, `/dev//stdin`,
    `/dev/./stdin`, `/dev/fd/0`, `/proc/self/fd/0`, `/proc/1/fd/0`; round 4, H6)."""
    if not word.startswith("/"):
        return False
    path = "/" + os.path.normpath(word).lstrip("/")
    return (
        path == "/dev/stdin"
        or path.startswith("/dev/fd/")
        or (path.startswith("/proc/") and "/fd/" in path)
    )


def _gh_config_dir_values(text: str, depth: int = 0) -> list[str]:
    """GH_CONFIG_DIR values assigned in `text`, read from shell words (quoted values with
    spaces stay whole; round 4, M1), quoted code included."""
    out: list[str] = []
    if "GH_CONFIG_DIR" not in text:
        return out
    for span in _gh_spans(text):
        for w in [*span.words, *span.redirects]:
            if w.startswith("GH_CONFIG_DIR="):
                out.append(w.split("=", 1)[1])
            if (
                depth < _GH_MAX_DEPTH
                and "GH_CONFIG_DIR" in w
                and w != text
                and any(c in _GH_CODE_CHARS for c in w)
            ):
                out += _gh_config_dir_values(w, depth + 1)  # quoted code
    return out


def _gh_quoted(text: str, i: int) -> tuple[int, str]:
    """(index of the closing quote, or -1 when there is none; the quoted text) for the quote
    at text[i]."""
    if text[i] == "'":
        j = text.find("'", i + 1)
        return j, text[i + 1 : j if j >= 0 else len(text)]
    out: list[str] = []
    j = i + 1
    while j < len(text):
        c = text[j]
        if c == '"':
            return j, "".join(out)
        if c == "\\" and j + 1 < len(text):
            nxt = text[j + 1]
            if nxt != "\n":
                out.append(nxt if nxt in '"\\$`' else c + nxt)
            j += 2
            continue
        out.append(c)
        j += 1
    return -1, "".join(out)


def _gh_spans(text: str) -> list[_GhSpan]:
    """The simple commands of `text` as word lists, in one linear pass (no regex): quotes are
    removed and their text kept in the word, backslash-newline joins lines, a `#` at a word
    start comments out the rest of the line, and `;` `&` `|` `(` `)`, newlines and backticks
    end a span. A `$(` or an opening backtick ends the word with _GH_SUBST (at a word start:
    a command whose name is not statically known) and the span. An unterminated quote ends
    the walk; its span is incomplete. Redirections (`2>/dev/null`, `>f`, `<<<s`, `>&2`) are
    kept out of the words: their operands go to the span's redirects."""
    spans: list[_GhSpan] = []
    words: list[str] = []
    redirects: list[str] = []
    word: list[str] = []
    started = False
    quoted = False  # the word holds a quote or an escape: never an fd number (`\2>f`)
    in_tick = False
    redir = False  # the next word is a redirection operand

    def end_word() -> None:
        nonlocal started, redir, quoted
        if started:
            (redirects if redir else words).append("".join(word))
            redir = False
        word.clear()
        started = False
        quoted = False

    def end_span(complete: bool = True) -> None:
        nonlocal redir
        end_word()
        if words or redirects:
            spans.append(_GhSpan(list(words), complete, list(redirects)))
        words.clear()
        redirects.clear()
        redir = False

    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in "<>":
            if started and not redir and not quoted and "".join(word).isdigit():  # `2>`: fd
                word.clear()
                started = False
            else:
                end_word()
            i += 1
            while i < n and text[i] in "<>&|-":
                i += 1
            redir = True
        elif c == "\\":
            if i + 1 < n and text[i + 1] != "\n":
                word.append(text[i + 1])
                started = quoted = True
            i += 2
        elif c == "$" and text.startswith("'", i + 1):  # ANSI-C quote: decoded (round 4, H4)
            j, body = _ansi_c(text, i + 2)
            word.append(body)
            started = quoted = True
            if j < 0:
                end_span(complete=False)
                return spans
            i = j + 1
        elif c == "$" and text.startswith('"', i + 1):  # `$"..."`: a locale quote
            i += 1
        elif c in "'\"":
            j, body = _gh_quoted(text, i)
            word.append(body)
            started = quoted = True
            if j < 0:
                end_span(complete=False)
                return spans
            i = j + 1
        elif c == "#" and not started and not text.startswith("{", i + 1):
            # a comment; `#{` (Ruby interpolation) is kept as code: fail closed (round 5, R4)
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif (c == "$" and text.startswith("(", i + 1)) or (c == "`" and not in_tick):
            in_tick = in_tick or c == "`"
            word.append(_GH_SUBST)
            started = True
            end_span()
            i += 2 if c == "$" else 1
        elif c == "`" or c in _GH_SPAN_BREAKS:
            in_tick = in_tick and c != "`"
            end_span()
            i += 1
        elif c in _GH_WORD_BREAKS:
            end_word()
            i += 1
        else:
            word.append(c)
            started = True
            i += 1
    end_span()
    return spans


def _skip_launcher_opts(base: str, words: list[str], i: int) -> tuple[int, bool]:
    """(the index after the options and numeric arguments of the launcher `base` whose word
    precedes `i` (`timeout -s KILL 5`, `nice -n 5`, `sudo -u root`), whether an option the
    gate does not know was skipped: its value may be the word that looks like the command)."""
    n = len(words)
    value_opts, flags = _GH_LAUNCHER_OPTS.get(base, (frozenset(), frozenset()))
    known_letters = {f[1] for f in flags if len(f) == 2}
    unknown = False
    while i < n and (words[i].startswith("-") or words[i][:1].isdigit()):
        w = words[i]
        if not w.startswith("-"):  # a number: `timeout 5`
            i += 1
        elif w in value_opts:
            i += 2
        elif base not in _GH_LAUNCHER_OPTS:
            unknown = True
            i += 1
        elif w.startswith("--"):
            unknown = unknown or not ("=" in w or w in flags)
            i += 1
        else:
            unknown = unknown or not (
                w in flags or w[:2] in value_opts or all(c in known_letters for c in w[1:])
            )
            i += 1
    return i, unknown


def _gh_lead(words: list[str]) -> int | None:
    """The index of the word that runs: assignments, shell keywords and launchers (with their
    options and numeric arguments: `timeout 5`, `nice -n 5`, `timeout -s KILL`) are
    skipped."""
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        if _ASSIGN_RE.match(w):
            i += 1
        elif _gh_base(w) in _GH_LAUNCHERS and words[i : i + 2] not in (
            ["command", "-v"],
            ["command", "-V"],
        ):
            i, _ = _skip_launcher_opts(_gh_base(w), words, i + 1)
        else:
            return i
    return None


def _gnu_split(text: str) -> list[str] | None:
    """`text` split as GNU `env -S` splits it (whitespace and `\\_` separate, '...' and "..."
    quote, `\\c` ends the text, `#` at a word start comments out the rest, \\f \\n \\r \\t \\v
    \\\\ \\' \\" \\# \\$ escapes); None when env would expand a variable (`$`), the text has an
    escape env does not accept or an unterminated quote: not statically known (round 4, H2).
    One pass: linear."""
    if "$" in text:
        return None
    out: list[str] = []
    cur: list[str] = []
    started = False
    quote = ""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if quote == "'":
            if c == "'":
                quote = ""
            elif c == "\\" and i + 1 < n and text[i + 1] in "\\'":
                cur.append(text[i + 1])
                i += 1
            else:
                cur.append(c)
            i += 1
            continue
        if c == "\\":
            if i + 1 >= n:
                return None
            e = text[i + 1]
            i += 2
            if e == "_":
                if quote:
                    cur.append(" ")
                elif started:
                    out.append("".join(cur))
                    cur.clear()
                    started = False
                continue
            if e == "c":
                if quote:
                    return None
                break
            if e not in _GNU_SPLIT_ESCAPES:
                return None
            cur.append(_GNU_SPLIT_ESCAPES[e])
            started = True
            continue
        if quote == '"':
            if c == '"':
                quote = ""
            else:
                cur.append(c)
            i += 1
            continue
        if c in " \t\n\r\v\f":
            if started:
                out.append("".join(cur))
                cur.clear()
                started = False
        elif c == "#" and not started:
            break
        elif c in "'\"":
            quote = c
            started = True
        else:
            cur.append(c)
            started = True
        i += 1
    if quote:
        return None
    if started:
        out.append("".join(cur))
    return out


def _gh_env_split(words: list[str]) -> tuple[list[str], str | None]:
    """`words` with each `env -S TEXT` (`--split-string[=]TEXT`, `-iSTEXT`) split as GNU env
    splits it, for an `env` in command position only (`printf x env -S ..` prints; round 4,
    R2); (words unchanged, TEXT) when TEXT is not statically known (_gnu_split) or the split
    work exceeds a linear budget (nested `-S-S-S...`; round 4, R5)."""
    if not any(_gh_base(w) == "env" for w in words):
        return words, None
    budget = _GH_SPLIT_BUDGET * (len(words) + sum(len(w) for w in words))
    out: list[str] = []
    todo = deque(words)  # split text goes back on the front

    def take() -> str:
        return todo.popleft() if todo else ""

    in_env = False
    while todo:
        w = todo.popleft()
        if in_env and w.startswith("-") and w not in ("-", "--"):
            if w in ("-S", "--split-string"):
                value = take()
            elif w.startswith("--split-string="):
                value = w[len("--split-string=") :]
            elif w in _GH_ENV_VALUE_OPTS:
                out += [w, take()]
                continue
            elif not w.startswith("--"):
                k = 1
                while k < len(w) and w[k] not in "SuC":
                    k += 1
                budget -= k
                if k == len(w) or w[k] != "S":  # `-i`, `-uNAME`, `-CDIR`: no split string
                    out.append(w)
                    continue
                if k > 1:
                    out.append(w[:k])
                value = w[k + 1 :] or take()
            else:
                out.append(w)
                continue
            budget -= len(value) + 1
            parts = _gnu_split(value) if budget >= 0 else None
            if parts is None:
                return words, value
            todo.extendleft(reversed(parts))
            continue
        out.append(w)
        if in_env and w in ("-", "--"):
            continue
        if _ASSIGN_RE.match(w):
            continue  # an assignment keeps the command position
        base = _gh_base(w)
        if base == "env":
            in_env = True
            continue
        in_env = False
        if base in _GH_LAUNCHERS:  # `sudo env -S ..`: skip the launcher's options
            while todo and (todo[0].startswith("-") or todo[0][:1].isdigit()):
                out.append(todo.popleft())
            continue
        out.extend(todo)  # a command that is not env: its words are arguments
        break
    return out, None


def _gh_never_runs(words: list[str], lead: int) -> bool:
    """The command at `lead` never executes its arguments (`echo gh x`, `which gh`,
    `command -v gh`, `grep gh f`, `pixi add gh`): a `gh` among them is only a name."""
    verb, rest = _gh_base(words[lead]), words[lead + 1 :]
    if verb in _GH_PRINTERS or verb in _READ_ONLY_VERBS:
        return True
    if verb == "command":
        return rest[:1] in (["-v"], ["-V"])
    if verb in _GH_PKG_MANAGERS:
        return next((w for w in rest if not w.startswith("-")), None) in _GH_PKG_VERBS
    return False


def _gh_dispatch(words: list[str], lead: int) -> str | None:
    """Why the command at `lead` may run a gh no word names: its name holds a variable or a
    substitution anywhere (`g$X`, `"${G}"`), or it is `eval` / `sh -c` whose text holds one
    anywhere (`eval "g$X ap"`: the text is assembled at run time). Fail closed: an expansion
    the child shell would do itself (`sh -c 'gh pr view $1'`) cannot be told apart once the
    quotes are gone."""
    word = words[lead]
    if _SHELL_DYN_RE.search(word):
        return f"the command name {word!r} is not statically known"
    verb, rest = _gh_base(word), words[lead + 1 :]
    if verb == "eval":
        texts = rest
    elif verb in _SHELLS:
        k = next(
            (k for k, w in enumerate(rest) if w[:1] == "-" and w[1:2] != "-" and "c" in w), None
        )
        texts = rest[k + 1 : k + 2] if k is not None else []
    else:
        return None
    if any(_SHELL_DYN_RE.search(t) or _GH_SUBST in t for t in texts):
        return f"{verb} runs text that is not statically known"
    return None


def _gh_command_word(args: list[str]) -> tuple[int | None, str | None]:
    """(the index of gh's command word in `args`, None); (None, why the command line is
    ambiguous or incomplete); (None, None) when there is no command word (`gh --version`).
    -R/--repo/--hostname take the next word unless the value is attached (`-Ro/r`,
    `--repo=o/r`). Any other option before the command word is ambiguous: Cobra takes the
    word after an unknown `--flag` / `-f` as its value when it looks for the command
    (`gh --template pr ap 5` runs `ap`)."""
    i, n = 0, len(args)
    while i < n:
        a = args[i]
        if a == "--":
            return None, "`--` comes before the command word"
        if a in _GH_GLOBAL_VALUE_OPTS:
            if i + 1 >= n:
                return None, f"{a} has no value (incomplete command line)"
            i += 2
        elif a in _GH_ROOT_FLAGS or a.startswith(_GH_ATTACHED_VALUE_OPTS):
            i += 1
        elif a.startswith("-") and a != "-":
            return None, f"option {a!r} before the command word may take the next word as its value"
        else:
            return i, None
    return None, None


def _hit_alias_write(verb: str, where: str, ctx: _Ctx) -> None:
    ctx.hit(
        CATEGORY_GH_ALIAS,
        f"gh alias {verb} refused{where}: an alias can hide a gated merge or approval{_ALIAS_HINT}",
    )


def _gh_target(
    args: list[str],
    prefix: dict[str, str],
    dirs: list[str] | None,
    session: dict[str, str],
    ctx: _Ctx,
) -> frozenset[str] | None:
    """The repos a gh call may act on: every -R/--repo value and PR URL in `args`, GH_REPO
    (prefix, session, request env) and the repo of the working directories, pooled (an alias
    body may still use the directory's repo). None (UNKNOWN) when any of them is not known:
    a dynamic value, no directory, a directory outside a repo (round 4, R1)."""
    if not ctx.merge_gated:
        return frozenset()
    values: list[frozenset[str] | None] = []
    for i, arg in enumerate(args):
        flag = _opt_value(args, i, "-R", "--repo")
        url = _PR_URL_RE.match(arg)
        if flag is not None:
            values.append(_repo_value_slugs(flag))
        elif url:
            values.append(_owner_repo_slugs(url.group(1), url.group(2)))
    gh_repo = _GitEnv(prefix, session, ctx.env).get("GH_REPO")
    if gh_repo:
        values.append(_repo_value_slugs(gh_repo))
    values.append(_cwd_slugs(dirs, ctx))
    if any(v is None for v in values):
        return None
    return frozenset().union(*(v for v in values if v is not None))


def _gh_gated(ctx: _Ctx, target: frozenset[str] | None) -> bool:
    """The gh call's target is gated, UNKNOWN while gated repos exist, or the gate state is
    invalid: only then are aliases, extensions, feeders and dispatch refused (round 4, R1)."""
    return _gated_why(ctx, target) is not None


def _judge_gh_args(
    args: list[str], ctx: _Ctx, where: str, target: frozenset[str] | None = None
) -> None:
    """The gh call with arguments `args`: an alias write is refused in every repo; in a
    gated target (or an UNKNOWN one while gated repos exist), a command word that is not a
    gh root command (or an ambiguous / incomplete command line) is refused as a gated
    operation."""
    ci, problem = _gh_command_word(args)
    sub = args[ci] if ci is not None else None
    if ci is not None and sub is not None and (sub == "alias" or _SHELL_DYN_RE.search(sub)):
        verb = next(iter(_gh_positionals(args[ci + 1 :], 1)), None)
        if verb is not None and (
            verb in _GH_ALIAS_WRITES or (sub == "alias" and _SHELL_DYN_RE.search(verb))
        ):
            _hit_alias_write(verb, where, ctx)
            return
    elif problem and "alias" in args:
        _hit_alias_write("(after an ambiguous argument)", where, ctx)
        return
    if not _gh_gated(ctx, target):
        return
    if problem:
        ctx.hit(CATEGORY_GH_ALIAS, f"gh refused{where}: {problem}, {_GH_GATED}{_ALIAS_HINT}")
    elif sub is not None and sub not in _GH_BUILTINS:
        ctx.hit(
            CATEGORY_GH_ALIAS,
            f"gh {sub} refused{where}: {sub!r} is not a gh command (an alias or an extension), "
            f"{_GH_GATED}{_ALIAS_HINT}",
        )
    elif sub == "extension" and ci is not None:
        # `gh extension exec NAME` runs an installed extension (round 3, H1)
        rest = args[ci + 1 :]
        verb = next(iter(_gh_positionals(rest, 1)), None)
        if "exec" in rest or (verb is not None and _SHELL_DYN_RE.search(verb)):
            ctx.hit(
                CATEGORY_GH_ALIAS,
                f"gh extension exec refused{where}: it runs an installed extension, "
                f"{_GH_GATED}{_ALIAS_HINT}",
            )


def _gh_feeder(words: list[str]) -> tuple[int, str]:
    """(the index of the first word after which a command takes its arguments from input:
    `xargs`, `parallel`, `find -exec`, `fd -x`; len(words) when there is none, its name)."""
    fd = False
    for k, w in enumerate(words):
        base = _gh_base(w)
        fd = fd or base in ("fd", "fdfind")
        if base in _GH_ARG_FEEDERS or w in _GH_EXEC_FLAGS or (fd and w in ("-x", "-X")):
            return k, w
    return len(words), ""


def _gh_key(argv: list[str]) -> tuple[str, ...]:
    """A gh call's argv as compared between the parsed commands and recovered text: cut at
    the first word holding a substitution (the two walks keep different debris there)."""
    out: list[str] = []
    for w in argv:
        if "$(" in w or "`" in w or "…" in w:
            out.append("…")
            break
        out.append(w)
    return tuple(out)


def _gh_feeder_index(words: list[str]) -> int | None:
    """The index of a feeder in command position (after assignments and launchers): `xargs`,
    `parallel`, `rush`, or the -exec / -x flag of `find` / `fd`; None when there is none.
    The values of the options of known launchers are skipped (`timeout -s KILL`); an option
    the gate does not know (`chrt -f 10`) hides the command position: the first feeder word
    after it counts (round 5, H3). A statically resolved command's own arguments are not
    searched."""
    i, n = 0, len(words)
    hidden = False
    while i < n:
        w = words[i]
        base = _gh_base(w)
        if _ASSIGN_RE.match(w):
            i += 1
        elif base in _GH_ARG_FEEDERS:
            return i
        elif base in _GH_LAUNCHERS:
            i, unknown = _skip_launcher_opts(base, words, i + 1)
            hidden = hidden or unknown
        else:
            break
    if hidden and i < n:
        for k in range(i, n):
            if _gh_base(words[k]) in _GH_ARG_FEEDERS or words[k] in _GH_EXEC_FLAGS:
                return k
    if i < n and _gh_base(words[i]) in ("find", "fd", "fdfind"):
        fd = _gh_base(words[i]) != "find"
        for k in range(i + 1, n):
            if words[k] in _GH_EXEC_FLAGS or (fd and words[k] in ("-x", "-X")):
                return k
    return None


_FEEDER_FLAG_LETTERS = frozenset(f[1] for f in _FEEDER_FLAGS if len(f) == 2)


def _feeder_known_flag(w: str, opts: frozenset[str]) -> bool:
    """`w` (an option of a feeder) is one the gate knows: a flag, a value option with an
    attached value (`-n1`, `-I{}`, `--max-args=1`) or a cluster of flags (`-0r`)."""
    if w in _FEEDER_FLAGS or (w.startswith("--") and "=" in w):
        return True
    if w.startswith("--"):
        return False
    return w[:2] in opts or all(c in _FEEDER_FLAG_LETTERS for c in w[1:])


def _feeder_child(words: list[str], k: int) -> tuple[int | None, bool]:
    """(the index of the command the feeder at `k` runs, None when its input is the command;
    an option the gate does not know may hide the command)."""
    base = _gh_base(words[k])
    if base not in _GH_ARG_FEEDERS:  # `find -exec`, `fd -x`
        return (k + 1 if k + 1 < len(words) else None), False
    opts = _XARGS_VALUE_OPTS if base == "xargs" else _PARALLEL_VALUE_OPTS
    unknown_opt = False
    i = k + 1
    while i < len(words):
        w = words[i]
        if w.startswith(":::"):
            break
        if w == "--":
            return (i + 1 if i + 1 < len(words) else None), unknown_opt
        if w.startswith("-") and w != "-":
            if w in opts:
                i += 2
                continue
            unknown_opt = unknown_opt or not _feeder_known_flag(w, opts)
            i += 1
            continue
        return i, unknown_opt
    return None, unknown_opt


def _feeder_behind_launcher(words: list[str], ci: int) -> int | None:
    """The index of a feeder the launcher chain at `ci` runs (`nice -n 5 xargs`), scanning
    only up to it (so nested feeders cost a linear total); None: the chain ends in a plain
    command or has no command."""
    i, n = ci, len(words)
    while i < n:
        w = words[i]
        base = _gh_base(w)
        if i > ci and base in _GH_ARG_FEEDERS:
            return i
        if _ASSIGN_RE.match(w):
            i += 1
        elif base in _GH_LAUNCHERS:
            i, _ = _skip_launcher_opts(base, words, i + 1)
        else:
            return None
    return None


def _hides_split_string(words: list[str]) -> bool:
    """An `env -S` / `--split-string` option among `words` (its text is not split here)."""
    return any(
        w.startswith("--split-string") or (w.startswith("-") and w[1:2] != "-" and "S" in w)
        for w in words
    )


def _gh_feeder_problem(words: list[str], k: int, ctx: _Ctx) -> str | None:
    """Why the command the feeder at `k` runs is not statically resolvable (round 4, H3;
    round 5, H3): `parallel` / `rush` with no command (they run their input as commands), a
    command name with `{}` or an expansion, a shell / eval whose words hold `{}` or an
    expansion, a launcher (`env`, `nice`, `timeout` ...) with no command of its own (its
    input is the command) or one that runs a shell, a feeder whose command comes from the
    outer feeder's input (`xargs xargs`, `parallel xargs`), an unknown option that may hide
    the command; with a `gh` in the line, any shell / launcher / feeder child. A gh marker is
    not needed for the others. None: a static command (or plain `xargs`: echo). Iterative
    over nested feeders: linear."""
    nested = False
    for _ in range(len(words)):  # every round moves `k` to the right
        base = _gh_base(words[k])
        ci, unknown_opt = _feeder_child(words, k)
        if unknown_opt:
            return f"an unknown {base} option may hide the command it runs"
        if ci is None and base == "xargs" and not nested:
            return None  # xargs with no command runs echo
        if ci is None or ci >= len(words):
            return f"{base} takes its commands from input"
        cmd = words[ci]
        if "{" in cmd or _SHELL_DYN_RE.search(cmd) or _GH_SUBST in cmd:
            return f"the command {base} runs ({cmd!r}) is not statically known"
        cbase = _gh_base(cmd)
        if cbase in _GH_ARG_FEEDERS:
            if ctx.gh_named:
                return f"{base} runs {cbase}, which may run gh"
            # find -exec passes no input to the nested feeder (`{}` is judged above)
            k, nested = ci, base not in ("-exec", "-execdir", "-ok", "-okdir")
            continue
        if cbase in _GH_LAUNCHERS:
            inner = _feeder_behind_launcher(words, ci)
            if inner is not None:  # `parallel nice xargs`: a feeder behind the launcher
                if ctx.gh_named:
                    return f"{base} runs {cbase} {words[inner]}, which may run gh"
                k, nested = inner, True
                continue
        if cbase in _SHELLS or cbase == "eval" or cbase in _GH_LAUNCHERS:
            return _feeder_wrapper_problem(words, base, ci, ctx)
        return None
    return None


def _feeder_wrapper_problem(words: list[str], base: str, ci: int, ctx: _Ctx) -> str | None:
    """`base` runs the shell / eval / launcher at `ci`: why what it runs is unresolved."""
    cbase = _gh_base(words[ci])
    rest = words[ci + 1 :]
    if any("{" in w for w in rest):
        return f"{base} runs its input as {cbase} code"
    if cbase in _SHELLS or cbase == "eval":
        if any(_SHELL_DYN_RE.search(w) or _GH_SUBST in w for w in rest):
            return f"{base} runs {cbase} with text that is not statically known"
    else:
        if _hides_split_string(rest):
            return f"{base} runs {cbase} with an -S text that is not split here"
        real = _gh_lead(words[ci:])
        if real is None:
            return f"{base} runs {cbase}, whose command comes from input"
        inner = words[ci + real]
        if "{" in inner or _SHELL_DYN_RE.search(inner) or _GH_SUBST in inner:
            return f"the command {cbase} runs ({inner!r}) is not statically known"
        ibase = _gh_base(inner)
        if ibase in _SHELLS or ibase == "eval" or ibase in _GH_ARG_FEEDERS:
            return f"{base} runs {cbase} {ibase}, which may run any command"
    if ctx.gh_named:
        return f"{base} runs {cbase}, which may run gh"
    return None


def _hit_feeder_problem(words: list[str], ctx: _Ctx, where: str) -> None:
    k = _gh_feeder_index(words)
    problem = _gh_feeder_problem(words, k, ctx) if k is not None else None
    if problem:
        ctx.hit(CATEGORY_GH_ALIAS, f"{problem}{where}, {_GH_GATED}{_ALIAS_HINT}")


def _gh_repo_view(session: dict[str, str]) -> dict[str, str]:
    """The part of the shell variables that decides a gh call's repo: GH_REPO."""
    return {k: session[k] for k in ("GH_REPO",) if k in session}


def _note_gh_calls(
    words: list[str],
    lead: int,
    gis: list[int],
    ctx: _Ctx,
    recovered: bool,
    targets: list[frozenset[str] | None],
    dirs: list[str] | None,
    session: dict[str, str],
) -> None:
    """Remember each gh call (prefix assignments + the argv from gh on) keyed on (argv,
    target): a parsed one was judged by the full policy with its real directory; each
    recovered occurrence (heredoc, stdin, quoted code, the text walk) beyond the parsed ones
    with the same key is judged by it at the end (_judge_recovered) in its own context (its
    directories and the shell variables known there, GH_REPO included), so a parsed call
    cannot vouch for a recovered one aimed elsewhere (round 4, H7; round 5, H7)."""
    prefix = [w for w in words[:lead] if _ASSIGN_RE.match(w)]
    for gi, target in zip(gis, targets, strict=True):
        argv = [*prefix, *words[gi:]]
        key = (_gh_key(argv), target)
        if not recovered:
            ctx.gh_parsed[key] += 1
            continue
        ctx.gh_walk_total += 1
        views = [_gh_repo_view(session)]
        for earlier in ctx.gh_walk_sessions:
            if earlier not in views:
                views.append(earlier)
        entry = ctx.gh_recovered.get(key)
        if entry is not None:
            entry[2] += 1
        elif len(ctx.gh_recovered) < _GH_MAX_WALKED:
            entry = ctx.gh_recovered[key] = [argv, [], 1]
        else:
            ctx.gh_walk_overflow = True
        if entry is not None:  # every distinct context counts, not the first one only
            for view in views:
                if (dirs, view) not in entry[1]:
                    if len(entry[1]) < _GH_MAX_CONTEXTS:
                        entry[1].append((dirs, view))
                    else:
                        ctx.gh_walk_overflow = True


_GH_ALIAS_WRITE_TEXT_RE = re.compile(r"\b(?:set|import|delete)\b|\$")


def _judge_gh_span(
    words: list[str],
    ctx: _Ctx,
    where: str,
    raw: list[str] | None = None,
    recovered: bool = True,
    dirs: list[str] | None = None,
    session: dict[str, str] | None = None,
    code: bool = False,
) -> None:
    """One simple command (`raw`: its words before `$(`/backtick debris was cleaned): decide
    which word runs, then judge the gh it may run. A verb that does not execute its arguments
    (`echo gh alias set`) runs no gh; an unknown verb or launcher may run any gh word.
    `dirs` / `session`: where it runs and the variables known there (dirs None: UNKNOWN);
    `code`: the text is known to be shell code (parsed, or a script a shell reads), so
    dynamic dispatch is judged even when the line does not name gh (round 4, H5)."""
    session = session or {}
    same = raw is None or raw is words
    raw = words if raw is None else raw
    if _runs_in_match_dir(raw):
        dirs = None  # `find -execdir`: the child's directory is not known (round 5, R1)
    split, unsplit = _gh_env_split(raw)
    lead = _gh_lead(raw if unsplit is not None else split)
    prefix = {
        m.group(1): m.group(2)
        for w in (raw if unsplit is not None else split)[: lead or 0]
        if (m := _ASSIGN_RE.match(w))
    }
    rest = (raw if unsplit is not None else split)[(lead or 0) + 1 :]
    span_target = _gh_target(rest, prefix, dirs, session, ctx)
    if unsplit is not None and not ctx.gh_guessing and ctx.gh_named:
        # an `env -S` text that is not static may carry `-R owner/gated` or GH_REPO: where the
        # command line names gh its target is UNKNOWN, whatever the directory (the review of
        # #240); without a gh marker the plain-cwd verdict of H5 stands
        span_target = None
    gated = _gh_gated(ctx, span_target)
    if unsplit is not None:
        named = _gh_named_in(unsplit)
        # an alias READ (`gh alias list`) is never an alias write (round 4, R2)
        if named and "alias" in unsplit and _GH_ALIAS_WRITE_TEXT_RE.search(unsplit):
            _hit_alias_write("(in env -S text that is not static)", where, ctx)
        if gated and named:
            ctx.hit(
                CATEGORY_GH_ALIAS,
                f"env -S text {unsplit!r}{where} is not statically known and names gh, "
                f"{_GH_GATED}{_ALIAS_HINT}",
            )
        elif gated and not ctx.gh_guessing and (code or ctx.gh_named):
            # dynamic dispatch like `eval` / `sh -c` with expansions: no gh marker needed
            # (round 5, H5)
            ctx.hit(
                CATEGORY_GH_ALIAS,
                f"env -S text {unsplit!r}{where} is not statically known, {_GH_GATED}{_ALIAS_HINT}",
            )
    elif split is not raw:
        raw = split
        words = raw if same else [_clean(w) for w in raw]
    if lead is None:
        if gated:  # only launchers (`xargs env`): the command comes from input (round 5, H3)
            _hit_feeder_problem(words, ctx, where)
        return
    if gated and not ctx.gh_guessing and (code or ctx.gh_named):
        why = _gh_dispatch(raw, lead)
        if why:
            names_gh = " and the command line names gh" if ctx.gh_named else ""
            ctx.hit(CATEGORY_GH_ALIAS, f"{why}{where}{names_gh}, {_GH_GATED}{_ALIAS_HINT}")
    if _gh_never_runs(words, lead):
        if gated:  # `xargs --frob ls`: an unknown option may hide the command (round 5, H3)
            _hit_feeder_problem(words, ctx, where)
        return
    if _gh_base(words[lead]) == "gh":
        calls = [lead]
    else:
        calls = [i for i in range(lead + 1, len(words)) if _gh_base(words[i]) == "gh"]
    if len(calls) > _GH_MAX_CALLS:
        if "alias" in words:
            _hit_alias_write("(among too many gh words to judge)", where, ctx)
        if gated:
            ctx.hit(CATEGORY_GH_ALIAS, f"too many gh words to judge{where}, {_GH_GATED}")
        calls = calls[:_GH_MAX_CALLS]
    fed, feeder = _gh_feeder(words) if calls else (len(words), "")
    targets: list[frozenset[str] | None] = []
    for gi in calls:
        target = _gh_target(words[gi + 1 :], prefix, dirs, session, ctx)
        targets.append(target)
        if fed < gi:  # `xargs gh pr`, `find -exec gh`: the argv comes from input (H3)
            if "alias" in words[gi + 1 :]:
                _hit_alias_write(f"(after {feeder}: its arguments come from input)", where, ctx)
            if _gh_gated(ctx, target):
                ctx.hit(
                    CATEGORY_GH_ALIAS,
                    f"gh after {feeder} refused{where}: its arguments come from input, "
                    f"{_GH_GATED}{_ALIAS_HINT}",
                )
        _judge_gh_args(words[gi + 1 :], ctx, where, target)
    if gated:
        _hit_feeder_problem(words, ctx, where)
    if calls:
        _note_gh_calls(words, lead, calls, ctx, recovered, targets, dirs, session)


# a digit run right before `<` / `>`, not after a word character, `$`, `-`, a backslash or a
# quote (`x2>`, `$2>`, `\2>`, `'2'>` are not fd numbers); starts only at a digit run: linear
_FD_REDIRECT_RE = re.compile(r"(?<![\w$\\'\"-])(\d+)(?=[<>])")
_FD_MARK = "\x01"


def _fd_words(tokens: list[str], command: str) -> list[set[int]]:
    """Per simple command, cut exactly as write_targets._split cuts them, the indices of
    words that belong to a redirection, not to argv: the fd number of a redirection (`2` of
    `2>/dev/null`) and the operand of an input redirection (`f` of `< f`); _split keeps
    both as words. Each digit word is decided by its own source offset (round 4, M3): the
    text is tokenized again with a marker after every digit run that touches a `<` / `>`, and
    a digit word counts only when its own token carries the marker (`echo 2 >f` keeps its
    `2`). When the marked text tokenizes differently, no fd number is stripped (fail closed:
    an fd number left as an argument is judged as one)."""
    out: list[set[int]] = []
    marked_text = _FD_REDIRECT_RE.sub(lambda m: m.group(1) + _FD_MARK, command)
    marked = _tokenize(marked_text) if marked_text != command else tokens
    aligned = marked is not None and len(marked) == len(tokens)
    n_words, has_redirect = 0, False
    current: set[int] = set()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if _is_punct(tok) and ">" in tok:
            nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
            fd_dup = tok.endswith("&") and (nxt.isdigit() or nxt == "-")
            has_redirect = has_redirect or bool(nxt and not _is_punct(nxt) and not fd_dup)
            i += 2 if nxt and not _is_punct(nxt) else 1
            continue
        if _is_punct(tok):
            if any(c in tok for c in "|;&()"):
                if n_words or has_redirect:
                    out.append(current)
                current = set()
                n_words, has_redirect = 0, False
            elif "<" in tok and i + 1 < len(tokens) and not _is_punct(tokens[i + 1]):
                current.add(n_words)  # `< f`: f is an input, not an argument (H3, round 4)
                n_words += 1
                i += 2
                continue
            i += 1
            continue
        nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
        if (
            aligned
            and marked is not None
            and tok.isdigit()
            and _is_punct(nxt)
            and ("<" in nxt or ">" in nxt)
            and marked[i] == tok + _FD_MARK
        ):
            current.add(n_words)
        n_words += 1
        i += 1
    if n_words or has_redirect:
        out.append(current)
    return out


def _judge_recovered(ctx: _Ctx) -> None:
    """The full policy (repo sync, merge, approve, API routes; GH_REPO from the prefix) on gh
    calls recovered from text (heredocs, stdin scripts, eval / sh -c / quoted code): every
    occurrence beyond the parsed calls with the same (argv, target) key, in its own context
    (its directory is UNKNOWN unless the request never changes directory; round 4, H7).
    Every such occurrence counts toward the cap, repeats included."""
    pending: list[tuple[list[str], list[tuple[list[str] | None, dict[str, str]]]]] = []
    total = 0
    for key, (argv, contexts, count) in ctx.gh_recovered.items():
        extra = count - ctx.gh_parsed.get(key, 0)
        if extra > 0:
            total += extra
            pending.append((argv, contexts))
    if (total > _GH_MAX_RECOVERED or ctx.gh_walk_overflow) and ctx.merge_gated:
        ctx.hit(CATEGORY_GH_ALIAS, f"too many gh calls in text to judge, {_GH_GATED}")
    roots = [ctx.cwd]
    for argv, contexts in pending[:_GH_MAX_RECOVERED]:
        _check_gh(argv, ctx)
        # every context the call was recovered in (its directories and the GH_REPO known
        # there, earlier points of the command included) and, as before, none: a refusal
        # under any of them stands (round 5, H7; the review of #240)
        for dirs, view in contexts:
            for known in ({}, view) if view else ({},):
                _check_gh_merge(argv, dirs, known, ctx)
                _check_gh_approve(argv, dirs, known, ctx)
        _check_api(argv, roots, ctx)


def _runs_in_match_dir(words: list[str]) -> bool:
    """`find -execdir` / `-okdir`: the child runs in the directory of each match, which is not
    known statically (round 5, R1)."""
    return any(_gh_base(w) == "find" for w in words) and any(
        w in ("-execdir", "-okdir") for w in words
    )


def _walk_dirs(ctx: _Ctx) -> list[str] | None:
    """Where recovered text runs: the request cwd when the request never changes directory,
    else UNKNOWN (round 4, R1)."""
    return [ctx.cwd] if ctx.cwd_stable else None


def _judge_gh_text(
    text: str,
    ctx: _Ctx,
    where: str,
    deep: bool,
    depth: int = 0,
    dirs: list[str] | None = None,
    session: dict[str, str] | None = None,
    code: bool = False,
) -> None:
    """Every simple command of `text` is judged on its own; `deep`: the quoted code in its
    words and redirections too (heredocs, here-strings and printed text a shell reads,
    inline code). `dirs`: where the text runs (None: UNKNOWN); `code`: the text is a script
    a shell runs (dynamic dispatch is judged without a gh marker, H5)."""
    if not _gh_named_in(text) and not (ctx.merge_gated and (ctx.gh_named or code)):
        return
    gated = _gh_gated(ctx, _gh_target([], {}, dirs, session or {}, ctx))
    if depth > _GH_MAX_DEPTH:
        if "alias" in text:
            _hit_alias_write("(in text nested too deeply to judge)", where, ctx)
        if gated:
            ctx.hit(CATEGORY_GH_ALIAS, f"gh text nested too deeply to judge{where}, {_GH_GATED}")
        return
    for span in _gh_spans(text):
        if (
            not span.complete
            and gated
            and any(_gh_named_in(w) for w in [*span.words, *span.redirects])
        ):
            ctx.hit(
                CATEGORY_GH_ALIAS,
                f"gh text with an unterminated quote{where} cannot be judged, {_GH_GATED}"
                f"{_ALIAS_HINT}",
            )
        _judge_gh_span(span.words, ctx, where, dirs=dirs, session=session, code=code)
        if deep:
            for w in [*span.words, *span.redirects]:
                if not w.endswith(_GH_SUBST) and any(c in _GH_CODE_CHARS for c in w):
                    _judge_gh_text(w, ctx, where, deep, depth + 1, dirs, session, code)


def _gh_dir_path(path: str, ctx: _Ctx) -> str:
    """`path` with `~` / `$HOME` expanded (the first home) and made absolute (static only)."""
    p = path
    home = ctx.homes[0] if ctx.homes else None
    if home:
        for form in ("${HOME}", "$HOME", "~"):
            if p == form or p.startswith(form + "/"):
                p = home + p[len(form) :]
                break
    return os.path.normpath(os.path.join(ctx.cwd, p))


def _check_gh_config_write(cp: CommandPaths, ctx: _Ctx) -> None:
    """A write to a gh config.yml (`>> ~/.config/gh/config.yml`, `tee`, `cp`, `sed -i`), or to
    config.yml / hosts.yml in a GH_CONFIG_DIR the request env or the command names, can
    define aliases: refused in every repo, like `gh alias set`. The directory is matched as
    a whole normalised path component (`.../gh/config.yml`, `$GH_CONFIG_DIR/config.yml`), the
    file name exactly: `scratchgh/config.yml` is not a gh config (round 4, R3)."""
    for path in [*cp.writes, *cp.redirects]:
        p = path.rstrip("/")
        name = os.path.basename(p)
        if name not in _GH_CONFIG_FILES:
            continue
        full = _gh_dir_path(p, ctx)
        raw_dir = os.path.dirname(os.path.normpath(p))
        if (
            os.path.dirname(full) in ctx.gh_config_dirs
            or raw_dir in ("$GH_CONFIG_DIR", "${GH_CONFIG_DIR}")
            or (name == "config.yml" and os.path.basename(os.path.dirname(full)) == "gh")
        ):
            ctx.hit(
                CATEGORY_GH_ALIAS,
                f"write to the gh config {path!r} refused: it can define gh aliases{_ALIAS_HINT}",
            )
            return


def _gh_literal_inert(prefix: str, quote: str, body: str) -> bool:
    """The printed literal is syntax-verified inert (round 5, R4): no backtick, and either a
    plain single-quoted literal (never interpolated, not an f-string) or a double-quoted /
    f-string literal with no interpolation or expression marker (`{ $ @`)."""
    if "`" in body:
        return False
    if quote == "'" and "f" not in prefix.lower():
        return True
    return not any(c in _GH_LITERAL_MARKERS for c in body)


def _gh_strip_printed(text: str) -> str:
    """`text` (code of a non-shell interpreter) without the string literals it only prints
    (`print("gh alias set")`, `puts 'gh ap'`, `console.log("...")`): data, not code (round
    4, R4). A literal that may interpolate (an f-string `{..}`, Ruby `#{..}`, Perl / PHP
    `$x` / `@{[..]}`, a backtick) stays shell-relevant text, and so does any other literal
    (`os.system('gh ...')`, a variable later run; round 5, R4). Linear: each literal is
    scanned once."""
    out: list[str] = []
    pos = 0
    while True:
        m = _GH_PRINT_CALL_RE.search(text, pos)
        if m is None:
            break
        quote = m.group(2)
        j = m.end()
        while j < len(text) and text[j] != quote:
            j += 2 if text[j] == "\\" else 1
        if j >= len(text):
            break  # unterminated: keep the rest as it is
        out.append(text[pos : m.start(2)])
        if _gh_literal_inert(m.group(1), quote, text[m.end() : j]):
            out.append(quote * 2)
        else:
            out.append(text[m.start(2) : j + 1])
        pos = j + 1
    out.append(text[pos:])
    return "".join(out)


def _check_gh_calls(
    cp: CommandPaths,
    raw_words: list[str],
    words: list[str],
    ctx: _Ctx,
    dirs: list[str] | None = None,
    session: dict[str, str] | None = None,
) -> None:
    """A parsed simple command: its gh call, a write to a gh config, and the quoted code in
    the words of a command that may run them (`ssh h 'gh x'`, `python -c '...gh x...'`,
    `find -exec sh -c 'gh x' \\;`). gh's own arguments, git's (but `submodule foreach`) and
    those of verbs that do not execute their arguments are not code; nor are the literals a
    non-shell interpreter only prints (R4)."""
    _judge_gh_span(
        words, ctx, "", raw=raw_words, recovered=False, dirs=dirs, session=session, code=True
    )
    _check_gh_config_write(cp, ctx)
    lead = _gh_lead(raw_words)
    if lead is None or _gh_never_runs(words, lead):
        return
    verb = _gh_base(words[lead])
    if verb == "gh" or (verb == "git" and "foreach" not in words):
        return
    interpreter = bool(_GH_INTERPRETER_RE.match(verb))
    unknown_dir = verb in _GH_REMOTE_VERBS or dirs is None
    where_dirs = None if unknown_dir else _walk_dirs(ctx)
    for w in raw_words[lead + 1 :]:
        if any(c in _GH_CODE_CHARS for c in w):
            text = _gh_strip_printed(w) if interpreter else w
            _judge_gh_text(
                text,
                ctx,
                f" (in an argument of {verb})",
                deep=True,
                dirs=where_dirs,
                session=session,
            )


# --- walk -------------------------------------------------------------------


def _hints_push(text: str) -> bool:
    return bool(_GIT_HINT_RE.search(text) and _PUSH_HINT_RE.search(text))


def _hints_protected(text: str, ctx: _Ctx) -> bool:
    """`text` may run a protected git verb and the gate would refuse one."""
    return bool(ctx.commit_gated and _GIT_HINT_RE.search(text) and _PROTECTED_VERB_RE.search(text))


def _hints_merge(text: str, ctx: _Ctx) -> bool:
    """`text` may run a merge route and the gate would refuse one."""
    return bool(ctx.merge_gated and _count_merge_hints(text))


def _raw_scan(command: str, ctx: _Ctx, why: str) -> None:
    """Fallback for text that cannot be analysed: any sign of a gate write or push denies."""
    if ctx.mentions(command):
        ctx.hit(CATEGORY_WRITE, f"command {why} and names the agent gate dir {ctx.gate}")
    if _hints_push(command):
        ctx.any_push = ctx.any_push or "git push (unparsed)"
        ctx.hit(CATEGORY_PUSH, f"command {why} and may run git push")
    if _hints_protected(command, ctx):
        ctx.hit(
            CATEGORY_PROTECTED_COMMIT,
            f"command {why} and may run a git commit/merge/rebase; {_COMMIT_HINT}",
        )
    if _API_REFS_RE.search(command) and _PROTECTED_REF_RE.search(command):
        ctx.any_push = ctx.any_push or "GitHub API ref write (unparsed)"
        ctx.hit(CATEGORY_PUSH, f"command {why} and may write a main/development ref")
    if _hints_merge(command, ctx):
        ctx.hit(CATEGORY_GATED_MERGE, f"command {why} and may merge a pull request{_MERGE_HINT}")
    if _hints_approve(command, ctx):
        ctx.hit(
            CATEGORY_GATED_APPROVE, f"command {why} and may approve a pull request{_APPROVE_HINT}"
        )
    _judge_gh_text(command, ctx, f" (the command {why})", deep=True, code=True)


def _reads_stdin_script(cp: CommandPaths) -> bool:
    """A shell that runs a script from stdin (`sh <<EOF`, `... | bash -s`, `bash -`,
    `sh /dev/stdin`, `bash /dev/fd/0`, `. /dev/stdin`)."""
    if cp.verb in _SHELLS:
        if cp.inline_code:
            return False
        operand: str | None = None
        skip = False
        for w in cp.words:
            if skip:
                skip = False
            elif w in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                skip = True
            elif w == "-" or not w.startswith(("-", "+")):
                operand = w
                break
            elif w[:1] == "-" and w[1:2] != "-" and "s" in w[1:]:  # -s, -es, -xs
                return True
        return operand is None or operand == "-" or _stdin_operand(operand)
    return cp.verb in (".", "source") and any(_stdin_operand(w) for w in cp.words)


def _roots(cp: CommandPaths, dirs: list[str] | None, ctx: _Ctx) -> list[str]:
    base = dirs if dirs is not None else [ctx.cwd]
    extra = [os.path.join(ctx.cwd, _expand_one(b, ctx)) for b in cp.bases]
    return list(dict.fromkeys([*base, *(os.path.normpath(e) for e in extra)]))


def _next_dirs(cp: CommandPaths, dirs: list[str] | None, ctx: _Ctx) -> list[str] | None:
    if cp.verb == "popd":
        return None
    if cp.verb not in ("cd", "pushd") or dirs is None:
        return dirs
    if not _positional(cp.words):
        return list(ctx.homes[:1]) or None
    target = _cd_directory(cp.words)
    if target is None:
        return None
    expanded = _expand_one(target, ctx)
    return list(dict.fromkeys(os.path.normpath(os.path.join(d, expanded)) for d in dirs))


def _track_env(cp: CommandPaths, words: list[str], session: dict[str, str]) -> None:
    if cp.verb == "unset":
        for name in cp.words:
            session.pop(name, None)
        return
    if cp.verb != "export" and not (words and all(_ASSIGN_RE.match(w) for w in words)):
        return
    for w in words:
        m = _ASSIGN_RE.match(w)
        if m:
            session[m.group(1)] = m.group(2)


def _nested_texts(cp: CommandPaths, words: list[str], ctx: _Ctx) -> tuple[list[str], list[str]]:
    """Command texts run by this simple command: (sh -c, eval, $(..) / `..` in words; words
    that are only guessed to be code because they hint at a gated operation)."""
    texts: list[str] = []
    guessed: list[str] = []
    if cp.verb in _SHELLS:
        texts += cp.inline_code
    elif cp.inline_code and any(_hints_push(c) for c in cp.inline_code):
        ctx.any_push = ctx.any_push or f"{cp.verb} inline code"
        ctx.hit(CATEGORY_PUSH, f"inline {cp.verb} code may run git push (target not known)")
    elif cp.inline_code and any(_hints_merge(c, ctx) for c in cp.inline_code):
        ctx.hit(
            CATEGORY_GATED_MERGE,
            f"inline {cp.verb} code may merge a pull request (target not known){_MERGE_HINT}",
        )
    elif cp.inline_code and any(_hints_approve(c, ctx) for c in cp.inline_code):
        ctx.hit(
            CATEGORY_GATED_APPROVE,
            f"inline {cp.verb} code may approve a pull request (target not known){_APPROVE_HINT}",
        )
    if cp.verb == "eval":
        texts.append(" ".join(cp.words))
    # `git submodule foreach 'cmd'` runs cmd; other git words (commit messages) do not
    runs_words = cp.verb != "git" or "foreach" in cp.words
    for w in words:
        if any(m in w for m in _SUBST_MARKERS):
            texts += _find_substitutions(w, quotes=False)[0]
        elif (
            runs_words
            and any(c.isspace() for c in w)
            and (
                _hints_push(w)
                or _hints_protected(w, ctx)
                or _hints_merge(w, ctx)
                or _hints_approve(w, ctx)
            )
        ):
            guessed.append(w)
    code = list(dict.fromkeys(texts))
    seen = set(code)  # membership in O(1): the dedup stays linear (round 3, M2)
    return code, [t for t in dict.fromkeys(guessed) if t not in seen]


_VAR_REF_RE = re.compile(r"\$(?:\{(\w+)\}|(\w+))")


def _subst(text: str, session: dict[str, str]) -> str:
    """`text` with $NAME / ${NAME} replaced by statically known values (others stay)."""
    out = text
    for _ in range(3):
        if "$" not in out:
            break
        new = _VAR_REF_RE.sub(lambda m: session.get(m.group(1) or m.group(2), m.group(0)), out)
        if new == out:
            break
        out = new
    return out


def _expand_cp(cp: CommandPaths, session: dict[str, str]) -> CommandPaths:
    """`cp` with the known shell variables substituted in every path / word list."""

    def sub(items: list[str]) -> list[str]:
        return [_subst(i, session) for i in items]

    return replace(
        cp,
        writes=sub(cp.writes),
        redirects=sub(cp.redirects),
        options=sub(cp.options),
        args=sub(cp.args),
        words=sub(cp.words),
        inline_code=sub(cp.inline_code),
        bases=sub(cp.bases),
    )


def _prefix_env(raw_words: list[str]) -> dict[str, str]:
    """`VAR=value` words before the command (also after `env`): its child inherits them."""
    out: dict[str, str] = {}
    for w in raw_words:
        m = _ASSIGN_RE.match(w)
        if m:
            out[m.group(1)] = m.group(2)
        elif w.rsplit("/", 1)[-1] != "env" and not w.startswith("-"):
            break
    return out


_GIT_CONFIG_FILES = frozenset({"config", ".gitconfig", "gitconfig", "config.worktree"})


def _note_config_write(cp: CommandPaths, ctx: _Ctx) -> None:
    """Remember a write to a git config file (redirect, tee, sed -i, cp, ...): git commands
    later in the same command line may see different aliases / remotes."""
    if ctx.config_touched or cp.verb == "git":
        return
    paths = [*cp.writes, *cp.redirects]
    if any(p.rstrip("/").rsplit("/", 1)[-1] in _GIT_CONFIG_FILES for p in paths):
        ctx.config_touched = f"an earlier write to a git config file ({cp.verb})"


def _scan_command(
    command: str,
    dirs: list[str] | None,
    ctx: _Ctx,
    depth: int,
    inherited: dict[str, str] | None = None,
) -> None:
    if depth > _MAX_DEPTH:
        _raw_scan(command, ctx, "is nested too deeply to analyse")
        return
    if depth and ctx.deny_globs and not ctx.exemption_poisoned:
        # nested / expanded code is judged on its own text too; poison stays sticky
        ctx.exemption_poisoned = _exemption_poisoned(command)
    tokens = _tokenize(command)
    cps = analyze(command, cwd=ctx.cwd)
    simple = _split(tokens) if tokens is not None else []
    if tokens is None or len(simple) != len(cps):
        _raw_scan(command, ctx, "could not be parsed")
        return
    # the shell variables known so far: the request env, earlier assignments, and (in a
    # nested command) what the outer command exported or set as a prefix
    session: dict[str, str] = dict(ctx.env if inherited is None else inherited)
    visible: list[str] = []
    stdin_shell = False
    # the GH_REPO views the command went through (the whole-text walk below sees only the
    # last one) and whether a `find -execdir` child may run in a directory not known here
    views: list[dict[str, str]] = [_gh_repo_view(session)]
    walk_unknown = False
    fd_sets = _fd_words(tokens, command)
    if len(fd_sets) != len(simple):
        fd_sets = [set() for _ in simple]
    for (shell_words, redirects), cp0, fds in zip(simple, cps, fd_sets, strict=True):
        visible += shell_words + redirects
        stdin_shell = (
            stdin_shell
            or _reads_stdin_script(cp0)
            # `sh <<EOF`: the heredoc delimiter may stand as the operand (H5, round 4)
            or (cp0.verb in _SHELLS and not cp0.inline_code and "<<" in command)
        )
        substituted = [_subst(w, session) for w in shell_words]
        # `env -S 'gh pr merge 5'`: every check sees the command env runs (H2, round 3)
        raw_words = _gh_env_split(substituted)[0]
        # the gh gate reads argv without the fd numbers of redirections (`2>`; M3, round 3)
        gh_raw = _gh_env_split([w for k, w in enumerate(substituted) if k not in fds])[0]
        cp = _expand_cp(cp0, session)
        words = [_clean(w) for w in raw_words]
        roots = _roots(cp, dirs, ctx)
        _check_write(cp0, shell_words, roots, dirs is None, ctx)  # as written (~, $HOME forms)
        _check_protected_write(cp0, roots, ctx)
        _check_protected_write(cp, roots, ctx)  # known variables substituted (redirects too)
        if raw_words != shell_words:
            _check_write(cp, raw_words, roots, dirs is None, ctx)  # known variables substituted
        _note_config_write(cp, ctx)
        _check_git(words, dirs, session, ctx)
        # `find -execdir CMD`: CMD runs in the directory of each match (UNKNOWN; round 5, R1)
        match_dir = _runs_in_match_dir(gh_raw)
        run_dirs = None if match_dir else dirs
        walk_unknown = walk_unknown or match_dir
        _check_gh(words, ctx)
        _check_gh_merge(words, run_dirs, session, ctx)
        _check_gh_approve(words, run_dirs, session, ctx)
        _check_gh_calls(cp, gh_raw, [_clean(w) for w in gh_raw], ctx, run_dirs, session)
        _check_api(words, roots, ctx)
        child_env = {**session, **_prefix_env(raw_words)}
        code, guessed = _nested_texts(cp, raw_words, ctx)
        for text in code:
            _scan_command(text, run_dirs, ctx, depth + 1, child_env)
        ctx.gh_guessing += 1  # not known to be code: no dynamic-dispatch verdict from it
        try:
            for text in guessed:
                _scan_command(text, run_dirs, ctx, depth + 1, child_env)
        finally:
            ctx.gh_guessing -= 1
        _track_env(cp, raw_words, session)
        if _gh_repo_view(session) not in views:
            views.append(_gh_repo_view(session))
        dirs = _next_dirs(cp, dirs, ctx)
    # the whole text, heredoc bodies included, span by span (the parsed words above are
    # judged again: same verdicts); text a shell reads from stdin and heredocs are code. A
    # `find -execdir` child may read the text in a directory not known here: UNKNOWN (R1).
    outer_views = ctx.gh_walk_sessions
    ctx.gh_walk_sessions = views[:_GH_MAX_CONTEXTS]
    if len(views) > _GH_MAX_CONTEXTS:
        ctx.gh_walk_overflow = True  # more GH_REPO values than are tracked: fail closed
    try:
        _judge_gh_text(
            _subst(command, session),
            ctx,
            "",
            deep=stdin_shell or "<<" in command,
            dirs=None if walk_unknown else _walk_dirs(ctx),
            session=session,
            code=stdin_shell,
        )
    finally:
        ctx.gh_walk_sessions = outer_views
    _hidden_scan(command, "\n".join(visible), ctx)


def _hidden_scan(command: str, visible: str, ctx: _Ctx) -> None:
    """The raw text names the gate dir / a push that no parsed word shows: it sits in a
    heredoc or another construct the parser replaced, so it cannot be judged (fail closed)."""
    if ctx.mentions(command) and not ctx.mentions(visible):
        ctx.hit(CATEGORY_WRITE, f"the agent gate dir {ctx.gate} is named in text not analysed")
    if _hints_push(command) and not _PUSH_HINT_RE.search(visible):
        ctx.any_push = ctx.any_push or "git push (hidden)"
        ctx.hit(CATEGORY_PUSH, "git push in a heredoc or other text that is not analysed")
    # more protected verbs in the raw text than in the parsed words: some are hidden (a
    # visible one, itself analysed, must not vouch for a heredoc one)
    if _hints_protected(command, ctx) and len(_PROTECTED_VERB_RE.findall(command)) > len(
        _PROTECTED_VERB_RE.findall(visible)
    ):
        ctx.hit(
            CATEGORY_PROTECTED_COMMIT,
            "git commit/merge/rebase in a heredoc or other text that is not analysed; "
            + _COMMIT_HINT,
        )
    if _hints_merge(command, ctx) and _count_merge_hints(command) > _count_merge_hints(
        visible.replace("\n", " ")
    ):
        ctx.hit(
            CATEGORY_GATED_MERGE,
            f"a merge route in a heredoc or other text that is not analysed{_MERGE_HINT}",
        )
    if _hints_approve(command, ctx) and _count_approve_hints(command) > _count_approve_hints(
        visible.replace("\n", " ")
    ):
        ctx.hit(
            CATEGORY_GATED_APPROVE,
            f"a review route in a heredoc or other text that is not analysed{_APPROVE_HINT}",
        )


# a category missing from this tuple is silently dropped; the first one found wins
_VERDICT_ORDER = (
    CATEGORY_WRITE,
    CATEGORY_PUSH,
    CATEGORY_PROTECTED_COMMIT,
    CATEGORY_GATED_MERGE,
    CATEGORY_GATED_REF,
    CATEGORY_GATED_APPROVE,
    CATEGORY_PROTECTED_WRITE,
    CATEGORY_GH_ALIAS,
)


def _evaluate(command: str, cwd: str, env: dict[str, str]) -> tuple[GateVerdict | None, list[str]]:
    state = current_state()
    ctx = _make_ctx(cwd, env, Path(state.gate_dir))
    if state.policy is not None:
        ctx.deny_repos = deny_repos(state.policy)
        ctx.deny_globs = _deny_globs(state.policy)
        ctx.deny_prefixes = _deny_prefixes(state.policy)
        ctx.flag_globs = _flag_globs(state.policy)
        ctx.flag_prefixes = _deny_prefixes(state.policy, "flag")
    ctx.policy_error = state.policy_error
    ctx.gh_named = _gh_named_in(command)
    ctx.cwd_stable = not (
        _CWD_CHANGE_RE.search(command) or env.get("GIT_DIR") or env.get("GIT_WORK_TREE")
    )
    config_dirs = _gh_config_dir_values(command)
    if env.get("GH_CONFIG_DIR"):
        config_dirs.append(env["GH_CONFIG_DIR"])
    ctx.gh_config_dirs = frozenset(_gh_dir_path(d.rstrip("/") or "/", ctx) for d in config_dirs)
    try:
        ctx.gated = gated_repos()
    except GateStateError as exc:
        ctx.gate_error = str(exc)
    if ctx.deny_globs:
        ctx.exemption_poisoned = _exemption_poisoned(command, env)
    _scan_command(command, [ctx.cwd], ctx, 0)
    _judge_recovered(ctx)
    for category in _VERDICT_ORDER:
        if category in ctx.findings:
            return GateVerdict(category, ctx.findings[category]), []
    if state.policy_error is not None and ctx.any_push:
        return GateVerdict(
            CATEGORY_CONFIG,
            f"agent gate policy is invalid, so every push is refused ({ctx.any_push}); "
            f"{state.policy_error}",
        ), []
    if state.detected_error is not None and ctx.any_push:
        return GateVerdict(
            CATEGORY_CONFIG,
            f"agent gate detected repos are unknown, so every push is refused ({ctx.any_push}); "
            f"{state.detected_error}",
        ), []
    return None, ctx.flag_notes


def evaluate_with_notes(
    command: str, cwd: str, env: dict[str, str] | None = None
) -> tuple[GateVerdict | None, tuple[str, ...]]:
    """The DENY verdict (or None) plus advisory mode = "flag" notes (empty on a verdict).
    Never raises: any error denies."""
    try:
        verdict, notes = _evaluate(command, cwd, dict(env or {}))
    except Exception as exc:  # fail closed: the gate never passes on its own error
        failed = GateVerdict(
            CATEGORY_CONFIG, f"agent gate failed closed ({type(exc).__name__}: {exc})"
        )
        return failed, ()
    return verdict, tuple(notes)


def evaluate(command: str, cwd: str, env: dict[str, str] | None = None) -> GateVerdict | None:
    """The gate's DENY verdict for `command`, or None. Never raises: any error denies."""
    return evaluate_with_notes(command, cwd, env)[0]
