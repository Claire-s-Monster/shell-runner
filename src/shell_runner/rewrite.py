"""Equivalence rewrites for commands that would otherwise prompt (issue #219, phase 1).

A routine read-only command that an agent phrased in a form no T1/T2 rule matches is
T3 and reaches the human banner. When a purely textual rewrite yields commands that
the full classifier (agent gate, protected paths, exec guard, env checks included)
puts at T2 or lower on its own, shell_execute answers `rewrite_suggested` instead: no
prompt, no execution, the agent re-issues the suggestion. Anything doubtful returns
None and the normal prompt is used (fail closed).

Rewrites:
  git_c           `git -C DIR ARGS`  ->  `git ARGS` with cwd=DIR
  split           `a; b && c`        ->  separate calls, in order
  drop_stderr_dup trailing `2>&1` removed
"""

from __future__ import annotations

import json
import os
import re
import shlex
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from . import executor, offload, write_targets
from .catalog import Tier
from .classifier import ClassificationResult

Classify = Callable[[str, str, str], Awaitable[ClassificationResult]]

_LOW_TIERS = (Tier.AUTO_LOG, Tier.AUTO_CAPPED)
_PROMPT_TIERS = (Tier.APPROVE_ONCE, Tier.ALWAYS_APPROVE)

# Verbs whose effect lives in the shell (or its environment) and would not survive being
# issued as a separate call; plus env wrappers. A `NAME=value` word is covered separately.
_STATE_VERBS = frozenset(
    {
        "cd",
        "pushd",
        "popd",
        "export",
        "unset",
        "set",
        "source",
        ".",
        "alias",
        "unalias",
        "umask",
        "exec",
        "eval",
        "shopt",
        "ulimit",
        "env",
        "read",
        "declare",
        "typeset",
        "local",
        "trap",
        "wait",
        "fg",
        "bg",
        "builtin",
        "command",
        "exit",
        "return",
    }
)
_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*=")
_STDERR_DUP_RE = re.compile(r"\s+2>&1\s*$")
_GIT_C_RE = re.compile(
    r"""^\s*git\s+-C\s+(?P<dir>'[^']*'|"[^"]*"|[^\s'"]+)\s+(?P<rest>[A-Za-z].*)$""", re.DOTALL
)
_DIR_UNSAFE = frozenset("*?[]{}~!#")


@dataclass(frozen=True)
class Suggestion:
    kind: str  # "git_c" | "split" | "drop_stderr_dup"
    reason: str
    command: str | None = None
    cwd: str | None = None  # set only when it differs from the request's cwd
    commands: tuple[str, ...] = ()
    note: str | None = None

    def all_commands(self) -> tuple[str, ...]:
        return self.commands or ((self.command,) if self.command else ())

    def canonical(self) -> str:
        """The suggested command text; several commands are joined with ' ; '."""
        return " ; ".join(self.all_commands())

    def to_json(self) -> str:
        """Stored on a pending prompt (issue #219 phase 2) so a re-issued call can be answered."""
        return json.dumps(
            {
                "kind": self.kind,
                "reason": self.reason,
                "command": self.command,
                "cwd": self.cwd,
                "commands": list(self.commands),
                "note": self.note,
            }
        )

    @classmethod
    def from_json(cls, raw: str | None) -> Suggestion | None:
        """The suggestion stored by to_json; None for anything malformed (fail closed)."""
        try:
            data = json.loads(raw) if raw else None
            if not isinstance(data, dict):
                return None
            commands = tuple(str(c) for c in data.get("commands") or ())
            command = data.get("command")
            if not (commands or isinstance(command, str)):
                return None
            return cls(
                kind=str(data["kind"]),
                reason=str(data["reason"]),
                command=command if isinstance(command, str) else None,
                cwd=data["cwd"] if isinstance(data.get("cwd"), str) else None,
                commands=commands,
                note=data["note"] if isinstance(data.get("note"), str) else None,
            )
        except (ValueError, KeyError, TypeError):
            return None

    def path_steps(self) -> list[str]:
        """decision_path entries recording the suggestion on the shell_calls row."""
        steps = [f"rewrite_suggested: {self.kind}: {self.reason}"]
        steps += [f"suggested_command: {c}" for c in self.all_commands()]
        if self.cwd:
            steps.append(f"suggested_cwd: {self.cwd}")
        return steps

    def next_steps(self) -> str:
        head = "Nothing was executed and no approval prompt was created. "
        if self.commands:
            body = (
                f"Issue these {len(self.commands)} commands as separate shell_execute calls, "
                "in this order, each with the same cwd and agent_id: "
                + " ".join(f"({i}) {c!r}" for i, c in enumerate(self.commands, 1))
            )
            return head + body + (f" {self.note}" if self.note else "")
        where = f" with cwd={self.cwd!r}" if self.cwd else ""
        return (
            head + f"Re-issue exactly this call{where}: command={self.command!r} "
            "(same agent_id and other parameters)."
        )


# --- text helpers -----------------------------------------------------------------


def _split_simple(command: str) -> tuple[list[str], list[str]] | None:
    """Segments of `command` split at unquoted `;` and `&&`, with the separators.

    None for anything else shell-structural: pipes, redirects (but a literal ` 2>&1`),
    background `&`, `||`, substitutions, subshells, braces, comments, escapes, newlines,
    unbalanced quotes or empty segments. The segments are verbatim substrings.
    """
    segs: list[str] = []
    seps: list[str] = []
    start = 0
    quote = ""
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if ch in "\\$`\n\r":
            return None
        if quote:
            quote = "" if ch == quote else quote
            i += 1
            continue
        if ch in "'\"":
            quote = ch
        elif ch in "|(){}<#":
            return None
        elif ch == ">":
            tail = command[i + 3 : i + 4]
            dup = command.startswith(">&1", i) and i >= 2 and command[i - 2 : i] in (" 2", "\t2")
            if not (dup and tail in ("", " ", "\t", ";", "&")):
                return None
            i += 3
            continue
        elif ch in ";&":
            sep = "&&" if command.startswith("&&", i) else ch
            if sep == "&" or not command[start:i].strip():
                return None
            segs.append(command[start:i].strip())
            seps.append(sep)
            i += len(sep)
            start = i
            continue
        i += 1
    last = command[start:].strip()
    if quote or not last:
        return None
    return [*segs, last], seps


def _simple_commands(command: str) -> list[list[str]] | None:
    """First-level words of each simple command, or None if it cannot be tokenized."""
    tokens = write_targets._tokenize(command)
    if tokens is None:
        return None
    return [words for words, _ in write_targets._split(tokens)]


def _state_free(command: str) -> bool:
    """No simple command in `command` changes shell state or the environment."""
    commands = _simple_commands(command)
    if commands is None:
        return False
    for words in commands:
        if not words:
            continue
        if _ASSIGN_RE.match(words[0]) or words[0].rsplit("/", 1)[-1] in _STATE_VERBS:
            return False
    return True


def _writes_nothing(command: str, cwd: str) -> bool:
    """write_targets sees no write target, inline code or parse failure."""
    return all(
        not (cp.unparseable or cp.writes or cp.inline_code)
        for cp in write_targets.analyze(command, cwd=cwd)
    )


def _balanced(command: str) -> bool:
    try:
        shlex.split(command)
    except ValueError:
        return False
    return True


# --- eligibility ------------------------------------------------------------------


def _plain(cls: ClassificationResult) -> bool:
    """Nothing about the classification asks for special treatment (never rewritten)."""
    rule = cls.matched_rule
    return not (
        cls.flagged
        or cls.path_guarded
        or cls.non_promotable
        or cls.script_unpinnable
        or cls.non_durable_reason
        or cls.protected_matches
        or (rule is not None and rule.category.startswith("agent_gate"))
    )


def _eligible(command: str, cwd: str, cls: ClassificationResult, detach: bool) -> bool:
    return (
        not detach
        and cls.tier in _PROMPT_TIERS
        and _plain(cls)
        and _writes_nothing(command, cwd)
        and _state_free(command)
    )


def _clean_low(cls: ClassificationResult, command: str, cwd: str) -> bool:
    """`command` classifies at T2 or lower on its own, with every guard quiet."""
    return (
        cls.tier in _LOW_TIERS
        and cls.command_tier in _LOW_TIERS
        and _plain(cls)
        and _writes_nothing(command, cwd)
        and _state_free(command)
    )


# --- rewrites ---------------------------------------------------------------------


async def _git_c(command: str, cwd: str, agent_id: str, classify: Classify) -> Suggestion | None:
    parsed = _split_simple(command)
    match = _GIT_C_RE.match(command)
    if parsed is None or len(parsed[0]) != 1 or match is None:
        return None
    try:
        (directory,) = shlex.split(match["dir"])
    except ValueError:
        return None
    if not directory or directory.startswith("-") or _DIR_UNSAFE & set(directory):
        return None
    # The suggestion is re-issued with this cwd: it must pass the same cwd-roots check.
    resolved, error = executor.resolve_cwd(os.path.join(cwd, directory))
    if resolved is None or error is not None:
        return None
    target = str(resolved)
    rewritten = f"git {match['rest'].strip()}"
    if not _clean_low(await classify(rewritten, target, agent_id), rewritten, target):
        return None
    return Suggestion(
        kind="git_c",
        reason=f"`git -C {directory}` is `git` run with cwd set to that directory",
        command=rewritten,
        cwd=target,
    )


async def _split(command: str, cwd: str, agent_id: str, classify: Classify) -> Suggestion | None:
    parsed = _split_simple(command)
    if parsed is None or len(parsed[0]) < 2:
        return None
    segments, seps = parsed
    for seg in segments:
        if not _clean_low(await classify(seg, cwd, agent_id), seg, cwd):
            return None
    note = (
        "The original used `&&`: each call now runs regardless of the earlier ones, so stop "
        "yourself if one fails."
        if "&&" in seps
        else None
    )
    return Suggestion(
        kind="split",
        reason="each part is a routine command that runs without approval on its own",
        commands=tuple(segments),
        note=note,
    )


async def _drop_stderr_dup(
    command: str, cwd: str, agent_id: str, classify: Classify
) -> Suggestion | None:
    match = _STDERR_DUP_RE.search(command)
    if match is None:
        return None
    rewritten = command[: match.start()].rstrip()
    if not rewritten or rewritten[-1] in "|&;(" or not _balanced(rewritten):
        return None
    if not _clean_low(await classify(rewritten, cwd, agent_id), rewritten, cwd):
        return None
    return Suggestion(
        kind="drop_stderr_dup",
        reason="the trailing `2>&1` is what keeps this command from running without approval; "
        "stderr is returned separately",
        command=rewritten,
    )


async def suggest(
    command: str,
    cwd: str,
    agent_id: str,
    cls: ClassificationResult,
    *,
    detach: bool = False,
    classify: Classify = offload.classify_async,
) -> Suggestion | None:
    """The first rewrite of `command` that needs no approval, or None (prompt as usual)."""
    if not _eligible(command, cwd, cls, detach):
        return None
    for attempt in (_git_c, _split, _drop_stderr_dup):
        try:
            found = await attempt(command, cwd, agent_id, classify)
        except offload.OffloadTimeout:  # includes OffloadOverloaded: fail closed to the prompt
            return None
        if found is not None:
            return found
    return None
