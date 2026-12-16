"""The human "Should be routine" search (issue #219, phase 2).

A human who suspects a command has a form that would run without approval clicks
"Routine" on its prompt. This module looks for the nearest such form; nothing here runs a
command, creates a rule or decides a prompt (server.py does, from the result).

Eligibility mirrors rewrite.py exactly (T3/T4 only; no agent-gate category, protected or
write target, env-altering or state-changing command, flagged/guarded/unpinnable
classification; never detached). The search, in order, bounded by MAX_CANDIDATES
classifications and SEARCH_BUDGET_S seconds in total (exhaustion or timeout = no match):

  (a) the phase-1 rewrites (rewrite.suggest);
  (b) textual variants that must each classify at T2 or lower ON THEIR OWN through the full
      classifier, with every guard quiet (rewrite._clean_low): the explicit cosmetic flags
      dropped, a glob operand replaced by its in-process expansion (<= MAX_GLOB_PATHS paths,
      all under cwd);
  (c) rule proximity, restricted to "the same template after dropping cosmetic flags": a
      candidate with only cosmetic flags removed that, classified with approvals applied, is
      actually promoted by an active template or verb rule of this agent and cwd.

A suggestion must mean the same as the original, so flags are never reordered, split or
merged (a flag may take a value) and no other token is ever deleted.
"""

from __future__ import annotations

import asyncio
import glob
import os
import shlex
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from . import offload, rewrite
from .classifier import ClassificationResult

Classify = rewrite.Classify

MAX_CANDIDATES = 50  # classifications spent on one search, across all three stages
SEARCH_BUDGET_S = 3.0  # wall-clock budget of one search
MAX_GLOB_PATHS = 20  # a glob operand is replaced only when it expands to at most this many
MAX_TEMPLATE_DISTANCE = 2  # token-level edit distance of a rule-proximity match

# The explicit, small list of cosmetic flags that may be dropped. `2>&1` only when trailing.
COSMETIC_FLAGS = frozenset({"--no-pager", "--no-color", "--no-colour", "--color", "--colour"})
COSMETIC_PREFIXES = ("--color=", "--colour=")
_STDERR_DUP = "2>&1"
_GLOB_CHARS = frozenset("*?[")
_GLOB_UNSAFE = frozenset("'\"{}~$")

_REASONS = {
    "drop_cosmetic": "the dropped part only affects colour, paging or stderr merging; the rest "
    "runs without approval",
    "expand_glob": "the glob replaced by the {n} path(s) it expands to here runs without approval",
    "rule_proximity": "an active approval rule covers this form ({rule}), which is {n} token(s) "
    "away from the original",
}


def eligible(command: str, cwd: str, cls: ClassificationResult, detach: bool) -> bool:
    """Whether "Should be routine" may be offered for a prompt classified as `cls`.

    The same predicate rewrite.suggest applies, so the action is never offered for a command
    the automatic pushback would also leave alone for safety.
    """
    return rewrite._eligible(command, cwd, cls, detach)


# --- text helpers -----------------------------------------------------------------


def _words(command: str) -> list[str] | None:
    """Verbatim words of one simple command (quotes kept), or None when not trustworthy."""
    parsed = rewrite._split_simple(command)
    if parsed is None or len(parsed[0]) != 1:
        return None
    lex = shlex.shlex(command, posix=False)
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        words = list(lex)
        if not words or shlex.split(" ".join(words)) != shlex.split(command):
            return None
    except ValueError:
        return None
    return words


def _is_cosmetic_word(word: str) -> bool:
    return word in COSMETIC_FLAGS or word.startswith(COSMETIC_PREFIXES)


def _cosmetic_indexes(words: list[str]) -> list[int]:
    """Positions of droppable cosmetic words, only where they are certainly flags.

    Not after `--` (every later word is an operand) and not right behind another option
    (`-e --color`: the spelling may be that option's value). A trailing `2>&1` is a
    redirection wherever it stands, so `--` does not hide it.
    """
    out: list[int] = []
    operands = False
    for i, word in enumerate(words):
        if i == 0:
            continue
        if word == _STDERR_DUP:
            if i == len(words) - 1:
                out.append(i)
            continue
        if word == "--":
            operands = True
            continue
        if operands or not _is_cosmetic_word(word):
            continue
        prev = words[i - 1]
        if prev.startswith("-") and not _is_cosmetic_word(prev):
            continue  # possibly the value of the previous option
        out.append(i)
    return out


def distance(a: str, b: str) -> int:
    """Token-level (whitespace-separated) edit distance between two normalized templates."""
    x, y = a.split(), b.split()
    row = list(range(len(y) + 1))
    for i, tok in enumerate(x, 1):
        new = [i]
        for j, other in enumerate(y, 1):
            new.append(min(row[j] + 1, new[j - 1] + 1, row[j - 1] + (tok != other)))
        row = new
    return row[-1]


# --- variant generation (pure text, no classification) --------------------------------


def _drop_cosmetic(words: list[str]) -> Iterator[tuple[str, str]]:
    idx = _cosmetic_indexes(words)
    for i in idx:
        yield "drop_cosmetic", " ".join(w for k, w in enumerate(words) if k != i)
    if len(idx) > 1:
        yield "drop_cosmetic", " ".join(w for k, w in enumerate(words) if k not in idx)


def _byte_order_collation() -> bool:
    """Whether shell pathname expansion sorts by byte value (the C/POSIX collation) here.

    Several matches are only suggested then: sorted() is that order, and any other locale
    could order the same names differently, changing arguments of order-sensitive commands.
    """
    for var in ("LC_ALL", "LC_COLLATE", "LANG"):
        value = os.environ.get(var, "")
        if value:
            return value in ("C", "POSIX") or value.upper().startswith(("C.", "POSIX."))
    return True  # nothing set: the C locale


# Glob expansion is blocking I/O that a timed-out search cannot cancel: it gets its own
# small pool and is skipped (no variant) while that pool is already busy.
_GLOB_WORKERS = 2
_glob_pool = ThreadPoolExecutor(max_workers=_GLOB_WORKERS, thread_name_prefix="routine-glob")
_glob_lock = threading.Lock()
_glob_busy = 0


def _glob_job(words: list[str], cwd: str) -> tuple[str, int] | None:
    global _glob_busy
    try:
        return _expand_globs(words, cwd)
    finally:
        with _glob_lock:
            _glob_busy -= 1


async def _expand_globs_bounded(words: list[str], cwd: str) -> tuple[str, int] | None:
    global _glob_busy
    with _glob_lock:
        if _glob_busy >= _GLOB_WORKERS:
            return None
        _glob_busy += 1
    try:
        fut = asyncio.get_running_loop().run_in_executor(_glob_pool, _glob_job, words, cwd)
    except BaseException:
        with _glob_lock:
            _glob_busy -= 1
        raise
    return await fut


def _expand_globs(words: list[str], cwd: str) -> tuple[str, int] | None:
    """The command with each glob operand replaced by its expansion, or None (blocking I/O).

    None unless every glob expands to 1..MAX_GLOB_PATHS paths that are literal, do not look
    like options and resolve (symlinks followed) to somewhere under cwd.
    """
    root = os.path.realpath(cwd)
    out: list[str] = []
    expanded = 0
    for i, w in enumerate(words):
        if i == 0 or w.startswith("-") or not _GLOB_CHARS & set(w):
            out.append(w)
            continue
        if _GLOB_UNSAFE & set(w):
            return None
        matches = sorted(glob.glob(w, root_dir=cwd))
        if not 0 < len(matches) <= MAX_GLOB_PATHS:
            return None
        if len(matches) > 1 and not _byte_order_collation():
            return None  # the shell's order would follow the locale, not sorted()
        for m in matches:
            real = os.path.realpath(os.path.join(cwd, m))
            if m.startswith("-") or not (real == root or real.startswith(root + os.sep)):
                return None
        out.extend(shlex.quote(m) for m in matches)
        expanded += len(matches)
    return (" ".join(out), expanded) if expanded else None


# --- the search ---------------------------------------------------------------------


@dataclass(frozen=True)
class RuleScope:
    """The approval rules that apply to one prompt's agent and cwd (loaded by the server)."""

    templates: tuple[str, ...]  # active template rules of the agent (its own and global)
    verb_rule: bool  # an active verb rule of the agent covers the command's verb and cwd
    classify: Classify  # classification with template/verb approvals applied


class _OutOfCandidates(Exception):  # noqa: N818 - internal control flow
    """The candidate budget is spent."""


class _Counter:
    def __init__(self, left: int) -> None:
        self.left = left

    def wrap(self, classify: Classify) -> Classify:
        async def counted(command: str, cwd: str, agent_id: str) -> ClassificationResult:
            if self.left <= 0:
                raise _OutOfCandidates
            self.left -= 1
            return await classify(command, cwd, agent_id)

        return counted


def _suggestion(kind: str, command: str, **fmt: object) -> rewrite.Suggestion:
    return rewrite.Suggestion(kind=kind, reason=_REASONS[kind].format(**fmt), command=command)


async def _variants(
    command: str, words: list[str], cwd: str, agent_id: str, classify: Classify
) -> rewrite.Suggestion | None:
    seen = {command}
    candidates: list[tuple[str, str, dict[str, object]]] = [
        (kind, text, {}) for kind, text in _drop_cosmetic(words)
    ]
    glob_variant = await _expand_globs_bounded(words, cwd)
    if glob_variant is not None:
        candidates.append(("expand_glob", glob_variant[0], {"n": glob_variant[1]}))
    for kind, text, fmt in candidates:
        if text in seen:
            continue
        seen.add(text)
        if rewrite._clean_low(await classify(text, cwd, agent_id), text, cwd):
            return _suggestion(kind, text, **fmt)
    return None


def _nearby(template: str, scope: RuleScope) -> list[str]:
    head = template.split()[:1]
    return [
        t
        for t in scope.templates
        if t.split()[:1] == head and 0 < distance(t, template) <= MAX_TEMPLATE_DISTANCE
    ]


async def _by_rule(
    words: list[str], cls: ClassificationResult, cwd: str, agent_id: str, scope: RuleScope
) -> rewrite.Suggestion | None:
    if not (scope.verb_rule or _nearby(cls.template, scope)):
        return None
    for _kind, text in _drop_cosmetic(words):  # only cosmetic flags are ever deleted
        got = await scope.classify(text, cwd, agent_id)
        rule = got.approval_rule
        if (
            rule is None
            or rule.outcome != "honoured"
            or distance(got.template, cls.template) > MAX_TEMPLATE_DISTANCE
            or not rewrite._clean_low(got, text, cwd)
        ):
            continue
        gone = len(words) - len(text.split())
        return _suggestion("rule_proximity", text, rule=f"{rule.kind}: {rule.text}", n=max(gone, 1))
    return None


async def _search(
    command: str,
    cwd: str,
    agent_id: str,
    cls: ClassificationResult,
    detach: bool,
    counter: _Counter,
    classify: Classify,
    scope: RuleScope | None,
) -> rewrite.Suggestion | None:
    counted = counter.wrap(classify)
    found = await rewrite.suggest(command, cwd, agent_id, cls, detach=detach, classify=counted)
    if found is not None:
        return found
    words = _words(command)
    if words is None:
        return None
    found = await _variants(command, words, cwd, agent_id, counted)
    if found is not None or scope is None:
        return found
    scoped = RuleScope(scope.templates, scope.verb_rule, counter.wrap(scope.classify))
    return await _by_rule(words, cls, cwd, agent_id, scoped)


async def find(
    command: str,
    cwd: str,
    agent_id: str,
    cls: ClassificationResult,
    *,
    detach: bool = False,
    classify: Classify = offload.classify_async,
    scope: RuleScope | None = None,
    budget_s: float = SEARCH_BUDGET_S,
    max_candidates: int = MAX_CANDIDATES,
) -> rewrite.Suggestion | None:
    """The nearest form of `command` that runs without approval, or None (no match).

    None as well when the command is not eligible, the candidate budget or time budget is
    spent, or a classification times out: the caller then approves the prompt once.
    """
    if not eligible(command, cwd, cls, detach):
        return None
    counter = _Counter(max_candidates)
    try:
        async with asyncio.timeout(budget_s):
            return await _search(command, cwd, agent_id, cls, detach, counter, classify, scope)
    except (TimeoutError, offload.OffloadTimeout, _OutOfCandidates):
        return None
