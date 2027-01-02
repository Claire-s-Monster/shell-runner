"""SQLite persistence layer for shell-runner telemetry and approval flow."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable, Generator, Iterable, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, get_args

if TYPE_CHECKING:
    from .seeds import SeedApproval

from .shellprep import SENTINEL_PREFIX, template_has_sentinel

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PromotionRule:
    """A reusable rule to create atomically with an approve decision (issue #94).

    kind="template": ``key`` is the normalized template.
    kind="verb": ``key`` is the verb and ``cwd_prefix`` the scoped subtree.
    """

    kind: Literal["template", "verb"]
    key: str
    agent_id: str | None
    approved_tier: int
    approved_by: str | None = None
    cwd_prefix: str | None = None


@dataclass(frozen=True)
class ScriptApprovalRule:
    """The script_approvals row an approve_script decision creates (issue #153).

    The template is the prompt's own; pin_sha256 / script_paths (JSON {realpath: sha256})
    come from script_pin.approval_pin computed when the decision was made.
    """

    pin_sha256: str
    script_paths: str
    approved_by: str | None = None
    # When check_prior is set, decide_prompt refuses (PromptChangedError) unless the
    # prompt's current approve_decision still equals prior_decision, the value the
    # approver's pin validation read (a concurrent decision must not be overwritten).
    prior_decision: str | None = None
    check_prior: bool = False


@dataclass(frozen=True)
class RuleMatch:
    """Outcome of a rule lookup: the tier of the honoured rows (None if none), and whether
    a rule matched the command but was not honoured because the runner manifest differs
    from the one it was approved for (issue #98)."""

    tier: int | None
    manifest_blocked: bool = False
    # The rule row that decided the outcome (issue #104): the row that supplied ``tier``,
    # or, when none was honoured, the first row blocked by its manifest. None: no row.
    kind: str | None = None  # 'template' | 'template_global' | 'verb'
    rule_id: int | None = None
    text: str | None = None  # template, or verb
    cwd_prefix: str | None = None  # verb rules only

    @property
    def snapshot(self) -> str | None:
        """Rule text as stored in shell_calls.approval_rule_text (ids change on replace)."""
        if self.text is None or self.cwd_prefix is None:
            return self.text
        return f"{self.text} @ {self.cwd_prefix}"


CurrentPins = Mapping[str, str] | Callable[[], Mapping[str, str] | None] | None


def _pins_honoured(stored: str | None, current: CurrentPins) -> bool:
    """Whether a rule's stored manifest_pins (JSON) cover the current runner manifests.

    ``current`` None: the command has no runner manifest, nothing to bind. A callable is
    resolved lazily (only once a candidate row exists). Otherwise the
    rule needs a map holding every current manifest path with an identical value; a
    legacy rule (NULL map) never covers a runner command.
    """
    if callable(current):
        current = current()
    if current is None:
        return True
    if stored is None:
        return False
    try:
        pinned = json.loads(stored)
    except ValueError:
        return False
    return isinstance(pinned, dict) and all(pinned.get(p) == h for p, h in current.items())


def _merge_pins(old: str | None, new: str | None) -> str | None:
    """Map of a replacing rule: the old map updated with the new entries (new hash wins).

    A non-runner rule (new is None) keeps NULL.
    """
    if new is None:
        return None
    merged: dict[str, str] = {}
    if old is not None:
        try:
            loaded = json.loads(old)
        except ValueError:
            loaded = {}
        if isinstance(loaded, dict):
            merged.update(loaded)
    merged.update(json.loads(new))
    return json.dumps(merged, sort_keys=True)


@dataclass(frozen=True)
class RoutineOutcome:
    """What a human "Should be routine" decision found (issue #219, phase 2).

    matched: an auto-running form exists; the prompt is resolved as decision "routine" and
    ``suggestion_json`` (the stored rewrite.Suggestion) is what a re-issued call is answered
    with. Not matched: the prompt is approved once and only a candidate row is recorded.
    ``canonical`` is the suggested command text (None without a match).
    """

    matched: bool
    canonical: str | None = None
    suggestion_json: str | None = None


@dataclass(frozen=True)
class RevocationContext:
    """Who/why for rule_revocations rows written during a decision (issue #100)."""

    prompt_id: str
    cause: str
    approver_agent_id: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class PromptDecision:
    """Result of decide_prompt. token is None for a deny or an unknown prompt."""

    token: str | None
    rule_id: int | None = None
    revoked_rules: int = 0
    # False when the prompt row was left untouched (missing, or closed + deny; issue #96)
    prompt_updated: bool = True
    prompt_state: str = "live"  # 'live' | 'consumed' | 'expired' | 'missing'
    script_approval_id: int | None = None  # script_approvals row of an approve_script (#153)
    ban_written: bool = False  # a deny wrote (or refreshed) the command's deny ban (#181)


@dataclass(frozen=True)
class _DecisionHistory:
    """Caller-supplied columns of a prompt_decisions row (issue #96)."""

    prompt_id: str
    approver_agent_id: str | None
    reason: str | None
    requested_decision: str
    effective_decision: str


class PromptChangedError(Exception):
    """An approve_script was refused: the prompt was decided by someone else after the
    approver's validation read it (issue #153)."""

    def __init__(self, prompt_id: str, current: str | None) -> None:
        super().__init__(f"prompt {prompt_id} changed to {current!r} since it was read")
        self.prompt_id = prompt_id
        self.current = current


class PromptClosedError(Exception):
    """A non-deny decision was refused because the prompt is consumed or expired (issue #96)."""

    def __init__(self, prompt_id: str, state: str) -> None:
        super().__init__(f"prompt {prompt_id} is {state}")
        self.prompt_id = prompt_id
        self.state = state


DEFAULT_DB_PATH = Path.home() / ".local/share/shell-runner/telemetry.sqlite3"

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS shell_calls (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    cwd TEXT NOT NULL,
    raw_cmd TEXT NOT NULL,
    normalized_template TEXT NOT NULL,
    command_tier INTEGER NOT NULL,
    final_tier INTEGER NOT NULL,
    decision TEXT NOT NULL,
    matched_rule_pattern TEXT,
    matched_rule_category TEXT,
    exit_code INTEGER,
    output_bytes_stdout INTEGER,
    output_bytes_stderr INTEGER,
    duration_ms INTEGER,
    decision_path_json TEXT,
    normalizer_warnings_json TEXT,
    protected_path_match TEXT,
    flagged INTEGER NOT NULL DEFAULT 0,
    approval_rule_kind TEXT,
    approval_rule_id INTEGER,
    approval_rule_text TEXT,
    approval_rule_outcome TEXT
);

CREATE INDEX IF NOT EXISTS idx_shell_calls_ts ON shell_calls(ts);
CREATE INDEX IF NOT EXISTS idx_shell_calls_agent ON shell_calls(agent_id);
CREATE INDEX IF NOT EXISTS idx_shell_calls_template ON shell_calls(normalized_template);

CREATE TABLE IF NOT EXISTS templates (
    template TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    observed_count INTEGER NOT NULL DEFAULT 1,
    observed_agents_json TEXT NOT NULL,
    current_tier INTEGER NOT NULL,
    denial_count INTEGER NOT NULL DEFAULT 0,
    promoted_to_tier INTEGER,
    promoted_at TEXT,
    promoted_by TEXT
);

CREATE TABLE IF NOT EXISTS pending_prompts (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    cwd TEXT NOT NULL,
    raw_cmd TEXT NOT NULL,
    normalized_template TEXT NOT NULL,
    command_tier INTEGER NOT NULL,
    matched_rule_category TEXT,
    decision_path_json TEXT,
    approve_token TEXT,
    approve_decision TEXT,
    approved_at TEXT,
    consumed_at TEXT,
    approver_agent_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_pending_expires ON pending_prompts(expires_at);
CREATE INDEX IF NOT EXISTS idx_pending_token ON pending_prompts(approve_token);
CREATE INDEX IF NOT EXISTS idx_pending_agent_cmd ON pending_prompts(agent_id, raw_cmd, cwd);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    telemetry_id TEXT NOT NULL,
    raw_cmd TEXT NOT NULL,
    cwd TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    exit_code INTEGER,
    status TEXT NOT NULL,
    pid INTEGER,
    stdout_path TEXT,
    stderr_path TEXT,
    timeout_s INTEGER NOT NULL,
    FOREIGN KEY(telemetry_id) REFERENCES shell_calls(id)
);

CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
CREATE INDEX IF NOT EXISTS idx_jobs_started ON jobs(started_at);

CREATE TABLE IF NOT EXISTS template_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template TEXT NOT NULL,
    agent_id TEXT,
    approved_tier INTEGER NOT NULL,
    approved_at TEXT NOT NULL,
    approved_via_prompt_id TEXT,
    approved_by TEXT,
    manifest_pins TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_template_approvals_unique
    ON template_approvals(template, COALESCE(agent_id, ''));

CREATE INDEX IF NOT EXISTS idx_template_approvals_template ON template_approvals(template);

CREATE TABLE IF NOT EXISTS verb_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verb TEXT NOT NULL,
    cwd_prefix TEXT NOT NULL,
    agent_id TEXT,
    approved_tier INTEGER NOT NULL,
    approved_at TEXT NOT NULL,
    approved_via_prompt_id TEXT,
    approved_by TEXT,
    manifest_pins TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_verb_approvals_unique
    ON verb_approvals(verb, cwd_prefix, COALESCE(agent_id, ''));

CREATE INDEX IF NOT EXISTS idx_verb_approvals_verb ON verb_approvals(verb);

-- issue #153: approve_script rules. Global (no agent), no expiry: a row applies while the
-- command's template matches and the {realpath: sha256} map of the script(s) it runs equals
-- script_paths exactly. Revoked rows are kept (revoked_at set) as the record of the approval.
CREATE TABLE IF NOT EXISTS script_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    template TEXT NOT NULL,
    pin_sha256 TEXT NOT NULL,
    script_paths TEXT NOT NULL,
    created_at TEXT NOT NULL,
    approved_by TEXT,
    source_prompt_id TEXT,
    revoked_at TEXT
);

DROP INDEX IF EXISTS idx_script_approvals_active;
CREATE UNIQUE INDEX IF NOT EXISTS idx_script_approvals_active_key
    ON script_approvals(template, pin_sha256, script_paths) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_script_approvals_template ON script_approvals(template);
CREATE INDEX IF NOT EXISTS idx_script_approvals_prompt ON script_approvals(source_prompt_id);

-- issue #156: bumped in the same transaction as every rule revocation, so a dispatcher can
-- tell that a rule it matched may have been revoked before the process was spawned.
CREATE TABLE IF NOT EXISTS rule_epoch (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch INTEGER NOT NULL
);

-- #183: set once, when one-run approvals from before human-only decisions were expired.
CREATE TABLE IF NOT EXISTS legacy_grants_expired (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    at TEXT NOT NULL
);

-- issue #157: PATH dirs the approver trusted, besides the system/configured/env-bin dirs.
-- Executables found there are pinned for approve_script. Revoked rows are kept as the record.
CREATE TABLE IF NOT EXISTS extra_path_dirs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL,
    added_at TEXT NOT NULL,
    added_by TEXT,
    reason TEXT,
    source_prompt_id TEXT,
    revoked_at TEXT,
    revoked_by TEXT,
    revoke_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_extra_path_dirs_path ON extra_path_dirs(path);
"""

# issue #100: one row per reusable rule removed by a decision on a prompt.
# Never purged by retention: it is the record of why a rule stopped applying.
# Kept separate so _migrate_rule_revocations can rebuild an older table whose CHECK
# constraints predate a new rule kind or cause (issue #153).
_RULE_REVOCATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS {name} (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    revoked_at TEXT NOT NULL,
    prompt_id TEXT NOT NULL,
    approver_agent_id TEXT,
    rule_kind TEXT NOT NULL CHECK(rule_kind IN ('template','template_global','verb','script')),
    rule_id INTEGER NOT NULL,
    rule_text TEXT NOT NULL,
    rule_agent_id TEXT,
    cwd_prefix TEXT,
    reason TEXT,
    -- decision that triggered the revocation, 'replaced' when a newer rule with the same
    -- unique key displaced it, or 'revoked' for shell_revoke_script_approval (#153).
    -- 'unknown': a row migrated from a pre-release table that had no cause column.
    cause TEXT NOT NULL CHECK(cause IN ('deny','approve_once','approve_template',
        'approve_template_global','approve_verb','approve_script','replaced','revoked',
        'unknown')),
    -- prompt that originally created the rule (differs from prompt_id if replaced)
    rule_prompt_id TEXT
);
"""
_RULE_REVOCATIONS_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_rule_revocations_revoked_at ON rule_revocations(revoked_at)",
    "CREATE INDEX IF NOT EXISTS idx_rule_revocations_prompt ON rule_revocations(prompt_id)",
)
# Marker of the current CHECK constraints: an older table lacks it and is rebuilt.
_RULE_REVOCATIONS_MARKER = "'approve_script'"

_SCHEMA_SQL += (
    _RULE_REVOCATIONS_TABLE_SQL.format(name="rule_revocations")
    + ";\n".join(_RULE_REVOCATIONS_INDEX_SQL)
    + ";\n"
)

_SCHEMA_SQL += """

-- issue #96: append-only history of every applied decision on a prompt.
-- Never purged by retention (pending_prompts keeps only the latest decision).
CREATE TABLE IF NOT EXISTS prompt_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    prompt_id TEXT NOT NULL,
    decided_at TEXT NOT NULL,
    approver_agent_id TEXT,
    reason TEXT,
    requested_decision TEXT NOT NULL,
    effective_decision TEXT NOT NULL,
    previous_decision TEXT,
    prompt_state TEXT NOT NULL CHECK(prompt_state IN ('live','consumed','expired','missing')),
    prompt_updated INTEGER NOT NULL,
    revoked_rules INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_prompt_decisions_prompt ON prompt_decisions(prompt_id);
CREATE INDEX IF NOT EXISTS idx_prompt_decisions_decided_at ON prompt_decisions(decided_at, id);

-- issue #181: a denied T3/T4 command is banned permanently, for every agent and cwd, until a
-- human lifts the ban over HTTP. Keyed on sha256 of the exact (stripped) command text
-- (not the placeholder template, which would be far too broad); cwd is informational.
CREATE TABLE IF NOT EXISTS deny_bans (
    command_key TEXT PRIMARY KEY,
    command TEXT NOT NULL,
    cwd TEXT,
    prompt_id TEXT,
    denied_at TEXT NOT NULL,
    denied_by TEXT
);

-- issue #219 (phase 2): one row per human "Should be routine" decision. outcome 'match': an
-- auto-running form was found and suggested (suggestion = that command); 'no_match': the
-- command was approved once and its template is a rule candidate. Trimmed to the newest rows
-- (ROUTINE_RETAIN_ROWS) on insert; not part of the shell_calls retention.
-- shell_audit(mode='routine_candidates') aggregates it; nothing here changes a rule.
CREATE TABLE IF NOT EXISTS routine_candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    prompt_id TEXT,
    agent_id TEXT NOT NULL,
    cwd TEXT NOT NULL,
    raw_cmd TEXT NOT NULL,
    normalized_template TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('match','no_match')),
    suggestion TEXT
);

CREATE INDEX IF NOT EXISTS idx_routine_candidates_template
    ON routine_candidates(normalized_template);
CREATE INDEX IF NOT EXISTS idx_routine_candidates_ts ON routine_candidates(ts);
"""

# Informational schema marker stored in PRAGMA user_version; nothing gates on it.
SCHEMA_VERSION = 1

# issue #155: a script_approvals row (alias-free) is active only while it is not revoked AND
# its source prompt's latest decision (by id, not decided_at) is still approve_script.
# Instances that predate approve_script deny or re-decide that prompt without revoking the
# row or bumping rule_epoch, but they always append a prompt_decisions row, so the history
# is the cross-version source of truth. No history or no source prompt fails closed.
# consumed_at/expires_at are deliberately ignored: a rule outlives its prompt's one run.
# Known residual (issue #155 review): an old instance that denies an already PURGED source
# prompt writes a history row only if it revoked orphaned rules, so with nothing to revoke the
# latest row stays approve_script. Failing closed on a missing pending_prompts row would
# instead kill valid rules whenever a non-default retention purges decided prompts (the
# server passes retention=None, so this needs a non-default retention AND an old-instance
# deny of an already-purged prompt). Drain or upgrade old instances before approve_script.
# Lookup cost: idx_prompt_decisions_prompt(prompt_id) carries the rowid (= id), so
# ORDER BY id DESC LIMIT 1 needs no temp b-tree sort; no (prompt_id, id) index is needed.
_SCRIPT_ACTIVE_SQL = (
    "revoked_at IS NULL AND source_prompt_id IS NOT NULL AND "
    "(SELECT d.effective_decision FROM prompt_decisions d "
    "WHERE d.prompt_id = script_approvals.source_prompt_id "
    "ORDER BY d.id DESC LIMIT 1) = 'approve_script'"
)

# Default pending-prompt TTL (seconds); also the basis for undoing approve_once's
# extension when a prompt is re-decided (issue #96).
DEFAULT_PROMPT_TTL_S = 300
ApprovalDecision = Literal[
    "deny",
    "approve_once",
    "approve_template",
    "approve_template_global",
    "approve_verb",
    "approve_script",
    # issue #219 phase 2: not an approval. The prompt resolves with a stored suggestion (the
    # agent is told to re-issue an auto-running form) or, with no form found, as approve_once.
    "routine",
]
_VALID_DECISIONS = frozenset(get_args(ApprovalDecision))
# Decisions that let the prompt's own command run once (token, or a token-less re-submit).
# approve_script (issue #153) also stores a script_approvals row.
_ONE_RUN_DECISIONS = ("approve_once", "approve_script")

# approve_once durability TTL (issue #26 P2 Part B): an approve_once approval
# must survive the subagent that generated the pending prompt so a token-less
# re-submit matching (raw_cmd, cwd, agent_id) can still consume it. This is far
# longer than the default pending-prompt TTL (300s) used at prompt creation.
APPROVE_ONCE_DURABLE_TTL_S = 3600

# issue #119: an open prompt is re-attachable only if everything the approver decides on
# matches. idx_pending_agent_cmd covers (agent_id, raw_cmd, cwd); the rest is filtered
# here. Nullable columns use IS so NULL matches NULL (non-script commands store no pin)
# and the UNPINNABLE sentinel matches only itself. script_paths is compared too: it is
# the #98 manifest binding decide_prompt attaches to reusable rules.
_REATTACH_SQL = """
    SELECT id FROM pending_prompts
    WHERE agent_id = ? AND raw_cmd = ? AND cwd = ? AND detach = ?
      AND approve_decision IS NULL AND consumed_at IS NULL AND expires_at >= ?
      AND script_sha256 IS ? AND script_paths IS ? AND script_approval_sha256 IS ?
      AND normalized_template = ? AND command_tier = ?
      AND decision_path_json IS ? AND matched_rule_category IS ?
    ORDER BY created_at DESC, rowid DESC
    LIMIT 1
"""


BUSY_TIMEOUT_MS = 5000

# Columns added after the first release: (table, column, type). CREATE TABLE IF
# NOT EXISTS leaves an older table untouched, so _migrate_schema adds these
# idempotently (guarded by PRAGMA table_info).
_ADDED_COLUMNS: tuple[tuple[str, str, str], ...] = (
    ("pending_prompts", "approver_agent_id", "TEXT"),
    ("template_approvals", "approved_by", "TEXT"),
    ("verb_approvals", "approved_by", "TEXT"),
    ("shell_calls", "protected_path_match", "TEXT"),
    ("shell_calls", "flagged", "INTEGER NOT NULL DEFAULT 0"),
    ("jobs", "kind", "TEXT NOT NULL DEFAULT 'process'"),
    ("pending_prompts", "detach", "INTEGER NOT NULL DEFAULT 0"),
    # issue #95: content pin of the script file(s) the command runs (NULL = none/unpinned)
    ("pending_prompts", "script_sha256", "TEXT"),
    ("pending_prompts", "script_paths", "TEXT"),
    # issue #98: runner manifest hashes a reusable rule is bound to (JSON; NULL = none/legacy)
    ("template_approvals", "manifest_pins", "TEXT"),
    ("verb_approvals", "manifest_pins", "TEXT"),
    # issue #104: the template/verb rule that promoted (or was blocked for) the call
    ("shell_calls", "approval_rule_kind", "TEXT"),
    ("shell_calls", "approval_rule_id", "INTEGER"),
    ("shell_calls", "approval_rule_text", "TEXT"),
    ("shell_calls", "approval_rule_outcome", "TEXT"),
    # issue #153: the approve_script pin (script_pin.approval_pin; NULL = nothing to pin)
    ("pending_prompts", "script_approval_sha256", "TEXT"),
    # #231: the {realpath: sha256} map that pin covers (display only; never a decision input)
    ("pending_prompts", "script_approval_paths", "TEXT"),
    # #248: why approve_script is withheld (display only; computed once, when the prompt is
    # created, from the analysis that decided it; never a decision input)
    ("pending_prompts", "script_unpinnable_reason", "TEXT"),
    # issue #157: JSON list of the spawn PATH dirs that made approve_script unavailable
    ("pending_prompts", "untrusted_path_dirs", "TEXT"),
    # #183: sha256 of the per-prompt capability only the creating shell_execute call receives
    ("pending_prompts", "wait_secret_sha", "TEXT"),
    # issue #219 phase 2: JSON of the rewrite.Suggestion a decision "routine" resolved with
    ("pending_prompts", "routine_suggestion", "TEXT"),
)

JOB_KINDS = frozenset({"process", "monitor", "unit"})


# Issue #53: SQLite's busy handler is unfair, so many threads in this process
# writing through per-call connections can starve past the busy timeout. All
# Persistence instances on the same db file share one in-process write lock.
#
# Writes also share ONE long-lived connection per db file (opening and closing a
# WAL connection per call costs a checkpoint + fsync). It is created lazily,
# uses synchronous=NORMAL (safe under WAL: no corruption, only the last commits
# can be lost on power failure) and is only touched while holding the RLock.
class _WriteState:
    def __init__(self, path: str) -> None:
        self.path = path
        self.lock = threading.RLock()
        self.conn: sqlite3.Connection | None = None
        self.depth = 0  # reentrancy depth; only mutated by the lock holder

    def connection(self) -> sqlite3.Connection:
        if self.conn is None:
            conn = sqlite3.connect(
                self.path,
                isolation_level=None,
                timeout=BUSY_TIMEOUT_MS / 1000,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT_MS)}")
            conn.execute("PRAGMA synchronous=NORMAL")
            self.conn = conn
        return self.conn

    def close(self) -> None:
        with self.lock:
            conn, self.conn = self.conn, None
            if conn is not None:
                conn.close()


_WRITE_STATES: dict[str, _WriteState] = {}
_WRITE_STATES_GUARD = threading.Lock()


def _write_state_for(db_path: Path) -> _WriteState:
    key = os.path.realpath(str(db_path))
    with _WRITE_STATES_GUARD:
        state = _WRITE_STATES.get(key)
        if state is None:
            state = _WRITE_STATES[key] = _WriteState(key)
        return state


def _close_all_write_conns() -> None:
    """Close every registered shared write connection (tests / shutdown)."""
    # States (and their locks) stay registered so instances keep sharing one
    # lock; only the connections are dropped and reopen lazily.
    with _WRITE_STATES_GUARD:
        states = list(_WRITE_STATES.values())
    for state in states:
        state.close()


def _now_utc() -> str:
    return datetime.now(UTC).isoformat()


def command_key(command: str) -> str:
    """Deny-ban key (issue #181): sha256 of the exact command text, outer whitespace stripped.

    Nothing else is normalized (``echo a`` and ``echo  a`` are different commands to a ban):
    a ban covers the command the user actually denied, never a look-alike.

    Deliberately not the placeholder-normalized template (absolute paths become
    <cwd_path>/<home_path>, so a template ban would cover far more than the denied command).
    """
    return hashlib.sha256(command.strip().encode("utf-8")).hexdigest()


MAX_AUDIT_LIMIT = 1000

# issue #219 phase 2: routine_candidates audit. A template with this many no-match hits
# gets a proposed_rule sketch; at most MAX_ROUTINE_ROWS (newest) rows are aggregated.
ROUTINE_PROPOSE_AFTER = 3
MAX_ROUTINE_ROWS = 20_000
# routine_candidates keeps only the newest rows (trimmed on insert): older ones are past the
# audit read window anyway, and the table must not grow without bound.
ROUTINE_RETAIN_ROWS = 2 * MAX_ROUTINE_ROWS
_PLACEHOLDER_TOKEN_RE = re.compile(r"^<[a-z_]+>$")


def routine_rule_sketch(template: str) -> str:
    """A catalog-style regex (`^\\s*verb\\s+arg...\\s*$`) built from a normalized template.

    Literal tokens are escaped; a placeholder token (`<cwd_path>`, `<glob>`, ...) becomes
    `\\S+`. A sketch for a reviewed PR to tighten, not a rule that is ever applied.
    """
    parts = [
        r"\S+" if _PLACEHOLDER_TOKEN_RE.match(tok) else re.escape(tok) for tok in template.split()
    ]
    return r"^\s*" + r"\s+".join(parts) + r"\s*$"


def _routine_entry(template: str, rows: list[sqlite3.Row]) -> dict[str, Any]:
    """One aggregated template of routine_candidates (rows are oldest first)."""
    matched = [r for r in rows if r["outcome"] == "match"]
    no_match = len(rows) - len(matched)
    counts: dict[str, int] = {}
    for r in matched:
        counts[r["suggestion"]] = counts.get(r["suggestion"], 0) + 1
    top = min(counts, key=lambda s: (-counts[s], s)) if counts else None
    agents = sorted({r["agent_id"] for r in rows})
    return {
        "template": template,
        "count": len(rows),
        "distinct_agents": len(agents),
        "agents": agents[:20],
        "first_ts": rows[0]["ts"],
        "last_ts": rows[-1]["ts"],
        "match_count": len(matched),
        "no_match_count": no_match,
        "top_suggestion": top,
        "example_raw_cmd": rows[-1]["raw_cmd"],
        "proposed_rule": routine_rule_sketch(template)
        if no_match >= ROUTINE_PROPOSE_AFTER
        else None,
    }


# Optional shell_calls filters, keyed by request flag: flag -> (column, SQL
# condition). A filter is applied only if the column exists in the database
# (another change adds these columns), so supporting a new one is one line here.
OPTIONAL_AUDIT_FILTERS: dict[str, tuple[str, str]] = {
    "flagged_only": ("flagged", "c.flagged = 1"),
    # issue #104: exact-match filters (one bound parameter each)
    "approval_rule_kind": ("approval_rule_kind", "c.approval_rule_kind = ?"),
    "approval_rule_outcome": ("approval_rule_outcome", "c.approval_rule_outcome = ?"),
}
# Optional shell_calls columns echoed in audit rows when the database has them.
OPTIONAL_AUDIT_COLUMNS: tuple[str, ...] = (
    "protected_path_match",
    "flagged",
    "approval_rule_kind",
    "approval_rule_id",
    "approval_rule_text",
    "approval_rule_outcome",
)

_RELATIVE_RE = re.compile(r"^\s*(\d+)\s*([smhdw])\s*$", re.IGNORECASE)
_RELATIVE_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 7 * 86400}


def parse_time_bound(value: str, now: datetime | None = None) -> str:
    """Normalize an ISO-8601 timestamp or a relative age ("24h", "7d") to the
    UTC ISO string format stored in shell_calls.ts. Naive timestamps are UTC.

    Raises ValueError for anything else.
    """
    current = now or datetime.now(UTC)
    match = _RELATIVE_RE.match(value)
    if match:
        seconds = int(match.group(1)) * _RELATIVE_UNITS[match.group(2).lower()]
        return (current - timedelta(seconds=seconds)).isoformat()
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        raise ValueError(
            f"invalid time {value!r}: use ISO-8601 or a relative age like '24h', '7d' "
            "(units s, m, h, d, w)"
        ) from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC).isoformat()


class WaitSecretError(Exception):
    """An approved prompt exists but the caller did not present its wait_secret (#183)."""


def secret_sha(secret: str) -> str:
    """Digest under which a prompt's wait_secret capability is stored (#183)."""
    return hashlib.sha256(secret.encode()).hexdigest()


class Persistence:
    def __init__(self, db_path: Path | str = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_state = _write_state_for(self.db_path)
        self._write_lock = self._write_state.lock
        self._init_schema()

    def close(self) -> None:
        """Close the shared write connection for this db path (idempotent).

        The next write transparently reopens it.
        """
        self._write_state.close()

    def _init_schema(self) -> None:
        with self._write_conn() as conn:
            conn.executescript(_SCHEMA_SQL)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            conn.execute("INSERT OR IGNORE INTO rule_epoch (id, epoch) VALUES (1, 0)")
            self._migrate_schema(conn)
            self._expire_legacy_grants(conn)
            self._purge_sentinel_verb_rules(conn)

    @staticmethod
    def _expire_legacy_grants(conn: sqlite3.Connection) -> None:
        """Once per database: unspent one-run approvals from before #183 stop being usable.

        Their approver id was caller-supplied, not a verified human decision. The rows are
        kept (audit history) but marked consumed with their token cleared, so neither the
        token path nor consume_approval_by_command accepts them; a human re-decides. A marker
        row (not PRAGMA user_version, which an older instance rewrites at every start) makes
        this run once, and the check, the update and the marker share one transaction.
        """
        if conn.isolation_level is not None:
            raise RuntimeError("legacy grant migration requires isolation_level=None")
        conn.execute("BEGIN IMMEDIATE")
        try:
            if conn.execute("SELECT 1 FROM legacy_grants_expired").fetchone() is None:
                now = _now_utc()
                placeholders = ",".join("?" for _ in _ONE_RUN_DECISIONS)
                conn.execute(
                    "UPDATE pending_prompts SET approve_token = NULL, consumed_at = ? "  # noqa: S608
                    f"WHERE approved_at IS NOT NULL AND consumed_at IS NULL "
                    f"AND approve_decision IN ({placeholders})",
                    (now, *_ONE_RUN_DECISIONS),
                )
                conn.execute("INSERT INTO legacy_grants_expired (id, at) VALUES (1, ?)", (now,))
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
        conn.execute("COMMIT")

    @staticmethod
    def _bump_rule_epoch(conn: sqlite3.Connection) -> None:
        """Mark that a persistent rule stopped being active (issue #156).

        Must run on the transaction that revokes the rule, so the bump is atomic with it.
        """
        # upsert (SQLite >= 3.24): recreates a missing singleton row instead of a silent no-op
        conn.execute(
            "INSERT INTO rule_epoch (id, epoch) VALUES (1, 1) "
            "ON CONFLICT(id) DO UPDATE SET epoch = epoch + 1"
        )

    def rule_epoch(self, conn: sqlite3.Connection | None = None) -> int:
        """Current revocation epoch (issue #156); changes whenever a rule is revoked. `conn`:
        an open connection to read on (the revocation barrier's) instead of a fresh one."""
        if conn is not None:
            row = conn.execute("SELECT epoch FROM rule_epoch WHERE id = 1").fetchone()
        else:
            with self._conn() as fresh:
                row = fresh.execute("SELECT epoch FROM rule_epoch WHERE id = 1").fetchone()
        return int(row["epoch"]) if row is not None else 0

    @contextmanager
    def revocation_barrier(self) -> Generator[sqlite3.Connection, None, None]:
        """Hold the database write lock for the block (BEGIN IMMEDIATE, nothing written).

        Every revocation commits on a write transaction, so none can commit while the block
        runs, from this process (the shared write lock) or another one on the same file (an
        older instance, issue #155): a revocation check made inside stays valid until the block
        ends (issue #270). Keep the block short and bounded. Yields the connection that holds
        the lock: checks made inside run on it (rule_epoch / rule_still_active `conn`), with
        no second connection or PRAGMA round while the lock is held.
        """
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
            finally:
                conn.execute("ROLLBACK")

    def rule_still_active(
        self, kind: str, rule_id: int, conn: sqlite3.Connection | None = None
    ) -> bool:
        """Whether the rule row (``kind`` as in RuleMatch/ApprovalRuleMatch) is still in force.

        Rules are never updated in place (a replace deletes or revokes the row and inserts a
        new id), so this single-row check answers "was THIS rule revoked" (issue #156).
        A script rule also stops being in force when its source prompt is denied or
        re-decided by an older instance that never revokes the row (issue #155). `conn`: an
        open connection to read on (the revocation barrier's).
        """
        if kind == "script":
            sql = f"SELECT 1 FROM script_approvals WHERE id = ? AND {_SCRIPT_ACTIVE_SQL}"  # noqa: S608
        elif kind == "verb":
            sql = "SELECT 1 FROM verb_approvals WHERE id = ?"
        else:  # 'template' | 'template_global'
            sql = "SELECT 1 FROM template_approvals WHERE id = ?"
        if conn is not None:
            return conn.execute(sql, (rule_id,)).fetchone() is not None
        with self._conn() as fresh:
            return fresh.execute(sql, (rule_id,)).fetchone() is not None

    @staticmethod
    def _purge_sentinel_verb_rules(conn: sqlite3.Connection) -> None:
        """Delete verb rules created from sentinel-template prompts (issues #117/#122).

        Idempotent. match_verb_approval already ignores such rows permanently; this
        removes them so they do not linger. Deleted rather than disabled: the table has
        no disabled column, and rule_revocations has a fixed `cause` CHECK that cannot
        express this, so the count is logged instead. Rows with NULL
        approved_via_prompt_id (seeded or unattributable) or a missing prompt are kept.
        """
        cursor = conn.execute(
            """
            DELETE FROM verb_approvals
            WHERE approved_via_prompt_id IN (
                SELECT id FROM pending_prompts WHERE instr(normalized_template, ?) > 0
            )
            """,
            (SENTINEL_PREFIX,),
        )
        if cursor.rowcount > 0:
            Persistence._bump_rule_epoch(conn)
            logger.warning(
                "removed %d verb approval(s) created from sentinel-template prompts "
                "(issues #117/#122)",
                cursor.rowcount,
            )

    @staticmethod
    def _migrate_schema(conn: sqlite3.Connection) -> None:
        """Add columns introduced after the first release to older databases."""
        for table, column, col_type in _ADDED_COLUMNS:
            existing = {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}
            if column not in existing:
                # table/column/type come from the constant above, never user input.
                try:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}")  # noqa: S608
                except sqlite3.OperationalError as exc:
                    if "duplicate column name" not in str(exc):
                        raise
                    continue  # another initialiser added it between our check and the ALTER
                if (table, column) == ("jobs", "kind"):
                    # Only on the migration that adds the column: before it, a
                    # pid-less job was necessarily a shell_monitor task.
                    conn.execute("UPDATE jobs SET kind = 'monitor' WHERE pid IS NULL")
        Persistence._migrate_rule_revocations(conn)

    @staticmethod
    def _migrate_rule_revocations(conn: sqlite3.Connection) -> None:
        """Rebuild a rule_revocations table whose CHECK constraints predate issue #153.

        SQLite cannot alter a CHECK constraint, so an older table (no 'script' rule kind,
        no 'approve_script'/'revoked' cause) is copied into a table with the current
        definition, in one transaction, keeping every row and id and the AUTOINCREMENT
        sequence (sqlite_sequence), so an id is never reused. Idempotent: a table
        that already has the current constraints is left alone. A pre-release table
        without the cause column gets cause 'unknown' for its rows (rule_prompt_id NULL).
        """
        # Cheap unlocked pre-check: the common case (already current) takes no write lock.
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'rule_revocations'"
        ).fetchone()
        if row is None or _RULE_REVOCATIONS_MARKER in row["sql"]:
            return
        # The connection must be in autocommit mode (isolation_level=None): with the
        # default legacy mode pysqlite implicitly COMMITs before DDL, which would split
        # this transaction. Fail closed rather than migrate non-atomically.
        if conn.isolation_level is not None:
            raise RuntimeError("rule_revocations migration requires isolation_level=None")
        conn.execute("BEGIN IMMEDIATE")
        try:
            rebuilt = Persistence._rebuild_rule_revocations_locked(conn)
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise
        conn.execute("COMMIT")
        if rebuilt:
            logger.info("rebuilt rule_revocations with the issue #153 rule kinds and causes")

    @staticmethod
    def _rebuild_rule_revocations_locked(conn: sqlite3.Connection) -> bool:
        """Body of the migration; runs inside the caller's BEGIN IMMEDIATE transaction."""
        # Double-checked: another process may have migrated between the unlocked
        # pre-check and acquiring the write lock. Re-reading the schema here makes
        # that migrator a no-op instead of re-copying the (already current) table with
        # a column variant derived from stale information, which would overwrite
        # cause/rule_prompt_id with 'unknown'/NULL.
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'rule_revocations'"
        ).fetchone()
        if row is None or _RULE_REVOCATIONS_MARKER in row["sql"]:
            return False
        existing = {r["name"] for r in conn.execute("PRAGMA table_info(rule_revocations)")}
        variant = ("cause" in existing, "rule_prompt_id" in existing)
        seq = conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'rule_revocations'"
        ).fetchone()
        # A leftover table from an earlier interrupted attempt is never trusted or reused.
        conn.execute("DROP TABLE IF EXISTS rule_revocations_new")
        # Literal SQL at every execute site (static analysers flag non-literal arguments).
        conn.execute(
            """
            CREATE TABLE rule_revocations_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                revoked_at TEXT NOT NULL,
                prompt_id TEXT NOT NULL,
                approver_agent_id TEXT,
                rule_kind TEXT NOT NULL
                    CHECK(rule_kind IN ('template','template_global','verb','script')),
                rule_id INTEGER NOT NULL,
                rule_text TEXT NOT NULL,
                rule_agent_id TEXT,
                cwd_prefix TEXT,
                reason TEXT,
                cause TEXT NOT NULL CHECK(cause IN ('deny','approve_once','approve_template',
                    'approve_template_global','approve_verb','approve_script','replaced',
                    'revoked','unknown')),
                rule_prompt_id TEXT
            )
            """
        )
        # A table lacking `cause` gets 'unknown'; a missing `rule_prompt_id` becomes NULL.
        if variant == (True, True):
            conn.execute(
                "INSERT INTO rule_revocations_new (id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, cause, "
                "rule_prompt_id) SELECT id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, cause, "
                "rule_prompt_id FROM rule_revocations"
            )
        elif variant == (True, False):
            conn.execute(
                "INSERT INTO rule_revocations_new (id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, cause, "
                "rule_prompt_id) SELECT id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, cause, "
                "NULL FROM rule_revocations"
            )
        elif variant == (False, True):
            conn.execute(
                "INSERT INTO rule_revocations_new (id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, cause, "
                "rule_prompt_id) SELECT id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, 'unknown', "
                "rule_prompt_id FROM rule_revocations"
            )
        else:
            conn.execute(
                "INSERT INTO rule_revocations_new (id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, cause, "
                "rule_prompt_id) SELECT id, revoked_at, prompt_id, approver_agent_id, "
                "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, 'unknown', "
                "NULL FROM rule_revocations"
            )
        # Verify the copy before the swap; a mismatch aborts (the caller rolls back).
        src = conn.execute("SELECT COUNT(*), COALESCE(MAX(id), 0) FROM rule_revocations").fetchone()
        dst = conn.execute(
            "SELECT COUNT(*), COALESCE(MAX(id), 0) FROM rule_revocations_new"
        ).fetchone()
        if tuple(src) != tuple(dst):
            raise RuntimeError(
                f"rule_revocations migration copy mismatch (rows, max id): "
                f"source {tuple(src)} != copy {tuple(dst)}; rolled back"
            )
        conn.execute("DROP TABLE rule_revocations")
        conn.execute("ALTER TABLE rule_revocations_new RENAME TO rule_revocations")
        if seq is not None:
            # Keep the AUTOINCREMENT high-water mark: ids of deleted rows are never reused.
            conn.execute(
                "UPDATE sqlite_sequence SET seq = max(seq, ?) WHERE name = 'rule_revocations'",
                (seq["seq"],),
            )
            conn.execute(
                "INSERT INTO sqlite_sequence (name, seq) SELECT 'rule_revocations', ? "
                "WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'rule_revocations')",
                (seq["seq"],),
            )
        for statement in _RULE_REVOCATIONS_INDEX_SQL:
            conn.execute(statement)
        return True

    @contextmanager
    def _conn(self) -> Generator[sqlite3.Connection, None, None]:
        conn = sqlite3.connect(self.db_path, isolation_level=None, timeout=BUSY_TIMEOUT_MS / 1000)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT_MS)}")
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write_conn(self) -> Generator[sqlite3.Connection, None, None]:
        """Shared long-lived write connection, held under the per-db RLock.

        Never closed here. Whenever the outermost block exits (normally or via
        an exception) with a transaction still open, it is rolled back so the
        shared connection cannot be left mid-transaction (which would hold the
        write lock and swallow later writes). This matches the old per-call
        connection semantics, where close() discarded uncommitted work; a
        normal exit with an open transaction also logs a warning. Nested use is
        reentrant: inner levels never roll back, so a caller that catches an
        inner failure keeps its outer transaction.
        """
        state = self._write_state
        with state.lock:
            conn = state.connection()
            state.depth += 1
            failed = True
            try:
                yield conn
                failed = False
            finally:
                state.depth -= 1
                if state.depth == 0 and conn.in_transaction:
                    if not failed:
                        logger.warning(
                            "write block exited with an open transaction; rolling back (db=%s)",
                            self.db_path,
                        )
                    try:
                        conn.rollback()
                    except sqlite3.Error:
                        # a connection that cannot roll back must not stay cached mid-transaction
                        # (it would keep the write lock): closing it discards the transaction
                        logger.exception("rollback failed; discarding the write connection")
                        with suppress(sqlite3.Error):
                            state.close()

    # --- shell_calls ---

    def record_call(
        self,
        *,
        agent_id: str,
        cwd: str,
        raw_cmd: str,
        normalized_template: str,
        command_tier: int,
        final_tier: int,
        decision: str,
        matched_rule_pattern: str | None,
        matched_rule_category: str | None,
        exit_code: int | None,
        stdout_bytes: int,
        stderr_bytes: int,
        duration_ms: int,
        decision_path: list[str],
        normalizer_warnings: list[str],
        call_id: str | None = None,
        protected_path_match: str | None = None,
        flagged: int = 0,
        approval_rule_kind: str | None = None,
        approval_rule_id: int | None = None,
        approval_rule_text: str | None = None,
        approval_rule_outcome: str | None = None,
    ) -> str:
        telemetry_id = call_id if call_id is not None else str(uuid.uuid4())
        ts = _now_utc()
        with self._write_conn() as conn:
            conn.execute(
                """
                INSERT INTO shell_calls (
                    id, ts, agent_id, cwd, raw_cmd, normalized_template,
                    command_tier, final_tier, decision,
                    matched_rule_pattern, matched_rule_category,
                    exit_code, output_bytes_stdout, output_bytes_stderr,
                    duration_ms, decision_path_json, normalizer_warnings_json,
                    protected_path_match, flagged,
                    approval_rule_kind, approval_rule_id, approval_rule_text,
                    approval_rule_outcome
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    telemetry_id,
                    ts,
                    agent_id,
                    cwd,
                    raw_cmd,
                    normalized_template,
                    command_tier,
                    final_tier,
                    decision,
                    matched_rule_pattern,
                    matched_rule_category,
                    exit_code,
                    stdout_bytes,
                    stderr_bytes,
                    duration_ms,
                    json.dumps(decision_path),
                    json.dumps(normalizer_warnings),
                    protected_path_match,
                    flagged,
                    approval_rule_kind,
                    approval_rule_id,
                    approval_rule_text,
                    approval_rule_outcome,
                ),
            )
        return telemetry_id

    def finalize_call(
        self,
        call_id: str,
        *,
        decision: str,
        exit_code: int | None,
        stdout_bytes: int,
        stderr_bytes: int,
        duration_ms: int,
        decision_path: list[str] | None = None,
        only_if_running: bool = False,
        append_path: str | tuple[str, ...] | None = None,
    ) -> None:
        """Reconcile a shell_calls row once a real outcome is known.

        append_path (issue #156): one step (or several, in order) appended to the row's stored
        decision_path, for callers that must not replace the path (decision_path=None) but
        have to mark it.

        Exists to fix up the row pre-written as decision="running" by the
        issue #46 inline-budget-divert path (_prewrite_inline_budget_telemetry
        in server.py): that path must commit a shell_calls row before
        _run_with_inline_budget can reach execute_background(), because
        jobs.telemetry_id has an immediate FK on shell_calls(id) and
        Persistence opens every connection with PRAGMA foreign_keys=ON. When
        the command actually finishes within the inline budget instead of
        being diverted to a background job, that row must be updated here —
        otherwise it stays decision="running" with exit_code=NULL forever,
        corrupting health-stat denominators and decision-aware retention
        (issue #41).

        UPDATE-only: a call_id with no matching row is a silent no-op.
        decision_path is left unchanged when None (matches the JSON encoding
        used by record_call, i.e. json.dumps of the list).

        only_if_running=True (issue #49) adds `AND decision = 'running'` to
        the WHERE clause, making the write atomic and a no-op if some other
        caller already reconciled the row. This lets executor.py's background
        watcher and server.py's inline-budget reconciliation race safely: the
        watcher always calls with only_if_running=True, so whichever of the
        two finalizers runs second observes decision != 'running' and does
        nothing. Default False preserves the unconditional overwrite used by
        the existing server.py caller.
        """
        set_clauses = [
            "decision = ?",
            "exit_code = ?",
            "output_bytes_stdout = ?",
            "output_bytes_stderr = ?",
            "duration_ms = ?",
        ]
        params: list[object] = [decision, exit_code, stdout_bytes, stderr_bytes, duration_ms]
        if decision_path is not None:
            set_clauses.append("decision_path_json = ?")
            params.append(json.dumps(decision_path))
        elif append_path is not None:
            steps = (append_path,) if isinstance(append_path, str) else append_path
            expr = "COALESCE(decision_path_json, '[]')"
            for _ in steps:
                expr = f"json_insert({expr}, '$[#]', ?)"
            set_clauses.append(f"decision_path_json = {expr}")
            params.extend(steps)
        params.append(call_id)
        where = "WHERE id = ?"
        if only_if_running:
            where += " AND decision = 'running'"
        with self._write_conn() as conn:
            conn.execute(
                f"UPDATE shell_calls SET {', '.join(set_clauses)} {where}",  # noqa: S608
                params,
            )

    # --- templates ---

    def upsert_template(
        self,
        *,
        template: str,
        agent_id: str,
        current_tier: int,
        was_denied: bool,
    ) -> None:
        """Insert or update a template row, race-safe via BEGIN IMMEDIATE.

        Uses an explicit exclusive transaction so that concurrent callers
        serialise at the SQLite level: the second writer blocks until the
        first commits rather than racing on a stale read.
        """
        now = _now_utc()
        denial_inc = 1 if was_denied else 0
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT observed_agents_json FROM templates WHERE template = ?",
                (template,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO templates (
                        template, first_seen, last_seen, observed_count,
                        observed_agents_json, current_tier, denial_count
                    ) VALUES (?, ?, ?, 1, ?, ?, ?)
                    """,
                    (
                        template,
                        now,
                        now,
                        json.dumps([agent_id]),
                        current_tier,
                        denial_inc,
                    ),
                )
            else:
                agents: list[str] = json.loads(existing["observed_agents_json"])
                if agent_id not in agents:
                    agents.append(agent_id)
                conn.execute(
                    """
                    UPDATE templates SET
                        last_seen = ?,
                        observed_count = observed_count + 1,
                        observed_agents_json = ?,
                        current_tier = ?,
                        denial_count = denial_count + ?
                    WHERE template = ?
                    """,
                    (
                        now,
                        json.dumps(agents),
                        current_tier,
                        denial_inc,
                        template,
                    ),
                )
            conn.execute("COMMIT")

    # --- pending prompts ---

    def create_pending_prompt(
        self,
        *,
        agent_id: str,
        cwd: str,
        raw_cmd: str,
        normalized_template: str,
        command_tier: int,
        matched_rule_category: str | None,
        decision_path: list[str],
        ttl_seconds: int = DEFAULT_PROMPT_TTL_S,
        detach: bool = False,
        script_sha256: str | None = None,
        script_paths: str | None = None,
        script_approval_sha256: str | None = None,
        untrusted_path_dirs: list[str] | None = None,
        wait_secret_sha: str | None = None,
        script_approval_paths: str | None = None,
        script_unpinnable_reason: str | None = None,
    ) -> str:
        """Insert a pending prompt; script_sha256/script_paths hold the #95 content pin,
        script_approval_sha256 the pin an approve_script would bind (#153) and
        script_approval_paths its {realpath: sha256} JSON (display only),
        untrusted_path_dirs the spawn PATH dirs that blocked that pin (#157)."""
        prompt_id = str(uuid.uuid4())
        now = datetime.now(UTC)
        expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()
        with self._write_conn() as conn:
            conn.execute(
                """
                INSERT INTO pending_prompts (
                    id, created_at, expires_at, agent_id, cwd, raw_cmd,
                    normalized_template, command_tier, matched_rule_category,
                    decision_path_json, detach, script_sha256, script_paths,
                    script_approval_sha256, untrusted_path_dirs, wait_secret_sha,
                    script_approval_paths, script_unpinnable_reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    prompt_id,
                    now.isoformat(),
                    expires_at,
                    agent_id,
                    cwd,
                    raw_cmd,
                    normalized_template,
                    command_tier,
                    matched_rule_category,
                    json.dumps(decision_path),
                    int(detach),
                    script_sha256,
                    script_paths,
                    script_approval_sha256,
                    json.dumps(untrusted_path_dirs) if untrusted_path_dirs else None,
                    wait_secret_sha,
                    script_approval_paths,
                    script_unpinnable_reason,
                ),
            )
        return prompt_id

    def wait_secret_matches(self, prompt_id: str, secret: str | None) -> bool:
        """Whether ``secret`` is the capability issued with prompt ``prompt_id`` (#183)."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT wait_secret_sha FROM pending_prompts WHERE id = ?", (prompt_id,)
            ).fetchone()
        return row is not None and self._secret_ok(row["wait_secret_sha"], secret)

    @staticmethod
    def _secret_ok(stored_sha: str | None, secret: str | None) -> bool:
        """The one place a presented wait_secret is compared with the stored digest."""
        if not secret or not stored_sha:
            return False  # rows without a stored secret (legacy) never match
        return hmac.compare_digest(stored_sha, secret_sha(secret))

    def create_or_reattach_prompt(
        self,
        *,
        agent_id: str,
        cwd: str,
        raw_cmd: str,
        normalized_template: str,
        command_tier: int,
        matched_rule_category: str | None,
        decision_path: list[str],
        detach: bool = False,
        script_sha256: str | None = None,
        script_paths: str | None = None,
        script_approval_sha256: str | None = None,
        untrusted_path_dirs: list[str] | None = None,
        wait_secret_sha: str | None = None,
        script_approval_paths: str | None = None,
        script_unpinnable_reason: str | None = None,
    ) -> tuple[dict, bool]:
        """Reuse an identical open prompt, else insert one (issue #119).

        Lookup and insert share one BEGIN IMMEDIATE transaction, so concurrent identical
        calls (threads or processes) create a single row. Only undecided, unconsumed,
        unexpired prompts that match on every field in _REATTACH_SQL qualify; re-attach
        never touches expires_at. The insert reuses create_pending_prompt (the shared
        write connection is reentrant, so it joins this transaction).
        Returns (full row, reattached).
        """
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = _now_utc()  # sampled after the write lock, as in decide_prompt
            found = conn.execute(
                _REATTACH_SQL,
                (
                    agent_id,
                    raw_cmd,
                    cwd,
                    int(detach),
                    now,
                    script_sha256,
                    script_paths,
                    script_approval_sha256,
                    normalized_template,
                    command_tier,
                    json.dumps(decision_path),
                    matched_rule_category,
                ),
            ).fetchone()
            reattached = found is not None
            if found is not None:
                # display only: a sourced file may have changed the diagnosis since
                conn.execute(
                    "UPDATE pending_prompts SET script_unpinnable_reason = ? "
                    "WHERE id = ? AND script_unpinnable_reason IS NOT ?",
                    (script_unpinnable_reason, found["id"], script_unpinnable_reason),
                )
            prompt_id = (
                found["id"]
                if found is not None
                else self.create_pending_prompt(
                    agent_id=agent_id,
                    cwd=cwd,
                    raw_cmd=raw_cmd,
                    normalized_template=normalized_template,
                    command_tier=command_tier,
                    matched_rule_category=matched_rule_category,
                    decision_path=decision_path,
                    detach=detach,
                    script_sha256=script_sha256,
                    script_paths=script_paths,
                    script_approval_sha256=script_approval_sha256,
                    untrusted_path_dirs=untrusted_path_dirs,
                    wait_secret_sha=wait_secret_sha,
                    script_approval_paths=script_approval_paths,
                    script_unpinnable_reason=script_unpinnable_reason,
                )
            )
            row = conn.execute(
                "SELECT * FROM pending_prompts WHERE id = ?", (prompt_id,)
            ).fetchone()
            conn.execute("COMMIT")
        return dict(row), reattached

    def approve_prompt(
        self, *, prompt_id: str, decision: str, approver_agent_id: str | None = None
    ) -> str | None:
        """Record a decision on a prompt (approve or deny) and who made it.

        approver_agent_id is whatever the caller passes; the server passes the
        kernel-authenticated human surface (#183). Thin wrapper over decide_prompt
        (no rule creation); a deny revokes the prompt's rules (issue #94).
        """
        return self.decide_prompt(
            prompt_id=prompt_id, decision=decision, approver_agent_id=approver_agent_id
        ).token

    def decide_prompt(
        self,
        *,
        prompt_id: str,
        decision: str,
        approver_agent_id: str | None = None,
        rule: PromotionRule | None = None,
        reason: str | None = None,
        requested_decision: str | None = None,
        script_rule: ScriptApprovalRule | None = None,
        routine: RoutineOutcome | None = None,
    ) -> PromptDecision:
        """Atomically record a decision and apply its rule side effects (issue #94).

        Issue #219 phase 2: ``routine`` carries a "Should be routine" outcome and appends a
        routine_candidates row in the decision's transaction. A match is decision "routine":
        no token, no one-run grant, the suggestion stored on the prompt and its expiry
        refreshed so the waiting agent can still be answered. No match is decision
        "approve_once" (requested_decision "routine"), with no stored suggestion.

        Issue #96: a non-deny decision on a consumed or expired prompt raises
        PromptClosedError before any write. A deny on a closed prompt only
        revokes its rules and leaves the row untouched. Re-deciding a live prompt
        away from approve_once drops approve_once's TTL extension. Every applied
        decision appends a prompt_decisions row (``requested_decision`` is what
        the caller asked for when ``decision`` is a downgrade of it).

        Everything happens in ONE write transaction (BEGIN IMMEDIATE ... COMMIT):
        - the decision update on the prompt row;
        - for an approve, creation of ``rule`` (if given), linked to this prompt;
        - for a deny, deletion of the rows in template_approvals and
          verb_approvals WHERE approved_via_prompt_id = prompt_id, and nothing
          else. Seed rows (NULL prompt id) and rows since replaced by a later
          prompt (re-linked to that prompt's id) survive.
        A concurrent deny therefore can never leave a rule behind, and a deny
        can never observe a decision without its rule.
        Each revoked rule is also recorded in rule_revocations in that same
        transaction (issue #100), with the approver and the free-text ``reason``.

        Invariant: rules linked to a prompt always match its current decision.
        Every decision first revokes the prompt's existing rules, then creates
        ``rule`` if given (so approve_template -> approve_once leaves no rule,
        and re-approving after a deny leaves exactly the new rule). A deny for a
        prompt row that no longer exists still removes its orphaned rules.
        Raises ValueError if ``rule`` does not match ``decision``; approve_*
        with rule=None is allowed (guarded/detach downgrades).

        approve_script (issue #153) requires ``script_rule``: the prompt gets one run
        (like approve_once, durable TTL included) and a script_approvals row keyed on the
        prompt's template and the given pin is created; any active row with the same key
        is revoked as 'replaced'. Revocations also cover the prompt's script approvals.
        """
        for value in (decision, requested_decision):
            if value is not None and value not in _VALID_DECISIONS:
                raise ValueError(f"unknown decision {value!r}")
        self._validate_rule_for_decision(decision, rule)
        if (decision == "approve_script") != (script_rule is not None):
            raise ValueError("approve_script needs a script_rule, and only it may carry one")
        self._validate_routine(decision, routine)
        token = None if decision in ("deny", "routine") else str(uuid.uuid4())
        # a routine decision revokes nothing it did not create: recorded as a re-decision
        ctx = RevocationContext(
            prompt_id,
            "approve_once" if decision == "routine" else decision,
            approver_agent_id,
            reason,
        )
        history = _DecisionHistory(
            prompt_id, approver_agent_id, reason, requested_decision or decision, decision
        )
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            # One clock reading, taken after the write lock, for every check below.
            now_dt = datetime.now(UTC)
            now = now_dt.isoformat()
            row = conn.execute(
                "SELECT id, approve_decision, consumed_at, expires_at, created_at, script_paths, "
                "normalized_template, raw_cmd, cwd, agent_id FROM pending_prompts WHERE id = ?",
                (prompt_id,),
            ).fetchone()
            if row is not None and decision == "deny":
                self._record_deny_ban(conn, row, prompt_id, approver_agent_id, now)
            if row is None:
                orphaned = self._revoke_rules_for_prompt(conn, ctx) if decision == "deny" else 0
                if orphaned:
                    self._record_decision(conn, now, history, None, "missing", False, orphaned)
                conn.execute("COMMIT")
                if orphaned:
                    logger.info(
                        "deny of purged prompt %s revoked %d orphaned rule(s) (issue #94)",
                        prompt_id,
                        orphaned,
                    )
                return PromptDecision(
                    token=None, revoked_rules=orphaned, prompt_updated=False, prompt_state="missing"
                )
            if row["consumed_at"] is not None:
                closed_state: str | None = "consumed"
            elif row["expires_at"] < now:
                closed_state = "expired"
            else:
                closed_state = None
            if closed_state is not None:
                if decision != "deny":
                    raise PromptClosedError(prompt_id, closed_state)  # rolls back, no write
                revoked = self._revoke_rules_for_prompt(conn, ctx)
                prev = row["approve_decision"]
                self._record_decision(conn, now, history, prev, closed_state, False, revoked)
                conn.execute("COMMIT")
                return PromptDecision(
                    token=None,
                    revoked_rules=revoked,
                    prompt_updated=False,
                    prompt_state=closed_state,
                    ban_written=True,  # the deny above recorded the ban even on a closed prompt
                )
            if (
                script_rule is not None
                and script_rule.check_prior
                and row["approve_decision"] != script_rule.prior_decision
            ):
                raise PromptChangedError(prompt_id, row["approve_decision"])  # rolls back
            if routine is not None and row["approve_decision"] is not None:
                # a routine outcome was searched for an undecided prompt: never overwrite a
                # decision that landed meanwhile
                raise PromptChangedError(prompt_id, row["approve_decision"])  # rolls back
            reusable = rule is not None or script_rule is not None
            if reusable and template_has_sentinel(row["normalized_template"]):
                raise ValueError(  # rolls back, no write (issue #117)
                    "refusing a reusable rule for a prompt whose template contains a raw "
                    "masking sentinel"
                )
            if decision in _ONE_RUN_DECISIONS:
                # Durability (issue #26 P2 Part B): extend the TTL well past the
                # default pending-prompt window so a token-less re-submit
                # matching (raw_cmd, cwd, agent_id) can still consume this
                # approval via consume_approval_by_command, even after the
                # subagent that generated the prompt has exited.
                new_expires_at = (
                    now_dt + timedelta(seconds=APPROVE_ONCE_DURABLE_TTL_S)
                ).isoformat()
                conn.execute(
                    """
                    UPDATE pending_prompts SET
                        approve_token = ?,
                        approve_decision = ?,
                        approved_at = ?,
                        expires_at = ?,
                        approver_agent_id = ?
                    WHERE id = ?
                    """,
                    (token, decision, now, new_expires_at, approver_agent_id, prompt_id),
                )
            else:
                # Leaving approve_once: its durable extension must not survive, so
                # fall back to the prompt's original expiry (created_at + default
                # TTL) when that is earlier than the current one. Assumes the default
                # TTL: production never passes ttl_seconds and the original expiry
                # is not stored.
                new_expires_at = row["expires_at"]
                if decision == "routine":  # the waiting agent must still be answerable
                    new_expires_at = (now_dt + timedelta(seconds=DEFAULT_PROMPT_TTL_S)).isoformat()
                elif row["approve_decision"] in _ONE_RUN_DECISIONS:
                    original = (
                        datetime.fromisoformat(row["created_at"])
                        + timedelta(seconds=DEFAULT_PROMPT_TTL_S)
                    ).isoformat()
                    new_expires_at = min(new_expires_at, original)
                conn.execute(
                    """
                    UPDATE pending_prompts SET
                        approve_token = ?,
                        approve_decision = ?,
                        approved_at = ?,
                        expires_at = ?,
                        approver_agent_id = ?
                    WHERE id = ?
                    """,
                    (token, decision, now, new_expires_at, approver_agent_id, prompt_id),
                )
            revoked = self._revoke_rules_for_prompt(conn, ctx)
            if routine is not None:
                self._record_routine(conn, row, routine, now)
            # issue #98: the rule binds to the runner manifests the approver saw (the
            # prompt's own pin: a promotable runner command only has manifest refs).
            rule_id = (
                self._apply_rule(conn, rule, prompt_id, ctx, row["script_paths"])
                if rule is not None
                else None
            )
            script_id = (
                self._insert_script_approval(
                    conn,
                    template=row["normalized_template"],
                    rule=script_rule,
                    source_prompt_id=prompt_id,
                    audit=ctx,
                )
                if script_rule is not None
                else None
            )
            self._record_decision(
                conn, now, history, row["approve_decision"], "live", True, revoked
            )
            conn.execute("COMMIT")
        if revoked and decision == "deny":
            logger.info(
                "deny of prompt %s revoked %d reusable rule(s) (issue #94)", prompt_id, revoked
            )
        return PromptDecision(
            token=token,
            rule_id=rule_id,
            revoked_rules=revoked,
            script_approval_id=script_id,
            ban_written=decision == "deny",
        )

    @staticmethod
    def _record_deny_ban(
        conn: sqlite3.Connection,
        row: sqlite3.Row,
        prompt_id: str,
        denied_by: str | None,
        denied_at: str,
    ) -> None:
        """Ban the denied prompt's exact command (issue #181) on the caller's open write
        transaction; a newer deny replaces an older ban for the same command."""
        conn.execute(
            "INSERT OR REPLACE INTO deny_bans "
            "(command_key, command, cwd, prompt_id, denied_at, denied_by) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                command_key(row["raw_cmd"]),
                row["raw_cmd"],
                row["cwd"],
                prompt_id,
                denied_at,
                denied_by,
            ),
        )

    def get_deny_ban(self, command: str) -> dict | None:
        """The ban covering *command* (exact text, outer whitespace ignored), or None."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM deny_bans WHERE command_key = ?", (command_key(command),)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_deny_bans(self, limit: int | None = None) -> list[dict]:
        """Deny bans, newest first (issue #181)."""
        sql = "SELECT * FROM deny_bans ORDER BY denied_at DESC, command_key"
        params: tuple[int, ...] = ()
        if limit is not None:
            sql += " LIMIT ?"
            params = (min(max(limit, 1), MAX_AUDIT_LIMIT),)  # clamp 1..1000: no int overflow
        with self._conn() as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def revoke_deny_ban(self, key: str, prompt_id: str | None = None) -> dict | None:
        """Delete the ban with *key* (issue #181); returns the removed row, None if absent.

        With *prompt_id*, delete only if the ban still stems from that prompt (a newer
        denial replaced it otherwise); None is returned and the newer ban is kept.
        """
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM deny_bans WHERE command_key = ?", (key,)).fetchone()
            if row is not None and prompt_id is not None and row["prompt_id"] != prompt_id:
                row = None
            if row is not None:
                conn.execute("DELETE FROM deny_bans WHERE command_key = ?", (key,))
            conn.execute("COMMIT")
        return dict(row) if row is not None else None

    @staticmethod
    def _record_decision(
        conn: sqlite3.Connection,
        decided_at: str,
        h: _DecisionHistory,
        previous_decision: str | None,
        prompt_state: str,
        prompt_updated: bool,
        revoked_rules: int,
    ) -> None:
        """Append one prompt_decisions row on the caller's open write transaction."""
        conn.execute(
            "INSERT INTO prompt_decisions (prompt_id, decided_at, approver_agent_id, reason, "
            "requested_decision, effective_decision, previous_decision, prompt_state, "
            "prompt_updated, revoked_rules) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                h.prompt_id,
                decided_at,
                h.approver_agent_id,
                h.reason,
                h.requested_decision,
                h.effective_decision,
                previous_decision,
                prompt_state,
                int(prompt_updated),
                revoked_rules,
            ),
        )

    @staticmethod
    def _validate_rule_for_decision(decision: str, rule: PromotionRule | None) -> None:
        if rule is None:
            return
        expected = {
            "approve_template": ("template", False),
            "approve_template_global": ("template", True),
            "approve_verb": ("verb", False),
        }.get(decision)
        if expected is None:
            raise ValueError(f"rule not allowed with decision {decision!r}")
        kind, is_global = expected
        if rule.kind != kind or (kind == "template" and (rule.agent_id is None) != is_global):
            raise ValueError(f"rule kind {rule.kind!r} does not match decision {decision!r}")

    @staticmethod
    def _validate_routine(decision: str, routine: RoutineOutcome | None) -> None:
        """A match is exactly decision "routine"; no match is approve_once; nothing else."""
        if decision == "routine":
            if routine is None or not routine.matched or not routine.suggestion_json:
                raise ValueError("decision 'routine' needs a matched RoutineOutcome")
        elif routine is not None and (routine.matched or decision != "approve_once"):
            raise ValueError("an unmatched RoutineOutcome goes with approve_once only")

    @staticmethod
    def _record_routine(
        conn: sqlite3.Connection, row: sqlite3.Row, routine: RoutineOutcome, now: str
    ) -> None:
        """Store a match's suggestion on the prompt and append the routine_candidates row,
        on the caller's open write transaction (issue #219 phase 2)."""
        conn.execute(
            "UPDATE pending_prompts SET routine_suggestion = ? WHERE id = ?",
            (routine.suggestion_json if routine.matched else None, row["id"]),
        )
        conn.execute(
            "INSERT INTO routine_candidates (ts, prompt_id, agent_id, cwd, raw_cmd, "
            "normalized_template, outcome, suggestion) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                now,
                row["id"],
                row["agent_id"],
                row["cwd"],
                row["raw_cmd"],
                row["normalized_template"],
                "match" if routine.matched else "no_match",
                routine.canonical if routine.matched else None,
            ),
        )
        # bounded log: rows older than the newest ROUTINE_RETAIN_ROWS are never read again
        conn.execute(
            "DELETE FROM routine_candidates "
            "WHERE id <= (SELECT MAX(id) FROM routine_candidates) - ?",
            (ROUTINE_RETAIN_ROWS,),
        )

    def find_routine_suggestion(
        self, *, raw_cmd: str, cwd: str, agent_id: str, detach: bool = False
    ) -> dict | None:
        """The prompt a human resolved as "routine" for exactly this call, if still live.

        This is how a re-issued identical shell_execute finds its suggestion (issue #219
        phase 2): newest decision "routine" prompt for (raw_cmd, cwd, agent_id, detach) that
        has not expired. It is not consumed: the agent may poll more than once.
        Returns {"id", "routine_suggestion"} or None.
        """
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id, routine_suggestion FROM pending_prompts "
                "WHERE raw_cmd = ? AND cwd = ? AND agent_id = ? AND detach = ? "
                "AND approve_decision = 'routine' AND routine_suggestion IS NOT NULL "
                "AND consumed_at IS NULL AND expires_at >= ? "
                "ORDER BY approved_at DESC, rowid DESC LIMIT 1",
                (raw_cmd, cwd, agent_id, int(detach), _now_utc()),
            ).fetchone()
        return dict(row) if row is not None else None

    def active_template_texts(self, agent_id: str, limit: int = 2000) -> list[str]:
        """Templates of the template rules that apply to ``agent_id`` (its own and global).

        Sentinel templates are never matched by a rule, so they are left out here too.
        """
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT DISTINCT template FROM template_approvals "
                "WHERE agent_id IS NULL OR agent_id = ? LIMIT ?",
                (agent_id, limit),
            ).fetchall()
        return [r["template"] for r in rows if not template_has_sentinel(r["template"])]

    @staticmethod
    def _record_revocation(
        conn: sqlite3.Connection,
        ctx: RevocationContext,
        *,
        cause: str,
        rule_prompt_id: str | None,
        kind: str,
        rule_id: int,
        text: str,
        rule_agent_id: str | None,
        cwd_prefix: str | None,
    ) -> None:
        """Insert one rule_revocations row on the caller's open write transaction.

        revoked_at is sampled here, i.e. after the write lock was taken, so
        timestamps follow commit order.
        """
        conn.execute(
            "INSERT INTO rule_revocations (revoked_at, prompt_id, approver_agent_id, "
            "rule_kind, rule_id, rule_text, rule_agent_id, cwd_prefix, reason, cause, "
            "rule_prompt_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                _now_utc(),
                ctx.prompt_id,
                ctx.approver_agent_id,
                kind,
                rule_id,
                text,
                rule_agent_id,
                cwd_prefix,
                ctx.reason,
                cause,
                rule_prompt_id,
            ),
        )

    @staticmethod
    def _revoke_rules_for_prompt(conn: sqlite3.Connection, ctx: RevocationContext) -> int:
        """Delete rules created via ``ctx.prompt_id`` only (issue #94). Returns the count.

        Runs on the caller's open transaction: each rule is first copied into
        rule_revocations (issue #100), so a failed audit insert rolls back the
        delete too.
        """
        prompt_id = ctx.prompt_id
        templates = conn.execute(
            "SELECT id, template, agent_id FROM template_approvals "
            "WHERE approved_via_prompt_id = ?",
            (prompt_id,),
        ).fetchall()
        verbs = conn.execute(
            "SELECT id, verb, cwd_prefix, agent_id FROM verb_approvals "
            "WHERE approved_via_prompt_id = ?",
            (prompt_id,),
        ).fetchall()
        audit_rows = [
            (
                "template" if r["agent_id"] is not None else "template_global",
                r["id"],
                r["template"],
                r["agent_id"],
                None,
            )
            for r in templates
        ] + [("verb", r["id"], r["verb"], r["agent_id"], r["cwd_prefix"]) for r in verbs]
        # issue #153: script approvals are revoked (revoked_at), not deleted
        scripts = conn.execute(
            "SELECT id, template FROM script_approvals "
            "WHERE source_prompt_id = ? AND revoked_at IS NULL",
            (prompt_id,),
        ).fetchall()
        audit_rows += [("script", r["id"], r["template"], None, None) for r in scripts]
        for kind, rule_id, text, rule_agent, cwd_prefix in audit_rows:
            Persistence._record_revocation(
                conn,
                ctx,
                cause=ctx.cause,
                rule_prompt_id=prompt_id,
                kind=kind,
                rule_id=rule_id,
                text=text,
                rule_agent_id=rule_agent,
                cwd_prefix=cwd_prefix,
            )
        n = 0
        for table in ("template_approvals", "verb_approvals"):
            n += conn.execute(
                f"DELETE FROM {table} WHERE approved_via_prompt_id = ?",  # noqa: S608
                (prompt_id,),
            ).rowcount
        n += conn.execute(
            "UPDATE script_approvals SET revoked_at = ? "
            "WHERE source_prompt_id = ? AND revoked_at IS NULL",
            (_now_utc(), prompt_id),
        ).rowcount
        if n > 0:
            Persistence._bump_rule_epoch(conn)
        return n

    @staticmethod
    def _insert_script_approval(
        conn: sqlite3.Connection,
        *,
        template: str,
        rule: ScriptApprovalRule,
        source_prompt_id: str | None,
        audit: RevocationContext,
    ) -> int:
        """Insert a script approval on an already-open transaction (issue #153).

        An active row with the same (template, pin, script paths) is revoked first and
        recorded in rule_revocations with cause 'replaced'.
        """
        old = conn.execute(
            "SELECT id, source_prompt_id FROM script_approvals "
            "WHERE template = ? AND pin_sha256 = ? AND script_paths = ? AND revoked_at IS NULL",
            (template, rule.pin_sha256, rule.script_paths),
        ).fetchone()
        now = _now_utc()
        if old is not None:
            Persistence._record_revocation(
                conn,
                audit,
                cause="replaced",
                rule_prompt_id=old["source_prompt_id"],
                kind="script",
                rule_id=old["id"],
                text=template,
                rule_agent_id=None,
                cwd_prefix=None,
            )
            conn.execute(
                "UPDATE script_approvals SET revoked_at = ? WHERE id = ?", (now, old["id"])
            )
            Persistence._bump_rule_epoch(conn)
            if old["source_prompt_id"] and old["source_prompt_id"] != source_prompt_id:
                # the replaced rule's own one-run grant must not outlive it
                Persistence._deny_script_grant(
                    conn, old["source_prompt_id"], audit.approver_agent_id, audit.reason
                )
        cur = conn.execute(
            "INSERT INTO script_approvals (template, pin_sha256, script_paths, created_at, "
            "approved_by, source_prompt_id) VALUES (?, ?, ?, ?, ?, ?)",
            (template, rule.pin_sha256, rule.script_paths, now, rule.approved_by, source_prompt_id),
        )
        row_id = cur.lastrowid
        if row_id is None:  # pragma: no cover - a successful INSERT always sets lastrowid
            raise RuntimeError("INSERT did not produce a rowid")
        return row_id

    def active_script_approvals(self, template: str, *, limit: int | None = None) -> list[dict]:
        """Non-revoked script approvals of `template` (id, pin_sha256, script_paths, created_at),
        newest first; a rule matches only when its script_paths map equals the current pin's.

        The cheap first step of the execution-time lookup (issue #153): the command is
        only hashed when this returns rows. A row whose source prompt is no longer
        approve_script per prompt_decisions is excluded (issue #155, old-instance deny).
        `limit` (the read-only /classify preview, issue #247) returns at most that many rows.
        """
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, pin_sha256, script_paths, created_at FROM script_approvals "  # noqa: S608
                f"WHERE template = ? AND {_SCRIPT_ACTIVE_SQL} ORDER BY id DESC LIMIT ?",
                (template, -1 if limit is None else limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_script_approvals(self, *, include_revoked: bool = False) -> list[dict]:
        """Script approvals, newest first (issue #153); revoked ones only on request.

        Each row carries ``active`` (0/1), computed from the same predicate as execution
        (issue #155): a non-revoked row whose source prompt was later re-decided by an old
        instance is listed with active=0 rather than hidden.
        """
        where = "" if include_revoked else "WHERE revoked_at IS NULL"
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT id, template, pin_sha256, script_paths, created_at, approved_by, "  # noqa: S608
                f"source_prompt_id, revoked_at, ({_SCRIPT_ACTIVE_SQL}) AS active "
                f"FROM script_approvals {where} ORDER BY id DESC"
            ).fetchall()
        return [{**dict(r), "active": bool(r["active"])} for r in rows]

    def active_script_approval_for_prompt(self, prompt_id: str) -> int | None:
        """Id of the non-revoked script approval created by prompt `prompt_id` (newest), else
        None. The pin guard's way to the rule of an approve_script prompt's first run."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id FROM script_approvals WHERE source_prompt_id = ? "
                "AND revoked_at IS NULL ORDER BY id DESC LIMIT 1",
                (prompt_id,),
            ).fetchone()
        return int(row["id"]) if row is not None else None

    def script_approval_of_prompt(self, prompt_id: str) -> dict | None:
        """The newest script approval (id, script_paths) that prompt `prompt_id` created, active
        or not, else None. Wording only: names the rule a consumed approve_script grant came from."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id, script_paths FROM script_approvals WHERE source_prompt_id = ? "
                "ORDER BY id DESC LIMIT 1",
                (prompt_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def revoke_script_approval(
        self, approval_id: int, *, approver_agent_id: str | None, reason: str | None = None
    ) -> dict | None:
        """Revoke one active script approval (issue #153); None if unknown or already revoked.

        The revocation is recorded in rule_revocations (rule_kind 'script', cause 'revoked')
        in the same transaction. prompt_id there is the prompt that created the rule.
        """
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT id, template, pin_sha256, script_paths, created_at, approved_by, "
                "source_prompt_id, revoked_at FROM script_approvals "
                "WHERE id = ? AND revoked_at IS NULL",
                (approval_id,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return None
            source = row["source_prompt_id"]
            self._record_revocation(
                conn,
                RevocationContext(source or "", "revoked", approver_agent_id, reason),
                cause="revoked",
                rule_prompt_id=source,
                kind="script",
                rule_id=row["id"],
                text=row["template"],
                rule_agent_id=None,
                cwd_prefix=None,
            )
            now = _now_utc()
            conn.execute(
                "UPDATE script_approvals SET revoked_at = ? WHERE id = ?", (now, row["id"])
            )
            self._bump_rule_epoch(conn)
            if source:
                self._deny_script_grant(conn, source, approver_agent_id, reason)
            conn.execute("COMMIT")
        return {**dict(row), "revoked_at": now}

    # --- trusted PATH dirs (issue #157) --------------------------------------------------

    def add_extra_path_dir(
        self,
        path: str,
        *,
        added_by: str | None,
        reason: str | None = None,
        source_prompt_id: str | None = None,
    ) -> tuple[dict, bool]:
        """Trust PATH dir `path` (already validated, realpath). Returns (row, created);
        an already-active path returns its existing row with created=False."""
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM extra_path_dirs WHERE path = ? AND revoked_at IS NULL", (path,)
            ).fetchone()
            created = row is None
            if row is None:
                cur = conn.execute(
                    "INSERT INTO extra_path_dirs (path, added_at, added_by, reason, "
                    "source_prompt_id) VALUES (?, ?, ?, ?, ?)",
                    (path, _now_utc(), added_by, reason, source_prompt_id),
                )
                row = conn.execute(
                    "SELECT * FROM extra_path_dirs WHERE id = ?", (cur.lastrowid,)
                ).fetchone()
            conn.execute("COMMIT")
        return dict(row), created

    def list_extra_path_dirs(self, *, active_only: bool = True) -> list[dict]:
        """Trusted PATH dirs, newest first; revoked ones only with active_only=False."""
        where = "WHERE revoked_at IS NULL" if active_only else ""
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM extra_path_dirs {where} ORDER BY id DESC"  # noqa: S608
            ).fetchall()
        return [dict(r) for r in rows]

    def active_extra_path_dirs(self) -> list[str]:
        """Paths of the active trusted PATH dirs (the executor reads this on every check)."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT DISTINCT path FROM extra_path_dirs WHERE revoked_at IS NULL"
            ).fetchall()
        return [r["path"] for r in rows]

    def revoke_extra_path_dir(
        self, dir_id: int, *, revoked_by: str | None, reason: str | None = None
    ) -> dict | None:
        """Revoke one active trusted PATH dir; None if unknown or already revoked. Bumps the
        rule epoch in the same transaction, so an approved run in flight is re-checked."""
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM extra_path_dirs WHERE id = ? AND revoked_at IS NULL", (dir_id,)
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return None
            now = _now_utc()
            conn.execute(
                "UPDATE extra_path_dirs SET revoked_at = ?, revoked_by = ?, revoke_reason = ? "
                "WHERE id = ?",
                (now, revoked_by, reason, dir_id),
            )
            self._bump_rule_epoch(conn)
            conn.execute("COMMIT")
        return {**dict(row), "revoked_at": now, "revoked_by": revoked_by, "revoke_reason": reason}

    def set_prompt_path_state(
        self,
        prompt_id: str,
        *,
        untrusted_path_dirs: list[str] | None,
        script_approval_sha256: str | None,
        expected: tuple[str | None, str | None] | None = None,
        script_approval_paths: str | None = None,
        script_unpinnable_reason: str | None = None,
    ) -> bool:
        """Record the untrusted spawn PATH dirs of a prompt (None/[] clears them) and its
        approve_script pin. Only an undecided, unconsumed prompt is touched. Returns
        whether a row changed.

        `expected` makes it a compare-and-set: the stored (untrusted_path_dirs JSON,
        script_approval_sha256) the new state was computed from. A concurrent refresh that
        wrote first leaves it unmatched, so an older computation cannot overwrite it."""
        dirs_json = json.dumps(untrusted_path_dirs) if untrusted_path_dirs else None
        sql = (
            "UPDATE pending_prompts SET untrusted_path_dirs = ?, script_approval_sha256 = ?, "
            "script_approval_paths = ?, script_unpinnable_reason = ? "
            "WHERE id = ? AND approve_decision IS NULL AND consumed_at IS NULL"
        )
        params: list[str | None] = [
            dirs_json,
            script_approval_sha256,
            script_approval_paths,
            script_unpinnable_reason,
            prompt_id,
        ]
        if expected is not None:
            sql += " AND untrusted_path_dirs IS ? AND script_approval_sha256 IS ?"
            params.extend(expected)
        with self._write_conn() as conn:
            cur = conn.execute(sql, params)
            return cur.rowcount > 0

    @staticmethod
    def _deny_script_grant(
        conn: sqlite3.Connection, prompt_id: str, approver_agent_id: str | None, reason: str | None
    ) -> None:
        """Invalidate a prompt's approve_script grant when its rule is revoked or replaced.

        Only a prompt whose CURRENT decision is approve_script is touched (a newer decision
        stands). An unconsumed grant becomes a deny; a consumed row is left as it is. Either
        way a deny is appended to prompt_decisions in the caller's transaction, so the audit
        matches the prompt row and restore_approval never un-consumes a revoked grant.
        """
        row = conn.execute(
            "SELECT approve_decision, consumed_at FROM pending_prompts WHERE id = ?",
            (prompt_id,),
        ).fetchone()
        if row is None or row["approve_decision"] != "approve_script":
            return
        if row["consumed_at"] is None:
            conn.execute(
                "UPDATE pending_prompts SET approve_token = NULL, approve_decision = 'deny' "
                "WHERE id = ?",
                (prompt_id,),
            )
            state, updated = "live", True
        else:
            state, updated = "consumed", False
        Persistence._record_decision(
            conn,
            _now_utc(),
            _DecisionHistory(prompt_id, approver_agent_id, reason, "deny", "deny"),
            "approve_script",
            state,
            updated,
            1,
        )

    def _apply_rule(
        self,
        conn: sqlite3.Connection,
        rule: PromotionRule,
        prompt_id: str,
        ctx: RevocationContext,
        manifest_pins: str | None = None,
    ) -> int:
        if rule.kind == "verb":
            return self._insert_verb_approval(
                conn,
                verb=rule.key,
                cwd_prefix=rule.cwd_prefix or "",
                agent_id=rule.agent_id,
                approved_tier=rule.approved_tier,
                approved_via_prompt_id=prompt_id,
                approved_by=rule.approved_by,
                audit=ctx,
                manifest_pins=manifest_pins,
            )
        return self._insert_template_approval(
            conn,
            template=rule.key,
            agent_id=rule.agent_id,
            approved_tier=rule.approved_tier,
            approved_via_prompt_id=prompt_id,
            approved_by=rule.approved_by,
            audit=ctx,
            manifest_pins=manifest_pins,
        )

    def consume_approve_token(self, *, token: str) -> dict | None:
        """Atomically validate and consume an approve token.

        Uses BEGIN IMMEDIATE so that two concurrent callers serialise at the
        SQLite level.  The first caller that wins the lock sets consumed_at;
        the second sees consumed_at IS NOT NULL and returns None.
        """
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = _now_utc()  # sampled after the write lock, as in decide_prompt
            row = conn.execute(
                """
                SELECT id, raw_cmd, agent_id, cwd, normalized_template,
                       command_tier, matched_rule_category, expires_at, consumed_at,
                       script_sha256, approve_decision, script_approval_sha256
                FROM pending_prompts
                WHERE approve_token = ?
                """,
                (token,),
            ).fetchone()
            if row is None:
                conn.execute("ROLLBACK")
                return None
            # Already consumed
            if row["consumed_at"] is not None:
                conn.execute("ROLLBACK")
                return None
            # Expired
            if row["expires_at"] < now:
                conn.execute("ROLLBACK")
                return None
            conn.execute(
                "UPDATE pending_prompts SET consumed_at = ? WHERE approve_token = ?",
                (now, token),
            )
            conn.execute("COMMIT")
            return self._consumed_row(row)

    @staticmethod
    def _consumed_row(row: sqlite3.Row) -> dict:
        """What the server needs from a consumed prompt to run its command."""
        return {
            "id": row["id"],
            "raw_cmd": row["raw_cmd"],
            "agent_id": row["agent_id"],
            "cwd": row["cwd"],
            "normalized_template": row["normalized_template"],
            "command_tier": row["command_tier"],
            "matched_rule_category": row["matched_rule_category"],
            "script_sha256": row["script_sha256"],
            # issue #153: an approve_script run is rechecked against its own pin
            "approve_decision": row["approve_decision"],
            "script_approval_sha256": row["script_approval_sha256"],
        }

    def consume_approval_by_command(
        self,
        *,
        raw_cmd: str,
        cwd: str,
        agent_id: str,
        detach: bool = False,
        wait_secret: str | None = None,
    ) -> dict | None:
        """Atomically find and consume a durable approve_once approval by command.

        Mirrors consume_approve_token (same BEGIN IMMEDIATE serialisation and
        single-use guarantee) but matches on (raw_cmd, cwd, agent_id) instead
        of a token. Only rows that are approved (approved_at IS NOT NULL),
        unconsumed (consumed_at IS NULL), and unexpired are eligible. Since
        approve_once extends expires_at to APPROVE_ONCE_DURABLE_TTL_S, this
        lets a token-less re-submit consume the approval once even after the
        subagent that generated the pending prompt has exited.

        Issue #92: only approve_once and deny decisions are candidates (and
        approve_script, whose prompt also gets one run, issue #153). The
        newest candidate wins; if it is a deny, nothing is consumed (a newer
        deny supersedes an older unconsumed approve_once). approve_template,
        approve_template_global and approve_verb rows are never consumable
        here; their rules apply through the classifier instead.
        """
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            now = _now_utc()  # sampled after the write lock, as in decide_prompt
            row = conn.execute(
                """
                SELECT id, raw_cmd, agent_id, cwd, normalized_template,
                       command_tier, matched_rule_category, expires_at, consumed_at,
                       approve_decision, script_sha256, script_approval_sha256,
                       wait_secret_sha
                FROM pending_prompts
                WHERE raw_cmd = ? AND cwd = ? AND agent_id = ? AND detach = ?
                  AND approved_at IS NOT NULL AND consumed_at IS NULL
                  AND approve_decision IN (?, ?, ?)
                ORDER BY approved_at DESC, (approve_decision = 'deny') DESC, rowid DESC
                LIMIT 1
                """,
                (raw_cmd, cwd, agent_id, int(detach), *_ONE_RUN_DECISIONS, "deny"),
            ).fetchone()
            if row is None or row["approve_decision"] == "deny":
                conn.execute("ROLLBACK")
                return None
            if row["expires_at"] < now:
                conn.execute("ROLLBACK")
                return None
            # #183: the grant belongs to the call that created the prompt (its wait_secret);
            # a missing or wrong secret leaves it unspent.
            if not self._secret_ok(row["wait_secret_sha"], wait_secret):
                conn.execute("ROLLBACK")
                raise WaitSecretError("wait_secret does not match the approved prompt")
            conn.execute(
                "UPDATE pending_prompts SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL",
                (now, row["id"]),
            )
            conn.execute("COMMIT")
            return self._consumed_row(row)

    def restore_approval(self, prompt_id: str, *, detach_only: bool = True) -> bool:
        """Un-consume a prompt (clear consumed_at) when its approved run never started.

        Used when a detach cap recheck refuses after the approval was consumed (default:
        only a consumed detach prompt is touched), and, with ``detach_only=False``, when
        the execution-time classify recheck times out, or when the pre-spawn deny-ban guard
        refuses the command or its ban lookup fails (issue #181: a ban does not burn a one-shot
        grant, which stays usable if the ban is later lifted). Best effort: if this UPDATE
        itself fails, the caller logs it and the grant stays consumed (burned) (#184).
        Returns whether a row changed. Expiry still applies, so this never extends an
        approval's lifetime.
        """
        with self._write_conn() as conn:
            cur = conn.execute(
                "UPDATE pending_prompts SET consumed_at = NULL"
                " WHERE id = ? AND consumed_at IS NOT NULL AND (detach = 1 OR ? = 0)"
                # A deny recorded while the prompt was closed leaves approve_decision
                # untouched, so the history is the only record of it. A live deny
                # already nulls approve_token, so restoring after it is harmless.
                " AND NOT EXISTS (SELECT 1 FROM prompt_decisions WHERE prompt_id = ?"
                " AND effective_decision = 'deny' AND prompt_state <> 'live')",
                (prompt_id, int(detach_only), prompt_id),
            )
            return cur.rowcount > 0

    def get_pending_prompt(self, prompt_id: str) -> dict | None:
        """Fetch a pending prompt by id (full row as dict)."""
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, raw_cmd, agent_id, cwd, normalized_template,
                       command_tier, matched_rule_category, expires_at,
                       approve_token, approve_decision, approved_at, consumed_at,
                       created_at, detach, script_sha256, script_approval_sha256,
                       untrusted_path_dirs, script_paths, routine_suggestion,
                       script_approval_paths, script_unpinnable_reason
                FROM pending_prompts WHERE id = ?
                """,
                (prompt_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def list_pending_prompts(
        self, *, include_resolved: bool = False, limit: int = 100
    ) -> list[dict]:
        """List pending prompts so the approver can inspect what they are
        deciding on (issue #37).

        By default only actionable prompts are returned (no decision made
        yet and not consumed). Expiry is intentionally not filtered in SQL:
        the approver benefits from seeing a just-expired prompt rather than
        it silently vanishing from the list.
        """
        with self._conn() as conn:
            return self._list_pending_rows(conn, include_resolved, limit)

    @staticmethod
    def _list_pending_rows(
        conn: sqlite3.Connection, include_resolved: bool, limit: int
    ) -> list[dict]:
        query = """
            SELECT id, raw_cmd, agent_id, cwd, normalized_template,
                   command_tier, matched_rule_category, expires_at,
                   approve_token, approve_decision, approved_at, consumed_at,
                   created_at, detach, script_approval_sha256, untrusted_path_dirs,
                   script_paths, script_approval_paths, script_unpinnable_reason
            FROM pending_prompts
            {where}
            ORDER BY created_at DESC, id
            LIMIT ?
        """
        where = "" if include_resolved else "WHERE approve_decision IS NULL AND consumed_at IS NULL"
        rows = conn.execute(query.format(where=where), (limit,)).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _count_live_rows(conn: sqlite3.Connection, stamp: str) -> tuple[int, int]:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt,
                   COALESCE(SUM(CASE WHEN command_tier = 4 THEN 1 ELSE 0 END), 0) AS t4
            FROM pending_prompts
            WHERE approve_decision IS NULL AND consumed_at IS NULL AND expires_at > ?
            """,
            (stamp,),
        ).fetchone()
        return int(row["cnt"]), int(row["t4"])

    def count_live_pending_prompts(self, *, now: datetime | None = None) -> tuple[int, int]:
        """Return (total, total_t4) of live pending prompts (issue #140).

        Live means undecided, unconsumed and not yet expired. Unlike
        list_pending_prompts this is not capped, so callers can show the true
        backlog size.
        """
        stamp = (now or datetime.now(UTC)).isoformat()
        with self._conn() as conn:
            return self._count_live_rows(conn, stamp)

    def list_pending_with_totals(
        self, *, include_resolved: bool = False, limit: int = 100
    ) -> tuple[list[dict], int, int]:
        """list_pending_prompts plus count_live_pending_prompts from one snapshot.

        Both reads run in a single read transaction on one connection, so a
        concurrent writer cannot make the rows and the totals disagree.
        """
        stamp = datetime.now(UTC).isoformat()
        with self._conn() as conn:
            conn.execute("BEGIN")
            try:
                rows = self._list_pending_rows(conn, include_resolved, limit)
                total, total_t4 = self._count_live_rows(conn, stamp)
            finally:
                conn.execute("COMMIT")
            return rows, total, total_t4

    def peek_approve_token(self, *, token: str) -> dict | None:
        """Look up the prompt bound to `token` without consuming it.

        server.py:544 previously called consume_approve_token and only
        THEN validated that the token's bound command/cwd/agent match the
        request, so a caller who retries with a corrected cwd had already
        burned the approval and had to go through a whole fresh
        prompt/approve cycle. peek lets the server validate the binding
        first and consume only on a match (issue #36, secondary
        observation 1). This method never mutates a row: no consumed_at
        write, no decision write.
        """
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT id, raw_cmd, agent_id, cwd, normalized_template,
                       command_tier, matched_rule_category, expires_at, consumed_at,
                       detach
                FROM pending_prompts
                WHERE approve_token = ?
                """,
                (token,),
            ).fetchone()
            return dict(row) if row is not None else None

    def create_template_approval(
        self,
        *,
        template: str,
        agent_id: str | None,
        approved_tier: int,
        approved_via_prompt_id: str | None = None,
        approved_by: str | None = None,
    ) -> int:
        """Persist a template approval. Replaces any prior approval for the
        same (template, agent_id) pair. agent_id=None means global approval.
        approved_by is the approver identity (the human surface since #183). Returns the row id.
        Delete+insert run in one transaction. Prompt-driven approvals should use
        decide_prompt so the decision and rule are atomic (issue #94).
        """
        if template_has_sentinel(template):
            raise ValueError(
                "refusing a template approval whose template contains a raw masking sentinel "
                "(issue #117)"
            )
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row_id = self._insert_template_approval(
                conn,
                template=template,
                agent_id=agent_id,
                approved_tier=approved_tier,
                approved_via_prompt_id=approved_via_prompt_id,
                approved_by=approved_by,
            )
            conn.execute("COMMIT")
            return row_id

    @staticmethod
    def _insert_template_approval(
        conn: sqlite3.Connection,
        *,
        template: str,
        agent_id: str | None,
        approved_tier: int,
        approved_via_prompt_id: str | None,
        approved_by: str | None,
        audit: RevocationContext | None = None,
        manifest_pins: str | None = None,
    ) -> int:
        """Replace-and-insert on an already-open transaction (no BEGIN/COMMIT).

        With ``audit``, a rule displaced by the replace is recorded in
        rule_revocations (cause='replaced', issue #100) before it is deleted.
        The replaced row's manifest_pins are merged into the new row (issue #98): the
        new entries win, the rest are carried over, so the rule keeps covering the
        runner manifests approved earlier.
        """
        if template_has_sentinel(template):  # reached via decide_prompt too (issue #117)
            raise ValueError("refusing a template approval containing a raw masking sentinel")
        scope_key = agent_id if agent_id is not None else ""
        old = conn.execute(
            "SELECT id, template, agent_id, approved_via_prompt_id, manifest_pins "
            "FROM template_approvals WHERE template = ? AND COALESCE(agent_id, '') = ?",
            (template, scope_key),
        ).fetchone()
        if old is not None and audit is not None:
            Persistence._record_revocation(
                conn,
                audit,
                cause="replaced",
                rule_prompt_id=old["approved_via_prompt_id"],
                kind="template" if old["agent_id"] is not None else "template_global",
                rule_id=old["id"],
                text=old["template"],
                rule_agent_id=old["agent_id"],
                cwd_prefix=None,
            )
        deleted = conn.execute(
            """
            DELETE FROM template_approvals
            WHERE template = ? AND COALESCE(agent_id, '') = ?
            """,
            (template, scope_key),
        ).rowcount
        if deleted > 0:
            Persistence._bump_rule_epoch(conn)
        cur = conn.execute(
            """
            INSERT INTO template_approvals
                (template, agent_id, approved_tier, approved_at,
                 approved_via_prompt_id, approved_by, manifest_pins)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                template,
                agent_id,
                approved_tier,
                _now_utc(),
                approved_via_prompt_id,
                approved_by,
                _merge_pins(old["manifest_pins"] if old is not None else None, manifest_pins),
            ),
        )
        row_id = cur.lastrowid
        if row_id is None:  # pragma: no cover - a successful INSERT always sets lastrowid
            raise RuntimeError("INSERT did not produce a rowid")
        return row_id

    def seed_approvals(self, seeds: Iterable[SeedApproval]) -> int:
        """Idempotently insert seed approvals as global (agent_id IS NULL) rows.

        Skips templates already present in template_approvals (regardless of
        agent_id), so user-promoted approvals are never overwritten. A seed whose
        template contains a leaked masking sentinel is skipped with a warning.

        Returns the count of newly-inserted rows.
        """
        inserted = 0
        with self._write_conn() as conn:
            for seed in seeds:
                if template_has_sentinel(seed.template):  # issue #117: never store a wildcard
                    logger.warning(
                        "skipping seed approval with a raw masking sentinel in its template: %r",
                        seed.template,
                    )
                    continue
                existing = conn.execute(
                    "SELECT 1 FROM template_approvals WHERE template = ? LIMIT 1",
                    (seed.template,),
                ).fetchone()
                if existing is not None:
                    continue
                conn.execute(
                    """
                    INSERT INTO template_approvals
                        (template, agent_id, approved_tier, approved_at, approved_via_prompt_id)
                    VALUES (?, NULL, ?, CURRENT_TIMESTAMP, NULL)
                    """,
                    (seed.template, int(seed.tier)),
                )
                inserted += 1
        return inserted

    def get_template_approved_tier(
        self, template: str, agent_id: str, manifest_pins: Mapping[str, str] | None = None
    ) -> int | None:
        """Get the most permissive approved tier for a template.
        Global approval (agent_id IS NULL) takes precedence over agent-specific.
        Returns None if no (honoured) approval exists. See match_template_approval.
        """
        return self.match_template_approval(template, agent_id, manifest_pins).tier

    def match_template_approval(
        self, template: str, agent_id: str, manifest_pins: CurrentPins = None
    ) -> RuleMatch:
        """Template lookup honouring runner manifest bindings (issue #98).

        ``manifest_pins`` is the current runner manifest map of the command (None: the
        command has no runner manifest). A row whose manifest_pins do not cover it is
        skipped, so a global row that is not honoured falls through to the agent row.
        """
        if template_has_sentinel(template):  # issue #117: a leaked sentinel is a wildcard
            return RuleMatch(None)
        first_blocked: RuleMatch | None = None
        with self._conn() as conn:
            for kind, scoped in (
                (
                    "template_global",
                    conn.execute(
                        """
                        SELECT id, approved_tier, manifest_pins FROM template_approvals
                        WHERE template = ? AND agent_id IS NULL
                        ORDER BY approved_at DESC LIMIT 1
                        """,
                        (template,),
                    ).fetchone(),
                ),
                (
                    "template",
                    conn.execute(
                        """
                        SELECT id, approved_tier, manifest_pins FROM template_approvals
                        WHERE template = ? AND agent_id = ?
                        ORDER BY approved_at DESC LIMIT 1
                        """,
                        (template, agent_id),
                    ).fetchone(),
                ),
            ):
                if scoped is None:
                    continue
                if _pins_honoured(scoped["manifest_pins"], manifest_pins):
                    return RuleMatch(
                        int(scoped["approved_tier"]),
                        kind=kind,
                        rule_id=int(scoped["id"]),
                        text=template,
                    )
                if first_blocked is None:
                    first_blocked = RuleMatch(
                        None, True, kind=kind, rule_id=int(scoped["id"]), text=template
                    )
        return first_blocked or RuleMatch(None)

    def create_verb_approval(
        self,
        *,
        verb: str,
        cwd_prefix: str,
        agent_id: str | None,
        approved_tier: int,
        approved_via_prompt_id: str | None = None,
        approved_by: str | None = None,
    ) -> int:
        """Persist a verb-level approval scoped to a cwd subtree.

        Replaces any prior approval for the same (verb, cwd_prefix, agent_id)
        triple (UPSERT semantics), race-safe via BEGIN IMMEDIATE — same pattern
        as create_template_approval. agent_id=None means the approval applies
        to any agent operating under cwd_prefix. Returns the row id.
        Prompt-driven approvals should use decide_prompt (issue #94).
        """
        with self._write_conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row_id = self._insert_verb_approval(
                conn,
                verb=verb,
                cwd_prefix=cwd_prefix,
                agent_id=agent_id,
                approved_tier=approved_tier,
                approved_via_prompt_id=approved_via_prompt_id,
                approved_by=approved_by,
            )
            conn.execute("COMMIT")
            return row_id

    @staticmethod
    def _insert_verb_approval(
        conn: sqlite3.Connection,
        *,
        verb: str,
        cwd_prefix: str,
        agent_id: str | None,
        approved_tier: int,
        approved_via_prompt_id: str | None,
        approved_by: str | None,
        audit: RevocationContext | None = None,
        manifest_pins: str | None = None,
    ) -> int:
        """Replace-and-insert on an already-open transaction (no BEGIN/COMMIT).

        With ``audit``, a rule displaced by the replace is recorded in
        rule_revocations (cause='replaced', issue #100) before it is deleted.
        The replaced row's manifest_pins are merged into the new row (issue #98): the
        new entries win, the rest are carried over.
        """
        scope_key = agent_id if agent_id is not None else ""
        old = conn.execute(
            "SELECT id, verb, cwd_prefix, agent_id, approved_via_prompt_id, manifest_pins "
            "FROM verb_approvals WHERE verb = ? AND cwd_prefix = ? AND COALESCE(agent_id, '') = ?",
            (verb, cwd_prefix, scope_key),
        ).fetchone()
        if old is not None and audit is not None:
            Persistence._record_revocation(
                conn,
                audit,
                cause="replaced",
                rule_prompt_id=old["approved_via_prompt_id"],
                kind="verb",
                rule_id=old["id"],
                text=old["verb"],
                rule_agent_id=old["agent_id"],
                cwd_prefix=old["cwd_prefix"],
            )
        deleted = conn.execute(
            """
            DELETE FROM verb_approvals
            WHERE verb = ? AND cwd_prefix = ? AND COALESCE(agent_id, '') = ?
            """,
            (verb, cwd_prefix, scope_key),
        ).rowcount
        if deleted > 0:
            Persistence._bump_rule_epoch(conn)
        cur = conn.execute(
            """
            INSERT INTO verb_approvals
                (verb, cwd_prefix, agent_id, approved_tier, approved_at,
                 approved_via_prompt_id, approved_by, manifest_pins)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                verb,
                cwd_prefix,
                agent_id,
                approved_tier,
                _now_utc(),
                approved_via_prompt_id,
                approved_by,
                _merge_pins(old["manifest_pins"] if old is not None else None, manifest_pins),
            ),
        )
        row_id = cur.lastrowid
        if row_id is None:  # pragma: no cover - a successful INSERT always sets lastrowid
            raise RuntimeError("INSERT did not produce a rowid")
        return row_id

    def get_verb_approved_tier(
        self,
        verb: str,
        cwd: str,
        agent_id: str,
        manifest_pins: Mapping[str, str] | None = None,
    ) -> int | None:
        """Tier of the honoured verb rules containing `cwd`; see match_verb_approval."""
        return self.match_verb_approval(verb, cwd, agent_id, manifest_pins).tier

    def match_verb_approval(
        self,
        verb: str,
        cwd: str,
        agent_id: str,
        manifest_pins: CurrentPins = None,
    ) -> RuleMatch:
        """Get the most restrictive approved tier among verb+cwd-prefix approvals
        whose cwd_prefix contains `cwd`.

        Candidate rows are fetched for `verb` where agent_id matches the caller
        or is NULL (applies to any agent under that cwd_prefix). Containment is
        checked in PYTHON using realpath + Path.is_relative_to — the same safe
        pattern executor.py uses for cwd-root validation — rather than a SQL
        string-prefix match, to avoid path-traversal / sibling-directory
        false positives (e.g. "/home/user2" is not contained by "/home/user").

        Returns the MAX approved_tier among matching rows (the most
        conservative one wins when multiple cwd_prefix/agent scopes overlap),
        or None if no row's cwd_prefix contains cwd.

        Issues #117/#122: a row whose originating prompt (approved_via_prompt_id) has a
        raw masking sentinel in its stored normalized_template is ignored, permanently:
        the stored template keeps the sentinel whatever the normalizer does later. The
        test is instr() on SENTINEL_PREFIX, the same check as template_has_sentinel (a
        LIKE would treat the underscores as wildcards). Limit: a row with NULL
        approved_via_prompt_id, or whose prompt row no longer exists, cannot be
        attributed to a template, so it is honoured.

        Issue #98: rows whose manifest_pins do not cover the command's current runner
        manifests (``manifest_pins``; None = no runner manifest) are dropped before the
        MAX, and flag the result as manifest_blocked.
        """
        resolved_cwd = Path(os.path.realpath(cwd))
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT v.id, v.cwd_prefix, v.approved_tier, v.manifest_pins
                FROM verb_approvals v
                WHERE v.verb = ? AND (v.agent_id = ? OR v.agent_id IS NULL)
                  AND NOT EXISTS (
                      SELECT 1 FROM pending_prompts p
                      WHERE p.id = v.approved_via_prompt_id
                        AND instr(p.normalized_template, ?) > 0
                  )
                """,
                (verb, agent_id, SENTINEL_PREFIX),
            ).fetchall()

        best: int | None = None
        best_row: sqlite3.Row | None = None
        blocked_row: sqlite3.Row | None = None
        for row in rows:
            prefix = Path(os.path.realpath(row["cwd_prefix"]))
            try:
                within = resolved_cwd == prefix or resolved_cwd.is_relative_to(prefix)
            except ValueError:
                within = False
            if not within:
                continue
            if not _pins_honoured(row["manifest_pins"], manifest_pins):
                blocked_row = blocked_row or row
                continue
            tier = int(row["approved_tier"])
            if best is None or tier > best:
                best, best_row = tier, row
        if best_row is not None:
            return RuleMatch(
                best,
                kind="verb",
                rule_id=int(best_row["id"]),
                text=verb,
                cwd_prefix=best_row["cwd_prefix"],
            )
        if blocked_row is not None:
            return RuleMatch(
                None,
                True,
                kind="verb",
                rule_id=int(blocked_row["id"]),
                text=verb,
                cwd_prefix=blocked_row["cwd_prefix"],
            )
        return RuleMatch(None)

    def find_similar_approved_templates(
        self,
        template: str,
        agent_id: str,
        *,
        limit: int = 3,
        min_similarity: float = 0.5,
    ) -> list[tuple[str, int, str | None, str | None]]:
        """Return up to `limit` approved templates similar to `template`.

        Similarity = verb-anchored Jaccard over whitespace-split tokens. The first
        token (verb) must match exactly; if verbs differ, the candidate is excluded
        regardless of overall overlap. Candidates are filtered by Jaccard >=
        min_similarity, then sorted by Jaccard descending, then by approved_at
        descending as a tiebreaker.

        Looks at both global (agent_id IS NULL) approvals and approvals scoped to
        the given `agent_id`. Excludes any approval whose template equals
        `template` exactly (caller already handled that via get_template_approved_tier).

        Returns: list of (template, approved_tier, category, example_raw_cmd) tuples.
        `category` is pulled from the `templates` table if present (None if no row).
        `example_raw_cmd` is the most recent raw_cmd from the `calls` table whose
        normalized_template equals the approved template AND whose decision is
        'executed' (None if no such call exists).
        """

        def _jaccard(a: set[str], b: set[str]) -> float:
            union = a | b
            if not union:
                return 0.0
            return len(a & b) / len(union)

        query_tokens = template.split()
        if not query_tokens:
            return []
        query_verb = query_tokens[0]
        query_set = set(query_tokens)

        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT template, approved_tier, approved_at,
                       CASE WHEN agent_id IS NULL THEN 0 ELSE 1 END AS is_agent_scoped
                FROM template_approvals
                WHERE (agent_id IS NULL OR agent_id = ?)
                  AND template != ?
                ORDER BY approved_at DESC
                """,
                (agent_id, template),
            ).fetchall()

            # Deduplicate: for same template keep most permissive tier; tie → prefer global
            best: dict[
                str, tuple[int, str, int]
            ] = {}  # template → (tier, approved_at, is_agent_scoped)
            for row in rows:
                tmpl = row["template"]
                tier = row["approved_tier"]
                at = row["approved_at"]
                scoped = row["is_agent_scoped"]
                if tmpl not in best:
                    best[tmpl] = (tier, at, scoped)
                else:
                    prev_tier, prev_at, prev_scoped = best[tmpl]
                    if tier < prev_tier:  # lower tier = more permissive
                        best[tmpl] = (tier, at, scoped)
                    elif tier == prev_tier and scoped > prev_scoped:
                        # same tier, prefer global (scoped=0) over agent (scoped=1)
                        best[tmpl] = (prev_tier, prev_at, prev_scoped)

            # Rank by Jaccard with verb filter
            # Why: verb must match to avoid false positives across unrelated commands
            ranked: list[tuple[float, str, str, int]] = []  # (sim, approved_at, tmpl, tier)
            for tmpl, (tier, approved_at, _) in best.items():
                cand_tokens = tmpl.split()
                if not cand_tokens:
                    continue
                if cand_tokens[0] != query_verb:
                    continue
                sim = _jaccard(query_set, set(cand_tokens))
                if sim >= min_similarity:
                    ranked.append((sim, approved_at, tmpl, tier))

            # Two-pass stable sort: secondary key first, then primary (Python sort is stable)
            ranked.sort(key=lambda x: x[1], reverse=True)  # approved_at DESC
            ranked.sort(
                key=lambda x: -x[0]
            )  # sim DESC — stable, preserves approved_at order for ties
            top = ranked[:limit]

            results: list[tuple[str, int, str | None, str | None]] = []
            for _, _, tmpl, tier in top:
                # category: templates table has no category column → always None
                category: str | None = None

                # example_raw_cmd: most recent 'executed' call for this template
                call_row = conn.execute(
                    """
                    SELECT raw_cmd FROM shell_calls
                    WHERE normalized_template = ? AND decision = 'executed'
                    ORDER BY ts DESC LIMIT 1
                    """,
                    (tmpl,),
                ).fetchone()
                example_raw_cmd: str | None = call_row["raw_cmd"] if call_row is not None else None

                results.append((tmpl, tier, category, example_raw_cmd))

        return results

    def cleanup_expired_prompts(self, approver_retention_seconds: float | None = None) -> int:
        """Delete expired prompts, but keep decided ones as the approver audit trail.

        A prompt that carries approver_agent_id (approved or denied) is the only
        record of who decided, and the shell_calls audit rows it relates to are
        never deleted. So it is only purged once older than
        approver_retention_seconds; None (what the server passes) keeps it
        forever, independent of the observed_externally retention window.
        Undecided expired prompts are deleted as soon as they expire.
        """
        now = _now_utc()
        with self._write_conn() as conn:
            if approver_retention_seconds is None:
                cursor = conn.execute(
                    "DELETE FROM pending_prompts WHERE expires_at < ? AND approver_agent_id IS NULL",
                    (now,),
                )
            else:
                cutoff = (
                    datetime.now(UTC) - timedelta(seconds=approver_retention_seconds)
                ).isoformat()
                cursor = conn.execute(
                    """
                    DELETE FROM pending_prompts
                    WHERE expires_at < ?
                      AND (approver_agent_id IS NULL OR created_at < ?)
                    """,
                    (now, cutoff),
                )
            return cursor.rowcount

    # --- jobs ---

    def create_job(
        self,
        *,
        job_id: str,
        telemetry_id: str,
        raw_cmd: str,
        cwd: str,
        agent_id: str,
        timeout_s: int,
        stdout_path: str,
        stderr_path: str,
        pid: int | None,
        kind: str = "process",
    ) -> None:
        # kind: 'process' (subprocess, has pid), 'monitor' (in-process asyncio task, no
        # pid) or 'unit' (transient systemd unit, no pid).
        if kind not in JOB_KINDS:
            raise ValueError(f"invalid job kind: {kind!r}")
        started_at = _now_utc()
        with self._write_conn() as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    job_id, telemetry_id, raw_cmd, cwd, agent_id,
                    started_at, status, pid, stdout_path, stderr_path, timeout_s, kind
                ) VALUES (?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    telemetry_id,
                    raw_cmd,
                    cwd,
                    agent_id,
                    started_at,
                    pid,
                    stdout_path,
                    stderr_path,
                    timeout_s,
                    kind,
                ),
            )

    def update_job_status(
        self,
        job_id: str,
        *,
        status: str,
        exit_code: int | None = None,
        finished_at: str | None = None,
        only_if_running: bool = False,
        only_if_status: str | None = None,
    ) -> None:
        """Update a job's status.

        With only_if_running=True the UPDATE is a no-op unless the row is still
        'running', so a concurrent terminal write (e.g. shell_kill's 'killed')
        is never clobbered; the check and write are one SQL statement.
        only_if_status=<s> is the same guard for an arbitrary expected status
        (used to revert a tentative 'killed' back to 'running').
        """
        guard = ""
        params: list[object] = [status, exit_code, finished_at, job_id]
        if only_if_running:
            guard = " AND status = 'running'"
        elif only_if_status is not None:
            guard = " AND status = ?"
            params.append(only_if_status)
        with self._write_conn() as conn:
            conn.execute(
                "UPDATE jobs SET status = ?, exit_code = ?, finished_at = ? "
                f"WHERE job_id = ?{guard}",  # noqa: S608 - constant fragment, no user input
                params,
            )

    def kill_orphaned_monitor_jobs(self) -> list[dict]:
        """Mark every 'running' monitor job (a shell_monitor task) as 'killed'.

        Run at startup: a monitor is an in-process task, so none can have survived a
        restart. Unit jobs also have no pid but do survive, so this matches on kind.
        Returns the rows that were changed.
        """
        with self._write_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs WHERE status = 'running' AND kind = 'monitor'"
            ).fetchall()
            conn.execute(
                "UPDATE jobs SET status = 'killed', finished_at = ? "
                "WHERE status = 'running' AND kind = 'monitor'",
                (_now_utc(),),
            )
        return [dict(r) for r in rows]

    def kill_orphaned_process_jobs(self) -> list[dict]:
        """Mark every 'running' background process job (kind='process') as 'killed'.

        Run at startup: such a job is a child of the server whose watcher is an in-process
        task. Its scope is bound to the server unit (or was in the service cgroup), so none
        survives a restart and nothing is left to update its row. Returns the rows changed.
        """
        with self._write_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs WHERE status = 'running' AND kind = 'process'"
            ).fetchall()
            conn.execute(
                "UPDATE jobs SET status = 'killed', finished_at = ? "
                "WHERE status = 'running' AND kind = 'process'",
                (_now_utc(),),
            )
        return [dict(r) for r in rows]

    def count_running_units(self) -> int:
        """Number of detached (kind='unit') jobs still marked running."""
        with self._conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM jobs WHERE kind = 'unit' AND status = 'running'"
            ).fetchone()
        return int(row[0])

    def get_job(self, job_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM jobs WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_running_jobs(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs WHERE status = 'running' ORDER BY started_at",
            ).fetchall()
        return [dict(r) for r in rows]

    def cleanup_old_jobs(self, retention_seconds: int) -> list[dict]:
        """Delete jobs older than retention_seconds (by started_at).

        Returns rows that were removed so the caller can delete stdout/stderr files.

        A kind='unit' job that is still running is never removed, however old:
        its unit outlives restarts and its row and job_dir are the only way to
        reach its result.

        Uses julianday() for timestamp arithmetic because strftime('%s', ...)
        returns NULL for ISO 8601 strings with timezone suffix (e.g. '+00:00'),
        which is the format produced by _now_iso().
        """
        expired = (
            "(julianday('now') - julianday(started_at)) * 86400.0 > ? "
            "AND NOT (kind = 'unit' AND status = 'running')"
        )
        with self._write_conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM jobs WHERE {expired}",  # noqa: S608 - constant fragment
                (retention_seconds,),
            ).fetchall()
            removed = [dict(r) for r in rows]
            if removed:
                conn.execute(
                    f"DELETE FROM jobs WHERE {expired}",  # noqa: S608 - constant fragment
                    (retention_seconds,),
                )
        return removed

    def cleanup_old_shell_calls(
        self, retention_seconds: float, batch_size: int = 5000, max_batches: int = 10
    ) -> int:
        """Delete stale passive /observe telemetry from shell_calls.

        Only rows with decision = 'observed_externally' and flagged = 0 are
        eligible for deletion (flagged rows are trial evidence). Audit rows (executed, denied, prompt_required, running)
        are NEVER deleted by this method, regardless of age — they are the
        record relied on for approval/denial history and may still be
        referenced by jobs.telemetry_id.

        The cutoff is computed as an ISO-8601 UTC timestamp string in Python
        and compared directly against the ts column (`ts < ?`) so the query
        can use idx_shell_calls_ts. Do NOT wrap ts in julianday() or any
        other function here — that would force a full scan of a 5M+ row
        table.

        Deletion is batched (at most batch_size rows per DELETE) and capped
        at max_batches so a single call does bounded work and cannot stall
        the periodic cleanup tick. Each DELETE auto-commits immediately
        (connections use isolation_level=None). Stops early once a batch
        deletes fewer than batch_size rows.

        Returns the total number of rows deleted. Note: shell_calls' table
        uses auto_vacuum=NONE, so deleting rows does not shrink the database
        file — run VACUUM separately (e.g. during a low-traffic window) to
        reclaim disk space.
        """
        cutoff = (datetime.now(UTC) - timedelta(seconds=retention_seconds)).isoformat()
        total_deleted = 0
        with self._write_conn() as conn:
            for _ in range(max_batches):
                cursor = conn.execute(
                    """
                    DELETE FROM shell_calls WHERE id IN (
                        SELECT id FROM shell_calls
                        WHERE decision = 'observed_externally' AND flagged = 0 AND ts < ?
                        LIMIT ?
                    )
                    """,
                    (cutoff, batch_size),
                )
                deleted = cursor.rowcount
                total_deleted += deleted
                if deleted < batch_size:
                    break
        return total_deleted

    # --- queries ---

    def telemetry_query(
        self,
        *,
        agent_id: str | None = None,
        decision: str | None = None,
        since: str | None = None,
        limit: int = 100,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision)
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(
                f"SELECT * FROM shell_calls {where} ORDER BY ts DESC LIMIT ?",  # noqa: S608
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def audit_query(
        self,
        *,
        agent_id: str | None = None,
        agent_id_prefix: str | None = None,
        since: str | None = None,
        until: str | None = None,
        decision: str | None = None,
        flagged_only: bool = False,
        mode: str = "rows",
        limit: int = 100,
        prompt_id: str | None = None,
        rule_kind: str | None = None,
        cause: str | None = None,
        approval_rule_kind: str | None = None,
        approval_rule_outcome: str | None = None,
        approver_agent_id: str | None = None,
        effective_decision: str | None = None,
    ) -> dict[str, Any]:
        """Read-only audit view of shell_calls (parameterized SQL only).

        mode="decisions" (issue #106) lists prompt_decisions, newest first
        (decided_at, id); since/until/prompt_id/approver_agent_id/effective_decision
        filter there, every other filter is ignored with a note. Summary mode also
        reports the decision count. approver_agent_id/effective_decision are ignored
        with a note in other modes.

        approval_rule_kind / approval_rule_outcome (issue #104) filter shell_calls on the
        reusable rule that promoted the call (exact match; not for mode="revocations").

        mode="revocations" instead lists rule_revocations (issue #100), newest
        first (commit order); agent_id/agent_id_prefix then match the approver
        OR the rule's agent, and prompt_id/rule_kind/cause apply only there
        (ignored with a note in other modes; decision/flagged_only are ignored
        with a note in this mode). Summary mode also reports the revocation count.

        since/until must already be ISO-8601 UTC strings (see parse_time_bound).
        rows mode adds the approver recorded on the matching pending prompt;
        summary mode aggregates per agent_id (at most `limit` agents, busiest
        first). Columns that may not exist yet (OPTIONAL_AUDIT_FILTERS) are
        checked with PRAGMA table_info; when absent the filter is skipped and a
        note says so.
        """
        limit = max(1, min(limit, MAX_AUDIT_LIMIT))
        notes: list[str] = []
        if mode != "decisions":
            for name, value in (
                ("effective_decision", effective_decision),
                ("approver_agent_id", approver_agent_id),
            ):
                if value is not None:
                    notes.append(f"{name} ignored: it applies only to mode='decisions'.")
        if mode == "decisions":
            for name, supplied in (
                ("agent_id", agent_id is not None),
                ("agent_id_prefix", bool(agent_id_prefix)),
                ("decision", decision is not None),
                ("flagged_only", flagged_only),
                ("approval_rule_kind", approval_rule_kind is not None),
                ("approval_rule_outcome", approval_rule_outcome is not None),
                ("rule_kind", rule_kind is not None),
                ("cause", cause is not None),
            ):
                if supplied:
                    notes.append(f"{name} ignored: it does not apply to mode='decisions'.")
            with self._conn() as conn:
                result = self._audit_decisions(
                    conn,
                    since=since,
                    until=until,
                    prompt_id=prompt_id,
                    approver_agent_id=approver_agent_id,
                    effective_decision=effective_decision,
                    limit=limit,
                )
            result["mode"] = mode
            result["notes"] = notes
            return result
        if mode == "revocations":
            for name, supplied in (
                ("decision", decision is not None),
                ("flagged_only", flagged_only),
                ("approval_rule_kind", approval_rule_kind is not None),
                ("approval_rule_outcome", approval_rule_outcome is not None),
            ):
                if supplied:
                    notes.append(f"{name} ignored: it does not apply to mode='revocations'.")
            with self._conn() as conn:
                result = self._audit_revocations(
                    conn,
                    agent_id=agent_id,
                    agent_id_prefix=agent_id_prefix,
                    since=since,
                    until=until,
                    prompt_id=prompt_id,
                    rule_kind=rule_kind,
                    cause=cause,
                    limit=limit,
                )
            result["mode"] = mode
            result["notes"] = notes
            return result
        if mode == "placeholder_rules":
            for name, supplied in (
                ("since", since is not None),
                ("until", until is not None),
                ("prompt_id", prompt_id is not None),
                ("decision", decision is not None),
                ("flagged_only", flagged_only),
                ("approval_rule_kind", approval_rule_kind is not None),
                ("approval_rule_outcome", approval_rule_outcome is not None),
                ("rule_kind", rule_kind is not None),
                ("cause", cause is not None),
            ):
                if supplied:
                    notes.append(f"{name} ignored: it does not apply to mode='placeholder_rules'.")
            with self._conn() as conn:
                result = self._audit_placeholder_rules(
                    conn, agent_id=agent_id, agent_id_prefix=agent_id_prefix, limit=limit
                )
            result["mode"] = mode
            result["notes"] = [*notes, *result.get("notes", [])]
            return result
        if mode == "routine_candidates":
            for name, supplied in (
                ("prompt_id", prompt_id is not None),
                ("decision", decision is not None),
                ("flagged_only", flagged_only),
                ("approval_rule_kind", approval_rule_kind is not None),
                ("approval_rule_outcome", approval_rule_outcome is not None),
                ("rule_kind", rule_kind is not None),
                ("cause", cause is not None),
            ):
                if supplied:
                    notes.append(f"{name} ignored: it does not apply to mode='routine_candidates'.")
            with self._conn() as conn:
                result = self._audit_routine_candidates(
                    conn,
                    agent_id=agent_id,
                    agent_id_prefix=agent_id_prefix,
                    since=since,
                    until=until,
                    limit=limit,
                )
            result["mode"] = mode
            result["notes"] = notes
            return result
        if prompt_id is not None:
            notes.append(
                "prompt_id ignored: it applies only to mode='revocations' and mode='decisions'."
            )
        for name, value in (("rule_kind", rule_kind), ("cause", cause)):
            if value is not None:
                notes.append(f"{name} ignored: it applies only to mode='revocations'.")
        with self._conn() as conn:
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(shell_calls)")}
            clauses: list[str] = []
            params: list[Any] = []
            if agent_id is not None:
                clauses.append("c.agent_id = ?")
                params.append(agent_id)
            if agent_id_prefix:
                clauses.append("substr(c.agent_id, 1, ?) = ?")
                params.extend([len(agent_id_prefix), agent_id_prefix])
            if since is not None:
                clauses.append("c.ts >= ?")
                params.append(since)
            if until is not None:
                clauses.append("c.ts <= ?")
                params.append(until)
            if decision is not None:
                clauses.append("c.decision = ?")
                params.append(decision)
            if flagged_only:
                column, condition = OPTIONAL_AUDIT_FILTERS["flagged_only"]
                if column in cols:
                    clauses.append(condition)
                else:
                    notes.append(
                        f"flagged_only ignored: shell_calls has no '{column}' column in this "
                        "database, so no rows are flagged and the filter was not applied."
                    )
            for flag, value in (
                ("approval_rule_kind", approval_rule_kind),
                ("approval_rule_outcome", approval_rule_outcome),
            ):
                if value is None:
                    continue
                column, condition = OPTIONAL_AUDIT_FILTERS[flag]
                if column in cols:
                    clauses.append(condition)
                    params.append(value)
                else:
                    notes.append(f"{flag} ignored: shell_calls has no '{column}' column.")
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            if mode == "summary":
                result = self._audit_summary(conn, where, params, limit)
                result["revocations"] = self._count_revocations(conn, since, until)
                result["decisions"] = self._count_decisions(conn, since, until)
            else:
                optional = [c for c in OPTIONAL_AUDIT_COLUMNS if c in cols]
                result = self._audit_rows(conn, where, params, limit, optional)
        result["mode"] = mode
        result["notes"] = notes
        return result

    @staticmethod
    def _count_revocations(conn: sqlite3.Connection, since: str | None, until: str | None) -> int:
        row = conn.execute(
            "SELECT COUNT(*) FROM rule_revocations "
            "WHERE (?1 IS NULL OR revoked_at >= ?1) AND (?2 IS NULL OR revoked_at <= ?2)",
            (since, until),
        ).fetchone()
        return int(row[0])

    @staticmethod
    def _count_decisions(conn: sqlite3.Connection, since: str | None, until: str | None) -> int:
        row = conn.execute(
            "SELECT COUNT(*) FROM prompt_decisions "
            "WHERE (?1 IS NULL OR decided_at >= ?1) AND (?2 IS NULL OR decided_at <= ?2)",
            (since, until),
        ).fetchone()
        return int(row[0])

    @staticmethod
    def _audit_decisions(
        conn: sqlite3.Connection,
        *,
        since: str | None,
        until: str | None,
        prompt_id: str | None,
        approver_agent_id: str | None,
        effective_decision: str | None,
        limit: int,
    ) -> dict[str, Any]:
        fetched = conn.execute(
            "SELECT id, prompt_id, decided_at, approver_agent_id, reason, requested_decision, "
            "effective_decision, previous_decision, prompt_state, prompt_updated, revoked_rules "
            "FROM prompt_decisions "
            "WHERE (?1 IS NULL OR decided_at >= ?1) "
            "AND (?2 IS NULL OR decided_at <= ?2) "
            "AND (?3 IS NULL OR prompt_id = ?3) "
            "AND (?4 IS NULL OR approver_agent_id = ?4) "
            "AND (?5 IS NULL OR effective_decision = ?5) "
            "ORDER BY decided_at DESC, id DESC LIMIT ?6",
            (since, until, prompt_id, approver_agent_id, effective_decision, limit + 1),
        ).fetchall()
        rows = [dict(r) for r in fetched[:limit]]
        return {"rows": rows, "count": len(rows), "truncated": len(fetched) > limit}

    @staticmethod
    def _audit_revocations(
        conn: sqlite3.Connection,
        *,
        agent_id: str | None,
        agent_id_prefix: str | None,
        since: str | None,
        until: str | None,
        prompt_id: str | None,
        rule_kind: str | None,
        cause: str | None,
        limit: int,
    ) -> dict[str, Any]:
        # Empty prefix means "no prefix filter" (same as before).
        prefix = agent_id_prefix or None
        # id DESC = commit order (writes are serialized); revoked_at is informational.
        fetched = conn.execute(
            "SELECT revoked_at AS ts, prompt_id, approver_agent_id, rule_kind, rule_id, "
            "rule_text, rule_agent_id, cwd_prefix, reason, cause, rule_prompt_id "
            "FROM rule_revocations "
            "WHERE (?1 IS NULL OR approver_agent_id = ?1 OR rule_agent_id = ?1) "
            "AND (?2 IS NULL OR substr(approver_agent_id, 1, length(?2)) = ?2 "
            "OR substr(rule_agent_id, 1, length(?2)) = ?2) "
            "AND (?3 IS NULL OR revoked_at >= ?3) "
            "AND (?4 IS NULL OR revoked_at <= ?4) "
            "AND (?5 IS NULL OR prompt_id = ?5) "
            "AND (?6 IS NULL OR rule_kind = ?6) "
            "AND (?7 IS NULL OR cause = ?7) "
            "ORDER BY id DESC LIMIT ?8",
            (agent_id, prefix, since, until, prompt_id, rule_kind, cause, limit + 1),
        ).fetchall()
        rows = [dict(r) for r in fetched[:limit]]
        return {"rows": rows, "count": len(rows), "truncated": len(fetched) > limit}

    @staticmethod
    def _audit_placeholder_rules(
        conn: sqlite3.Connection,
        *,
        agent_id: str | None,
        agent_id_prefix: str | None,
        limit: int,
    ) -> dict[str, Any]:
        """Active template/verb rules that still contain a path placeholder (issue #221).

        Read-only. A template rule is listed when its template has a placeholder. A verb
        rule stores no template, so it is judged by the normalized_template of the prompt
        it was approved from (approved_via_prompt_id); a rule whose prompt is gone or was
        never linked cannot be identified and is listed under verb_rules_unidentified.
        Hits count only approval_rule_outcome='honoured' calls and are aggregated only for
        the rules that pass the agent filters. `totals` ignore limit and agent filters;
        active_* counts exclude inert rules (sentinel-bearing templates the matchers
        always reject). All reads share one SQLite snapshot (read transaction, no writes).
        """
        from .normalizer import PATH_PLACEHOLDERS, reuse_block_reason  # circular at import time

        def _wanted(owner: str | None) -> bool:
            if agent_id is not None and owner != agent_id:
                return False
            return not agent_id_prefix or (owner is not None and owner.startswith(agent_id_prefix))

        conn.execute("BEGIN")  # deferred read transaction: one consistent snapshot
        try:
            templates = conn.execute(
                "SELECT id, template, agent_id, approved_at, approved_by FROM template_approvals"
            ).fetchall()
            verbs = conn.execute(
                "SELECT v.id, v.verb, v.cwd_prefix, v.agent_id, v.approved_at, v.approved_by, "
                "p.normalized_template AS template "
                "FROM verb_approvals v "
                "LEFT JOIN pending_prompts p ON p.id = v.approved_via_prompt_id"
            ).fetchall()

            by_kind = {"template": 0, "template_global": 0, "verb": 0}
            found: list[dict[str, Any]] = []
            inert_count = 0
            active_templates = 0
            active_verbs = 0
            unidentified: list[dict[str, Any]] = []
            for r in [*templates, *verbs]:
                template = r["template"]
                is_verb = "verb" in r.keys()  # noqa: SIM118  (sqlite3.Row has no __contains__)
                # match_template_approval / match_verb_approval ignore any rule whose
                # (source) template holds a raw masking sentinel.
                inert = template is not None and template_has_sentinel(template)
                if not inert:
                    if is_verb:
                        active_verbs += 1
                    else:
                        active_templates += 1
                if is_verb and template is None:
                    unidentified.append(
                        {
                            "rule_id": r["id"],
                            "verb": r["verb"],
                            "cwd_prefix": r["cwd_prefix"],
                            "agent_id": r["agent_id"],
                            "approved_at": r["approved_at"],
                            "hits": 0,
                            "last_used": None,
                        }
                    )
                    continue
                if reuse_block_reason(template) is None:
                    continue
                # match_template_approval: only SQL NULL is global; '' is an ordinary agent id.
                kind = (
                    "verb"
                    if is_verb
                    else ("template_global" if r["agent_id"] is None else "template")
                )
                if inert:
                    inert_count += 1
                else:
                    by_kind[kind] += 1
                row: dict[str, Any] = {
                    "kind": kind,
                    "rule_id": r["id"],
                    "template": template,
                    "agent_id": r["agent_id"],
                    "approved_at": r["approved_at"],
                    "approved_by": r["approved_by"],
                    "tokens": [p for p in PATH_PLACEHOLDERS if p in template],
                    "hits": 0,
                    "last_used": None,
                    "inert": inert,
                }
                if inert:
                    row["inert_reason"] = (
                        "template holds a masking sentinel; the matcher never honours it"
                    )
                if is_verb:
                    row["verb"] = r["verb"]
                    row["cwd_prefix"] = r["cwd_prefix"]
                found.append(row)

            wanted_rows = [r for r in found if _wanted(r["agent_id"])]
            wanted_unid = [r for r in unidentified if _wanted(r["agent_id"])]

            # Hits only for the rules in scope (not the whole shell_calls history).
            ids_by_kind: dict[str, list[int]] = {"template": [], "template_global": [], "verb": []}
            for r in wanted_rows:
                ids_by_kind[r["kind"]].append(r["rule_id"])
            ids_by_kind["verb"].extend(r["rule_id"] for r in wanted_unid)
            hits: dict[tuple[str, int], tuple[int, str | None]] = {}
            for hit_kind, ids in ids_by_kind.items():
                for i in range(0, len(ids), 500):
                    chunk = ids[i : i + 500]
                    marks = ",".join("?" for _ in chunk)
                    for h in conn.execute(
                        "SELECT approval_rule_id, COUNT(*) AS n, MAX(ts) AS last_used "  # noqa: S608
                        "FROM shell_calls WHERE approval_rule_outcome = 'honoured' "
                        f"AND approval_rule_kind = ? AND approval_rule_id IN ({marks}) "
                        "GROUP BY approval_rule_id",
                        (hit_kind, *chunk),
                    ):
                        hits[(hit_kind, h["approval_rule_id"])] = (h["n"], h["last_used"])
        finally:
            if conn.in_transaction:
                conn.rollback()

        for r in [*wanted_rows, *wanted_unid]:
            n, last_used = hits.get((r.get("kind", "verb"), r["rule_id"]), (0, None))
            r["hits"], r["last_used"] = n, last_used

        shown = sorted(
            wanted_rows,
            key=lambda r: (-r["hits"], r["approved_at"], r["kind"], r["rule_id"]),
        )
        unid_shown = sorted(
            wanted_unid, key=lambda r: (-r["hits"], r["approved_at"], r["verb"], r["rule_id"])
        )
        unid_truncated = len(unid_shown) > limit
        result: dict[str, Any] = {
            "rows": shown[:limit],
            "count": min(len(shown), limit),
            "truncated": len(shown) > limit or unid_truncated,
            "totals": {
                "by_kind": by_kind,
                "placeholder_rules": len(found) - inert_count,
                "inert_placeholder_rules": inert_count,
                "unidentifiable_verb_rules": len(unidentified),
                "active_template_rules": active_templates,
                "active_verb_rules": active_verbs,
            },
        }
        if unidentified:
            result["verb_rules_unidentified"] = unid_shown[:limit]
            result["verb_rules_unidentified_truncated"] = unid_truncated
            result["notes"] = [
                f"{len(unidentified)} verb rule(s) have no linked or surviving source prompt, "
                "so they cannot be classified and may still auto-approve."
            ]
        return result

    @staticmethod
    def _audit_routine_candidates(
        conn: sqlite3.Connection,
        *,
        agent_id: str | None,
        agent_id_prefix: str | None,
        since: str | None,
        until: str | None,
        limit: int,
    ) -> dict[str, Any]:
        """routine_candidates aggregated per normalized template (issue #219 phase 2).

        Busiest template first (then template text). Read-only: `proposed_rule` is a sketch
        for a reviewed PR, never applied. At most MAX_ROUTINE_ROWS rows are read (newest).
        """
        fetched = conn.execute(
            "SELECT ts, agent_id, raw_cmd, normalized_template, outcome, suggestion "
            "FROM routine_candidates "
            "WHERE (?1 IS NULL OR agent_id = ?1) "
            "AND (?2 IS NULL OR substr(agent_id, 1, length(?2)) = ?2) "
            "AND (?3 IS NULL OR ts >= ?3) AND (?4 IS NULL OR ts <= ?4) "
            "ORDER BY id DESC LIMIT ?5",
            (agent_id, agent_id_prefix or None, since, until, MAX_ROUTINE_ROWS),
        ).fetchall()
        groups: dict[str, list[sqlite3.Row]] = {}
        for r in reversed(fetched):  # oldest first, so the last row is the newest
            groups.setdefault(r["normalized_template"], []).append(r)
        entries = [_routine_entry(template, rows) for template, rows in groups.items()]
        entries.sort(key=lambda e: (-e["count"], e["template"]))
        return {
            "summary": entries[:limit],
            "count": min(len(entries), limit),
            "truncated": len(entries) > limit or len(fetched) >= MAX_ROUTINE_ROWS,
        }

    @staticmethod
    def _audit_rows(
        conn: sqlite3.Connection,
        where: str,
        params: list[Any],
        limit: int,
        optional_columns: list[str],
    ) -> dict[str, Any]:
        extra = "".join(f", c.{col}" for col in optional_columns)  # whitelisted names
        # Approver: the decided prompt for the same (agent, command, cwd) whose
        # lifetime covers the call. Prompts live from created_at to expires_at
        # (approve_once extends it), so a prompt_required row and the later
        # approved execution both match. 5s of slack covers the telemetry
        # writer's delay vs. prompt creation.
        sql = (
            "SELECT c.ts, c.agent_id, c.cwd, c.raw_cmd, c.command_tier, c.final_tier, "  # noqa: S608
            "c.decision, c.matched_rule_category, c.matched_rule_pattern, c.exit_code, "
            "p.approver_agent_id, p.approve_decision"
            f"{extra} "
            "FROM shell_calls c LEFT JOIN pending_prompts p ON p.id = ("
            "SELECT p2.id FROM pending_prompts p2 "
            "WHERE p2.agent_id = c.agent_id AND p2.raw_cmd = c.raw_cmd AND p2.cwd = c.cwd "
            "AND p2.approver_agent_id IS NOT NULL "
            "AND julianday(p2.created_at) <= julianday(c.ts) + 5.0 / 86400 "
            "AND julianday(c.ts) <= julianday(p2.expires_at) "
            "ORDER BY p2.created_at DESC LIMIT 1) "
            f"{where} ORDER BY c.ts DESC LIMIT ?"
        )
        fetched = conn.execute(sql, [*params, limit + 1]).fetchall()
        rows = [dict(r) for r in fetched[:limit]]
        return {"rows": rows, "count": len(rows), "truncated": len(fetched) > limit}

    @staticmethod
    def _audit_summary(
        conn: sqlite3.Connection, where: str, params: list[Any], limit: int
    ) -> dict[str, Any]:
        grouped = conn.execute(
            "SELECT c.agent_id, c.decision, COUNT(*) AS n, MIN(c.ts) AS first_ts, "  # noqa: S608
            f"MAX(c.ts) AS last_ts FROM shell_calls c {where} "
            "GROUP BY c.agent_id, c.decision",
            params,
        ).fetchall()
        agents: dict[str, dict[str, Any]] = {}
        for r in grouped:
            entry = agents.setdefault(
                r["agent_id"],
                {
                    "agent_id": r["agent_id"],
                    "total_calls": 0,
                    "by_decision": {},
                    "denied_count": 0,
                    "prompt_count": 0,
                    "first_ts": r["first_ts"],
                    "last_ts": r["last_ts"],
                },
            )
            entry["total_calls"] += r["n"]
            entry["by_decision"][r["decision"]] = r["n"]
            entry["first_ts"] = min(entry["first_ts"], r["first_ts"])
            entry["last_ts"] = max(entry["last_ts"], r["last_ts"])
        for entry in agents.values():
            entry["denied_count"] = entry["by_decision"].get("denied", 0)
            entry["prompt_count"] = entry["by_decision"].get("prompt_required", 0)
        ordered = sorted(agents.values(), key=lambda e: (-e["total_calls"], e["agent_id"]))
        return {
            "summary": ordered[:limit],
            "count": min(len(ordered), limit),
            "truncated": len(ordered) > limit,
        }

    def health_stats(self) -> dict:
        since_24h = (datetime.now(UTC) - timedelta(hours=24)).isoformat()
        with self._conn() as conn:
            total_row = conn.execute(
                "SELECT COUNT(*) as cnt FROM shell_calls WHERE ts >= ?",
                (since_24h,),
            ).fetchone()
            total = total_row["cnt"] if total_row else 0

            observed_row = conn.execute(
                "SELECT COUNT(*) as cnt FROM shell_calls"
                " WHERE ts >= ? AND decision = 'observed_externally'",
                (since_24h,),
            ).fetchone()
            observed = observed_row["cnt"] if observed_row else 0

            denied_row = conn.execute(
                "SELECT COUNT(*) as cnt FROM shell_calls WHERE ts >= ? AND decision = 'denied'",
                (since_24h,),
            ).fetchone()
            denied = denied_row["cnt"] if denied_row else 0

            prompt_row = conn.execute(
                "SELECT COUNT(*) as cnt FROM shell_calls"
                " WHERE ts >= ? AND decision = 'prompt_required'",
                (since_24h,),
            ).fetchone()
            prompted = prompt_row["cnt"] if prompt_row else 0

            pending_row = conn.execute(
                "SELECT COUNT(*) as cnt FROM pending_prompts"
                " WHERE consumed_at IS NULL AND expires_at >= ?",
                (_now_utc(),),
            ).fetchone()
            pending = pending_row["cnt"] if pending_row else 0

            # Latency percentiles from 24h window
            latency_rows = conn.execute(
                "SELECT duration_ms FROM shell_calls"
                " WHERE ts >= ? AND duration_ms IS NOT NULL ORDER BY duration_ms",
                (since_24h,),
            ).fetchall()

        durations = [r["duration_ms"] for r in latency_rows]
        p50 = _percentile(durations, 50)
        p99 = _percentile(durations, 99)

        # denied_rate_24h / prompt_rate_24h are gating rates: they exclude
        # passive 'observed_externally' /observe telemetry from the
        # denominator so the rate reflects actual gating decisions rather
        # than being diluted ~200x by passive observation volume.
        gated_total = total - observed
        denied_rate = denied / gated_total if gated_total > 0 else 0.0
        prompt_rate = prompted / gated_total if gated_total > 0 else 0.0

        return {
            "total_calls_24h": total,
            "observed_24h": observed,
            "denied_rate_24h": denied_rate,
            "prompt_rate_24h": prompt_rate,
            "p50_latency_ms": p50,
            "p99_latency_ms": p99,
            "pending_prompts_count": pending,
            "last_error": None,
        }


def _percentile(values: list[int], pct: int) -> int:
    if not values:
        return 0
    idx = max(0, int(len(values) * pct / 100) - 1)
    return values[idx]


class TelemetryWriter:
    """Non-blocking async wrapper around :meth:`Persistence.record_call`.

    Telemetry writes are fire-and-forget: the request path enqueues a record
    via :meth:`submit` (non-blocking) and returns immediately.  A background
    drain task processes entries via :func:`asyncio.to_thread` so SQLite I/O
    never stalls the event loop.

    The queue is bounded (default 10 000 entries).  If the drain falls behind
    and the queue fills, :meth:`submit` drops the incoming record and increments
    :attr:`dropped_count` rather than blocking the caller.
    """

    def __init__(self, persistence: Persistence, queue_maxsize: int = 10_000) -> None:
        self._persistence = persistence
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_maxsize)
        self._drain_task: asyncio.Task[None] | None = None
        self._stopping = False
        self.dropped_count: int = 0

    async def start(self) -> None:
        """Spawn the drain task.  Call once from the FastAPI lifespan."""
        self._stopping = False
        self._drain_task = asyncio.create_task(self._drain_loop(), name="telemetry-drain")

    async def stop(self) -> None:
        """Drain remaining queued records then cancel the task."""
        self._stopping = True
        # Only join() if the drain task is still alive; if it died early, join() deadlocks.
        if self._drain_task is not None and not self._drain_task.done():
            try:
                await asyncio.wait_for(self._queue.join(), timeout=30.0)
            except TimeoutError:
                logger.warning("TelemetryWriter.stop(): timed out waiting for queue drain")
        if self._drain_task is not None:
            self._drain_task.cancel()
            try:
                await self._drain_task
            except asyncio.CancelledError:
                pass
            self._drain_task = None
        # Discard any items the drain task never processed (drain died or timed out).
        while True:
            try:
                self._queue.get_nowait()
                self._queue.task_done()
            except asyncio.QueueEmpty:
                break

    async def submit(self, *, wait: bool = False, **kwargs: Any) -> None:
        """Enqueue a record for async writing.  Never blocks the caller by default.

        If the queue is full the record is silently dropped and
        :attr:`dropped_count` is incremented (telemetry is best-effort).

        If ``wait`` is True, blocks until this specific record has been
        processed by the single drain task — write ordering/serialization is
        still preserved (all records go through the same queue), only this
        caller waits. Required when the caller's next statement depends on
        the row already being visible, e.g. an FK-dependent insert.
        """
        if self._stopping:
            self.dropped_count += 1
            logger.warning(
                "TelemetryWriter stopped — dropped telemetry record (total dropped: %d)",
                self.dropped_count,
            )
            return
        done: asyncio.Future[None] | None = None
        if wait:
            done = asyncio.get_running_loop().create_future()
            kwargs["_done_future"] = done
        try:
            self._queue.put_nowait(kwargs)
        except asyncio.QueueFull:
            self.dropped_count += 1
            logger.warning(
                "TelemetryWriter queue full — dropped telemetry record (total dropped: %d)",
                self.dropped_count,
            )
            return
        if done is not None:
            await done

    async def _drain_loop(self) -> None:
        """Continuously drain the queue, writing each record to SQLite off-thread."""
        while True:
            try:
                record = await self._queue.get()
            except asyncio.CancelledError:
                break
            done_future = record.pop("_done_future", None)
            cancelled = False
            write_exc: BaseException | None = None
            try:
                await asyncio.to_thread(self._persistence.record_call, **record)
            except asyncio.CancelledError:
                cancelled = True
                write_exc = asyncio.CancelledError()
                logger.warning("TelemetryWriter: drain interrupted by cancellation")
            except Exception as exc:
                write_exc = exc
                logger.exception("TelemetryWriter: error writing telemetry record; dropping")
            finally:
                self._queue.task_done()
                if done_future is not None and not done_future.done():
                    if write_exc is not None:
                        done_future.set_exception(write_exc)
                    else:
                        done_future.set_result(None)
            if cancelled:
                break


class CatalogWriter:
    """Non-blocking async wrapper around :meth:`Persistence.upsert_template`.

    Catalog writes are fire-and-forget: the request path enqueues a record
    via :meth:`submit` (non-blocking) and returns immediately.  A background
    drain task processes entries via :func:`asyncio.to_thread` so SQLite I/O
    never stalls the event loop.

    The queue is bounded (default 10 000 entries).  If the drain falls behind
    and the queue fills, :meth:`submit` drops the incoming record and increments
    :attr:`dropped_count` rather than blocking the caller.
    """

    def __init__(self, persistence: Persistence, queue_maxsize: int = 10_000) -> None:
        self._persistence = persistence
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_maxsize)
        self._drain_task: asyncio.Task[None] | None = None
        self._stopping = False
        self.dropped_count: int = 0

    async def start(self) -> None:
        """Spawn the drain task.  Call once from the FastAPI lifespan."""
        self._stopping = False
        self._drain_task = asyncio.create_task(self._drain_loop(), name="catalog-drain")

    async def stop(self) -> None:
        """Drain remaining queued records then cancel the task."""
        self._stopping = True
        # Only join() if the drain task is still alive; if it died early, join() deadlocks.
        if self._drain_task is not None and not self._drain_task.done():
            try:
                await asyncio.wait_for(self._queue.join(), timeout=30.0)
            except TimeoutError:
                logger.warning("CatalogWriter.stop(): timed out waiting for queue drain")
        if self._drain_task is not None:
            self._drain_task.cancel()
            try:
                await self._drain_task
            except asyncio.CancelledError:
                pass
            self._drain_task = None
        # Discard any items the drain task never processed (drain died or timed out).
        while True:
            try:
                self._queue.get_nowait()
                self._queue.task_done()
            except asyncio.QueueEmpty:
                break

    async def submit(self, **kwargs: Any) -> None:
        """Enqueue a record for async writing.  Never blocks the caller.

        If the queue is full the record is silently dropped and
        :attr:`dropped_count` is incremented (catalog updates are best-effort).
        """
        if self._stopping:
            self.dropped_count += 1
            logger.warning(
                "CatalogWriter stopped — dropped catalog record (total dropped: %d)",
                self.dropped_count,
            )
            return
        try:
            self._queue.put_nowait(kwargs)
        except asyncio.QueueFull:
            self.dropped_count += 1
            logger.warning(
                "CatalogWriter queue full — dropped catalog record (total dropped: %d)",
                self.dropped_count,
            )

    async def _drain_loop(self) -> None:
        """Continuously drain the queue, writing each record to SQLite off-thread."""
        while True:
            try:
                record = await self._queue.get()
            except asyncio.CancelledError:
                break
            cancelled = False
            try:
                await asyncio.to_thread(self._persistence.upsert_template, **record)
            except asyncio.CancelledError:
                cancelled = True
                logger.warning("CatalogWriter: drain interrupted by cancellation")
            except Exception:
                logger.exception("CatalogWriter: error writing catalog record; dropping")
            finally:
                self._queue.task_done()
            if cancelled:
                break
