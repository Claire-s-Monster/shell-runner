"""FastAPI HTTP service for shell-runner.

Routes:
    POST /execute         — classify + execute or create pending prompt
    POST /classify        — dry-run classification only
    POST /observe         — record an externally-executed command for T3 promotion review
    POST /approve_pending — approve or deny a pending prompt (human-only*)
    POST /pending         — read-only inspection of pending prompts
    POST /audit           — read-only audit query over shell_calls (rows or per-agent summary)
    POST /script_approvals        — list approve_script rules (issue #153)
    POST /script_approvals/revoke — revoke one approve_script rule (issue #153; human-only*)
    POST /deny_bans               — list permanent deny bans (issue #181; HTTP only)
    POST /deny_bans/revoke        — lift one deny ban (issue #181; human-only*)
    POST /extra_path_dirs         — trust a PATH dir for approve_script pinning (#157; human-only*)
    GET  /extra_path_dirs         — list the trusted PATH dirs
    POST /extra_path_dirs/revoke  — revoke a trusted PATH dir (human-only*)
    GET  /health          — service health stats
    POST /mcp             — MCP JSON-RPC 2.0 endpoint (Claude Code "type": "http" transport)
    GET  /mcp             — SSE keepalive stream for MCP server-push notifications

* human-only (#183): decided only over the decision unix socket by the banner/ui units
  (peer_auth, decide_server); on TCP these routes answer 403.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import json
import logging
import math
import os
import random
import secrets
import signal
import time
import uuid
from collections.abc import AsyncGenerator, Callable, Mapping
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse

from . import (
    decide_path,
    decide_server,
    executor,
    job_scope,
    monitor,
    offload,
    path_guard,
    peer_auth,
    restart,
    rewrite,
    routine,
    script_pin,
    script_store,
)
from .catalog import Tier, all_rules
from .classifier import (
    PERMISSIVENESS,
    ApprovalRuleMatch,
    ClassificationResult,
    _cap_permissiveness,
    denial_reason,
    is_reserved_primary_id,
)
from .executor import (
    OUTPUT_TAIL_BYTES,
    PIN_CHANGED_MARKER,
    RULE_REVOKED_MARKER,
    SEALED_MARKER,
    ExecutionResult,
    discard_job_tracking,
    execute,
    execute_background,
    execute_detached,
    inline_budget_s,
    job_result,
    validate_cwd,
    wait_for_job,
)
from .mcp_wrapper import TOOLS
from .models import (
    AddExtraPathDirRequest,
    AddExtraPathDirResponse,
    ApproveRequest,
    ApproveResponse,
    AuditRequest,
    AuditResponse,
    ClassifyRequest,
    ClassifyResponse,
    DenyBanInfo,
    DenyBansRequest,
    DenyBansResponse,
    ExecutePromptInfo,
    ExecutePromptState,
    ExecuteRequest,
    ExecuteResponse,
    ExtraPathDirInfo,
    ExtraPathDirsRequest,
    ExtraPathDirsResponse,
    GetPendingRequest,
    GetPendingResponse,
    HealthResponse,
    JobScopeHealth,
    ObserveRequest,
    ObserveResponse,
    PendingPromptDetail,
    RevokeDenyBanRequest,
    RevokeDenyBanResponse,
    RevokeExtraPathDirRequest,
    RevokeExtraPathDirResponse,
    RevokeScriptApprovalRequest,
    RevokeScriptApprovalResponse,
    ScriptApprovalInfo,
    ScriptApprovalsRequest,
    ScriptApprovalsResponse,
    ScriptChange,
    ShellKillRequest,
    ShellKillResponse,
    ShellMonitorRequest,
    ShellMonitorResponse,
    ShellStatusRequest,
    ShellStatusResponse,
    ShellWaitRequest,
    ShellWaitResponse,
)
from .normalizer import EMBEDDED_SUBSTITUTION, describe_template_scope, reuse_block_reason
from .persistence import (
    DEFAULT_DB_PATH,
    CatalogWriter,
    Persistence,
    PromotionRule,
    PromptChangedError,
    PromptClosedError,
    RoutineOutcome,
    RuleMatch,
    ScriptApprovalRule,
    TelemetryWriter,
    WaitSecretError,
    command_key,
    parse_time_bound,
)
from .persistence import secret_sha as _secret_sha
from .sandbox_config import SandboxState, sandbox_canary
from .seeds import DEFAULT_SEED_APPROVALS
from .shellprep import template_has_sentinel
from .unit_runner import resolve_max_detached

logger = logging.getLogger(__name__)

_BAD_TOKEN_DETAIL = (
    "invalid or expired approve_token (tokens are single-use, are bound "
    "to the exact command/cwd/agent of the original prompt, and expire; "
    "request a fresh prompt)"
)
_MISSING_WAIT_SECRET_DETAIL = (
    "approved, but this call did not carry the prompt's wait_secret: pass "
    "wait_secret=<the value returned when the prompt was created> (on this re-issue and "
    "on shell_wait). If your shell_execute tool has no wait_secret parameter, your MCP "
    "client's tool list is stale: reconnect shell-runner (/mcp -> shell-runner -> Reconnect)."
)
_WAIT_NO_SECRET_HINT = (
    " (no wait_secret was sent: pass the prompt's wait_secret; if shell_wait has no "
    "wait_secret parameter, reconnect shell-runner via /mcp)"
)

_db_path = os.environ.get("SHELL_RUNNER_DB", str(DEFAULT_DB_PATH))
db = Persistence(db_path=_db_path)
# issue #157: the executor reads the trusted PATH dirs from the DB on every check, so a dir
# added or revoked through another server on the shared DB applies without a restart
executor.set_extra_dir_provider(lambda: db.active_extra_path_dirs())

HEALTH_STATS_TIMEOUT_S = 2.0

_cleanup_task: asyncio.Task[None] | None = None
_sandbox_state: SandboxState | None = None  # set once at startup (issue #82)

# Serialises the detached-unit cap check with the spawn that makes it count.
_detach_lock = asyncio.Lock()

RETENTION_S = int(os.environ.get("SHELL_RUNNER_JOB_RETENTION_S", str(7 * 24 * 3600)))
DEFAULT_RETENTION_DAYS = 14


def resolve_shell_calls_retention_s(environ: Mapping[str, str]) -> float:
    """Effective retention in seconds for passive observed_externally rows in
    shell_calls; math.inf means keep forever. Audit rows (executed, denied,
    prompt_required, running) are never pruned, whatever this is set to.

    SHELL_RUNNER_RETENTION_DAYS (int days; 0 or negative = keep forever) wins.
    The legacy SHELL_CALLS_RETENTION_S (seconds) is honoured when the new
    variable is unset. Default: DEFAULT_RETENTION_DAYS days.
    """
    raw_days = environ.get("SHELL_RUNNER_RETENTION_DAYS")
    if raw_days is not None and raw_days.strip():
        try:
            days = int(raw_days)
        except ValueError:
            raise RuntimeError(
                f"SHELL_RUNNER_RETENTION_DAYS must be an integer, got {raw_days!r}"
            ) from None
        return days * 86400.0 if days > 0 else math.inf
    legacy = environ.get("SHELL_CALLS_RETENTION_S")
    if legacy is not None and legacy.strip():
        return float(int(legacy))
    return DEFAULT_RETENTION_DAYS * 86400.0


SHELL_CALLS_RETENTION_S = resolve_shell_calls_retention_s(os.environ)


def _validate_shell_calls_retention(shell_calls_retention_s: float, job_retention_s: float) -> None:
    """Fail loudly if SHELL_CALLS_RETENTION_S is shorter than RETENTION_S.

    jobs.telemetry_id references shell_calls(id) with no ON DELETE clause,
    and foreign_keys=ON, so pruning shell_calls rows still referenced by
    live job rows would raise 'FOREIGN KEY constraint failed' every cleanup
    cycle. This must never be silently clamped.
    """
    if shell_calls_retention_s < job_retention_s:
        raise RuntimeError(
            f"SHELL_CALLS_RETENTION_S ({shell_calls_retention_s}) must be >= "
            f"RETENTION_S ({job_retention_s}): jobs.telemetry_id references "
            "shell_calls(id) with no ON DELETE clause, and foreign_keys=ON, so "
            "pruning shell_calls rows still referenced by live job rows would "
            "raise 'FOREIGN KEY constraint failed' every cleanup cycle."
        )


_validate_shell_calls_retention(SHELL_CALLS_RETENTION_S, RETENTION_S)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _tail(path: str | None, max_bytes: int) -> str:
    """Read the last *max_bytes* bytes of a file, decoded as UTF-8."""
    if not path:
        return ""
    p = Path(path)
    if not p.exists():
        return ""
    size = p.stat().st_size
    with p.open("rb") as fh:
        if size > max_bytes:
            fh.seek(-max_bytes, 2)
        raw = fh.read()
    return raw.decode("utf-8", errors="replace")


# issue #42 — recognised SQLite busy-handler stderr markers. The sqlite3 CLI
# defaults busy_timeout to 0, so a concurrent writer (e.g. shell-runner's own
# TelemetryWriter) makes it fail immediately instead of waiting.
_SQLITE_BUSY_STDERR_MARKERS = ("database is locked", "database table is locked")


def _is_sqlite_busy_noop(exit_code: int, stderr: str) -> bool:
    """True when a command failed WITHOUT taking effect due to SQLite lock contention.

    This identifies a command that failed WITHOUT taking effect: SQLite's busy
    handler rejects the statement before applying it, so no row was read or
    written. That is worth reporting distinctly from an ordinary non-zero
    exit, where the command may have partially run or failed after mutating
    state.
    """
    if exit_code == 0:
        return False
    stderr_lower = stderr.lower()
    return any(marker in stderr_lower for marker in _SQLITE_BUSY_STDERR_MARKERS)


def _compute_duration_ms(job: dict) -> int | None:
    if job.get("finished_at") is None:
        return None
    try:
        start = datetime.fromisoformat(job["started_at"])
        end = datetime.fromisoformat(job["finished_at"])
        return int((end - start).total_seconds() * 1000)
    except (ValueError, TypeError):
        return None


RUNNER_MANIFEST_NOT_APPROVED = "runner_manifest_not_approved"
_MANIFEST_NOT_APPROVED_WHY = (
    "; a reusable approval exists for this command but not for this runner manifest "
    "(Makefile/pixi.toml/package.json ... is new or changed since it was approved): "
    "review the manifest, then approve_template/approve_verb extends the rule to it"
)


RULE_REVOKED = RULE_REVOKED_MARKER  # decision_path step: the approving rule was revoked
_RULE_REVOKED_WHY = (
    "; the approval rule that covered this command was revoked before it was dispatched "
    "(issue #156): it was not run. approve_once/approve_template/approve_verb/approve_script "
    "again if it should run"
)
_RULE_REVOKED_NOTE = (
    "The approval rule that covered this command was revoked before it was dispatched; "
    "the command was not run."
)
_RULE_RECHECK_ATTEMPTS = 3  # re-matches after an unrelated revocation, then fail closed


class _RuleRevokedError(Exception):
    """The persistent rule that approved a dispatch was revoked before the spawn (#156)."""


class _UnpinnableManifestError(Exception):
    """The runner's manifest cannot be pinned: no runner rule may be honoured."""


def _approval_rule(
    match: RuleMatch, outcome: str, epoch: int | None = None
) -> ApprovalRuleMatch | None:
    """The telemetry record of the rule row behind ``match`` (None: no row identified).

    epoch (issue #156): the rule epoch read before ``match`` was looked up.
    """
    if match.kind is None or match.rule_id is None or match.snapshot is None:
        return None
    return ApprovalRuleMatch(match.kind, match.rule_id, match.snapshot, outcome, epoch)


def _rule_columns(rule: ApprovalRuleMatch | None) -> dict[str, Any]:
    """shell_calls approval_rule_* column values (all None without a rule)."""
    return {
        "approval_rule_kind": rule.kind if rule else None,
        "approval_rule_id": rule.rule_id if rule else None,
        "approval_rule_text": rule.text if rule else None,
        "approval_rule_outcome": rule.outcome if rule else None,
    }


def _apply_template_approval(
    cls: ClassificationResult,
    agent_id: str,
    cwd: str,
    detach: bool = False,
    command: str = "",
) -> ClassificationResult:
    """Override classification tier via persisted approvals (template or verb+cwd).

    PRECEDENCE (issue #26 P2 Part C) — evaluated in this exact order:
      1. DENY (T0) always wins. If cls.command_tier is DENY, no promotion of
         any kind may ever be applied — this is a security invariant enforced
         unconditionally below, before any DB lookup. Neither exact-template
         nor verb+cwd promotion may ever elevate a denied command.
      2. Exact-template promotion (db.get_template_approved_tier) is checked
         first. Global approvals take precedence over agent-specific ones
         (handled inside get_template_approved_tier).
      3. Verb + cwd-prefix promotion (db.get_verb_approved_tier) is checked
         ONLY when the exact-template lookup misses. This collapses
         command-variant re-escalation: once a verb is approved for a cwd
         subtree, later argument variants of that verb no longer re-prompt
         just because their exact normalized template differs from the one
         that was originally approved.
      4. Catalog rule (the base classification cls already carries) applies
         when neither promotion hits.
      5. Whichever promotion applies (if any), the agent_cap PERMISSIVENESS
         cap-min formula (same as classify()'s step 6 / _cap_permissiveness)
         is re-applied so a promotion can never exceed what the calling agent
         is trusted for — this is why an AUTO_CAPPED agent can still only get
         APPROVE_ONCE for a command whose promoted tier exceeds its cap.

    The override only applies when the approved tier is strictly more
    permissive than the classified command_tier.

    Issue #98: for a runner command (`command` given), a rule row is honoured only if
    its manifest_pins cover the runner's current manifest hashes; otherwise the command
    falls through to normal classification (decision_path gets a marker).
    """
    # 1. DENY always wins — never consult or apply any promotion.
    if cls.command_tier == Tier.DENY:
        return cls

    # 1b. Path-guarded commands (redirect / broad grep, issue #75) share their
    # template with harmless in-cwd variants: only a one-shot token may run them.
    if cls.path_guarded:
        return cls

    # 1c. Inline code (`-c`, `source`) is never promotable, in any segment: rows
    # created while the shape was still T3 no longer apply.
    if cls.non_promotable:
        return cls

    # 1d. A detached run outlives the session and is bound to its own one-shot
    # approval: template / verb rows (granted for attached runs) never apply.
    if detach:
        return cls

    # 1e. A runner (make, pixi run, npm run, ...) is promoted only while its manifest
    # still has the hashes the rule was approved for (issue #98). None: no runner manifest.
    # The manifests are read lazily: only once a candidate rule row exists, and once.
    memo: list[dict[str, str] | None] = []

    def manifest() -> dict[str, str] | None:
        if not memo:
            pins = script_pin.manifest_pins(command, cwd) if command else None
            if isinstance(pins, str):  # UNPINNABLE: never honoured via a runner rule
                raise _UnpinnableManifestError
            memo.append(pins)
        return memo[0]

    # Read BEFORE the rules: a revocation after this read changes the epoch (issue #156).
    epoch = db.rule_epoch()
    try:
        # 2. Exact-template promotion first. A template with a leaked masking sentinel
        # would match a whole family of commands, so it never matches (issue #117).
        sentinel = template_has_sentinel(cls.template)
        if sentinel:
            match = RuleMatch(None)
        else:
            match = db.match_template_approval(cls.template, agent_id, manifest)
        promotion_label = "approved_template"
        first_blocked = match if match.manifest_blocked else None

        # 3. Verb + cwd-prefix promotion only when exact-template misses, and never for
        # a sentinel template: its masked part was never classified (issue #117).
        if match.tier is None and not sentinel:
            verb = cls.segments[0].segment.verb if cls.segments else ""
            if verb:
                match = db.match_verb_approval(verb, cwd, agent_id, manifest)
                promotion_label = "approved_verb"
                first_blocked = first_blocked or (match if match.manifest_blocked else None)
    except _UnpinnableManifestError:
        return cls

    approved_int = match.tier
    if approved_int is None:
        if first_blocked is not None:
            return dataclasses.replace(
                cls,
                decision_path=(*cls.decision_path, RUNNER_MANIFEST_NOT_APPROVED),
                approval_rule=_approval_rule(first_blocked, "manifest_not_approved"),
            )
        return cls

    approved_tier = Tier(approved_int)
    # Only override if approved tier is more permissive (higher PERMISSIVENESS value)
    if PERMISSIVENESS.get(approved_tier, 0) <= PERMISSIVENESS.get(cls.command_tier, 0):
        return cls

    # 5. Re-apply agent cap with the new command_tier (same formula as classifier.py)
    new_cmd_perm = PERMISSIVENESS[approved_tier]
    cap_perm = _cap_permissiveness(cls.agent_cap)
    new_final_tier = approved_tier if new_cmd_perm <= cap_perm else cls.agent_cap

    new_path = list(cls.decision_path) + [
        f"{promotion_label}_T{approved_int}: {cls.command_tier.name} -> {approved_tier.name}"
    ]
    if new_final_tier != approved_tier:
        new_path.append(f"agent cap applied: {approved_tier.name} -> {new_final_tier.name}")

    return dataclasses.replace(
        cls,
        tier=new_final_tier,
        command_tier=approved_tier,
        decision_path=tuple(new_path),
        approval_rule=_approval_rule(match, "honoured", epoch),
    )


# --- approve_script (issue #153) ------------------------------------------------------

SCRIPT_APPROVAL_CHANGED = "script_approval_content_changed"
_SCRIPT_CHANGED_WHY = (
    "; script changed since approval: an approve_script rule exists for this command's "
    "template, but not for the current path(s) and content of the script it runs (another "
    "realpath, e.g. another cwd, or a different sha256). Review the script, then "
    "approve_script again"
)
_SCRIPT_CHANGED_TAIL = (
    "; an approve_script rule exists for this command's template, but not for the current "
    "path(s) and content of the script it runs. Review the script, then approve_script again"
)
_WHY_NAMES = 3  # basenames listed in a script-change why before "+K"


def _plain(text: str) -> str:
    """`text` with lone surrogates (non-UTF-8 filename bytes) and control/unprintable characters
    written as backslash escapes, so a `why` built from a filename always serializes (#231)."""
    text = text.encode("utf-8", "backslashreplace").decode("utf-8")
    return "".join(
        c if c.isprintable() else (f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}")
        for c in text
    )


def _why_names(paths: list[str]) -> str:
    """Up to _WHY_NAMES sorted basenames, then " +K" for the rest."""
    names = sorted(_plain(p.rstrip("/").rsplit("/", 1)[-1] or p) for p in paths)
    text = ", ".join(names[:_WHY_NAMES])
    return f"{text} +{len(names) - _WHY_NAMES}" if len(names) > _WHY_NAMES else text


def _describe_script_diff(
    approval_id: int, stored: dict[str, str], pins: dict[str, str]
) -> str | None:
    """Why `pins` is not covered by approval `approval_id` (which pinned `stored`), or None
    when nothing differs. A same-path sha256 difference is "content changed"; otherwise the
    approval simply covers other script path(s)."""
    changed, added, removed = _script_diff(pins, stored)
    if changed:
        text = f"content changed since approval #{approval_id} ({_why_names(changed)})"
        return f"{text}, and a new script path ({_why_names(added)})" if added else text
    if added or removed:
        covered = list(_split_pins(stored)[0])
        return f"different script path (approved #{approval_id} covers {_why_names(covered)})"
    return None


@dataclasses.dataclass(frozen=True)
class _RuleSnapshot:
    """The approve_script rule a prompt's wording is built from, read BEFORE the prompt is
    committed so the text never waits on the database or filesystem afterwards (#231)."""

    approval_id: int
    stored: dict[str, str]


_WHY_LOOKUP_TIMEOUT_S = 2.0  # bound on the pre-commit wording lookup; slower: generic text


def _snapshot_rule(
    template: str, pins: dict[str, str], source_prompt_id: str | None = None
) -> _RuleSnapshot | None:
    """The rule to describe: the one created by `source_prompt_id` when given (the consumed
    approval of a re-prompt), else the nearest active rule of `template`. None when there is
    none or any error. Text only, never a decision input. Blocking: run in a thread."""
    try:
        if source_prompt_id is not None:
            row = db.script_approval_of_prompt(source_prompt_id)
            stored = _stored_paths(row["script_paths"]) if row else None
            return _RuleSnapshot(int(row["id"]), stored) if row and stored else None
        rules = db.active_script_approvals(template)
        nearest = _nearest_rule(pins, rules) if rules else None
        return _RuleSnapshot(int(nearest[0]["id"]), nearest[1]) if nearest else None
    except Exception as exc:
        logger.warning("script change wording lookup failed: %r", exc)
        return None


async def _script_why_snapshot(
    template: str, approval_paths: str | None, source_prompt_id: str | None = None
) -> _RuleSnapshot | None:
    """_snapshot_rule off the event loop and bounded by _WHY_LOOKUP_TIMEOUT_S (None on timeout)."""
    pins = _stored_paths(approval_paths)
    if not pins:
        return None
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_snapshot_rule, template, pins, source_prompt_id),
            _WHY_LOOKUP_TIMEOUT_S,
        )
    except Exception as exc:
        logger.warning("script change wording lookup skipped: %r", exc)
        return None


def _script_changed_detail(snap: _RuleSnapshot | None, pins: dict[str, str] | None) -> str | None:
    """Why the snapshotted rule does not cover `pins` (None: cannot tell). No I/O."""
    if snap is None or not pins:
        return None
    try:
        return _describe_script_diff(snap.approval_id, snap.stored, pins)
    except Exception as exc:
        logger.warning("script change wording failed: %r", exc)
        return None


def _script_changed_why(snap: _RuleSnapshot | None, pins: dict[str, str] | None) -> str:
    """The `why` suffix of a prompt whose template has a script rule that no longer matches."""
    detail = _script_changed_detail(snap, pins)
    return f"; not approved: {detail}{_SCRIPT_CHANGED_TAIL}" if detail else _SCRIPT_CHANGED_WHY


def _approval_pin_full(
    command: str, cwd: str, detach: bool
) -> tuple[str | None, str | None, str | None]:
    """(approve_script pin, its {realpath: sha256} JSON, why it is UNPINNABLE) recorded on a
    new prompt. Blocking: run in a thread.

    The pin is None: nothing to pin, a detached run, or an env-altering command (never
    script-approvable). UNPINNABLE: the command runs a script whose content cannot be bound.
    The JSON map is set only for a usable pin; it is what the approver is shown. The reason
    (display only, #248) comes from the same analysis, so /pending never re-analyzes.
    """
    if detach or script_pin.env_altering_reason(command) is not None:
        return None, None, None
    pin = script_pin.approval_pin(command, cwd)
    if pin is None:
        return None, None, None
    if not script_pin.approval_pin_usable(pin):
        return script_pin.UNPINNABLE, None, pin.reason or script_pin.UNPIN_REASON_GENERIC
    return pin.sha256, pin.paths_json, None


def _approval_pin_state(command: str, cwd: str, detach: bool) -> tuple[str | None, str | None]:
    """(approve_script pin, its {realpath: sha256} JSON) recorded on a new prompt."""
    return _approval_pin_full(command, cwd, detach)[:2]


def _approval_pin_sha(command: str, cwd: str, detach: bool) -> str | None:
    """The approve_script pin recorded on a new prompt (see _approval_pin_state)."""
    return _approval_pin_state(command, cwd, detach)[0]


def _stored_unpin_reason(
    detach: bool, cls: ClassificationResult, pin_reason: str | None
) -> str | None:
    """The display reason stored with a prompt whose script approval is withheld because the
    script cannot be bound (#248): the pin analysis' reason, or a generic one for a command
    the classifier already found unpinnable. None otherwise."""
    if detach:
        return None
    if pin_reason:
        return pin_reason
    return script_pin.UNPIN_REASON_GENERIC if cls.script_unpinnable else None


def _untrusted_dirs_for(command: str, cwd: str, no_pin: bool) -> list[str] | None:
    """The untrusted spawn PATH dirs that are the ONLY thing keeping approve_script from
    `command` (issue #157), else None: a command that is not otherwise script-approvable
    (`no_pin`, another env reason, no usable script pin) gets none. Blocking: run in a thread."""
    if no_pin:
        return None
    dirs = executor.untrusted_path_dirs()
    if not dirs or script_pin.env_altering_reason(command, check_untrusted_path=False):
        return None
    pin = script_pin.approval_pin(command, cwd)
    if pin is None or not script_pin.approval_pin_usable(pin):
        return None
    return dirs


def _script_approval_refusal(cls: ClassificationResult) -> str | None:
    """Why no script approval may cover this classified command (None: one may)."""
    if Tier.DENY in (cls.command_tier, cls.tier):
        return "the command is denied, and an approval never lifts a deny"
    if cls.path_guarded:
        return (
            "the command redirects outside the cwd or searches a broad/credential path, "
            "so only a one-shot approval may run it"
        )
    if cls.script_unpinnable:
        return "the content of the script it runs cannot be bound (unpinnable)"
    if cls.non_durable_reason:
        return f"non_durable: {cls.non_durable_reason}; approve_once only (issue #98)"
    if template_has_sentinel(cls.template):
        return "the template embeds a masked variable or substitution (issue #117)"
    return None


def _no_script_pin(req: ExecuteRequest, cls: ClassificationResult) -> bool:
    """Whether no approve_script pin may be recorded on this command's prompt.

    A prompt that no script approval can cover (detached, denied, path-guarded,
    unpinnable, non-durable, sentinel template) records no pin, so the approver UI never
    offers a Script action the server would refuse.
    """
    return req.detach or _script_approval_refusal(cls) is not None


_ScriptMatch = tuple[int, tuple[str, dict[str, str]] | None]


def _stored_paths(raw: str | None) -> dict[str, str] | None:
    """A rule's script_paths JSON as a {realpath: sha256} map; None when malformed."""
    try:
        paths = json.loads(raw or "")
    except ValueError:
        return None
    return paths if isinstance(paths, dict) else None


def _match_script_approval(template: str, command: str, cwd: str) -> _ScriptMatch | None:
    """Execution-time lookup of an approve_script rule. Blocking: run in a thread.

    None: no active rule for the template (nothing is hashed). (id, (sha256, paths)): the
    rule whose stored {realpath: sha256} map equals the command's current pin exactly, so
    the same content at another path or under another cwd never matches. (id, None): the
    template has rules, but none for the current script path(s) and content; id is the
    newest of them.
    """
    rows = db.active_script_approvals(template)
    if not rows:
        return None
    pin = script_pin.approval_pin(command, cwd)
    if pin is not None and script_pin.approval_pin_usable(pin):
        for row in rows:
            if row["pin_sha256"] == pin.sha256 and _stored_paths(row["script_paths"]) == pin.paths:
                return int(row["id"]), (pin.sha256, pin.paths)
    return int(rows[0]["id"]), None


async def _apply_script_approval(
    req: ExecuteRequest,
    cls: ClassificationResult,
    telemetry_writer: TelemetryWriter | None,
    catalog_writer: CatalogWriter | None,
    t0: float,
) -> ExecuteResponse | ClassificationResult:
    """Run a prompting command that an approve_script rule covers.

    Returns the dispatch response when a rule matches the template and the current script
    pin. Otherwise returns the classification for the normal prompt, marked (decision path
    and approval_rule) when the template has rules but the script content changed. Deny,
    path-guarded, detached, unpinnable and non-durable commands never match, and the agent
    cap bounds the result like any promotion (to AUTO_CAPPED).
    """
    if req.detach or _script_approval_refusal(cls) is not None:
        return cls
    if await asyncio.to_thread(script_pin.env_altering_reason, req.command) is not None:
        return cls  # env prefixes / env-style wrappers are never looked up
    if PERMISSIVENESS[Tier.AUTO_CAPPED] > _cap_permissiveness(cls.agent_cap):
        return cls
    epoch = await asyncio.to_thread(db.rule_epoch)  # before the rules are read (issue #156)
    found = await asyncio.to_thread(_match_script_approval, cls.template, req.command, req.cwd)
    if found is None:
        return cls
    approval_id, pinned = found
    # Re-check path(s) and content right before dispatch, as an approve_once run does. The
    # stats of the descriptors it hashed are re-checked after the spawn (_pin_guard).
    stats: script_pin.StatMap = {}
    paths: dict[str, str] = {}
    if pinned is None or not await asyncio.to_thread(
        script_pin.approval_pin_matches, req.command, req.cwd, pinned[0], pinned[1], stats, paths
    ):
        return dataclasses.replace(
            cls,
            decision_path=(*cls.decision_path, SCRIPT_APPROVAL_CHANGED),
            approval_rule=ApprovalRuleMatch("script", approval_id, cls.template, "script_changed"),
        )
    try:
        return await _dispatch_approved(
            req,
            _DispatchContext(
                template=cls.template,
                command_tier=int(cls.command_tier),  # the pre-approval classification
                final_tier=int(Tier.AUTO_CAPPED),
                matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
                matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
                decision_path=[
                    *cls.decision_path,
                    f"approved_script #{approval_id}: {cls.command_tier.name} -> AUTO_CAPPED",
                ],
                normalizer_warnings=list(cls.normalizer_warnings),
                protected_path_match=cls.protected_path_json,
                flagged=int(cls.flagged),
                approval_rule=ApprovalRuleMatch(
                    "script", approval_id, cls.template, "honoured", epoch
                ),
                script_stats=stats,
                script_paths=paths,
                flag_notes=cls.flag_notes,
            ),
            telemetry_writer,
            catalog_writer,
            t0,
        )
    except _RuleRevokedError:
        return dataclasses.replace(cls, decision_path=(*cls.decision_path, RULE_REVOKED))


# Bounds of the read-only /classify script preview (issue #247): it runs in the shared classify
# pool, so it reads little, stops on its own well before the pool timeout, and gives up
# ("unknown") rather than work on.
PREVIEW_MAX_ROWS = 16
PREVIEW_MAX_BYTES = 8 << 20
PREVIEW_DEADLINE_S = 2.0


def _script_approval_preview(
    cls: ClassificationResult, command: str, cwd: str
) -> tuple[ClassificationResult, str | None, int | None]:
    """Read-only /classify preview of _apply_script_approval (issue #247). Blocking.

    ADVISORY: "would_auto_run" means a script rule for the template matches the current pin
    (the rule is still active when read back). /execute can still refuse or prompt for
    reasons outside the preview: an unspent one-shot grant for the same call is consumed
    first (and needs its wait_secret), detach=true, a cap or ban that changes before the
    call, or a pre-spawn re-check failing. Nothing is executed to find out.

    Same refusal gates and the same rule match as /execute, but the pin is computed without
    the `python -m` module probe (that state reports "unknown"), within PREVIEW_MAX_ROWS rules,
    PREVIEW_MAX_BYTES bytes read and PREVIEW_DEADLINE_S seconds; past a bound the state is
    "unknown" (fail closed, no promotion). Returns (cls, state, rule id); cls is promoted to
    AUTO_CAPPED only on a match. Commands that do not prompt, or have no rule rows, are
    untouched (nothing is hashed without rows). The caller applies it only to commands that
    no deny, ban or cwd refusal covers.
    """
    if cls.tier not in (Tier.APPROVE_ONCE, Tier.ALWAYS_APPROVE):
        return cls, None, None
    if _script_approval_refusal(cls) is not None or script_pin.env_altering_reason(command):
        return cls, None, None
    if PERMISSIVENESS[Tier.AUTO_CAPPED] > _cap_permissiveness(cls.agent_cap):
        return cls, None, None
    rows = db.active_script_approvals(cls.template, limit=PREVIEW_MAX_ROWS + 1)
    if not rows:
        return cls, None, None
    if len(rows) > PREVIEW_MAX_ROWS:
        return cls, "unknown", None
    try:
        with script_pin.preview_bound(PREVIEW_DEADLINE_S, PREVIEW_MAX_BYTES):
            pin = script_pin.approval_pin(command, cwd, probe_modules=False)
    except (script_pin.ModuleProbeSkippedError, script_pin.PreviewBoundError):
        return cls, "unknown", int(rows[0]["id"])
    if pin is not None and script_pin.approval_pin_usable(pin):
        for row in rows:
            if row["pin_sha256"] == pin.sha256 and _stored_paths(row["script_paths"]) == pin.paths:
                if not db.rule_still_active("script", int(row["id"])):
                    return cls, "unknown", None  # revoked since the rows were read
                promoted = dataclasses.replace(cls, tier=Tier.AUTO_CAPPED)
                return promoted, "would_auto_run", int(row["id"])
    return cls, "script_changed", int(rows[0]["id"])


def _unpinnable_once(prompt: dict) -> bool:
    """Whether a consumed approval is an approve_once of a prompt stored as unpinnable
    (issue #177): the approver allowed one run knowing its content is not bound."""
    return (
        prompt.get("approve_decision") == "approve_once"
        and prompt.get("script_sha256") == script_pin.UNPINNABLE
    )


def _approved_pin_unchanged(
    command: str,
    cwd: str,
    prompt: dict,
    stats_out: script_pin.StatMap | None = None,
    paths_out: dict[str, str] | None = None,
) -> bool:
    """Whether a consumed approval's command still matches its pin(s). Blocking.

    An approve_script prompt is also rechecked against its own pin, which may cover the
    file a bare / trusted-dir head runs (issue #153); `stats_out` then receives the stats of
    the descriptors that pin was hashed from (re-checked after the spawn).
    """
    if not script_pin.pin_unchanged(command, cwd, prompt.get("script_sha256")):
        return False
    if prompt.get("approve_decision") != "approve_script":
        return True
    if script_pin.env_altering_reason(command) is not None:
        return False  # e.g. a trusted PATH dir was revoked since the approval (issue #157)
    return script_pin.approval_pin_matches(
        command, cwd, prompt.get("script_approval_sha256"), None, stats_out, paths_out
    )


def _store_dir() -> str:
    """The script store of the current database (a sibling of the DB file, issues #158/#160)."""
    return script_store.store_dir_for(db.db_path)


def _store_approved_script(command: str, cwd: str, pin: script_pin.ScriptPin) -> str | None:
    """approve_script: copy the script a stored-copy run executes into the store. Blocking.

    None: stored, or the command has no stored-copy shape (it runs detect-only). Otherwise why
    the copy could not be made; the approval is then refused (no silent detect-only fallback).
    """
    try:
        plan = script_pin.seal_plan(command, cwd, pin, store_dir=_store_dir())
    except Exception as exc:
        logger.exception("seal_plan failed at approval; nothing was approved")
        return f"the stored-copy plan for this command could not be built ({exc})"
    if plan is None:
        return None
    try:
        executor.store_script(plan)
    except executor.SealMismatchError as exc:
        return f"script changed while it was being approved ({exc})"
    except Exception as exc:
        logger.exception("could not write the approved script copy to %s", plan.store_path)
        return f"the approved script copy could not be written to the script store ({exc})"
    return None


def _gc_script_store() -> None:
    """Delete the store entries no unrevoked script rule pins (two rules with the same digest
    share an entry). Blocking; never raises: a failure is logged and nothing is deleted."""
    try:
        referenced: set[str] = set()
        for row in db.list_script_approvals():
            if not row["active"]:
                continue  # superseded by a later decision: it cannot run, so it needs no copy
            referenced.update(str(v) for v in (_stored_paths(row["script_paths"]) or {}).values())
        removed = script_store.collect_garbage(_store_dir(), referenced)
    except Exception:
        logger.exception("script store garbage collection failed")
        return
    if removed:
        logger.info("script store: removed %d unreferenced file(s)", removed)


# An entry kept past its revocation because a run was still using it is collected when the last
# such run ends. Detached (systemd) units never run from a store entry: execute_detached takes
# no seal, so they execute the original script path and need no hold.
script_store.set_idle_hook(_gc_script_store)


async def _script_approval_rule(
    req: ApproveRequest, prompt: dict | None, approver: str
) -> ScriptApprovalRule:
    """Validate an approve_script decision and build its rule (issue #153).

    Never downgrades: anything that cannot be script-approved is refused (400) with the
    reason, and nothing is recorded. The pin is computed afresh and must equal the one
    recorded on the prompt, so the approver approved exactly the content it binds.
    """
    if prompt is None:
        raise HTTPException(status_code=404, detail=f"prompt {req.prompt_id} not found")

    def refuse(why: str) -> HTTPException:
        return HTTPException(
            status_code=400, detail=f"approve_script refused: {why}; nothing was approved"
        )

    if prompt["detach"]:
        raise refuse("detach=true runs are bound to their own one-shot approval")
    env_reason = await asyncio.to_thread(script_pin.env_altering_reason, prompt["raw_cmd"])
    if env_reason is not None and env_reason.startswith(script_pin.UNTRUSTED_PATH_REASON_PREFIX):
        raise refuse(
            f"{env_reason}: executables there are never pinned; trust the dir via the "
            "banner's Trust PATH dir action, or use approve_once"
        )
    if env_reason is not None:
        raise refuse(
            f"{env_reason}: env assignments and env/exec-style wrappers can change which "
            "file runs while the template stays the same; use approve_once"
        )
    cls = await offload.classify_async(prompt["raw_cmd"], prompt["cwd"], prompt["agent_id"])
    reason = _script_approval_refusal(cls)
    if reason is not None:
        raise refuse(reason)
    pin = await asyncio.to_thread(script_pin.approval_pin, prompt["raw_cmd"], prompt["cwd"])
    if pin is None:
        raise refuse(
            "the command runs no script file that can be pinned (system binaries under /usr, "
            "/bin or /sbin are never script-approvable); use approve_once"
        )
    if not script_pin.approval_pin_usable(pin):
        raise refuse("the script's content cannot be bound (unpinnable, missing or unreadable)")
    if prompt.get("script_approval_sha256") is None:
        raise refuse(
            "the prompt recorded no script pin (it predates approve_script); re-run the "
            "command for a fresh prompt"
        )
    if pin.sha256 != prompt.get("script_approval_sha256"):
        raise refuse(
            "script changed since the prompt was created (its sha256 differs from the one "
            "recorded on the prompt); re-run the command for a fresh prompt"
        )
    store_failure = await asyncio.to_thread(
        _store_approved_script, prompt["raw_cmd"], prompt["cwd"], pin
    )
    if store_failure is not None:
        raise refuse(store_failure)
    return ScriptApprovalRule(
        pin.sha256,
        pin.paths_json,
        approver,
        prior_decision=prompt.get("approve_decision"),
        check_prior=True,
    )


async def _reconcile_units() -> None:
    """Settle running kind='unit' rows against systemd. Never raises: a failure is
    logged and retried on the next tick."""
    try:
        changed = await executor.reconcile_units(db)
        if changed:
            logger.info("Reconciled %d detached unit job(s)", changed)
    except Exception:
        logger.exception("Error during unit reconcile")


async def _periodic_cleanup(interval_s: int = 60) -> None:
    """Reconcile unit jobs, delete expired pending prompts and stale jobs every
    *interval_s* seconds."""
    while True:
        await asyncio.sleep(interval_s)
        await _reconcile_units()
        try:
            # Decided prompts (they carry approver_agent_id) are kept forever:
            # the audit rows they explain are never pruned either.
            removed_prompts = await asyncio.to_thread(db.cleanup_expired_prompts, None)
            if removed_prompts:
                logger.debug("Cleaned up %d expired pending prompt(s)", removed_prompts)
        except Exception:
            logger.exception("Error during periodic prompt cleanup")
        try:
            removed_jobs = await asyncio.to_thread(db.cleanup_old_jobs, RETENTION_S)
            for job in removed_jobs:
                for file_path in (job.get("stdout_path"), job.get("stderr_path")):
                    if file_path and Path(file_path).exists():
                        try:
                            Path(file_path).unlink()
                        except OSError:
                            pass
                job_dir = Path(job["stdout_path"]).parent if job.get("stdout_path") else None
                if job_dir and job_dir.exists():
                    try:
                        job_dir.rmdir()
                    except OSError:
                        pass
            if removed_jobs:
                logger.debug("Cleaned up %d stale job(s)", len(removed_jobs))
        except Exception:
            logger.exception("Error during periodic job cleanup")
        if math.isinf(SHELL_CALLS_RETENTION_S):
            continue  # keep-forever: nothing to prune
        try:
            removed_shell_calls = await asyncio.to_thread(
                db.cleanup_old_shell_calls, SHELL_CALLS_RETENTION_S
            )
            if removed_shell_calls:
                logger.debug("Cleaned up %d stale shell_calls row(s)", removed_shell_calls)
        except Exception:
            logger.exception("Error during periodic shell_calls cleanup")


def _on_sighup() -> None:
    """Reload cwd roots on SIGHUP without restarting the server."""
    roots = executor.reload_cwd_roots()
    logger.info("reloaded cwd-roots: %s", [str(r) for r in roots])


_NO_DECISIONS = "nobody can approve, deny or revoke until it is fixed (#183)"


async def _start_decision_socket(application: FastAPI) -> decide_server.DecisionHandle | None:
    """Serve the human-only decision routes on the unix socket (#183). Never fatal: without
    the socket the server still runs, but decisions fail closed (TCP answers 403)."""
    try:
        path = decide_path.socket_path()
        peer_auth.allowed_units()  # a bad allowlist refuses the socket
    except ValueError as exc:
        logger.error("decision socket not started: %s; %s", exc, _NO_DECISIONS)
        return None
    if path is None:
        logger.warning(
            "decision socket disabled (%s=off); %s", decide_path.SOCKET_ENV, _NO_DECISIONS
        )
        return None
    try:
        handle = await decide_server.start(cast(decide_server.ASGIApp, application), path)
    except (decide_server.DecideSocketError, OSError) as exc:
        logger.error("decision socket %s not started: %s; %s", path, exc, _NO_DECISIONS)
        return None
    application.state.decide_server = handle
    return handle


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncGenerator[None, None]:
    global _cleanup_task, _sandbox_state
    logger.info(
        "observed_externally retention: %s (executed/denied/prompt_required/running "
        "audit rows are never pruned)",
        "keep forever"
        if math.isinf(SHELL_CALLS_RETENTION_S)
        else f"{SHELL_CALLS_RETENTION_S / 86400:g} days ({SHELL_CALLS_RETENTION_S:g}s)",
    )
    cleanup_task = _cleanup_task = asyncio.create_task(_periodic_cleanup())
    lag_task = asyncio.create_task(offload.lag_monitor())
    loop = asyncio.get_running_loop()
    # The outer finally covers every startup step, so a startup failure cannot leak the tasks.
    try:
        # Register SIGHUP handler for live cwd-roots reload (Linux only).
        try:
            loop.add_signal_handler(signal.SIGHUP, _on_sighup)
        except (NotImplementedError, AttributeError):
            logger.debug("SIGHUP not supported on this platform; skipping signal handler")

        if os.environ.get("SHELL_RUNNER_LOAD_SEED_APPROVALS", "1") != "0":
            n = await asyncio.to_thread(db.seed_approvals, DEFAULT_SEED_APPROVALS)
            if n > 0:
                logger.info("Seeded %d approval template(s) into template_approvals", n)

        telemetry_writer = TelemetryWriter(db)
        await telemetry_writer.start()
        application.state.telemetry_writer = telemetry_writer

        catalog_writer = CatalogWriter(db)
        await catalog_writer.start()
        application.state.catalog_writer = catalog_writer

        orphaned = await asyncio.to_thread(monitor.reconcile_orphans, db)
        if orphaned:
            logger.info("Marked %d orphaned monitor job(s) killed (server_restarted)", orphaned)
        await asyncio.to_thread(job_scope.mode)  # run the blocking scope probe off the event loop
        stale = await asyncio.to_thread(executor.reconcile_process_jobs, db)
        if stale:
            logger.info("Marked %d orphaned background job(s) killed (server_restarted)", stale)
        await _reconcile_units()  # detached units survive restarts; settle any that finished
        await asyncio.to_thread(_gc_script_store)  # copies of rules revoked while it was down

        _sandbox_state = sandbox_canary()
        if _sandbox_state == "absent":
            logger.warning(
                "sandbox not enforced on this process (/ is writable); "
                "install scripts/shell-runner.service.d/sandbox.conf (issue #82)"
            )

        decide_handle = await _start_decision_socket(application)
        try:
            yield
        finally:
            if decide_handle is not None:
                await decide_server.stop(decide_handle)
            await monitor.shutdown()
            await telemetry_writer.stop()
            await catalog_writer.stop()
            db.close()
    finally:
        for task in (cleanup_task, lag_task):
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        _cleanup_task = None
        offload.shutdown_executor()

        try:
            loop.remove_signal_handler(signal.SIGHUP)
        except (NotImplementedError, AttributeError):
            pass


app = FastAPI(title="shell-runner", version="0.1.0", lifespan=_lifespan)

_CLASSIFY_TIMEOUT_DETAIL = "classification timed out; retry"


@app.exception_handler(offload.OffloadTimeout)
async def _offload_timeout_handler(_request: Request, _exc: offload.OffloadTimeout) -> JSONResponse:
    """Fail closed: a classification that timed out never executes or approves anything."""
    return JSONResponse(status_code=503, content={"detail": _CLASSIFY_TIMEOUT_DETAIL})


def _inline_budget_divert_note(*, budget: int, job_id: str, timeout_s: int) -> str:
    """Factual note (issue #46) for a request diverted to the background job
    path after outliving the inline budget. Like approval_note (issue #42),
    this must never propose an alternative command or any way around a gate
    — it only reports what happened.
    """
    return (
        f"Command was still running after the {budget}s inline budget, so it was moved to "
        f"the background instead of being killed mid-run (issue #46). It is still running "
        f"as job {job_id} — poll shell_status(job_id) for output. Its own timeout_s="
        f"{timeout_s} still applies."
    )


async def _close_unstarted_row(
    pending: asyncio.Future[None],
    telemetry_id: str,
    t0: float,
    decision_path: list[str] | None,
) -> None:
    """Close the shell_calls row of a call that never reached a watcher: wait until its audit
    insert (`pending`, possibly still in flight after a cancellation) settled, then finalize it
    as failed. Shielded; a no-op when the row is missing or something closed it already."""
    with contextlib.suppress(BaseException):
        await asyncio.shield(pending)
    with contextlib.suppress(Exception):
        await asyncio.shield(
            asyncio.to_thread(
                db.finalize_call,
                telemetry_id,
                decision="failed",
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=int((time.monotonic() - t0) * 1000),
                decision_path=decision_path,
                only_if_running=True,
                append_path=None if decision_path is not None else ("start_failed",),
            )
        )


async def _prewrite_inline_budget_telemetry(
    *,
    req: ExecuteRequest,
    telemetry_id: str,
    telemetry_writer: TelemetryWriter | None,
    catalog_writer: CatalogWriter | None,
    normalized_template: str,
    command_tier: int,
    final_tier: int,
    catalog_tier: int,
    matched_rule_pattern: str | None,
    matched_rule_category: str | None,
    decision_path: list[str],
    duration_ms: int,
    protected_path_match: str | None = None,
    flagged: int = 0,
    approval_rule: ApprovalRuleMatch | None = None,
) -> None:
    """Write the shell_calls row for telemetry_id BEFORE a call to
    _run_with_inline_budget may reach execute_background() (issue #46).

    jobs.telemetry_id references shell_calls(id), and Persistence opens every
    connection with PRAGMA foreign_keys=ON — checked immediately, not
    deferred — so execute_background()'s create_job() would raise
    IntegrityError if the parent shell_calls row did not already exist yet.
    A second INSERT for the same telemetry_id would violate shell_calls'
    primary key, so this is the only INSERT for telemetry_id on a request
    whose timeout_s exceeds the inline budget. It is no longer the only
    telemetry *write*, though: if the command goes on to finish within the
    budget after all (i.e. it was never actually diverted to a background
    job), the caller reconciles this row via Persistence.finalize_call with
    the real decision/exit_code/bytes/duration. The row is left permanently
    decision="running" only when the command is genuinely still running as a
    background job — the same convention already used by this file's
    run_in_background/output_mode="file" dispatch paths, where the jobs table
    (not shell_calls) is the authoritative source of the terminal outcome.
    """
    if telemetry_writer is not None:
        await telemetry_writer.submit(
            call_id=telemetry_id,
            agent_id=req.agent_id,
            cwd=req.cwd,
            raw_cmd=req.command,
            normalized_template=normalized_template,
            command_tier=command_tier,
            final_tier=final_tier,
            decision="running",
            matched_rule_pattern=matched_rule_pattern,
            matched_rule_category=matched_rule_category,
            exit_code=None,
            stdout_bytes=0,
            stderr_bytes=0,
            duration_ms=duration_ms,
            decision_path=decision_path,
            normalizer_warnings=[],
            protected_path_match=protected_path_match,
            flagged=flagged,
            **_rule_columns(approval_rule),
            wait=True,
        )
    else:
        await asyncio.to_thread(
            db.record_call,
            call_id=telemetry_id,
            agent_id=req.agent_id,
            cwd=req.cwd,
            raw_cmd=req.command,
            normalized_template=normalized_template,
            command_tier=command_tier,
            final_tier=final_tier,
            decision="running",
            matched_rule_pattern=matched_rule_pattern,
            matched_rule_category=matched_rule_category,
            exit_code=None,
            stdout_bytes=0,
            stderr_bytes=0,
            duration_ms=duration_ms,
            decision_path=decision_path,
            normalizer_warnings=[],
            protected_path_match=protected_path_match,
            flagged=flagged,
            **_rule_columns(approval_rule),
        )
    if catalog_writer is not None:
        await catalog_writer.submit(
            template=normalized_template,
            agent_id=req.agent_id,
            current_tier=catalog_tier,
            was_denied=False,
        )
    else:
        await asyncio.to_thread(
            db.upsert_template,
            template=normalized_template,
            agent_id=req.agent_id,
            current_tier=catalog_tier,
            was_denied=False,
        )


async def _run_with_inline_budget(
    *,
    req: ExecuteRequest,
    telemetry_id: str,
    pin_guard: Callable[[], bool] | None = None,
    epoch_guard: Callable[[], bool] | None = None,
    seal_kwargs: Mapping[str, Any] | None = None,
) -> tuple[ExecutionResult | None, str | None]:
    """Run req, diverting to the background job path if it would outlive the
    inline budget (issue #46).

    Returns (result, None) if it finished within the budget, or (None, job_id)
    if it was diverted and is still running.

    Callers whose req.timeout_s exceeds the inline budget MUST already have a
    shell_calls row committed for telemetry_id before calling this function
    (see _prewrite_inline_budget_telemetry) — execute_background() below
    creates a jobs row with an immediate FK on shell_calls(id).

    A true inline run cancelled meanwhile (the client went away) cancels its launch: the
    worker thread may still be running, but it never releases the payload afterwards.
    """
    budget = inline_budget_s()
    if budget <= 0 or req.timeout_s <= budget:
        guard_kwargs: dict[str, Any] = {}
        if pin_guard is not None:
            guard_kwargs["pin_guard"] = pin_guard
        if epoch_guard is not None:
            guard_kwargs["epoch_guard"] = epoch_guard
        guard_kwargs.update(seal_kwargs or {})
        gate = job_scope.ReleaseGate()
        try:
            return (
                await asyncio.to_thread(
                    execute,
                    command=req.command,
                    cwd=req.cwd,
                    timeout_s=req.timeout_s,
                    cancel=gate,
                    **guard_kwargs,
                ),
                None,
            )
        except asyncio.CancelledError:
            gate.cancel()
            raise
    job_id = await execute_background(
        command=req.command,
        cwd=req.cwd,
        timeout_s=req.timeout_s,
        telemetry_id=telemetry_id,
        agent_id=req.agent_id,
        persistence=db,
        track_completion=True,
        pin_guard=pin_guard,
        epoch_guard=epoch_guard,
        **(seal_kwargs or {}),
    )
    try:
        finished = await wait_for_job(job_id, budget)
    finally:
        discard_job_tracking(job_id)
    if not finished:
        return None, job_id
    result = job_result(job_id=job_id, persistence=db)
    if result is None:
        return None, job_id
    return result, None


_UNPINNABLE_MESSAGE = (
    "script or executable path can't be pinned; rerun with a literal script path or "
    "executable path "
    "(no variables, globs, command substitution or unidentified stdin producer; the "
    "file must be readable, regular, and within the supported size limit): the command "
    "runs code whose content cannot be bound to an approval (issue #95)"
)


_UNPINNABLE_ONCE_WHY = (
    "; UNPINNABLE: the script content cannot be bound, so only approve_once (one "
    "unbound run) or deny is available; template, verb and script approvals are refused"
)


_REPROMPT_TAIL = (
    "; the earlier approval is consumed and the command was NOT executed. A human must "
    "review the script and approve again in the desktop banner or web UI"
)


def _reprompt_changed_why(snap: _RuleSnapshot | None, pins: dict[str, str] | None) -> str:
    """`why` of the replacement prompt: the split-based wording when the consumed approval's
    own rule was snapshotted, else the generic text. Text only, no I/O."""
    detail = _script_changed_detail(snap, pins)
    if detail is None:
        detail = (
            "the script this command runs changed (or is missing/unreadable) since it was approved"
        )
    else:
        detail = f"not approved: {detail}"
    return f"{detail}{_REPROMPT_TAIL}"


async def _reprompt_script_changed(
    req: ExecuteRequest, cls: ClassificationResult, t0: float, prompt: dict | None = None
) -> ExecuteResponse:
    """Refuse an approved script run whose script changed since approval (issue #95).

    The approval stays consumed (never restored: a mismatch burns it). A fresh
    pending prompt for the same command, pinned to the script's current content,
    is created so the approver can review the new content.
    """
    pin = await asyncio.to_thread(script_pin.compute_pin, req.command, req.cwd)
    approval_sha, approval_paths, pin_reason = await asyncio.to_thread(
        _approval_pin_full, req.command, req.cwd, _no_script_pin(req, cls)
    )
    unpin_reason = _stored_unpin_reason(req.detach, cls, pin_reason)
    untrusted_dirs = await asyncio.to_thread(
        _untrusted_dirs_for, req.command, req.cwd, _no_script_pin(req, cls)
    )
    # the wording is built from state read here, before the prompt is committed (#231)
    why_snap = None
    if prompt is not None and prompt.get("approve_decision") == "approve_script":
        why_snap = await _script_why_snapshot(cls.template, approval_paths, prompt.get("id"))
    # the ban check is the last thing before the prompt is created: nothing awaits in between
    if (late := await _banned_response(req, cls, None, t0)) is not None:
        return late  # a ban committed during preparation: no replacement prompt
    wait_secret = secrets.token_urlsafe(24)
    prompt_id = await asyncio.to_thread(
        db.create_pending_prompt,
        agent_id=req.agent_id,
        cwd=req.cwd,
        raw_cmd=req.command,
        normalized_template=cls.template,
        command_tier=int(cls.command_tier),
        matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
        wait_secret_sha=_secret_sha(wait_secret),
        # Stored unmarked (the audit row below carries the marker): an ordinary retry of
        # the identical command re-attaches to this open prompt (issue #119) instead of
        # inserting a duplicate, since re-attach matches on decision_path.
        decision_path=list(cls.decision_path),
        detach=req.detach,
        script_sha256=pin.storage_sha if pin else None,
        script_paths=pin.paths_json if pin else None,
        script_approval_sha256=approval_sha,
        script_approval_paths=approval_paths,
        script_unpinnable_reason=unpin_reason,
        untrusted_path_dirs=untrusted_dirs,
    )
    refused = cls.script_unpinnable or (
        pin is not None and pin.storage_sha == script_pin.UNPINNABLE
    )
    duration_ms = int((time.monotonic() - t0) * 1000)
    telemetry_id = str(uuid.uuid4())
    await asyncio.to_thread(
        db.record_call,
        call_id=telemetry_id,
        agent_id=req.agent_id,
        cwd=req.cwd,
        raw_cmd=req.command,
        normalized_template=cls.template,
        command_tier=int(cls.command_tier),
        final_tier=int(cls.tier),
        decision="prompt_required",
        matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
        matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
        exit_code=None,
        stdout_bytes=0,
        stderr_bytes=0,
        duration_ms=duration_ms,
        decision_path=[*cls.decision_path, "script_changed_since_approval"],
        normalizer_warnings=list(cls.normalizer_warnings),
        protected_path_match=cls.protected_path_json,
        flagged=int(cls.flagged),
    )
    resp = ExecuteResponse(
        decision="prompt_required",
        tier=int(cls.tier),
        matched_rule=cls.matched_rule.pattern if cls.matched_rule else None,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_full_path=None,
        stderr_full_path=None,
        duration_ms=duration_ms,
        telemetry_id=telemetry_id,
        prompt=ExecutePromptInfo(
            id=prompt_id,
            wait_secret=wait_secret,
            raw_cmd=req.command,
            template=cls.template,
            category=cls.matched_rule.category if cls.matched_rule else None,
            tier=int(cls.tier),
            why=(
                _UNPINNABLE_MESSAGE
                if refused
                else _reprompt_changed_why(why_snap, _stored_paths(approval_paths))
            ),
            next_steps=_prompt_next_steps(
                prompt_id,
                " Re-run with detach=true; the token is refused for any other detach value."
                if req.detach
                else "",
                drop_old_token=True,
            ),
            detach=req.detach,
        ),
    )
    # issue #119: a caller that opted into the wait gets it on the replacement prompt too.
    if not req.approval_wait_s or resp.prompt is None:
        return resp
    return await _wait_on_prompt(
        resp, resp.prompt, req.approval_wait_s, t0, req.agent_id, drop_old_token=True
    )


def _is_t0(cls: ClassificationResult) -> bool:
    """The one T0 (hard deny) predicate: T0 beats a ban, a rule and the detach-capacity 429,
    on the early checks and on the execution recheck alike."""
    return Tier.DENY in (cls.tier, cls.command_tier)


async def _execute_approved_command(
    req: ExecuteRequest,
    prompt: dict,
    telemetry_writer: TelemetryWriter | None,
    catalog_writer: CatalogWriter | None,
    t0: float,
    consumed_via: str,
) -> ExecuteResponse:
    """Execute a command whose approval has already been validated & consumed.

    Shared by execute_route's Path A (approve_token) and the token-less
    approve_once durability path (issue #26 P2 Part B): both have already
    atomically consumed a pending_prompts row via the DB and just need to run
    the command and record telemetry identically.

    Security hardening (issue #26 P2): an approval may have been consumed up
    to APPROVE_ONCE_DURABLE_TTL_S seconds after the prompt was created. If the
    catalog has since been updated to hard-DENY this command, the stale tier
    captured at prompt-creation must not be trusted -- re-classify against the
    CURRENT catalog and refuse execution on a hard DENY.
    """
    try:
        recheck_cls = await offload.classify_async(req.command, req.cwd, req.agent_id)
    except (offload.OffloadTimeout, asyncio.CancelledError):
        # Nothing ran (timeout or client disconnect): give the consumed approval back so
        # the retry can still use it. Shielded so a cancelled task still completes it.
        await asyncio.shield(
            asyncio.to_thread(db.restore_approval, prompt["id"], detach_only=False)
        )
        raise
    if _is_t0(recheck_cls):
        duration_ms = int((time.monotonic() - t0) * 1000)
        telemetry_id = str(uuid.uuid4())
        deny_reason = denial_reason(
            recheck_cls.command_tier, recheck_cls.matched_rule, req.agent_id
        )
        if telemetry_writer is not None:
            await telemetry_writer.submit(
                call_id=telemetry_id,
                agent_id=req.agent_id,
                cwd=req.cwd,
                raw_cmd=req.command,
                normalized_template=recheck_cls.template,
                command_tier=int(recheck_cls.command_tier),
                final_tier=int(recheck_cls.tier),
                decision="denied",
                matched_rule_pattern=(
                    recheck_cls.matched_rule.pattern if recheck_cls.matched_rule else None
                ),
                matched_rule_category=(
                    recheck_cls.matched_rule.category if recheck_cls.matched_rule else None
                ),
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=duration_ms,
                decision_path=[consumed_via, "execution_recheck_deny"],
                normalizer_warnings=list(recheck_cls.normalizer_warnings),
                protected_path_match=recheck_cls.protected_path_json,
                flagged=int(recheck_cls.flagged),
            )
        else:
            await asyncio.to_thread(
                db.record_call,
                call_id=telemetry_id,
                agent_id=req.agent_id,
                cwd=req.cwd,
                raw_cmd=req.command,
                normalized_template=recheck_cls.template,
                command_tier=int(recheck_cls.command_tier),
                final_tier=int(recheck_cls.tier),
                decision="denied",
                matched_rule_pattern=(
                    recheck_cls.matched_rule.pattern if recheck_cls.matched_rule else None
                ),
                matched_rule_category=(
                    recheck_cls.matched_rule.category if recheck_cls.matched_rule else None
                ),
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=duration_ms,
                decision_path=[consumed_via, "execution_recheck_deny"],
                normalizer_warnings=list(recheck_cls.normalizer_warnings),
                protected_path_match=recheck_cls.protected_path_json,
                flagged=int(recheck_cls.flagged),
            )
        if catalog_writer is not None:
            await catalog_writer.submit(
                template=recheck_cls.template,
                agent_id=req.agent_id,
                current_tier=int(recheck_cls.tier),
                was_denied=True,
            )
        else:
            await asyncio.to_thread(
                db.upsert_template,
                template=recheck_cls.template,
                agent_id=req.agent_id,
                current_tier=int(recheck_cls.tier),
                was_denied=True,
            )
        return ExecuteResponse(
            decision="denied",
            tier=int(recheck_cls.tier),
            matched_rule=recheck_cls.matched_rule.pattern if recheck_cls.matched_rule else None,
            exit_code=None,
            stdout="",
            stderr=deny_reason,
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=duration_ms,
            telemetry_id=telemetry_id,
        )

    # A prompt stored without a pin that now has something to pin counts as changed, and
    # so does one whose command became unpinnable since. Only an approve_once of a prompt
    # already recorded as unpinnable runs unbound (issue #177): there is nothing to verify.
    consumed_stats: script_pin.StatMap = {}
    consumed_paths: dict[str, str] = {}
    if not _unpinnable_once(prompt) and (
        recheck_cls.script_unpinnable
        or not await asyncio.to_thread(
            _approved_pin_unchanged, req.command, req.cwd, prompt, consumed_stats, consumed_paths
        )
    ):
        return await _reprompt_script_changed(req, recheck_cls, t0, prompt)

    grant_rule = await _grant_rule_of(prompt)
    return await _dispatch_approved(
        req,
        _DispatchContext(
            template=prompt["normalized_template"],
            command_tier=prompt["command_tier"],
            final_tier=prompt["command_tier"],
            matched_rule_pattern=None,
            matched_rule_category=prompt["matched_rule_category"],
            decision_path=[consumed_via],
            normalizer_warnings=[],
            protected_path_match=recheck_cls.protected_path_json,
            flagged=int(recheck_cls.flagged),
            flag_notes=recheck_cls.flag_notes,
            approval_id=prompt["id"],
            grant_rule=grant_rule,
            script_stats=consumed_stats or None,
            script_paths=consumed_paths or None,
        ),
        telemetry_writer,
        catalog_writer,
        t0,
        approval_consumed=True,
    )


async def _grant_rule_of(prompt: dict) -> ApprovalRuleMatch | None:
    """The persistent script rule a consumed approve_script prompt created (None: the grant
    was approve_once, no rule behind it). The epoch is read before the rule is looked up, so a
    revocation in between is seen by the final check at the gate release."""
    epoch = await asyncio.to_thread(db.rule_epoch)
    created = await asyncio.to_thread(db.script_approval_of_prompt, prompt["id"])
    if created is None:
        return None
    return ApprovalRuleMatch(
        "script", int(created["id"]), prompt["normalized_template"], "honoured", epoch
    )


@dataclasses.dataclass(frozen=True)
class _DispatchContext:
    """Already-decided classification/approval facts handed to _dispatch_approved.

    Callers build this AFTER classification, DENY checks, template approval and
    approve-token consumption; the dispatch helper only records and echoes it.
    """

    template: str
    command_tier: int
    final_tier: int
    matched_rule_pattern: str | None
    matched_rule_category: str | None
    decision_path: list[str]
    normalizer_warnings: list[str]
    protected_path_match: str | None
    flagged: int
    approval_id: str | None = None  # consumed pending_prompts row, restored on a cap refusal
    approval_rule: ApprovalRuleMatch | None = None  # template/verb rule that promoted it (#104)
    # the script rule an approve_script prompt created (its consumed grant's first run), with the
    # epoch read before it was looked up: guarded at the gate release like approval_rule
    grant_rule: ApprovalRuleMatch | None = None
    # approve_script (#153): descriptor stats of the pinned files, re-checked after the spawn
    script_stats: script_pin.StatMap | None = None
    script_paths: dict[str, str] | None = None  # the pinned {realpath: sha256}, re-hashed too
    flag_notes: tuple[str, ...] = ()  # issue #244: advisory mode=flag notes (never a verdict)


PIN_GUARD_AGENT = "shell-runner:pin-guard"  # approver recorded on an auto-revocation
PIN_GUARD_REASON = "pin_guard_tripped"
PIN_CHANGED = PIN_CHANGED_MARKER  # decision_path step: a pinned file changed, rule auto-revoked
SEALED = SEALED_MARKER  # decision_path step: the run executed the stored copy of the script


def _revoke_on_pin_trip(ctx: _DispatchContext) -> bool:
    """Auto-revoke the approve_script rule behind a run whose pinned files changed
    (issues #158/#160). Blocking and idempotent: the rule is the matched one, or, on the
    first run of an approve_script prompt, the active rule that prompt created. A database
    error is logged and returns False (the caller may retry); the run fails closed regardless."""
    try:
        rule = ctx.approval_rule
        rule_id = rule.rule_id if rule is not None and rule.kind == "script" else None
        if rule_id is None and ctx.approval_id is not None:
            rule_id = db.active_script_approval_for_prompt(ctx.approval_id)
        if rule_id is None:
            return True
        revoked = db.revoke_script_approval(
            rule_id, approver_agent_id=PIN_GUARD_AGENT, reason=PIN_GUARD_REASON
        )
        if revoked is not None:
            logger.warning(
                "pinned script changed: approve_script rule #%s auto-revoked (%s)",
                rule_id,
                ", ".join(sorted(ctx.script_paths or {})),
            )
            _gc_script_store()
    except Exception:
        logger.exception("could not auto-revoke the approve_script rule after a pin trip")
        return False
    return True


def _pin_trip(ctx: _DispatchContext) -> Callable[[], None] | None:
    """The revocation to run when a run's pinned files stop matching (None: not a script run)."""
    if not ctx.script_stats:
        return None

    def revoke() -> None:
        _revoke_on_pin_trip(ctx)  # a failure is logged there; the run fails closed regardless

    return revoke


def _pin_guard(
    ctx: _DispatchContext, *, sealed_path: str | None = None
) -> Callable[[], bool] | None:
    """The change check of an approve_script run (None: not a script run).

    Called before the spawn, right after it and at exit. The first time it finds a pinned
    file changed it auto-revokes the rule behind the run (_revoke_on_pin_trip), so the next
    identical command prompts again, and keeps answering False. A failed revocation is
    retried by the next call. A run from the stored copy (it never reads the original) passes
    the original's real path: a stat-only change of that file is not a change, while its hash
    (an edited script needs a new approval) and every other stat (the symlink chain's links)
    still are.
    """
    stats = ctx.script_stats
    if not stats:
        return None
    paths = ctx.script_paths or {}
    tripped = [False]

    def guard() -> bool:
        if script_pin.pin_content_unchanged(stats, paths, skip_stat_path=sealed_path):
            return True
        if not tripped[0]:
            tripped[0] = True
            if not _revoke_on_pin_trip(ctx):
                tripped[0] = False  # the revoke failed: a later check retries it
        return False

    return guard


def _seal_plan_for(command: str, cwd: str, ctx: _DispatchContext) -> executor.SealPlan | None:
    """The stored-copy plan of an approve_script run, None for a detect-only run. Blocking."""
    if not ctx.script_stats or not ctx.script_paths:
        return None
    pin = script_pin.ScriptPin(sha256="", paths=ctx.script_paths, stats=ctx.script_stats)
    try:
        return script_pin.seal_plan(command, cwd, pin, store_dir=_store_dir())
    except Exception as exc:
        # fail closed: running the original by path would reopen the hash-to-exec window
        logger.exception("seal_plan failed; the approve_script run is refused")
        raise HTTPException(
            status_code=500,
            detail=(
                "approve_script run refused: the stored-copy plan could not be built "
                f"({exc}); the approval stands, retry or check the server log"
            ),
        ) from exc


def _epoch_guard(ctx: _DispatchContext, command: str | None = None) -> Callable[[], bool] | None:
    """The revocation check of a persistent-rule run (None: no rule behind it, issue #156).

    `command`, when given, is the command line of a script-rule run: its environment check
    (spawn PATH included) is re-run on every call, so a trusted PATH dir revoked or made
    writable after the last check stops the run (issue #157)."""
    rule = ctx.approval_rule
    if rule is None or rule.epoch is None:
        # the first run of a consumed approve_script grant: the rule that grant created is
        # guarded like a reusable one (None: approve_once, nothing persistent behind it)
        rule = ctx.grant_rule
    if rule is None or rule.epoch is None:
        return None
    seen = [rule.epoch]  # the newest epoch at which this rule was known to be active

    def precheck() -> bool:
        # the environment check (spawn PATH included) does filesystem and NSS lookups without a
        # bound: it runs before the revocation barrier, never inside it (#270)
        return not (
            rule.kind == "script"
            and command is not None
            and script_pin.env_altering_reason(command) is not None
        )

    def active(conn: Any) -> bool:
        if conn is None:
            return db.rule_still_active(rule.kind, rule.rule_id)
        return db.rule_still_active(rule.kind, rule.rule_id, conn)

    def guard(conn: Any = None) -> bool:
        # `conn`: the revocation barrier's own connection (no second one under its lock)
        # issue #155: an older instance's deny of a script rule's source prompt leaves the
        # epoch alone, so a script rule is checked on every call.
        if rule.kind == "script":
            return active(conn)
        current = db.rule_epoch() if conn is None else db.rule_epoch(conn)
        if current == seen[0]:
            return True
        # Some rule was revoked: only block if it was this one (rules are never updated in
        # place, so the row id alone identifies it).
        if not active(conn):
            return False
        seen[0] = current
        return True

    # the final check before a gated payload starts runs under the db write lock (#270)
    return executor.RevocationGuard(guard, db.revocation_barrier, precheck, db.rule_epoch)


async def _rematch_rule(req: ExecuteRequest, rule: ApprovalRuleMatch) -> ApprovalRuleMatch | None:
    """The same rule matched again for this command, with a fresh epoch (None: it no longer
    matches). The epoch is read before the rules, as at the first match."""
    if rule.kind == "script":
        if await asyncio.to_thread(script_pin.env_altering_reason, req.command) is not None:
            return None  # the environment check, PATH included, is re-run (issue #157)
        epoch = await asyncio.to_thread(db.rule_epoch)
        found = await asyncio.to_thread(_match_script_approval, rule.text, req.command, req.cwd)
        if found is None or found[0] != rule.rule_id or found[1] is None:
            return None
        return dataclasses.replace(rule, epoch=epoch)
    cls = await offload.classify_async(req.command, req.cwd, req.agent_id)
    cls = await offload.run_bounded(
        _apply_template_approval, cls, req.agent_id, req.cwd, req.detach, req.command
    )
    new = cls.approval_rule
    if (
        new is None
        or new.outcome != "honoured"
        or (new.kind, new.rule_id)
        != (
            rule.kind,
            rule.rule_id,
        )
    ):
        return None
    return new


async def _recheck_rule_epoch(req: ExecuteRequest, rule: ApprovalRuleMatch) -> ApprovalRuleMatch:
    """Right before the spawn: keep ``rule`` if no rule was revoked since it matched, or if
    it still matches after an unrelated revocation. Raises _RuleRevokedError otherwise.

    A script rule is also checked directly: an older instance denying its source prompt
    does not bump the epoch (issue #155)."""
    if rule.kind == "script" and not await asyncio.to_thread(
        db.rule_still_active, rule.kind, rule.rule_id
    ):
        raise _RuleRevokedError
    for _ in range(_RULE_RECHECK_ATTEMPTS):
        if await asyncio.to_thread(db.rule_epoch) == rule.epoch:
            return rule
        fresh = await _rematch_rule(req, rule)
        if fresh is None:
            break
        rule = fresh
    raise _RuleRevokedError


def _detach_cap_error(cap: int) -> HTTPException:
    return HTTPException(
        status_code=429,
        detail=(
            f"detach refused: {cap} detached jobs already running "
            f"(SHELL_RUNNER_MAX_DETACHED={cap}); nothing was spawned. "
            "Wait for one to finish or shell_kill it, then retry."
        ),
    )


async def _refuse_if_detach_full() -> None:
    """Unlocked early cap peek: refuse BEFORE a one-shot approval is consumed.

    The locked recheck in _dispatch_approved stays authoritative; this only keeps
    the common refusal from burning the approval.
    """
    cap = resolve_max_detached()
    if await asyncio.to_thread(db.count_running_units) >= cap:
        raise _detach_cap_error(cap)


async def _dispatch_approved(
    req: ExecuteRequest,
    ctx: _DispatchContext,
    telemetry_writer: TelemetryWriter | None,
    catalog_writer: CatalogWriter | None,
    t0: float,
    *,
    approval_consumed: bool = False,
) -> ExecuteResponse:
    """Single post-approval dispatch: detach vs background/file vs inline (+ divert).

    The only place a classified/approved command is spawned. approval_consumed=True enables the
    issue #42 sqlite-busy no-op note (approved-token / approve_once path only).
    """

    def _written_row(decision: str, exec_result: ExecutionResult | None, path: list[str]) -> dict:
        return {
            "agent_id": req.agent_id,
            "cwd": req.cwd,
            "raw_cmd": req.command,
            "normalized_template": ctx.template,
            "command_tier": ctx.command_tier,
            "final_tier": ctx.final_tier,
            "decision": decision,
            "matched_rule_pattern": ctx.matched_rule_pattern,
            "matched_rule_category": ctx.matched_rule_category,
            "exit_code": exec_result.exit_code if exec_result else None,
            "stdout_bytes": len(exec_result.stdout) if exec_result else 0,
            "stderr_bytes": len(exec_result.stderr) if exec_result else 0,
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "decision_path": path,
            "normalizer_warnings": list(ctx.normalizer_warnings),
            "protected_path_match": ctx.protected_path_match,
            "flagged": ctx.flagged,
            **_rule_columns(ctx.approval_rule),
        }

    async def _record(telemetry_id: str, row: dict, *, wait: bool = False) -> None:
        if telemetry_writer is not None:
            if wait:
                await telemetry_writer.submit(call_id=telemetry_id, **row, wait=True)
            else:
                await telemetry_writer.submit(call_id=telemetry_id, **row)
        else:
            await asyncio.to_thread(db.record_call, call_id=telemetry_id, **row)

    async def _upsert_catalog() -> None:
        if catalog_writer is not None:
            await catalog_writer.submit(
                template=ctx.template,
                agent_id=req.agent_id,
                current_tier=ctx.final_tier,
                was_denied=False,
            )
        else:
            await asyncio.to_thread(
                db.upsert_template,
                template=ctx.template,
                agent_id=req.agent_id,
                current_tier=ctx.final_tier,
                was_denied=False,
            )

    rule = ctx.approval_rule
    if rule is not None and rule.epoch is not None and not req.detach:
        # issue #156: a rule revoked since it matched must not run the command. The executor
        # guard (epoch_guard) closes the window between this check and the spawn.
        rule = await _recheck_rule_epoch(req, rule)
        ctx = dataclasses.replace(ctx, approval_rule=rule)

    if req.detach:
        if (refused := await _ban_guard(req, ctx, telemetry_writer, t0)) is not None:
            return refused  # issue #181: pre-spawn guard (systemd unit path)
        # timeout_s is deliberately not passed: the unit's RuntimeMaxSec is the ceiling.
        telemetry_id = str(uuid.uuid4())
        job_id = str(uuid.uuid4())
        # The cap check and the spawn (which writes the kind='unit' job row) are
        # one critical section, or concurrent dispatches could all pass the check.
        async with _detach_lock:
            cap = resolve_max_detached()
            if await asyncio.to_thread(db.count_running_units) >= cap:
                # Lost a race with another dispatch after the early peek: give the
                # already-consumed approval back so the caller can retry.
                if ctx.approval_id is not None:
                    await asyncio.to_thread(db.restore_approval, ctx.approval_id)
                raise _detach_cap_error(cap)
            insert = asyncio.ensure_future(
                _record(
                    telemetry_id,
                    _written_row("running", None, [*ctx.decision_path, "detached"]),
                    wait=True,
                )
            )
            try:
                await asyncio.shield(insert)
                await _upsert_catalog()
                await execute_detached(
                    db,
                    job_id,
                    req.command,
                    req.cwd,
                    None,
                    telemetry_id=telemetry_id,
                    agent_id=req.agent_id,
                )
            except BaseException:
                # The unit never started (or was stopped): do not leave the pre-written row
                # 'running', whichever step failed or was cancelled.
                await _close_unstarted_row(
                    insert,
                    telemetry_id,
                    t0,
                    [*ctx.decision_path, "detached", "start_failed"],
                )
                raise
        return ExecuteResponse(
            decision="running",
            tier=ctx.final_tier,
            matched_rule=ctx.matched_rule_pattern,
            exit_code=None,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=int((time.monotonic() - t0) * 1000),
            telemetry_id=telemetry_id,
            job_id=job_id,
        )
    seal_kwargs: dict[str, Any] = {}
    sealed_path: str | None = None
    if ctx.script_stats:
        seal = await asyncio.to_thread(_seal_plan_for, req.command, req.cwd, ctx)
        if seal is not None:
            seal_kwargs = {"seal": seal, "on_pin_trip": _pin_trip(ctx)}
            sealed_path = seal.real_path
    # issue #181: the pre-spawn guard, after the async pin validation / seal above
    if (refused := await _ban_guard(req, ctx, telemetry_writer, t0)) is not None:
        return refused
    if req.run_in_background or req.output_mode == "file":
        telemetry_id = str(uuid.uuid4())
        insert = asyncio.ensure_future(
            _record(
                telemetry_id,
                _written_row("running", None, [*ctx.decision_path, "background"]),
                wait=True,
            )
        )
        try:
            await asyncio.shield(insert)
            await _upsert_catalog()
            job_id = await execute_background(
                command=req.command,
                cwd=req.cwd,
                timeout_s=req.timeout_s,
                telemetry_id=telemetry_id,
                agent_id=req.agent_id,
                persistence=db,
                pin_guard=_pin_guard(ctx, sealed_path=sealed_path),
                epoch_guard=_epoch_guard(ctx, req.command),
                **seal_kwargs,
            )
        except BaseException:
            # the row is owned from its first write: a cancellation between the insert and the
            # spawn must not leave it running with no watcher (no-op if a cleanup closed it)
            await _close_unstarted_row(insert, telemetry_id, t0, None)
            raise
        return ExecuteResponse(
            decision="running",
            tier=ctx.final_tier,
            matched_rule=ctx.matched_rule_pattern,
            exit_code=None,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=int((time.monotonic() - t0) * 1000),
            telemetry_id=telemetry_id,
            job_id=job_id,
            execution_note="; ".join(ctx.flag_notes) or None,
        )
    telemetry_id = str(uuid.uuid4())
    budget = inline_budget_s()
    over_budget = budget > 0 and req.timeout_s > budget
    prewrite: asyncio.Future[None] | None = None
    if over_budget:
        # issue #46 — must run before _run_with_inline_budget can reach
        # execute_background(); see _prewrite_inline_budget_telemetry docstring.
        prewrite = asyncio.ensure_future(
            _prewrite_inline_budget_telemetry(
                req=req,
                telemetry_id=telemetry_id,
                telemetry_writer=telemetry_writer,
                catalog_writer=catalog_writer,
                normalized_template=ctx.template,
                command_tier=ctx.command_tier,
                final_tier=ctx.final_tier,
                catalog_tier=ctx.final_tier,
                matched_rule_pattern=ctx.matched_rule_pattern,
                matched_rule_category=ctx.matched_rule_category,
                decision_path=[*ctx.decision_path, "background", "inline_budget_divert"],
                duration_ms=int((time.monotonic() - t0) * 1000),
                protected_path_match=ctx.protected_path_match,
                flagged=ctx.flagged,
                approval_rule=ctx.approval_rule,
            )
        )
        try:
            await asyncio.shield(prewrite)
        except BaseException:
            # cancelled or failed with the audit insert possibly still pending: close it
            # once it landed (its catalog upsert may still fail after the row was written)
            await _close_unstarted_row(prewrite, telemetry_id, t0, None)
            raise

    # execute_background (the only step of an over-budget call that precedes a watcher) closes
    # the pre-written row itself when its start fails or is cancelled
    exec_result, diverted_job_id = await _run_with_inline_budget(
        req=req,
        telemetry_id=telemetry_id,
        pin_guard=_pin_guard(ctx, sealed_path=sealed_path),
        epoch_guard=_epoch_guard(ctx, req.command),
        seal_kwargs=seal_kwargs,
    )
    duration_ms = int((time.monotonic() - t0) * 1000)

    if diverted_job_id is not None:
        note = _inline_budget_divert_note(
            budget=budget, job_id=diverted_job_id, timeout_s=req.timeout_s
        )
        return ExecuteResponse(
            decision="running",
            tier=ctx.final_tier,
            matched_rule=ctx.matched_rule_pattern,
            exit_code=None,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=duration_ms,
            telemetry_id=telemetry_id,
            job_id=diverted_job_id,
            execution_note="; ".join([note, *ctx.flag_notes]),
        )
    if exec_result is None:
        # Defensive: _run_with_inline_budget's contract guarantees a result
        # here whenever job_id is None.
        raise RuntimeError("inline budget helper returned neither a result nor a job_id")

    decision_path = list(ctx.decision_path)
    if exec_result.sealed:  # ran the stored copy of the verified script (issues #158/#160)
        decision_path.append(SEALED)
    if exec_result.rule_revoked:  # stopped by the epoch guard (issue #156): visible in the audit
        decision_path.append(RULE_REVOKED)
    if exec_result.pin_changed:  # a pinned file changed; the guard auto-revoked the rule
        decision_path.append(PIN_CHANGED)
    approval_note: str | None = None
    # issue #42 — the approval was already consumed. If the approved command
    # turns out to be a SQLite busy-handler no-op, make that legible instead of
    # silently spending the human's approval on a command that did nothing.
    # This does NOT refund, retry, or re-mint the token.
    if approval_consumed and _is_sqlite_busy_noop(exec_result.exit_code, exec_result.stderr):
        decision_path.append("approve_token consumed on sqlite-busy no-op")
        approval_note = (
            "The one-shot approval was consumed, but the command reported SQLite "
            "lock contention and so did not take effect; a fresh approval is "
            "required to retry."
        )

    if not over_budget:
        # issue #46 — when over_budget, telemetry was already written by
        # _prewrite_inline_budget_telemetry above; a second insert here would
        # violate shell_calls' primary key (see that helper's docstring).
        row = _written_row("executed", exec_result, decision_path)
        row["duration_ms"] = duration_ms
        await _record(telemetry_id, row)
        await _upsert_catalog()
    else:
        # issue #46 — over_budget but not diverted: the command finished
        # within the inline budget after all. _prewrite_inline_budget_telemetry
        # already committed the row (decision="running") and upserted the
        # catalog template; reconcile the row with the real outcome here.
        # Do NOT repeat the catalog upsert — that would double-count the
        # template. Call db.finalize_call directly (not through
        # telemetry_writer): the pre-write already committed with wait=True,
        # so ordering is safe and the writer has no update path.
        await asyncio.to_thread(
            db.finalize_call,
            telemetry_id,
            decision="executed",
            exit_code=exec_result.exit_code,
            stdout_bytes=len(exec_result.stdout),
            stderr_bytes=len(exec_result.stderr),
            duration_ms=duration_ms,
            decision_path=decision_path,
        )
    return ExecuteResponse(
        decision="executed",
        tier=ctx.final_tier,
        matched_rule=ctx.matched_rule_pattern,
        exit_code=exec_result.exit_code,
        stdout=exec_result.stdout,
        stderr=exec_result.stderr,
        stdout_full_path=exec_result.stdout_full_path,
        stderr_full_path=exec_result.stderr_full_path,
        duration_ms=duration_ms,
        telemetry_id=telemetry_id,
        approval_note=approval_note,
        execution_note="; ".join(ctx.flag_notes) or None,
    )


async def _denied_by_ban(
    req: ExecuteRequest,
    cls: ClassificationResult,
    ban: dict,
    telemetry_writer: TelemetryWriter | None,
    t0: float,
) -> ExecuteResponse:
    """Refuse a banned command (issue #181): decision 'denied', no prompt, audited."""
    return await _denied_by_ban_fields(
        req,
        ban,
        telemetry_writer,
        t0,
        template=cls.template,
        command_tier=int(cls.command_tier),
        final_tier=int(cls.tier),
        rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
        rule_category=cls.matched_rule.category if cls.matched_rule else None,
        decision_path=list(cls.decision_path),
        normalizer_warnings=list(cls.normalizer_warnings),
        protected_path_match=cls.protected_path_json,
        flagged=int(cls.flagged),
        approval_rule=cls.approval_rule,
    )


async def _banned_response(
    req: ExecuteRequest,
    cls: ClassificationResult,
    telemetry_writer: TelemetryWriter | None,
    t0: float,
) -> ExecuteResponse | None:
    """'denied' response if *req.command* is banned and not T0, else None (issue #181)."""
    if _is_t0(cls):
        return None
    ban = await asyncio.to_thread(db.get_deny_ban, req.command)
    if ban is None:
        return None
    return await _denied_by_ban(req, cls, ban, telemetry_writer, t0)


async def _ban_guard(
    req: ExecuteRequest,
    ctx: _DispatchContext,
    telemetry_writer: TelemetryWriter | None,
    t0: float,
) -> ExecuteResponse | None:
    """The one pre-spawn ban check (issue #181), called by _dispatch_approved immediately
    before the subprocess / systemd spawn on every path (token, durable approval, template,
    verb and script-rule dispatch), after any async pin validation. A deny that committed
    since the early lookups wins: the response is 'denied' and nothing is spawned.

    Accepted race (deliberately no locking): a ban that lands between this check and the actual
    spawn does not stop that launch, because the launch was already approved. A refusal or a
    failed lookup here gives a consumed one-shot grant back, so it is not burned."""

    async def _give_grant_back() -> None:
        if ctx.approval_id is not None:
            await asyncio.shield(
                asyncio.to_thread(db.restore_approval, ctx.approval_id, detach_only=False)
            )

    async def _give_back_keeping(original: bool) -> None:
        """Restore the grant; a failing restore is logged and never masks *original*."""
        try:
            await _give_grant_back()
        except BaseException:
            logger.exception("could not restore approval %s after a ban check", ctx.approval_id)
            if not original:
                raise

    try:
        ban = await asyncio.to_thread(db.get_deny_ban, req.command)
    except BaseException:
        await _give_back_keeping(True)
        raise  # the original exception (incl. CancelledError), never the restore's
    if ban is None:
        return None
    await _give_back_keeping(False)
    return await _denied_by_ban_fields(
        req,
        ban,
        telemetry_writer,
        t0,
        template=ctx.template,
        command_tier=ctx.command_tier,
        final_tier=ctx.final_tier,
        rule_pattern=ctx.matched_rule_pattern,
        rule_category=ctx.matched_rule_category,
        decision_path=list(ctx.decision_path),
        normalizer_warnings=list(ctx.normalizer_warnings),
        protected_path_match=ctx.protected_path_match,
        flagged=ctx.flagged,
        approval_rule=ctx.approval_rule,
    )


async def _denied_by_ban_fields(
    req: ExecuteRequest,
    ban: dict,
    telemetry_writer: TelemetryWriter | None,
    t0: float,
    *,
    template: str,
    command_tier: int,
    final_tier: int,
    rule_pattern: str | None,
    rule_category: str | None,
    decision_path: list[str],
    normalizer_warnings: list[str],
    protected_path_match: Any,
    flagged: int,
    approval_rule: ApprovalRuleMatch | None = None,
) -> ExecuteResponse:
    duration_ms = int((time.monotonic() - t0) * 1000)
    telemetry_id = str(uuid.uuid4())
    row: dict[str, Any] = {
        "call_id": telemetry_id,
        "agent_id": req.agent_id,
        "cwd": req.cwd,
        "raw_cmd": req.command,
        "normalized_template": template,
        "command_tier": command_tier,
        "final_tier": final_tier,
        "decision": "denied",
        "matched_rule_pattern": rule_pattern,
        "matched_rule_category": rule_category,
        "exit_code": None,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        "duration_ms": duration_ms,
        "decision_path": [*decision_path, "deny_ban"],
        "normalizer_warnings": normalizer_warnings,
        "protected_path_match": protected_path_match,
        "flagged": flagged,
        **_rule_columns(approval_rule),  # the rule identity that would have run it
    }
    if telemetry_writer is not None:
        await telemetry_writer.submit(**row)
    else:
        await asyncio.to_thread(db.record_call, **row)
    note = (
        f"This exact command was denied by the user on {ban['denied_at']} "
        f"(prompt {ban['prompt_id']}). Do not retry it; use the dedicated MCP tool or a "
        "different route, or ask the user."
    )
    return ExecuteResponse(
        decision="denied",
        tier=final_tier,
        matched_rule=rule_pattern,
        exit_code=None,
        stdout="",
        stderr=note,
        stdout_full_path=None,
        stderr_full_path=None,
        duration_ms=duration_ms,
        telemetry_id=telemetry_id,
        approval_note=note,
    )


@app.post("/execute", response_model=ExecuteResponse)
async def execute_route(request: Request, req: ExecuteRequest) -> ExecuteResponse:
    t0 = time.monotonic()
    telemetry_writer = getattr(request.app.state, "telemetry_writer", None)
    catalog_writer = getattr(request.app.state, "catalog_writer", None)

    # Path A: approve_token provided — skip classification, validate token
    if req.approve_token:
        # Peek (non-consuming) and validate the token's binding BEFORE
        # consuming it: consuming first meant a caller who retried with a
        # corrected cwd had already burned the approval (issue #36,
        # secondary observation 1).
        peek = db.peek_approve_token(token=req.approve_token)
        # #183: the token is bound to the prompt's creator by its wait_secret, not by the
        # self-asserted agent_id; same refusal as an unknown token.
        if peek is not None and not db.wait_secret_matches(peek["id"], req.wait_secret):
            if not req.wait_secret:  # a valid token, the grant stays unspent: say what is missing
                raise HTTPException(status_code=403, detail=_MISSING_WAIT_SECRET_DETAIL)
            peek = None
        if peek is None:
            raise HTTPException(status_code=403, detail=_BAD_TOKEN_DETAIL)
        mismatches: list[str] = []
        if peek["raw_cmd"] != req.command:
            mismatches.append(
                f"command is bound to {peek['raw_cmd'][:200]!r} but request used "
                f"{req.command[:200]!r}"
            )
        if peek["cwd"] != req.cwd:
            mismatches.append(f"cwd is bound to '{peek['cwd']}' but request used '{req.cwd}'")
        if peek["agent_id"] != req.agent_id:
            mismatches.append(
                f"agent_id is bound to '{peek['agent_id']}' but request used '{req.agent_id}'"
            )
        if bool(peek["detach"]) != req.detach:
            mismatches.append(
                f"detach is bound to {bool(peek['detach'])} but request used {req.detach}"
            )
        if mismatches:
            raise HTTPException(
                status_code=403,
                detail="approve_token does not match: " + "; ".join(mismatches),
            )
        # issue #181: an approval cannot lift a ban, so a token for a banned command is void.
        # T0 keeps precedence over a ban and over the detach-capacity 429: its own denial runs
        # in _execute_approved_command's recheck (same _is_t0 predicate).
        ban = await asyncio.to_thread(db.get_deny_ban, req.command)
        token_cls_is_t0 = False
        if ban is not None or req.detach:
            token_cls = await offload.classify_async(req.command, req.cwd, req.agent_id)
            token_cls_is_t0 = _is_t0(token_cls)
            if ban is not None and not token_cls_is_t0:
                return await _denied_by_ban(req, token_cls, ban, telemetry_writer, t0)
        if req.detach and not token_cls_is_t0:
            await _refuse_if_detach_full()  # before consume: a refusal must not burn the token
        prompt = await asyncio.to_thread(db.consume_approve_token, token=req.approve_token)
        if prompt is None:
            raise HTTPException(
                status_code=403,
                detail="approve_token was already consumed or expired",
            )
        return await _execute_approved_command(
            req, prompt, telemetry_writer, catalog_writer, t0, "approve_token consumed"
        )

    # Path B: no token — classify first
    cls = await offload.classify_async(req.command, req.cwd, req.agent_id)
    # issue #181: a permanently denied command is refused for every tier but T0 (which has its
    # own denial), before any template, verb or script rule can promote it to auto-execution
    # and before a prompt is created. Detach and run_in_background are covered too.
    if not _is_t0(cls):
        ban = await asyncio.to_thread(db.get_deny_ban, req.command)
        if ban is not None:
            return await _denied_by_ban(req, cls, ban, telemetry_writer, t0)
    cls = await offload.run_bounded(
        _apply_template_approval, cls, req.agent_id, req.cwd, req.detach, req.command
    )
    return await _execute_classified(req, cls, telemetry_writer, catalog_writer, t0)


async def _suggestion_banned(original: str, suggestion: rewrite.Suggestion) -> bool:
    """A rewrite is never offered when the original or a suggested command is deny-banned.

    The original is rechecked here: a ban may have landed since the initial check.
    """
    for command in (original, *suggestion.all_commands()):
        if await asyncio.to_thread(db.get_deny_ban, command) is not None:
            return True
    return False


async def _rewrite_suggested_response(
    req: ExecuteRequest,
    cls: ClassificationResult,
    suggestion: rewrite.Suggestion,
    telemetry_writer: TelemetryWriter | None,
    t0: float,
    routine_prompt_id: str | None = None,
) -> ExecuteResponse:
    """Answer `rewrite_suggested` (issue #219): audit row only, no prompt, no execution.

    routine_prompt_id: the prompt a human resolved as "routine" that this answers (phase 2).
    """
    duration_ms = int((time.monotonic() - t0) * 1000)
    path_tail = [f"routine_decision: prompt {routine_prompt_id}"] if routine_prompt_id else []
    telemetry_id = str(uuid.uuid4())
    row: dict[str, Any] = {
        "call_id": telemetry_id,
        "agent_id": req.agent_id,
        "cwd": req.cwd,
        "raw_cmd": req.command,
        "normalized_template": cls.template,
        "command_tier": int(cls.command_tier),
        "final_tier": int(cls.tier),
        "decision": "rewrite_suggested",
        **_rule_columns(cls.approval_rule),
        "matched_rule_pattern": cls.matched_rule.pattern if cls.matched_rule else None,
        "matched_rule_category": cls.matched_rule.category if cls.matched_rule else None,
        "exit_code": None,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        "duration_ms": duration_ms,
        "decision_path": [*cls.decision_path, *suggestion.path_steps(), *path_tail],
        "normalizer_warnings": list(cls.normalizer_warnings),
        "protected_path_match": cls.protected_path_json,
        "flagged": int(cls.flagged),
    }
    if telemetry_writer is not None:
        await telemetry_writer.submit(**row)
    else:
        await asyncio.to_thread(db.record_call, **row)
    return ExecuteResponse(
        decision="rewrite_suggested",
        tier=int(cls.tier),
        matched_rule=cls.matched_rule.pattern if cls.matched_rule else None,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_full_path=None,
        stderr_full_path=None,
        duration_ms=duration_ms,
        telemetry_id=telemetry_id,
        **_suggestion_fields(suggestion),
    )


def _suggestion_fields(suggestion: rewrite.Suggestion) -> dict[str, Any]:
    """The ExecuteResponse fields that carry a rewrite suggestion."""
    return {
        "suggested_command": suggestion.command,
        "suggested_cwd": suggestion.cwd,
        "suggested_commands": list(suggestion.commands) or None,
        "rewrite_reason": suggestion.reason,
        "next_steps": suggestion.next_steps(),
    }


async def _routine_suggestion_for(req: ExecuteRequest) -> tuple[str, rewrite.Suggestion] | None:
    """The suggestion a human's "Should be routine" decision stored for exactly this call.

    A re-issued identical shell_execute (the approval_wait_s re-attach path) lands here
    before it could open a fresh prompt: the prompt it was waiting on was resolved as
    decision "routine" with the suggestion stored on its row (issue #219 phase 2).
    A suggestion that is deny-banned now is not served (the normal prompt path follows).
    """
    row = await asyncio.to_thread(
        db.find_routine_suggestion,
        raw_cmd=req.command,
        cwd=req.cwd,
        agent_id=req.agent_id,
        detach=req.detach,
    )
    suggestion = rewrite.Suggestion.from_json(row["routine_suggestion"]) if row else None
    if row is None or suggestion is None or await _suggestion_banned(req.command, suggestion):
        return None
    # #183: command, cwd and agent_id are all self-asserted; the prompt's wait_secret is the
    # capability that binds it to its creator, as on every other re-attach path.
    if not await asyncio.to_thread(db.wait_secret_matches, row["id"], req.wait_secret):
        return None
    return row["id"], suggestion


async def _execute_classified(
    req: ExecuteRequest,
    cls: ClassificationResult,
    telemetry_writer: TelemetryWriter | None,
    catalog_writer: CatalogWriter | None,
    t0: float,
) -> ExecuteResponse:
    """Path B once the command is classified and any template/verb promotion applied.

    T0 is denied, T1/T2 dispatched, T3/T4 prompt. Re-entered with the rule-free
    classification when the promoting rule was revoked before dispatch (issue #156).
    """
    # DENY
    if cls.tier == Tier.DENY:
        duration_ms = int((time.monotonic() - t0) * 1000)
        telemetry_id = str(uuid.uuid4())
        if telemetry_writer is not None:
            await telemetry_writer.submit(
                call_id=telemetry_id,
                agent_id=req.agent_id,
                cwd=req.cwd,
                raw_cmd=req.command,
                normalized_template=cls.template,
                command_tier=int(cls.command_tier),
                final_tier=int(cls.tier),
                decision="denied",
                matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
                matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=duration_ms,
                decision_path=list(cls.decision_path),
                normalizer_warnings=list(cls.normalizer_warnings),
                protected_path_match=cls.protected_path_json,
                flagged=int(cls.flagged),
            )
        else:
            await asyncio.to_thread(
                db.record_call,
                call_id=telemetry_id,
                agent_id=req.agent_id,
                cwd=req.cwd,
                raw_cmd=req.command,
                normalized_template=cls.template,
                command_tier=int(cls.command_tier),
                final_tier=int(cls.tier),
                decision="denied",
                matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
                matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=duration_ms,
                decision_path=list(cls.decision_path),
                normalizer_warnings=list(cls.normalizer_warnings),
                protected_path_match=cls.protected_path_json,
                flagged=int(cls.flagged),
            )
        if catalog_writer is not None:
            await catalog_writer.submit(
                template=cls.template,
                agent_id=req.agent_id,
                current_tier=int(cls.tier),
                was_denied=True,
            )
        else:
            await asyncio.to_thread(
                db.upsert_template,
                template=cls.template,
                agent_id=req.agent_id,
                current_tier=int(cls.tier),
                was_denied=True,
            )
        deny_reason = denial_reason(cls.command_tier, cls.matched_rule, req.agent_id)
        return ExecuteResponse(
            decision="denied",
            tier=int(cls.tier),
            matched_rule=cls.matched_rule.pattern if cls.matched_rule else None,
            exit_code=None,
            stdout="",
            stderr=deny_reason,
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=duration_ms,
            telemetry_id=telemetry_id,
        )

    # T1/T2 — auto-execute
    if cls.tier in (Tier.AUTO_LOG, Tier.AUTO_CAPPED):
        try:
            return await _dispatch_approved(
                req,
                _DispatchContext(
                    template=cls.template,
                    command_tier=int(cls.command_tier),
                    final_tier=int(cls.tier),
                    matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
                    matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
                    decision_path=list(cls.decision_path),
                    normalizer_warnings=list(cls.normalizer_warnings),
                    protected_path_match=cls.protected_path_json,
                    flagged=int(cls.flagged),
                    approval_rule=cls.approval_rule,
                    flag_notes=cls.flag_notes,
                ),
                telemetry_writer,
                catalog_writer,
                t0,
            )
        except _RuleRevokedError:
            # The promoting rule is gone: decide again on the rule-free classification, which
            # is T0 (deny), T1/T2 (dispatched with no rule, so no guards) or T3/T4 (prompt).
            base = await offload.classify_async(req.command, req.cwd, req.agent_id)
            base = dataclasses.replace(base, decision_path=(*base.decision_path, RULE_REVOKED))
            return await _execute_classified(req, base, telemetry_writer, catalog_writer, t0)

    # Durability (issue #26 P2 Part B): a prior approve_once approval survives
    # the subagent that generated the original prompt (extended TTL — see
    # Persistence.APPROVE_ONCE_DURABLE_TTL_S). A token-less re-submit matching
    # (raw_cmd, cwd, agent_id) consumes it once instead of re-prompting.
    # Single-use + TTL-bounded + exact (cmd, cwd, agent) match = same trust
    # boundary as consuming an approve_token, just without requiring the token.
    if req.detach:
        await _refuse_if_detach_full()  # before consume: a refusal must not burn the approval
    try:
        consumed = await asyncio.to_thread(
            db.consume_approval_by_command,
            raw_cmd=req.command,
            cwd=req.cwd,
            agent_id=req.agent_id,
            detach=req.detach,
            wait_secret=req.wait_secret,
        )
    except WaitSecretError:  # the grant stays unspent; same refusal as an unknown token
        detail = _BAD_TOKEN_DETAIL if req.wait_secret else _MISSING_WAIT_SECRET_DETAIL
        raise HTTPException(status_code=403, detail=detail) from None
    if consumed is not None:
        return await _execute_approved_command(
            req,
            consumed,
            telemetry_writer,
            catalog_writer,
            t0,
            "approve_once consumed (token-less)",
        )

    # T3/T4 — reject an unusable cwd before creating a pending prompt: this
    # prevents an approval from being spent on a command whose cwd can never
    # be honoured (issue #36, secondary observation 2).
    cwd_error = validate_cwd(req.cwd)
    if cwd_error is not None:
        duration_ms = int((time.monotonic() - t0) * 1000)
        telemetry_id = str(uuid.uuid4())
        if telemetry_writer is not None:
            await telemetry_writer.submit(
                call_id=telemetry_id,
                agent_id=req.agent_id,
                cwd=req.cwd,
                raw_cmd=req.command,
                normalized_template=cls.template,
                command_tier=int(cls.command_tier),
                final_tier=int(cls.tier),
                decision="denied",
                matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
                matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=duration_ms,
                decision_path=list(cls.decision_path) + ["invalid_cwd"],
                normalizer_warnings=list(cls.normalizer_warnings),
                protected_path_match=cls.protected_path_json,
                flagged=int(cls.flagged),
                **_rule_columns(cls.approval_rule),
            )
        else:
            await asyncio.to_thread(
                db.record_call,
                call_id=telemetry_id,
                agent_id=req.agent_id,
                cwd=req.cwd,
                raw_cmd=req.command,
                normalized_template=cls.template,
                command_tier=int(cls.command_tier),
                final_tier=int(cls.tier),
                decision="denied",
                matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
                matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
                exit_code=None,
                stdout_bytes=0,
                stderr_bytes=0,
                duration_ms=duration_ms,
                decision_path=list(cls.decision_path) + ["invalid_cwd"],
                normalizer_warnings=list(cls.normalizer_warnings),
                protected_path_match=cls.protected_path_json,
                flagged=int(cls.flagged),
                **_rule_columns(cls.approval_rule),
            )
        return ExecuteResponse(
            decision="denied",
            tier=int(cls.tier),
            matched_rule=cls.matched_rule.pattern if cls.matched_rule else None,
            exit_code=None,
            stdout="",
            stderr=cwd_error,
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=duration_ms,
            telemetry_id=telemetry_id,
        )

    # T3/T4 — an approve_script rule (issue #153) runs the command when its template and
    # the current script content both match; otherwise it may mark the classification.
    applied = await _apply_script_approval(req, cls, telemetry_writer, catalog_writer, t0)
    if isinstance(applied, ExecuteResponse):
        return applied
    cls = applied

    # T3/T4 — issue #219 phase 2: a human resolved this call's prompt as "Should be routine"
    # and a form was found: answer with that suggestion (no new prompt, nothing executed).
    stored = await _routine_suggestion_for(req)
    if stored is not None:
        return await _rewrite_suggested_response(
            req, cls, stored[1], telemetry_writer, t0, routine_prompt_id=stored[0]
        )

    # T3/T4 — issue #219: a command with an equivalent form that needs no approval gets that
    # form suggested instead of a prompt (no banner entry, nothing executed).
    suggestion = await rewrite.suggest(req.command, req.cwd, req.agent_id, cls, detach=req.detach)
    if suggestion is not None and not await _suggestion_banned(req.command, suggestion):
        return await _rewrite_suggested_response(req, cls, suggestion, telemetry_writer, t0)

    # T3/T4 — re-attach to an identical open prompt or create one (issue #119); the pin
    # is computed before the transaction, compared inside it.
    pin = await asyncio.to_thread(script_pin.compute_pin, req.command, req.cwd)
    approval_sha, approval_paths, pin_reason = await asyncio.to_thread(
        _approval_pin_full, req.command, req.cwd, _no_script_pin(req, cls)
    )
    unpin_reason = _stored_unpin_reason(req.detach, cls, pin_reason)
    untrusted_dirs = await asyncio.to_thread(
        _untrusted_dirs_for, req.command, req.cwd, _no_script_pin(req, cls)
    )
    # the wording is built from state read here, before the prompt is committed (#231)
    why_snap = None
    if SCRIPT_APPROVAL_CHANGED in cls.decision_path:
        why_snap = await _script_why_snapshot(cls.template, approval_paths)
    # the ban check is the last thing before the prompt is created: nothing awaits in between
    if (late := await _banned_response(req, cls, telemetry_writer, t0)) is not None:
        return late  # a ban committed during the preparation above: no fresh prompt
    wait_secret = secrets.token_urlsafe(24)
    prompt_row, reattached = await asyncio.to_thread(
        db.create_or_reattach_prompt,
        agent_id=req.agent_id,
        cwd=req.cwd,
        raw_cmd=req.command,
        normalized_template=cls.template,
        command_tier=int(cls.command_tier),
        matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
        decision_path=list(cls.decision_path),
        detach=req.detach,
        script_sha256=pin.storage_sha if pin else None,
        script_paths=pin.paths_json if pin else None,
        script_approval_sha256=approval_sha,
        script_approval_paths=approval_paths,
        script_unpinnable_reason=unpin_reason,
        untrusted_path_dirs=untrusted_dirs,
        wait_secret_sha=_secret_sha(wait_secret),
    )
    prompt_id = prompt_row["id"]
    duration_ms = int((time.monotonic() - t0) * 1000)
    telemetry_id = str(uuid.uuid4())
    # issue #119: tag the audit row of a re-attached call. The prompt row keeps the
    # untagged path, so later identical calls still match it.
    call_path = [*cls.decision_path, "reattached"] if reattached else list(cls.decision_path)
    if telemetry_writer is not None:
        await telemetry_writer.submit(
            call_id=telemetry_id,
            agent_id=req.agent_id,
            cwd=req.cwd,
            raw_cmd=req.command,
            normalized_template=cls.template,
            command_tier=int(cls.command_tier),
            final_tier=int(cls.tier),
            decision="prompt_required",
            matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
            matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
            exit_code=None,
            stdout_bytes=0,
            stderr_bytes=0,
            duration_ms=duration_ms,
            decision_path=call_path,
            normalizer_warnings=list(cls.normalizer_warnings),
            protected_path_match=cls.protected_path_json,
            flagged=int(cls.flagged),
            **_rule_columns(cls.approval_rule),
        )
    else:
        await asyncio.to_thread(
            db.record_call,
            call_id=telemetry_id,
            agent_id=req.agent_id,
            cwd=req.cwd,
            raw_cmd=req.command,
            normalized_template=cls.template,
            command_tier=int(cls.command_tier),
            final_tier=int(cls.tier),
            decision="prompt_required",
            matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
            matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
            exit_code=None,
            stdout_bytes=0,
            stderr_bytes=0,
            duration_ms=duration_ms,
            decision_path=call_path,
            normalizer_warnings=list(cls.normalizer_warnings),
            protected_path_match=cls.protected_path_json,
            flagged=int(cls.flagged),
            **_rule_columns(cls.approval_rule),
        )
    why = (
        f"command tier={cls.command_tier.name} after agent_cap={cls.agent_cap.name}"
        f" → {cls.tier.name}; requires a human decision in the desktop banner or web UI"
        " (agents cannot approve, #183)"
    )
    if prompt_row.get("script_sha256") == script_pin.UNPINNABLE:
        why += _UNPINNABLE_ONCE_WHY
    if RUNNER_MANIFEST_NOT_APPROVED in cls.decision_path:
        why += _MANIFEST_NOT_APPROVED_WHY
    if SCRIPT_APPROVAL_CHANGED in cls.decision_path:
        why += _script_changed_why(why_snap, _stored_paths(approval_paths))
    revoked = RULE_REVOKED in cls.decision_path
    if revoked:
        why += _RULE_REVOKED_WHY
    detach_rerun = ""
    if req.detach:
        why += (
            "; detach=true: this approval is one-shot and bound to detach=true "
            "(template/verb approvals never apply to detached runs)"
        )
        detach_rerun = " Re-run with detach=true; the token is refused for any other detach value."
    prompt_info = ExecutePromptInfo(
        id=prompt_id,
        raw_cmd=req.command,
        template=cls.template,
        category=cls.matched_rule.category if cls.matched_rule else None,
        tier=int(cls.tier),
        why=why,
        next_steps=_prompt_next_steps(prompt_id, detach_rerun),
        detach=req.detach,
        reattached=reattached,
        wait_secret=None if reattached else wait_secret,
    )
    resp = ExecuteResponse(
        decision="prompt_required",
        tier=int(cls.tier),
        matched_rule=cls.matched_rule.pattern if cls.matched_rule else None,
        exit_code=None,
        stdout="",
        stderr="",
        stdout_full_path=None,
        stderr_full_path=None,
        duration_ms=duration_ms,
        telemetry_id=telemetry_id,
        prompt=prompt_info,
        approval_note=_RULE_REVOKED_NOTE if revoked else None,
    )
    # issue #119: the shell_calls row above stays decision="prompt_required"; the wait
    # does not update it (#119 plan, "Spec deviations" item 5).
    if not req.approval_wait_s:  # None or 0: return at once, as before #119
        return resp
    return await _wait_on_prompt(resp, prompt_info, req.approval_wait_s, t0, req.agent_id)


@app.post("/classify", response_model=ClassifyResponse)
async def classify_route(req: ClassifyRequest) -> ClassifyResponse:
    cls = await offload.classify_async(req.command, req.cwd, req.agent_id)
    cls = await offload.run_bounded(
        _apply_template_approval, cls, req.agent_id, req.cwd, command=req.command
    )
    _preview_map: dict[Tier, str] = {
        Tier.DENY: "would_deny",
        Tier.AUTO_LOG: "would_execute",
        Tier.AUTO_CAPPED: "would_execute",
        Tier.APPROVE_ONCE: "would_prompt",
        Tier.ALWAYS_APPROVE: "would_prompt",
    }
    # issue #181: /execute refuses a banned command for every tier but T0, so preview the same.
    banned = not _is_t0(cls) and await asyncio.to_thread(db.get_deny_ban, req.command) is not None
    # issue #121: /execute refuses an unusable cwd, so preview the same refusal. A T0 or
    # banned denial is returned first by /execute, so it takes precedence and no cwd_error
    # is reported. The lookup runs in the bounded pool: a stalled mount times out (503,
    # fail closed) instead of hanging the request or tying up the shared executor.
    cwd_error = None
    if not (_is_t0(cls) or banned):
        cwd_error = await offload.run_bounded(validate_cwd, req.cwd)
    # Issue #247 (M1): deny, ban and cwd refusals always win. The script preview runs only
    # after every refusal was ruled out, so it can neither read scripts for a refused
    # request nor promote one. A preview that times out or is shed fails closed: "unknown",
    # no promotion, and the request is still answered.
    script_state: str | None = None
    script_id: int | None = None
    if (
        cls.tier in (Tier.APPROVE_ONCE, Tier.ALWAYS_APPROVE)
        and not banned
        and cwd_error is None
        and not _is_t0(cls)
    ):
        try:
            cls, script_state, script_id = await offload.run_bounded(
                _script_approval_preview, cls, req.command, req.cwd
            )
        except offload.OffloadTimeout:
            script_state, script_id = "unknown", None
    decision_preview = cast(
        Literal["would_execute", "would_deny", "would_prompt", "unknown"],
        "would_deny" if banned or cwd_error is not None else _preview_map.get(cls.tier, "unknown"),
    )
    return ClassifyResponse(
        banned=banned,
        cwd_error=cwd_error,
        command_tier=int(cls.command_tier),
        agent_cap=int(cls.agent_cap),
        effective_tier=int(cls.tier),
        decision_preview=decision_preview,
        template=cls.template,
        category=cls.matched_rule.category if cls.matched_rule else None,
        matched_rule=cls.matched_rule.pattern if cls.matched_rule else None,
        segments=[
            {"verb": s.segment.verb, "tier": int(s.tier), "step": s.decision_step}
            for s in cls.segments
        ],
        flag_notes=list(cls.flag_notes),
        script_approval=cast(
            Literal["would_auto_run", "script_changed", "unknown"] | None, script_state
        ),
        script_approval_id=script_id,
    )


@app.post("/observe", response_model=ObserveResponse)
async def observe_route(request: Request, req: ObserveRequest) -> ObserveResponse | JSONResponse:
    # Passive telemetry: the client fails open, so shed load instead of queueing (#131).
    if not offload.observe_try_acquire():
        return JSONResponse(status_code=503, content={"error": "overloaded"})
    try:
        return await _observe_handle(request, req)
    finally:
        offload.observe_release()


async def _observe_handle(request: Request, req: ObserveRequest) -> ObserveResponse | JSONResponse:
    try:
        cls = await offload.classify_async(req.command, req.cwd, req.agent_id)
    except offload.OffloadTimeout:
        return JSONResponse(status_code=503, content={"error": "classify_timeout"})
    telemetry_id = str(uuid.uuid4())
    telemetry_writer = getattr(request.app.state, "telemetry_writer", None)
    catalog_writer = getattr(request.app.state, "catalog_writer", None)
    if telemetry_writer is not None:
        await telemetry_writer.submit(
            call_id=telemetry_id,  # ← fixes UUID mismatch
            agent_id=req.agent_id,
            cwd=req.cwd,
            raw_cmd=req.command,
            normalized_template=cls.template,
            command_tier=int(cls.command_tier),
            final_tier=int(cls.tier),
            decision="observed_externally",
            matched_rule_pattern=cls.matched_rule.pattern if cls.matched_rule else None,
            matched_rule_category=cls.matched_rule.category if cls.matched_rule else None,
            exit_code=req.exit_code,
            stdout_bytes=0,
            stderr_bytes=0,
            duration_ms=req.duration_ms,
            decision_path=["observe_endpoint"],
            normalizer_warnings=list(cls.normalizer_warnings),
            protected_path_match=cls.protected_path_json,
            flagged=int(cls.flagged),
        )
    if catalog_writer is not None:
        await catalog_writer.submit(
            template=cls.template,
            agent_id=req.agent_id,
            current_tier=int(cls.command_tier),
            was_denied=False,
        )
    else:
        await asyncio.to_thread(
            db.upsert_template,
            template=cls.template,
            agent_id=req.agent_id,
            current_tier=int(cls.command_tier),
            was_denied=False,
        )
    return ObserveResponse(
        telemetry_id=telemetry_id,
        classified_tier=int(cls.command_tier),
        normalized_template=cls.template,
    )


def _validate_promotion_tier(promote_to_tier: int | None, original_tier: int) -> int:
    """Resolve and validate a promotion tier against the prompt's original command_tier.

    Defaults to T2 (AUTO_CAPPED) when not supplied. Raises HTTPException(400) if
    the tier is not a real promotion (not strictly more permissive), is DENY, or
    exceeds the AUTO_CAPPED permissiveness floor (issue #26 P2 hardening: no
    promotion -- verb or template -- may reach AUTO_LOG, the most permissive tier).
    Shared by the approve_template(_global) and approve_verb branches below.
    """
    promoted_tier = promote_to_tier if promote_to_tier is not None else int(Tier.AUTO_CAPPED)
    if promoted_tier >= original_tier:
        raise HTTPException(
            status_code=400,
            detail=(
                f"promote_to_tier={promoted_tier} is not more permissive than "
                f"original command_tier={original_tier}; promotions must lower the tier"
            ),
        )
    if promoted_tier <= int(Tier.DENY):
        raise HTTPException(
            status_code=400,
            detail=f"promote_to_tier={promoted_tier} (DENY) is invalid for approval",
        )
    if PERMISSIVENESS[Tier(promoted_tier)] > PERMISSIVENESS[Tier.AUTO_CAPPED]:
        raise HTTPException(
            status_code=400,
            detail=(
                f"promote_to_tier={promoted_tier} is too permissive: "
                "promotion may not exceed AUTO_CAPPED (tier 2)"
            ),
        )
    return promoted_tier


MAX_PENDING_PINS = 32  # pins (and changed/added/removed paths) carried per /pending row


_ROUTINE_REFUSED = "routine refused: "
_ROUTINE_CACHE_MAX = 512
# prompt id -> whether the command passes routine.eligible. A prompt's command never changes,
# so /pending (polled by the banner) classifies each prompt once; bans are rechecked per call.
_routine_eligible_cache: dict[str, bool] = {}


async def _routine_eligible(row: dict) -> bool:
    """Whether "Should be routine" may be offered for pending-prompt `row` (issue #219).

    A live, attached prompt whose command is not deny-banned and passes routine.eligible.
    Fails closed (False) when classification times out.
    """
    if row.get("approve_decision") is not None or row.get("consumed_at") is not None:
        return False
    if (row.get("expires_at") or "") < _now_iso():
        return False
    if row.get("detach") or await asyncio.to_thread(db.get_deny_ban, row["raw_cmd"]) is not None:
        return False
    cached = _routine_eligible_cache.get(row["id"])
    if cached is None:
        try:
            cls = await offload.classify_async(row["raw_cmd"], row["cwd"], row["agent_id"])
            cached = await offload.run_bounded(
                routine.eligible, row["raw_cmd"], row["cwd"], cls, False
            )
        except offload.OffloadTimeout:
            return False
        if len(_routine_eligible_cache) >= _ROUTINE_CACHE_MAX:
            _routine_eligible_cache.pop(next(iter(_routine_eligible_cache)))
        _routine_eligible_cache[row["id"]] = cached
    return cached


_ROUTINE_ELIGIBLE_CONCURRENCY = 8
_ROUTINE_ELIGIBLE_DEADLINE_S = 3.0


async def _routine_eligible_many(rows: list[dict]) -> list[bool]:
    """_routine_eligible for every row, at most 8 at a time and 3.0 s in total.

    A row not answered within the deadline is not offered "Routine" (fail closed) on this
    poll; classifications that finished are cached, so the next poll completes the rest.
    """
    gate = asyncio.Semaphore(_ROUTINE_ELIGIBLE_CONCURRENCY)

    async def one(row: dict) -> bool:
        async with gate:
            return await _routine_eligible(row)

    tasks = [asyncio.ensure_future(one(r)) for r in rows]
    if tasks:
        _done, pending = await asyncio.wait(tasks, timeout=_ROUTINE_ELIGIBLE_DEADLINE_S)
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
    return [t.done() and not t.cancelled() and t.exception() is None and t.result() for t in tasks]


async def _routine_scope(cls: ClassificationResult, cwd: str, agent_id: str) -> routine.RuleScope:
    """The approval rules of `agent_id` at `cwd`, for the rule-proximity stage of the search."""
    templates = await asyncio.to_thread(db.active_template_texts, agent_id)
    verb = cls.segments[0].segment.verb if cls.segments else ""
    verb_rule = bool(verb) and (
        (await asyncio.to_thread(db.match_verb_approval, verb, cwd, agent_id)).tier is not None
    )

    async def with_rules(command: str, where: str, agent: str) -> ClassificationResult:
        base = await offload.classify_async(command, where, agent)
        return await offload.run_bounded(
            _apply_template_approval, base, agent, where, False, command
        )

    return routine.RuleScope(tuple(templates), verb_rule, with_rules)


async def _routine_outcome(prompt: dict) -> RoutineOutcome:
    """Search for the routine form of the live prompt a human clicked "Routine" on.

    409 (detail starting "routine refused:") unless the prompt is eligible; the prompt then
    stays pending. No form found, a banned suggestion or an exhausted search budget is the
    no-match outcome (the prompt is approved once). Issue #219 phase 2.
    """
    command, cwd, agent = prompt["raw_cmd"], prompt["cwd"], prompt["agent_id"]
    refusal = HTTPException(
        status_code=409,
        detail=(
            f"{_ROUTINE_REFUSED}this prompt cannot be resolved as routine (already decided, "
            "banned, detached, or a command that is denied, agent-gated, writes or touches "
            "a protected path, alters the environment or is flagged); approve once or deny"
        ),
    )
    if (
        prompt["approve_decision"] is not None
        or prompt["consumed_at"] is not None
        or prompt["detach"]
        or await asyncio.to_thread(db.get_deny_ban, command) is not None
    ):
        raise refusal
    started = time.monotonic()
    try:
        # the preliminary classification spends the same time and candidate budgets as the
        # search; a timeout or an overloaded pool is the documented no-match outcome
        async with asyncio.timeout(routine.SEARCH_BUDGET_S):
            cls = await offload.classify_async(command, cwd, agent)  # fresh: rules may change
            if not await offload.run_bounded(routine.eligible, command, cwd, cls, False):
                raise refusal
            scope = await _routine_scope(cls, cwd, agent)
    except (TimeoutError, offload.OffloadTimeout):
        return RoutineOutcome(matched=False)
    suggestion = await routine.find(
        command,
        cwd,
        agent,
        cls,
        scope=scope,
        budget_s=max(routine.SEARCH_BUDGET_S - (time.monotonic() - started), 0.001),
        max_candidates=routine.MAX_CANDIDATES - 1,
    )
    if suggestion is None or await _suggestion_banned(command, suggestion):
        return RoutineOutcome(matched=False)
    return RoutineOutcome(True, suggestion.canonical(), suggestion.to_json())


def _stored_reason(row: dict) -> str | None:
    """The reason stored with the prompt when it was created (#248), for display. Reads only
    the row: /pending never analyzes a script or runs a probe."""
    reason = row.get("script_unpinnable_reason")
    if row.get("detach") or not isinstance(reason, str) or not reason:
        return None
    return script_pin.display_text(reason)[: script_pin.UNPIN_REASON_MAX]


def _prompt_detail(
    row: dict,
    script_rules: dict[str, list[dict] | None] | None = None,
    routine_eligible: bool = False,
) -> PendingPromptDetail:
    """Build a PendingPromptDetail from a pending_prompts row dict, so an
    approver can see what they are deciding on before and after approving
    (issue #37).

    Uses `row.get` for the optional columns because not every query against
    pending_prompts selects every column. `script_rules` is the per-template active
    approve_script rules loaded once for a whole /pending response (None = look them up here;
    a template mapped to None = its lookup failed).
    """
    # the approve_script pin snapshot taken with the prompt (what Approve script binds); older
    # rows without it fall back to the #95 content pin
    raw_pins = row.get("script_approval_paths") or row.get("script_paths")
    stored_pins = _stored_paths(raw_pins) if raw_pins else None
    all_pins, links = _split_pins(stored_pins or {})
    pins = all_pins or None
    total_pins = len(all_pins)
    if pins and total_pins > MAX_PENDING_PINS:
        pins = dict(list(pins.items())[:MAX_PENDING_PINS])
    template = row["normalized_template"]
    block_reason = reuse_block_reason(template)
    if script_rules is None:
        script_rules = _load_script_rules([row])
    return PendingPromptDetail(
        id=row["id"],
        agent_id=row["agent_id"],
        cwd=row["cwd"],
        raw_cmd=row["raw_cmd"],
        normalized_template=row["normalized_template"],
        command_tier=row["command_tier"],
        matched_rule_category=row.get("matched_rule_category"),
        created_at=row.get("created_at"),
        expires_at=row.get("expires_at"),
        approve_decision=row.get("approve_decision"),
        approved_at=row.get("approved_at"),
        consumed_at=row.get("consumed_at"),
        scope_warning=describe_template_scope(row["normalized_template"]),
        reuse_blocked=block_reason is not None,
        reuse_block_reason=block_reason,
        detach=bool(row.get("detach", 0)),
        script_pinned=(
            not row.get("detach")
            and row.get("script_approval_sha256") not in (None, script_pin.UNPINNABLE)
        ),
        script_unpinnable_reason=_stored_reason(row),
        untrusted_path_dirs=_stored_dirs(row.get("untrusted_path_dirs")),
        script_pins=pins,
        script_pins_omitted=max(0, total_pins - MAX_PENDING_PINS),
        script_links=dict(list(links.items())[:MAX_PENDING_PINS]) or None,
        script_pin_sha256=(
            row.get("script_approval_sha256")
            if row.get("script_approval_sha256") not in (None, script_pin.UNPINNABLE)
            else None
        ),
        script_change=_script_change(all_pins, script_rules.get(template), row.get("created_at")),
        routine_eligible=routine_eligible,
    )


def _load_script_rules(rows: list[dict]) -> dict[str, list[dict] | None]:
    """Active approve_script rules for each distinct pinned template in `rows`, loaded once.

    A template whose lookup fails maps to None (warned, never raised): this runs on every
    /pending poll and must not break it. Blocking: call it off the event loop.
    """
    out: dict[str, list[dict] | None] = {}
    for row in rows:
        template = row.get("normalized_template")
        if not template or template in out or not row.get("script_paths"):
            continue
        try:
            out[template] = db.active_script_approvals(template)
        except Exception as exc:
            logger.warning("script change lookup failed for a pending prompt: %r", exc)
            out[template] = None
    return out


def _parse_ts(raw: object) -> datetime | None:
    try:
        return datetime.fromisoformat(raw) if isinstance(raw, str) else None
    except ValueError:
        return None


def _nearest_rule(pins: dict[str, str], rules: list[dict]) -> tuple[dict, dict[str, str]] | None:
    """The rule whose path set overlaps `pins` most (identical set first, newest id last)."""
    best: tuple[tuple[bool, int, int], dict, dict[str, str]] | None = None
    mine = set(_split_pins(pins)[0])  # symlink entries are not files: they never decide overlap
    for rule in rules:
        stored = _stored_paths(rule.get("script_paths"))
        if not stored:
            continue
        theirs = set(_split_pins(stored)[0])
        key = (theirs == mine, len(theirs & mine), int(rule["id"]))
        if best is None or key > best[0]:
            best = (key, rule, stored)
    return (best[1], best[2]) if best else None


def _split_pins(pins: dict[str, Any]) -> tuple[dict[str, str], dict[str, str]]:
    """(files, links) of a pin map: {realpath: sha256} entries sorted by path, and the
    LINK_PREFIX entries ({link path: realpath it must resolve to}, which are not digests)."""
    prefix = script_pin.LINK_PREFIX
    files = {str(p): str(pins[p]) for p in sorted(pins) if not str(p).startswith(prefix)}
    links = {
        str(p).removeprefix(prefix): str(pins[p]) for p in sorted(pins) if str(p).startswith(prefix)
    }
    return files, links


def _script_diff(
    pins: dict[str, str], stored: dict[str, str]
) -> tuple[list[str], list[str], list[str]]:
    """(changed, added, removed) paths of `pins` against a rule's `stored` map, each sorted:
    changed = same path with another sha256, added = only in `pins`, removed = only stored.
    Symlink entries (a link's target, not a digest) are not content: a retargeted link shows
    as its target file being added/removed, never as a content change."""
    pins, stored = _split_pins(pins)[0], _split_pins(stored)[0]
    changed = sorted(p for p in pins if p in stored and pins[p] != stored[p])
    return changed, sorted(set(pins) - set(stored)), sorted(set(stored) - set(pins))


def _script_change(
    pins: dict[str, str] | None, rules: list[dict] | None, prompt_created_at: object = None
) -> ScriptChange | None:
    """How `pins` differ from the nearest earlier active approve_script rule (`rules`).

    Only rules created at or before the prompt are compared, so a later approval is never
    blamed for the prompt's differences. None when the prompt has no pins, no eligible rule
    exists, nothing differs, or anything goes wrong: this runs on every /pending poll and
    must never break it.
    """
    if not pins or not rules:
        return None
    try:
        asked = _parse_ts(prompt_created_at)
        if asked is not None:
            rules = [
                r
                for r in rules
                if (made := _parse_ts(r.get("created_at"))) is None or made <= asked
            ]
        nearest = _nearest_rule(pins, rules) if rules else None
        if nearest is None:
            return None
        rule, stored = nearest
        changed, added, removed = _script_diff(pins, stored)
        if not (changed or added or removed):
            return None
        omitted = sum(max(0, len(lst) - MAX_PENDING_PINS) for lst in (changed, added, removed))
        changed, added, removed = (lst[:MAX_PENDING_PINS] for lst in (changed, added, removed))
        return ScriptChange(
            omitted=omitted,
            approval_id=int(rule["id"]),
            approved_at=rule.get("created_at"),
            changed=changed,
            added=added,
            removed=removed,
            old_sha256={p: stored[p] for p in changed},
            new_sha256={p: pins[p] for p in changed + added},
        )
    except Exception as exc:
        logger.warning("script change computation failed: %r", exc)
        return None


def _stored_dirs(raw: str | None) -> list[str] | None:
    """A prompt's untrusted_path_dirs JSON as a list; None when absent, empty or malformed."""
    try:
        dirs = json.loads(raw) if raw else None
    except ValueError:
        return None
    if isinstance(dirs, list) and dirs and all(isinstance(d, str) for d in dirs):
        return dirs
    return None


def _human_approver_or_403(request: Request) -> str:
    """The authenticated human decision surface behind *request* (#183), else a 403.

    Only the decision socket injects a peer verdict (decide_server); TCP callers have none.
    The body's approver_agent_id is never consulted.
    """
    try:
        return peer_auth.human_approver(request.scope)
    except peer_auth.HumanOnlyError as exc:
        raise HTTPException(status_code=403, detail=exc.detail) from None


def _refuse_self_approval(approver: str, executor_agent_id: str | None) -> None:
    """Defense in depth: a prompt raised under the approver's own id, or under any reserved
    (primary or human-surface) id, is never decided. Reserved ids cannot execute, so this
    is unreachable unless that invariant breaks."""
    if executor_agent_id is None:
        return
    if executor_agent_id == approver or is_reserved_primary_id(executor_agent_id):
        raise HTTPException(
            status_code=403,
            detail="self-approval not allowed: the prompt's agent is a reserved approver id",
        )


@app.post(
    "/approve_pending",
    response_model=ApproveResponse,
    responses={
        403: {"description": "Not an authenticated human decision surface (#183)"},
        404: {"description": "Prompt not found"},
        409: {
            "description": (
                "Prompt already consumed or expired (only deny is accepted), or a reusable "
                "approval (approve_template, approve_template_global, approve_verb) was "
                "refused because the template contains a path placeholder; in that case "
                "the prompt stays pending and approve_once, approve_script or deny still work"
            )
        },
    },
)
async def approve_route(request: Request, req: ApproveRequest) -> ApproveResponse:
    # Human-only (#183): the approver is the decision surface the kernel vouched for on the
    # decision socket (banner/ui); the body's approver_agent_id is ignored. On TCP (and for
    # MCP, which never reaches here) this is a 403 before anything is read or written.
    approver = _human_approver_or_403(request)
    prompt_for_guard = db.get_pending_prompt(req.prompt_id)
    if prompt_for_guard is None and req.decision != "deny":
        raise HTTPException(status_code=404, detail=f"prompt {req.prompt_id} not found")
    _refuse_self_approval(approver, prompt_for_guard["agent_id"] if prompt_for_guard else None)

    # issue #95: a script whose content cannot be bound gets no reusable or script approval.
    # approve_once (and deny) never depends on pinnability (issue #177): the one run it
    # allows simply carries no content binding.
    if (
        req.decision not in ("deny", "approve_once", "routine")
        and prompt_for_guard is not None
        and prompt_for_guard.get("script_sha256") == script_pin.UNPINNABLE
    ):
        raise HTTPException(status_code=403, detail=_UNPINNABLE_MESSAGE)

    # A template with a generic path placeholder is never reusable: refuse, do not downgrade.
    if (
        req.decision in ("approve_template", "approve_template_global", "approve_verb")
        and prompt_for_guard is not None
        and (blocked := reuse_block_reason(prompt_for_guard["normalized_template"]))
    ):
        raise HTTPException(status_code=409, detail=f"{req.decision} refused: {blocked}")

    # issue #219 phase 2: "Should be routine" searches for an auto-running form of the prompt's
    # command (409 when the prompt is not eligible). A match resolves the prompt without a
    # token; no match is approve_once. Neither creates a rule.
    routine_outcome = (
        await _routine_outcome(prompt_for_guard)
        if req.decision == "routine" and prompt_for_guard is not None
        else None
    )
    routine_matched = routine_outcome is not None and routine_outcome.matched

    # issue #153: approve_script is validated up front and never downgraded.
    script_rule = (
        await _script_approval_rule(req, prompt_for_guard, approver)
        if req.decision == "approve_script"
        else None
    )

    template_promoted = False
    verb_promoted = False
    catalog_entry_id: str | None = None
    promoted_tier_out: int | None = None

    reusable = req.decision in ("approve_template", "approve_template_global", "approve_verb")
    guarded_note: str | None = None
    rule: PromotionRule | None = None
    if reusable:
        pending = prompt_for_guard
        guard = (
            await offload.run_bounded(path_guard.evaluate, pending["raw_cmd"], pending["cwd"])
            if pending
            else None
        )
        if pending is not None and pending["detach"]:
            guarded_note = (
                f"{req.decision} downgraded to a one-shot approval: detach=true approvals "
                "are bound to detached runs and never promotable"
            )
        elif guard is not None and guard.guarded:
            guarded_note = (
                f"{req.decision} downgraded to a one-shot approval: this command redirects "
                "outside the cwd or searches a broad/credential path, and a reusable approval "
                "would also match harmless in-cwd variants of the same template"
            )
        elif (
            pending is not None
            and (
                pending_cls := await offload.classify_async(
                    pending["raw_cmd"], pending["cwd"], pending["agent_id"]
                )
            ).non_promotable
        ):
            if pending_cls.non_durable_reason:
                what = (
                    f"non_durable: {pending_cls.non_durable_reason}; a command whose environment "
                    "can redirect code loading or package-manager config is never promotable "
                    "(issues #98, #116)"
                )
            elif script_pin.runs_script(pending["raw_cmd"], pending["cwd"]):
                what = (
                    "running a script file is never promotable: its content is not pinned "
                    "by a reusable approval (issue #95); only a one-shot approval, bound to "
                    "the script's sha256, is possible"
                )
            elif EMBEDDED_SUBSTITUTION in pending_cls.normalizer_warnings:
                what = (
                    "a variable or substitution inside a larger word is never promotable: "
                    "a reusable approval would also match other commands (issue #117)"
                )
            else:
                what = "inline code (-c, source) is never promotable"
            guarded_note = f"{req.decision} downgraded to a one-shot approval: {what}"
        elif pending is not None and template_has_sentinel(pending["normalized_template"]):
            guarded_note = (
                f"{req.decision} downgraded to a one-shot approval: the command's template "
                "embeds a masked variable or substitution inside a larger word, so a reusable "
                "template or verb approval would also match other commands (issue #117)"
            )

    if guarded_note is not None:
        pass
    elif req.decision in ("approve_template", "approve_template_global"):
        prompt = prompt_for_guard
        if prompt is None:
            raise HTTPException(status_code=404, detail=f"prompt {req.prompt_id} not found")

        promoted_tier = _validate_promotion_tier(req.promote_to_tier, int(prompt["command_tier"]))

        agent_scope = None if req.decision == "approve_template_global" else prompt["agent_id"]
        rule = PromotionRule(
            kind="template",
            key=prompt["normalized_template"],
            agent_id=agent_scope,
            approved_tier=promoted_tier,
            approved_by=approver,
        )
        promoted_tier_out = promoted_tier

    elif req.decision == "approve_verb":
        prompt = prompt_for_guard
        if prompt is None:
            raise HTTPException(status_code=404, detail=f"prompt {req.prompt_id} not found")

        promoted_tier = _validate_promotion_tier(req.promote_to_tier, int(prompt["command_tier"]))

        # Reuse the existing normalizer/classify path to extract the verb of
        # the pending prompt's raw command (first pipeline segment's verb).
        prompt_cls = await offload.classify_async(
            prompt["raw_cmd"], prompt["cwd"], prompt["agent_id"]
        )
        verb = prompt_cls.segments[0].segment.verb if prompt_cls.segments else ""
        cwd_prefix = os.path.realpath(prompt["cwd"])
        rule = PromotionRule(
            kind="verb",
            key=verb,
            agent_id=prompt["agent_id"],
            approved_tier=promoted_tier,
            approved_by=approver,
            cwd_prefix=cwd_prefix,
        )
        promoted_tier_out = promoted_tier

    # One transaction: decision + rule creation (approve) or rule revocation
    # (deny) -- issue #94. The approver is the authenticated human surface (#183).
    # A downgrade stores the decision that was actually granted (issue #96).
    effective_decision = "approve_once" if guarded_note is not None else req.decision
    if routine_outcome is not None and not routine_matched:
        effective_decision = "approve_once"  # no form found: the command runs once
    try:
        try:
            outcome = await asyncio.to_thread(
                db.decide_prompt,
                prompt_id=req.prompt_id,
                decision=effective_decision,
                approver_agent_id=approver,
                rule=rule,
                reason=req.reason,
                requested_decision=req.decision,
                script_rule=script_rule,
                routine=routine_outcome,
            )
        except Exception:
            if script_rule is not None:  # the copy written for the refused rule is now orphaned
                await asyncio.shield(asyncio.to_thread(_gc_script_store))
            raise
    except PromptClosedError as exc:
        raise HTTPException(
            status_code=409,
            detail=(
                f"prompt {req.prompt_id} is {exc.state}: it can no longer be approved "
                "(only deny is accepted); re-run the command to create a new prompt"
            ),
        ) from exc
    except PromptChangedError as exc:
        raise HTTPException(
            status_code=409,
            detail=(
                f"prompt {req.prompt_id} was decided concurrently (now {exc.current!r}); "
                "approve_script refused so it cannot overwrite that decision; nothing was approved"
            ),
        ) from exc
    if outcome.revoked_rules > 0:  # a deny / re-decision may have revoked a script rule
        await asyncio.to_thread(_gc_script_store)
    token = outcome.token
    if (
        token is None
        and req.decision != "deny"
        and not (routine_matched and outcome.prompt_updated)
    ):
        if script_rule is not None:
            await asyncio.to_thread(_gc_script_store)
        raise HTTPException(status_code=404, detail=f"prompt {req.prompt_id} not found")
    if rule is not None and outcome.rule_id is not None:
        catalog_entry_id = str(outcome.rule_id)
        template_promoted = rule.kind == "template"
        verb_promoted = rule.kind == "verb"

    # issue #37 — echo back the post-approval state of the prompt so the
    # caller can verify what was actually acted on.
    row = db.get_pending_prompt(req.prompt_id)
    detail = _prompt_detail(row) if row is not None else None

    return ApproveResponse(
        applied=outcome.prompt_updated or outcome.revoked_rules > 0 or outcome.ban_written,
        ban_written=outcome.ban_written,
        approve_token=token,
        template_promoted=template_promoted,
        catalog_entry_id=catalog_entry_id,
        verb_promoted=verb_promoted,
        promoted_tier=promoted_tier_out,
        approved=detail,
        scope_warning=guarded_note or (detail.scope_warning if detail is not None else None),
        script_approval_id=outcome.script_approval_id,
        routine_outcome=(
            None if routine_outcome is None else "match" if routine_matched else "no_match"
        ),
        routine_canonical=routine_outcome.canonical if routine_outcome else None,
    )


@app.post("/pending", response_model=GetPendingResponse)
async def get_pending_route(body: GetPendingRequest) -> GetPendingResponse:
    """Inspect pending prompts without mutating them.

    Exists so the approver is not deciding blind (issue #37): it lets a
    caller see the full detail of a specific pending prompt, or list all
    outstanding (or resolved) ones, before calling /approve_pending.
    """
    if body.prompt_id is not None:
        row = db.get_pending_prompt(body.prompt_id)
        if row is None:
            raise HTTPException(status_code=404, detail=f"prompt {body.prompt_id} not found")
        rules = await asyncio.to_thread(_load_script_rules, [row])
        return GetPendingResponse(
            prompts=[_prompt_detail(row, rules, await _routine_eligible(row))]
        )
    rows, total, total_t4 = db.list_pending_with_totals(include_resolved=body.include_resolved)
    rules = await asyncio.to_thread(_load_script_rules, rows)
    eligible = await _routine_eligible_many(rows)
    return GetPendingResponse(
        prompts=[_prompt_detail(r, rules, ok) for r, ok in zip(rows, eligible, strict=True)],
        total=total,
        total_t4=total_t4,
    )


@app.post("/audit", response_model=AuditResponse)
async def audit_route(body: AuditRequest) -> AuditResponse:
    """Read-only audit query over shell_calls (+ approver info from pending_prompts).

    mode="revocations" lists the rules removed by deny/re-decision (rule_revocations);
    mode="decisions" lists the prompt_decisions history.
    """
    if body.mode == "placeholder_rules":
        # since/until do not apply: pass them through unparsed so the mode notes them as ignored
        # (an explicit empty string is still "supplied", so it keeps its ignored note)
        since, until = body.since, body.until
    else:
        try:
            since = parse_time_bound(body.since) if body.since else None
            until = parse_time_bound(body.until) if body.until else None
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    result = await asyncio.to_thread(
        db.audit_query,
        agent_id=body.agent_id,
        agent_id_prefix=body.agent_id_prefix,
        since=since,
        until=until,
        decision=body.decision,
        flagged_only=body.flagged_only,
        approval_rule_kind=body.approval_rule_kind,
        approval_rule_outcome=body.approval_rule_outcome,
        mode=body.mode,
        limit=body.limit,
        prompt_id=body.prompt_id,
        rule_kind=body.rule_kind,
        cause=body.cause,
        approver_agent_id=body.approver_agent_id,
        effective_decision=body.effective_decision,
    )
    return AuditResponse(**result)


def _script_approval_info(row: dict) -> ScriptApprovalInfo:
    try:
        pinned = json.loads(row["script_paths"])
    except (TypeError, ValueError):
        pinned = {}
    files, links = _split_pins(pinned if isinstance(pinned, dict) else {})
    shown = dict(list(files.items())[:MAX_PENDING_PINS])
    return ScriptApprovalInfo(
        id=row["id"],
        template=row["template"],
        paths=list(files),
        sha256=row["pin_sha256"][:12],
        pins=shown,
        pins_omitted=len(files) - len(shown),
        links=dict(list(links.items())[:MAX_PENDING_PINS]),
        created_at=row["created_at"],
        approved_by=row["approved_by"],
        source_prompt_id=row["source_prompt_id"],
        revoked_at=row["revoked_at"],
        active=row.get("active", row["revoked_at"] is None),
    )


@app.post("/script_approvals", response_model=ScriptApprovalsResponse)
async def list_script_approvals_route(body: ScriptApprovalsRequest) -> ScriptApprovalsResponse:
    """List approve_script rules (issue #153). Read-only, like /pending."""
    rows = await asyncio.to_thread(db.list_script_approvals, include_revoked=body.include_revoked)
    return ScriptApprovalsResponse(approvals=[_script_approval_info(r) for r in rows])


@app.post(
    "/script_approvals/revoke",
    response_model=RevokeScriptApprovalResponse,
    responses={
        403: {"description": "Not an authenticated human decision surface (#183)"},
        404: {"description": "No active script approval with this id"},
    },
)
async def revoke_script_approval_route(
    request: Request,
    req: RevokeScriptApprovalRequest,
) -> RevokeScriptApprovalResponse:
    """Revoke one approve_script rule (issue #153); recorded in rule_revocations.

    Human-only (#183): decision socket, banner/ui peer; the body's approver is ignored.
    """
    approver = _human_approver_or_403(request)
    row = await asyncio.to_thread(
        db.revoke_script_approval,
        req.id,
        approver_agent_id=approver,
        reason=req.reason,
    )
    if row is None:
        raise HTTPException(status_code=404, detail=f"no active script approval with id {req.id}")
    await asyncio.to_thread(_gc_script_store)
    return RevokeScriptApprovalResponse(revoked=True, approval=_script_approval_info(row))


@app.post("/deny_bans", response_model=DenyBansResponse)
async def list_deny_bans_route(body: DenyBansRequest) -> DenyBansResponse:
    """List permanent deny bans (issue #181), newest first. Read-only, HTTP only."""
    rows = await asyncio.to_thread(db.list_deny_bans, body.limit)
    return DenyBansResponse(bans=[DenyBanInfo(**r) for r in rows])


@app.post(
    "/deny_bans/revoke",
    response_model=RevokeDenyBanResponse,
    responses={
        400: {"description": "Neither command_key nor command given"},
        403: {"description": "Not an authenticated human decision surface (#183)"},
        404: {"description": "No ban for this command"},
    },
)
async def revoke_deny_ban_route(
    request: Request, req: RevokeDenyBanRequest
) -> RevokeDenyBanResponse:
    """Lift one deny ban (issue #181). Human-only (#183): decision socket only, never an MCP
    tool, so an agent cannot lift its own ban."""
    approver = _human_approver_or_403(request)
    if req.command_key:
        key = req.command_key
    elif req.command:
        key = command_key(req.command)
    else:
        raise HTTPException(status_code=400, detail="command_key or command is required")
    row = await asyncio.to_thread(db.revoke_deny_ban, key, req.prompt_id)
    if row is None:
        raise HTTPException(status_code=404, detail=f"no deny ban with command_key {key}")
    logger.info("deny ban %s lifted by %s", key, approver)
    return RevokeDenyBanResponse(revoked=True, ban=DenyBanInfo(**row))


# --- trusted PATH dirs (issue #157) -----------------------------------------------------


def _dir_stat(path: Path) -> os.stat_result:
    return path.stat()


def _unsafe_dir_reason(part: Path) -> str | None:
    """Why `part` (the dir or a parent) makes executables in it replaceable by others. The
    rules are the executor's, which applies them again on every trust check."""
    return executor.unsafe_dir_reason(part, _dir_stat(part))


def _validate_extra_dir(path: str, prompt_cwd: str | None) -> str:
    """The realpath of `path` when it may be trusted as a PATH dir, else a 400.

    It must be absolute, an existing directory, not under the prompt's cwd, and (unless it is
    already system/configured/env-bin trusted) neither it nor any parent may be world-writable,
    group-writable (other than by the owner's private group) or owned by anyone but root or the
    server's user. Blocking: run in a thread.
    """

    def bad(why: str) -> HTTPException:
        return HTTPException(status_code=400, detail=f"cannot trust PATH dir {path!r}: {why}")

    if "\x00" in path or not os.path.isabs(path):
        raise bad("the path must be absolute")
    real = Path(os.path.realpath(path))
    if not real.is_dir():
        raise bad("not an existing directory")
    if str(real) in executor.static_trusted_path_dirs():
        return str(real)  # a no-op for the caller: nothing is stored
    for part in (real, *real.parents):
        try:
            why = _unsafe_dir_reason(part)
        except OSError:
            raise bad(f"cannot stat {part}") from None
        if why:
            raise bad(why)
    if prompt_cwd:
        cwd_real = Path(os.path.realpath(prompt_cwd))
        if cwd_real != Path("/") and (real == cwd_real or real.is_relative_to(cwd_real)):
            raise bad("it is inside the prompt's cwd, which the command's own code can write")
    return str(real)


def _extra_dir_info(row: dict) -> ExtraPathDirInfo:
    return ExtraPathDirInfo.model_validate(row)


_PATH_STATE_ATTEMPTS = 4


async def _refresh_prompt_path_state(prompt: dict) -> None:
    """Recompute a still-pending prompt's approve_script pin and untrusted PATH dirs, the way
    they are computed when the prompt is created (issue #157). Does nothing for a decided or
    consumed prompt.

    The write is a compare-and-set on the state it was computed from: when a concurrent
    refresh wrote first, the row is re-read and the state recomputed (it then sees every
    dir trusted so far), so an older computation never overwrites a newer one."""
    for _ in range(_PATH_STATE_ATTEMPTS):
        if prompt.get("approve_decision") is not None or prompt.get("consumed_at") is not None:
            return
        command, cwd = prompt["raw_cmd"], prompt["cwd"]
        cls = await offload.classify_async(command, cwd, prompt["agent_id"])
        no_pin = bool(prompt["detach"]) or _script_approval_refusal(cls) is not None
        approval_sha, approval_paths, pin_reason = await asyncio.to_thread(
            _approval_pin_full, command, cwd, no_pin
        )
        unpin_reason = _stored_unpin_reason(bool(prompt["detach"]), cls, pin_reason)
        dirs = await asyncio.to_thread(_untrusted_dirs_for, command, cwd, no_pin)
        done = await asyncio.to_thread(
            db.set_prompt_path_state,
            prompt["id"],
            untrusted_path_dirs=dirs,
            script_approval_sha256=approval_sha,
            script_approval_paths=approval_paths,
            script_unpinnable_reason=unpin_reason,
            expected=(prompt.get("untrusted_path_dirs"), prompt.get("script_approval_sha256")),
        )
        if done:
            return
        fresh = await asyncio.to_thread(db.get_pending_prompt, prompt["id"])
        if fresh is None:
            return
        prompt = fresh


@app.post(
    "/extra_path_dirs",
    response_model=AddExtraPathDirResponse,
    responses={
        400: {"description": "The dir cannot be trusted"},
        403: {"description": "Not an authenticated human decision surface (#183)"},
        404: {"description": "Prompt not found"},
    },
)
async def add_extra_path_dir_route(
    request: Request, req: AddExtraPathDirRequest
) -> AddExtraPathDirResponse:
    """Trust a PATH dir: executables found there are pinned for approve_script (issue #157).

    Human-only (#183): decision socket, banner/ui peer. With prompt_id the prompt's pin and
    untrusted_path_dirs are refreshed so the Script action can be offered.
    """
    approver = _human_approver_or_403(request)
    prompt = None
    if req.prompt_id is not None:
        prompt = await asyncio.to_thread(db.get_pending_prompt, req.prompt_id)
        if prompt is None:
            raise HTTPException(status_code=404, detail=f"prompt {req.prompt_id} not found")
        _refuse_self_approval(approver, prompt["agent_id"])  # the /approve_pending checks
    real = await asyncio.to_thread(_validate_extra_dir, req.path, prompt["cwd"] if prompt else None)
    row: dict | None = None
    note: str | None = None
    if real in executor.static_trusted_path_dirs():
        note = f"{real} is already trusted (system, configured or server env bin dir)"
    else:
        stored, created = await asyncio.to_thread(
            db.add_extra_path_dir,
            real,
            added_by=approver,
            reason=req.reason,
            source_prompt_id=req.prompt_id,
        )
        row = stored
        if created:
            logger.info("PATH dir %s trusted by %s (reason: %s)", real, approver, req.reason)
        else:
            note = f"{real} was already trusted (id {stored['id']})"
    detail = None
    if prompt is not None:
        await _refresh_prompt_path_state(prompt)
        fresh = await asyncio.to_thread(db.get_pending_prompt, prompt["id"])
        detail = _prompt_detail(fresh) if fresh is not None else None
    return AddExtraPathDirResponse(
        added=row is not None and note is None,
        dir=_extra_dir_info(row) if row is not None else None,
        note=note,
        prompt=detail,
    )


async def _list_extra_path_dirs(include_revoked: bool) -> ExtraPathDirsResponse:
    rows = await asyncio.to_thread(db.list_extra_path_dirs, active_only=not include_revoked)
    return ExtraPathDirsResponse(dirs=[_extra_dir_info(r) for r in rows])


@app.get("/extra_path_dirs", response_model=ExtraPathDirsResponse)
async def list_extra_path_dirs_route(include_revoked: bool = False) -> ExtraPathDirsResponse:
    """List the trusted PATH dirs (issue #157). Read-only, like /pending."""
    return await _list_extra_path_dirs(include_revoked)


@app.post(
    "/extra_path_dirs/revoke",
    response_model=RevokeExtraPathDirResponse,
    responses={
        403: {"description": "Not an authenticated human decision surface (#183)"},
        404: {"description": "No active trusted PATH dir with this id"},
    },
)
async def revoke_extra_path_dir_route(
    request: Request, req: RevokeExtraPathDirRequest
) -> RevokeExtraPathDirResponse:
    """Revoke a trusted PATH dir (issue #157): a PATH holding it is refused again.
    Human-only (#183)."""
    approver = _human_approver_or_403(request)
    row = await asyncio.to_thread(
        db.revoke_extra_path_dir, req.id, revoked_by=approver, reason=req.reason
    )
    if row is None:
        raise HTTPException(status_code=404, detail=f"no active trusted PATH dir with id {req.id}")
    logger.info("PATH dir %s revoked by %s (reason: %s)", row["path"], approver, req.reason)
    return RevokeExtraPathDirResponse(revoked=True, dir=_extra_dir_info(row))


async def _refresh_unit_job(job: dict) -> dict:
    """Lazily settle a running kind='unit' row from its result file (no-op otherwise).

    Runs before shell_status / shell_wait read the row. A backend or DB error
    here must not fail the read: the row is returned unchanged.
    """
    if job["kind"] != "unit" or job["status"] != "running":
        return job
    try:
        # The result file is only trusted once the backend confirms the unit is gone.
        try:
            active: set[str] | None = await executor._unit_backend.active_units()
        except Exception:
            logger.warning("cannot query units; leaving job %s untouched", job["job_id"])
            active = None
        return await asyncio.to_thread(executor.refresh_unit_job, db, job, active)
    except Exception:
        logger.exception("Failed to refresh unit job %s", job["job_id"])
        return job


@app.post("/tools/shell_status", response_model=ShellStatusResponse)
async def shell_status_route(body: ShellStatusRequest) -> ShellStatusResponse:
    job = db.get_job(body.job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"job {body.job_id} not found")
    job = await _refresh_unit_job(job)
    # shell_monitor jobs also expose their parsed events.
    events = (
        await asyncio.to_thread(monitor.read_events, job["stdout_path"] or "")
        if job["kind"] == "monitor"
        else None
    )
    return ShellStatusResponse(
        job_id=job["job_id"],
        status=job["status"],
        started_at=job["started_at"],
        finished_at=job["finished_at"],
        exit_code=job["exit_code"],
        duration_ms=_compute_duration_ms(job),
        stdout_tail=_tail(job["stdout_path"], OUTPUT_TAIL_BYTES),
        stderr_tail=_tail(job["stderr_path"], OUTPUT_TAIL_BYTES),
        stdout_full_path=job["stdout_path"],
        stderr_full_path=job["stderr_path"],
        events=events,
    )


@app.post("/tools/shell_monitor", response_model=ShellMonitorResponse)
async def shell_monitor_route(body: ShellMonitorRequest) -> ShellMonitorResponse:
    """Start a read-only monitor of a systemd user unit and/or a log file (issue #68).

    Deliberately not gated: it runs no command, so it does not go through the
    classifier or the tiers; agent_id is logged only."""
    return await monitor.start_monitor(body, db)


# issue #51 — shell_wait. MAX_WAIT_S stays below the 20s inline budget / MCP
# transport cutoff (#46) so a single call never outlives the client's patience.
MAX_WAIT_S = 15
MAX_CONCURRENT_WAITS = 8
# Regex filtering was deliberately dropped (ReDoS on the single-process event
# loop; CodeQL alert). result_contains is plain case-sensitive substring matching.
MAX_RESULT_CONTAINS_ITEMS = 10
MAX_RESULT_CONTAINS_LEN = 256
MAX_RESULT_LINES_CAP = 100
WAIT_POLL_INTERVAL_S = 0.5

_wait_semaphore = asyncio.Semaphore(MAX_CONCURRENT_WAITS)

# issue #181: back-off for callers that hit a saturated wait semaphore. Consecutive busy hits
# are counted per (agent_id, prompt or job id); a slot acquired for that key resets it.
BUSY_BACKOFF_BASE_S = 1.0
BUSY_BACKOFF_CAP_S = 15.0
BUSY_JITTER_MAX = 0.25
_BUSY_ENTRY_TTL_S = 600.0
_BUSY_MAX_ENTRIES = 1024
_busy_hits: dict[tuple[str, str], tuple[int, float]] = {}


def _busy_evict(now: float) -> None:
    for key in [k for k, (_, seen) in _busy_hits.items() if now - seen > _BUSY_ENTRY_TTL_S]:
        del _busy_hits[key]
    while len(_busy_hits) >= _BUSY_MAX_ENTRIES:
        del _busy_hits[min(_busy_hits, key=lambda k: _busy_hits[k][1])]


def _busy_retry_after(agent_id: str | None, ref: str) -> float:
    """Jittered exponential back-off for the next busy hit of (agent_id, ref):
    1s, 2s, 4s ... capped at 15s, plus 0-25% jitter (never above the cap)."""
    key = (agent_id or "", ref)
    now = time.monotonic()
    _busy_evict(now)
    hits = _busy_hits.get(key, (0, now))[0] + 1
    _busy_hits[key] = (hits, now)
    # the exponent is capped so a huge hit count cannot overflow the float conversion
    delay = min(BUSY_BACKOFF_CAP_S, BUSY_BACKOFF_BASE_S * 2 ** min(hits - 1, 4))
    delay *= 1 + random.uniform(0, BUSY_JITTER_MAX)  # noqa: S311 - jitter, not security
    return round(min(BUSY_BACKOFF_CAP_S, delay), 3)


def _busy_fields(retry_after: float | None, undecided: bool) -> dict[str, Any]:
    """ShellWaitResponse fields for a busy-slot check; next_steps only while undecided."""
    if retry_after is None:
        return {}
    fields: dict[str, Any] = {"slots_busy": True, "retry_after_s": retry_after}
    if undecided:
        fields["next_steps"] = _BUSY_NEXT_STEPS
    return fields


def _busy_check(agent_id: str | None, ref: str) -> float | None:
    """retry_after_s if every wait slot is taken right now, else None (resetting the
    caller's back-off). Call just before the bounded wait; no await in between."""
    if _wait_semaphore.locked():
        return _busy_retry_after(agent_id, ref)
    _busy_hits.pop((agent_id or "", ref), None)
    return None


def _is_terminal(job: dict) -> bool:
    # Keep in sync with executor._job_is_terminal: anything other than "running" is terminal.
    return job["status"] != "running"


def _wait_error(
    job_id: str | None, message: str, started: float, *, prompt_id: str | None = None
) -> ShellWaitResponse:
    return ShellWaitResponse(
        job_id=job_id,
        prompt_id=prompt_id,
        state="error",
        elapsed_s=time.monotonic() - started,
        error=message,
    )


def _prompt_wait_state(
    row: dict,
) -> Literal["approved", "denied", "expired", "waiting", "error", "rewrite_suggested"]:
    """Where a pending prompt stands for its requester. A spent token is "error"
    (nothing left to hand out); a denial wins over expiry; expiry gates the
    token, so an approved-but-expired prompt reports "expired", not "approved".
    A prompt a human resolved as "routine" reports "rewrite_suggested" (issue #219)."""
    if row["approve_decision"] == "deny":
        return "denied"
    if row["consumed_at"] is not None:
        return "error"
    if row["expires_at"] < _now_iso():
        return "expired"
    if row["approve_decision"] == "routine":
        return "rewrite_suggested"
    if row["approve_decision"] is not None and row["approve_token"]:
        return "approved"
    return "waiting"


async def _wait_for_prompt_decision(prompt_id: str, wait_s: float) -> dict | None:
    """Poll the prompt row until it leaves "waiting" or *wait_s* elapses; return the last row."""
    deadline = time.monotonic() + wait_s
    while True:
        row = await asyncio.to_thread(db.get_pending_prompt, prompt_id)
        if row is None or _prompt_wait_state(row) != "waiting":
            return row
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return row
        await asyncio.sleep(min(WAIT_POLL_INTERVAL_S, remaining))


async def _bounded_prompt_wait(prompt_id: str, wait_s: float) -> dict | None:
    """Wait for a prompt decision under the shared wait semaphore (shell_wait and
    shell_execute). Saturated: a single check rather than queueing behind other waiters."""
    if _wait_semaphore.locked():
        return await _wait_for_prompt_decision(prompt_id, 0.0)
    async with _wait_semaphore:
        return await _wait_for_prompt_decision(prompt_id, wait_s)


# issue #119 — shell_execute(approval_wait_s). The wait must fit the ~20s MCP transport
# cutoff (#46) with a 2s margin; the inline budget setting is deliberately not used.
APPROVAL_WAIT_DEADLINE_S = 18

# _prompt_wait_state reports a spent approval as "error"; shell_execute calls it "consumed".
_EXECUTE_PROMPT_STATES: dict[str, ExecutePromptState] = {
    "approved": "approved",
    "denied": "denied",
    "expired": "expired",
    "waiting": "waiting",
    "error": "consumed",
    "rewrite_suggested": "rewrite_suggested",
}


_DROP_OLD_TOKEN_NOTE = (
    "Re-issue WITHOUT the old approve_token (it was spent by the earlier approval). "
)

_SILENT_WAIT = (
    "Do this silently: do not ask the user in chat to confirm or announce the approval, "
    "and do not give up early; the user needs time to read the command."
)

# next_steps after an approval wait. A wait never yields an approve_token and does not
# need shell_wait: the caller re-issues the identical call.
_WAIT_NEXT_STEPS: dict[ExecutePromptState, str] = {
    "approved": (
        "Prompt {id} was approved. Re-issue the identical shell_execute call (same command, "
        "cwd, agent_id, detach and approval_wait_s, plus wait_secret = the prompt.wait_secret "
        "of the call that created the prompt) once to run it."
    ),
    "denied": ("Prompt {id} was denied and the command is now banned. Stop: do not re-issue it."),
    "expired": (
        "Prompt {id} expired before a decision. Re-issue the identical call (same command, "
        "cwd, agent_id and detach) to open a fresh prompt."
    ),
    "consumed": (
        "This approval was already used by an earlier identical call; re-issue to request "
        "a new approval."
    ),
    "waiting": (
        "No decision yet on prompt {id}; a human is reviewing it in the desktop banner. "
        "Re-issue the identical call (same command, cwd, agent_id, detach) with "
        "approval_wait_s=15 to keep waiting; it re-attaches to prompt {id}. Keep re-issuing "
        "it until state is 'approved' (then re-issue once more to run it), 'denied' or "
        "'expired'; stop on 'denied'; on 'expired' re-issue to open a fresh prompt. " + _SILENT_WAIT
    ),
    "rewrite_suggested": (
        "Prompt {id} was resolved by a human as 'should be routine': nothing runs for it. "
        "Re-issue the identical shell_execute call to get the form to use instead."
    ),
}
_DENIED_NO_BAN_STEPS = (
    "Prompt {id} was denied and no ban is active for the command. Stop: do not re-issue it "
    "unless the user asks."
)
_BUSY_NEXT_STEPS = "Wait slots busy; wait retry_after_s seconds before polling or re-issuing."


def _prompt_next_steps(
    prompt_id: str, detach_rerun: str = "", *, drop_old_token: bool = False
) -> str:
    """next_steps of a fresh prompt_required response (issue #176): wait for the banner.

    *drop_old_token*: a replacement prompt after a spent approval; the caller's earlier
    approve_token is consumed and must not be sent again.
    """
    token_note = _DROP_OLD_TOKEN_NOTE if drop_old_token else ""
    return (
        f"Prompt {prompt_id} needs approval; a human reviews it in the desktop banner. "
        f"{token_note}"
        "Re-issue the identical shell_execute call (same command, cwd, agent_id, detach) "
        f"with approval_wait_s=15; it re-attaches to prompt {prompt_id}. Keep re-issuing it "
        "until state is 'approved' (then re-issue once more to run it, passing "
        "wait_secret=<prompt.wait_secret of the call that created this prompt>), 'denied' or "
        "'expired'; stop on 'denied' (the command is banned); on 'expired' re-issue the "
        "identical call (no approve_token) to open a fresh prompt. If slots_busy is true, "
        "wait retry_after_s seconds before re-issuing. "
        f"{_SILENT_WAIT} Only a human can decide (agents cannot approve, #183). Once it is "
        f"approved, shell_wait(prompt_id='{prompt_id}', agent_id='<your agent_id>', "
        "wait_secret=<prompt.wait_secret of the call that created this prompt>) also "
        "returns the approve_token for a re-run with the identical command, cwd, "
        "agent_id and that wait_secret." + detach_rerun
    )


def _approval_wait_budget(requested_s: float, elapsed_s: float) -> float:
    """max(0, min(requested, MAX_WAIT_S, APPROVAL_WAIT_DEADLINE_S - elapsed)); 0 = one check."""
    return max(0.0, min(requested_s, float(MAX_WAIT_S), APPROVAL_WAIT_DEADLINE_S - elapsed_s))


def _execute_prompt_state(row: dict | None) -> ExecutePromptState:
    """shell_execute's view of its prompt after the wait; a swept row (None) is expired."""
    return "expired" if row is None else _EXECUTE_PROMPT_STATES[_prompt_wait_state(row)]


async def _wait_on_prompt(
    resp: ExecuteResponse,
    prompt: ExecutePromptInfo,
    requested_s: float,
    t0: float,
    agent_id: str | None = None,
    *,
    drop_old_token: bool = False,
) -> ExecuteResponse:
    """Opt-in bounded wait for the decision on resp's prompt (issue #119).

    *t0* is execute_route's entry time, so the budget includes classify queueing and
    the prompt create/re-attach. Read-only: it never consumes an approval or hands out
    a token, and never executes; an approved command runs when the caller re-issues
    the identical call, so wait plus execution never share one call's ~20s budget.

    A failed read returns *resp* unwaited (state/waited_s unset): the prompt and its
    shell_calls row already exist, so the caller must still get the prompt id.
    """
    wait_s = _approval_wait_budget(requested_s, time.monotonic() - t0)
    started = time.monotonic()
    retry_after = _busy_check(agent_id, prompt.id)
    try:
        row = await _bounded_prompt_wait(prompt.id, wait_s)
        state = _execute_prompt_state(row)
        # an active ban wins over every "re-issue" guidance; only claim a ban that exists
        # (it may have been revoked since the deny). A failed lookup takes the same
        # read-error fallback as the wait itself.
        active_ban = await asyncio.to_thread(db.get_deny_ban, prompt.raw_cmd)
        # issue #219 phase 2: a human resolved the prompt as "routine": answer with the stored
        # suggestion, exactly as the re-issued call would (unless it is banned or unreadable)
        routine_form = (
            rewrite.Suggestion.from_json(row.get("routine_suggestion") if row else None)
            if state == "rewrite_suggested" and active_ban is None
            else None
        )
        if routine_form is not None and await _suggestion_banned(prompt.raw_cmd, routine_form):
            routine_form = None
    except Exception:  # not BaseException: cancellation still propagates
        logger.warning(
            "approval wait on prompt %s failed; returning unwaited", prompt.id, exc_info=True
        )
        if retry_after is None:
            return resp
        # slots were busy: keep the back-off (never fall back to "re-issue immediately")
        note = _DROP_OLD_TOKEN_NOTE if drop_old_token else ""
        busy_prompt = prompt.model_copy(
            update={
                "slots_busy": True,
                "retry_after_s": retry_after,
                "next_steps": note + _BUSY_NEXT_STEPS,
            }
        )
        return resp.model_copy(update={"prompt": busy_prompt})
    if routine_form is not None:
        return resp.model_copy(
            update={
                "decision": "rewrite_suggested",
                "prompt": None,
                **_suggestion_fields(routine_form),
            }
        )
    next_steps = _WAIT_NEXT_STEPS[state].format(id=prompt.id)
    busy_update: dict[str, Any] = {}
    if retry_after is not None:
        busy_update = {"slots_busy": True, "retry_after_s": retry_after}
        if state == "waiting":  # a still-undecided prompt: tell the caller to back off
            next_steps = _BUSY_NEXT_STEPS
    if drop_old_token and state != "denied":
        # A replacement prompt after a spent approval: the old-token warning composes with
        # every state's text (waiting, busy, expired, consumed, approved).
        next_steps = _DROP_OLD_TOKEN_NOTE + next_steps
    if active_ban is not None:
        state = "denied"
        next_steps = _WAIT_NEXT_STEPS["denied"].format(id=active_ban["prompt_id"])
    elif state == "denied":
        next_steps = _DENIED_NO_BAN_STEPS.format(id=prompt.id)
    waited = prompt.model_copy(
        update={
            "state": state,
            "waited_s": time.monotonic() - started,
            "next_steps": next_steps,
            **busy_update,
        }
    )
    decision = "denied" if state == "denied" else "prompt_required"
    return resp.model_copy(update={"decision": decision, "prompt": waited})


async def _wait_for_prompt(
    prompt_id: str,
    agent_id: str | None,
    wait_s: float,
    started: float,
    wait_secret: str | None = None,
) -> ShellWaitResponse:
    """shell_wait prompt mode: report the approval state of *prompt_id* to the
    agent that created it. The approve_token is only ever returned here, and
    only to that agent; a missing prompt and someone else's prompt look the same."""
    not_yours = f"prompt {prompt_id} not found for this agent_id"
    if not agent_id:
        return _wait_error(
            None, "agent_id is required with prompt_id", started, prompt_id=prompt_id
        )
    row = await asyncio.to_thread(db.get_pending_prompt, prompt_id)
    if (
        row is None
        or row["agent_id"] != agent_id
        or not await asyncio.to_thread(db.wait_secret_matches, prompt_id, wait_secret)
    ):  # #183: agent_id is self-asserted; the capability is what binds the prompt to its creator
        # The hint depends on the request alone, never on whether the prompt exists.
        hint = "" if wait_secret else _WAIT_NO_SECRET_HINT
        return _wait_error(None, not_yours + hint, started, prompt_id=prompt_id)

    retry_after = _busy_check(agent_id, prompt_id)
    raw_cmd = row["raw_cmd"]
    row = await _bounded_prompt_wait(prompt_id, wait_s)
    # issue #181: an active ban overrides every state, as on the shell_execute wait path
    # (denying an expired prompt records a ban without changing this row). A failed lookup
    # falls through: the pre-spawn ban guard still refuses a banned command.
    try:
        active_ban = await asyncio.to_thread(db.get_deny_ban, raw_cmd)
    except Exception:  # not BaseException: cancellation still propagates
        logger.warning("ban lookup for prompt %s failed", prompt_id, exc_info=True)
        active_ban = None
    if active_ban is not None:
        return ShellWaitResponse(
            prompt_id=prompt_id,
            state="denied",
            elapsed_s=time.monotonic() - started,
            next_steps=_WAIT_NEXT_STEPS["denied"].format(id=active_ban["prompt_id"]),
        )
    if row is None:  # expired and swept by cleanup while we waited
        return ShellWaitResponse(
            prompt_id=prompt_id, state="expired", elapsed_s=time.monotonic() - started
        )

    state = _prompt_wait_state(row)
    if state == "error":
        return _wait_error(
            None, f"prompt {prompt_id} was already consumed", started, prompt_id=prompt_id
        )
    extra = _busy_fields(retry_after, state == "waiting")
    if state == "rewrite_suggested":  # issue #219 phase 2: nothing to run, only a form to use
        form = rewrite.Suggestion.from_json(row.get("routine_suggestion"))
        if form is not None and await _suggestion_banned(raw_cmd, form):
            form = None  # a ban landed since the decision: never point the agent at it
        if form is None:
            extra["next_steps"] = _WAIT_NEXT_STEPS[state].format(id=prompt_id)
        else:
            extra.update(_suggestion_fields(form))
    return ShellWaitResponse(
        prompt_id=prompt_id,
        state=state,
        approve_token=row["approve_token"] if state == "approved" else None,
        elapsed_s=time.monotonic() - started,
        **extra,
    )


def _validate_needles(needles: list[str]) -> str | None:
    """Return an error message if *needles* violate the count/length/non-empty limits."""
    if len(needles) > MAX_RESULT_CONTAINS_ITEMS:
        return f"result_contains exceeds {MAX_RESULT_CONTAINS_ITEMS} items"
    if any(not n for n in needles):
        return "result_contains items must be non-empty"
    if any(len(n) > MAX_RESULT_CONTAINS_LEN for n in needles):
        return f"result_contains item exceeds {MAX_RESULT_CONTAINS_LEN} chars"
    return None


def _matched_lines(job: dict, needles: tuple[str, ...] | list[str], limit: int) -> list[str]:
    """Lines containing any of *needles* in the bounded stdout then stderr tails, up to *limit*."""
    matches: list[str] = []
    for path in (job["stdout_path"], job["stderr_path"]):
        for line in _tail(path, OUTPUT_TAIL_BYTES).splitlines():
            if any(n in line for n in needles):
                matches.append(line)
                if len(matches) >= limit:
                    return matches
    return matches


async def _wait_for_terminal(job_id: str, wait_s: float) -> dict | None:
    """Poll the job row until terminal or *wait_s* elapses; return the last row (None if unknown)."""
    deadline = time.monotonic() + wait_s
    while True:
        job = db.get_job(job_id)
        if job is not None:
            job = await _refresh_unit_job(job)
        if job is None or _is_terminal(job):
            return job
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return job
        await asyncio.sleep(min(WAIT_POLL_INTERVAL_S, remaining))


@app.post("/tools/shell_wait", response_model=ShellWaitResponse)
async def shell_wait_route(body: ShellWaitRequest) -> ShellWaitResponse:
    """Wait (bounded) for a background job to reach a terminal state, or (prompt_id
    mode) for a pending approval to be decided; runs no command."""
    started = time.monotonic()
    wait_s = min(max(body.wait_s, 0.0), float(MAX_WAIT_S))
    max_lines = min(max(body.max_result_lines, 1), MAX_RESULT_LINES_CAP)

    if body.job_id is None and body.prompt_id is not None:
        return await _wait_for_prompt(
            body.prompt_id, body.agent_id, wait_s, started, body.wait_secret
        )
    if body.job_id is None or body.prompt_id is not None:
        return _wait_error(
            body.job_id,
            "exactly one of job_id or prompt_id is required",
            started,
            prompt_id=body.prompt_id,
        )

    needles: tuple[str, ...] = ()
    if body.result_contains:
        error = _validate_needles(body.result_contains)
        if error is not None:
            return _wait_error(body.job_id, error, started)
        needles = tuple(body.result_contains)

    # Saturated: do a single check rather than queueing behind other waiters.
    retry_after = _busy_check(body.agent_id, body.job_id)
    if retry_after is not None:
        job = await _wait_for_terminal(body.job_id, 0.0)
    else:
        async with _wait_semaphore:
            job = await _wait_for_terminal(body.job_id, wait_s)

    if job is None:
        return _wait_error(body.job_id, f"job {body.job_id} not found", started)

    done = _is_terminal(job)
    return ShellWaitResponse(
        job_id=job["job_id"],
        state="done" if done else "waiting",
        job_status=job["status"],
        exit_code=job["exit_code"],
        elapsed_s=time.monotonic() - started,
        matched_lines=_matched_lines(job, needles, max_lines) if done and needles else [],
        stdout_full_path=job["stdout_path"],
        stderr_full_path=job["stderr_path"],
        **_busy_fields(None if done else retry_after, True),
    )


async def _unit_still_active(job_id: str) -> bool:
    """True unless the unit is positively gone; a failed query counts as active."""
    try:
        return job_id in await executor._unit_backend.active_units()
    except Exception:
        return True


async def _kill_unit_job(job: dict) -> ShellKillResponse:
    """Stop a unit job. 'killed' is recorded BEFORE the stop, so a refresh that runs
    while the unit is dying finds a terminal row and cannot record 'failed'. If the
    stop raises and the unit is still (or possibly) alive, 'killed' is reverted.

    Runs under _detach_lock, the lock guarding the detach cap, so the cap count
    never drops while the unit is still being stopped."""
    async with _detach_lock:
        return await _kill_unit_job_locked(job)


async def _kill_unit_job_locked(job: dict) -> ShellKillResponse:
    job_id = job["job_id"]  # the unit name derives from the row, never from client input
    await asyncio.to_thread(
        db.update_job_status,
        job_id,
        status="killed",
        finished_at=_now_iso(),
        only_if_running=True,
    )
    current = await asyncio.to_thread(db.get_job, job_id)
    if current is None or current["status"] != "killed":
        return ShellKillResponse(killed=False, reason="job already finished")
    try:
        await executor._unit_backend.kill(job_id)
    except Exception as exc:
        if await _unit_still_active(job_id):
            await asyncio.to_thread(
                db.update_job_status,
                job_id,
                status="running",
                only_if_status="killed",
            )
            logger.exception("Failed to stop unit for job %s; reverted to running", job_id)
            return ShellKillResponse(killed=False, reason=f"failed to stop unit: {exc}")
    await asyncio.to_thread(executor.finalize_unit_job, db, job, status="killed", exit_code=None)
    return ShellKillResponse(killed=True, reason="unit stopped")


def _record_killed_sync(job_id: str, expected_status: str) -> None:
    db.update_job_status(
        job_id,
        status="killed",
        finished_at=_now_iso(),
        only_if_status=expected_status,
    )


async def _record_killed(job_id: str, expected_status: str) -> None:
    """Write status 'killed' (finished_at = now) only if the row still has
    expected_status; a no-op if _watch() already recorded the outcome."""
    await asyncio.to_thread(_record_killed_sync, job_id, expected_status)


def _record_killed_best_effort(job_id: str, expected_status: str) -> None:
    with contextlib.suppress(Exception):
        _record_killed_sync(job_id, expected_status)


@app.post("/tools/shell_kill", response_model=ShellKillResponse)
async def shell_kill_route(body: ShellKillRequest) -> ShellKillResponse:
    job = db.get_job(body.job_id)
    if not job or job["status"] != "running":
        return ShellKillResponse(killed=False, reason="job not running or not found")
    if job["kind"] == "monitor":
        # shell_monitor job: an asyncio task, not a process. The task writes its own
        # terminal "killed" event; with no live task (e.g. after a restart) just mark it.
        outcome = await monitor.cancel_monitor(body.job_id)
        if outcome == monitor.ALREADY_FINISHING:
            # the watcher owns the row and is committing its own outcome: no kill to report
            return ShellKillResponse(killed=False, reason="monitor already finishing")
        if outcome == monitor.NO_TASK:
            await asyncio.to_thread(
                db.update_job_status,
                body.job_id,
                status="killed",
                finished_at=_now_iso(),
                only_if_running=True,
            )
        return ShellKillResponse(killed=True, reason="monitor stopped")
    if job["kind"] == "unit":
        return await _kill_unit_job(job)
    sig = getattr(signal, body.sig, signal.SIGTERM)
    # The row was confirmed "running" above with no await since, and the first
    # signal below is sent before kill_job_process first yields, so job["pid"]
    # still belongs to this job (no recycled pid/pgid of a finished job).
    # issue #46 — record who killed it: once an ENDING signal was delivered (the executor calls
    # back right after the first signal landed, with no await in between) the job id goes into
    # an in-memory, process-local registry (jobs are owned by the process that spawned them,
    # so there is deliberately no cross-process mechanism), and only afterwards "killed" is
    # written conditionally on the row still being non-terminal. _watch() (executor.py)
    # records "killed" too, instead of a failed/exit-code status, if it sees the exit first; the
    # first write wins. A signal that is not an ending one (SIGCONT, SIGUSR1, ...) marks
    # nothing: if it still ends the process, the watcher records the real outcome. Nothing is
    # persisted before the signal, so a crash or signal failure leaves a truthful "running" row
    # and needs no rollback.
    ending = executor.is_ending_signal(sig)
    marked = False

    def delivered() -> None:
        nonlocal marked
        if ending:
            executor.mark_kill_requested(body.job_id)
            marked = True

    try:
        try:
            escalated = await executor.kill_job_process(
                body.job_id, job["pid"], sig, on_delivered=delivered
            )
        except executor.JobIdentityError as exc:
            # the process behind the job could not be identified: nothing was signalled, so
            # the row stays running (neither a confirmed exit nor a kill)
            logger.warning("shell_kill of job %s not attempted: %s", body.job_id, exc)
            return ShellKillResponse(killed=False, reason=f"job identity not verifiable: {exc}")
        except ProcessLookupError:
            # nothing was delivered: that is no kill, the watcher records how the job ended
            return ShellKillResponse(
                killed=False, sig=body.sig, reason="process already gone; signal not delivered"
            )
        except asyncio.CancelledError:
            # The group was already SIGKILLed on cancellation (see
            # executor._wait_group_gone_async); record it from a worker thread
            # without awaiting (the registry is cleared below, so _watch() would
            # otherwise record a failed/exit-code status).
            if marked:
                asyncio.get_running_loop().run_in_executor(
                    None, _record_killed_best_effort, body.job_id, job["status"]
                )
            raise
        if not ending:
            # e.g. SIGSTOP/SIGCONT: delivered, the job's own outcome (it may still end from
            # it) is recorded by its watcher, never as a kill
            return ShellKillResponse(
                killed=False,
                sig=body.sig,
                reason="signal delivered; not an ending signal, the job's outcome is its own",
            )
        await _record_killed(body.job_id, job["status"])
    finally:
        if marked:
            executor.clear_kill_requested(body.job_id)
    logger.info(
        "shell_kill terminated job %s (pid %d) with %s (escalated=%s)",
        body.job_id,
        job["pid"],
        body.sig,
        escalated,
    )
    return ShellKillResponse(killed=True, sig=body.sig, escalated=escalated)


@app.get("/health", response_model=HealthResponse)
async def health_route() -> HealthResponse:
    try:
        stats = await offload.run_health_bounded(db.health_stats, HEALTH_STATS_TIMEOUT_S)
        stats_error = None
    except offload.OffloadTimeout:
        stats = {}
        stats_error = f"health stats timed out after {HEALTH_STATS_TIMEOUT_S:g}s"
    roots_error = executor.cwd_roots_error()
    inflight = offload.classify_inflight()
    saturated = inflight >= offload.classify_workers()
    return HealthResponse(
        status="degraded" if roots_error or stats_error or saturated else "ok",
        total_calls_24h=stats.get("total_calls_24h", 0),
        observed_24h=stats.get("observed_24h", 0),
        denied_rate_24h=stats.get("denied_rate_24h", 0.0),
        prompt_rate_24h=stats.get("prompt_rate_24h", 0.0),
        p50_latency_ms=stats.get("p50_latency_ms", 0),
        p99_latency_ms=stats.get("p99_latency_ms", 0),
        catalog_size=len(all_rules()),
        pending_prompts=stats.get("pending_prompts_count", 0),
        sandbox=_sandbox_state or sandbox_canary(),
        last_error=roots_error or stats_error or stats.get("last_error"),
        event_loop_lag_ms=offload.event_loop_lag_ms(),
        classify_inflight=inflight,
        classify_queued=offload.classify_queued(),
        job_scope=JobScopeHealth.model_validate(job_scope.health()),
    )


# ---------------------------------------------------------------------------
# MCP JSON-RPC 2.0 endpoint — Claude Code "type": "http" transport
# ---------------------------------------------------------------------------

MCP_PROTOCOL_VERSION = "2024-11-05"


@app.post("/mcp")
async def handle_mcp_post(request: Request) -> JSONResponse:
    """Handle MCP JSON-RPC 2.0 requests."""
    try:
        body = await request.json()
    except json.JSONDecodeError:
        return JSONResponse(
            status_code=400,
            content={
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error"},
            },
        )

    method = body.get("method")
    params = body.get("params", {})
    req_id = body.get("id")

    if method == "initialize":
        response = JSONResponse(
            content={
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {"name": "shell-runner", "version": "0.1.0"},
                },
            }
        )
        response.headers["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION
        return response

    if method == "tools/list":
        tools_list = [
            {
                "name": name,
                "description": meta["description"],
                "inputSchema": meta["schema"],
            }
            for name, meta in TOOLS.items()
        ]
        return JSONResponse(
            content={"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools_list}}
        )

    if method == "tools/call":
        is_error = False
        try:
            result = await _dispatch_tool_call(request, params)
        except offload.OffloadTimeout:
            result = {"error": _CLASSIFY_TIMEOUT_DETAIL}
        except HTTPException as exc:
            # A bare HTTP 4xx reaches an MCP client as a generic transport error; return the
            # refusal text as the tool result so the agent reads the actual detail (#193).
            # isError flags it as a failed call without changing the {error, status} body.
            result = {"error": exc.detail, "status": exc.status_code}
            is_error = True
        tool_result: dict[str, Any] = {"content": [{"type": "text", "text": json.dumps(result)}]}
        if is_error:
            tool_result["isError"] = True
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": tool_result})

    if method in ("notifications/initialized", "ping"):
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {}})

    if method == "resources/list":
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"resources": []}})

    if method == "resources/templates/list":
        return JSONResponse(
            content={"jsonrpc": "2.0", "id": req_id, "result": {"resourceTemplates": []}}
        )

    if method == "resources/read":
        return JSONResponse(
            content={
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "shell-runner exposes no resources"},
            }
        )

    if method == "prompts/list":
        return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {"prompts": []}})

    if method == "prompts/get":
        return JSONResponse(
            content={
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "shell-runner exposes no prompts"},
            }
        )

    return JSONResponse(
        status_code=200,
        content={
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        },
    )


@app.get("/mcp")
async def handle_mcp_sse(request: Request) -> StreamingResponse:
    """SSE endpoint for server-pushed notifications.

    Claude Code's HTTP MCP client opens this stream after `initialize`. We have
    no notifications to push (Phase 1 MVP), so we keep the connection alive with
    periodic comments. Without this route, Claude Code receives 405 and hangs.
    """

    async def _stream() -> AsyncGenerator[bytes, None]:
        try:
            while True:
                if await request.is_disconnected():
                    break
                yield b": keepalive\n\n"
                await asyncio.sleep(15)
        except asyncio.CancelledError:
            return

    return StreamingResponse(
        _stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _running_jobs_summary() -> list[dict[str, Any]]:
    """Running jobs a shell-runner restart would orphan. Detached units (kind='unit')
    are excluded: they are systemd services that survive restarts by design."""
    return [
        {"job_id": j["job_id"], "raw_cmd": j["raw_cmd"], "started_at": j["started_at"]}
        for j in db.list_running_jobs()
        if j["kind"] != "unit"
    ]


async def _mcp_restart_tool(arguments: dict[str, Any]) -> dict[str, Any]:
    """mcp_restart (issue #56). Deliberately NOT gated on the agent cap: targets are a fixed
    registry and no command string is accepted; the human gate is Claude Code's permission
    prompt. agent_id is accepted for telemetry only."""
    server = arguments.get("server")
    if not isinstance(server, str):
        return {"error": "invalid arguments"}
    logger.info("mcp_restart server=%s agent_id=%s", server, arguments.get("agent_id"))
    return await restart.mcp_restart(
        server,
        force=bool(arguments.get("force", False)),
        skip_preflight=bool(arguments.get("skip_preflight", False)),
        running_jobs=_running_jobs_summary,
    )


_HUMAN_ONLY_TOOLS = frozenset(
    {"shell_approve_pending", "shell_revoke_script_approval", "shell_revoke_extra_path_dir"}
)


async def _dispatch_tool_call(request: Request, params: dict[str, Any]) -> dict[str, Any]:
    """Dispatch a tools/call request to the appropriate internal handler."""
    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    if isinstance(tool_name, str) and tool_name in _HUMAN_ONLY_TOOLS:
        # #183: decisions and revokes are made by a human in the banner or web UI. The tools
        # stay listed (cached tool lists keep working) and always refuse, before any
        # argument is parsed or anything is read.
        agent = arguments.get("approver_agent_id") if isinstance(arguments, dict) else None
        logger.info("refused human-only tool %s (claimed approver %r)", tool_name, agent)
        return {"error": peer_auth.HUMAN_ONLY_DETAIL, "human_only": True}

    if tool_name == "shell_execute":
        try:
            exec_req = ExecuteRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_execute")
            return {"error": "invalid arguments"}
        try:
            return (await execute_route(request, exec_req)).model_dump()
        except (HTTPException, offload.OffloadTimeout):
            raise
        except Exception as exc:  # noqa: BLE001
            logger.exception("shell_execute failed")
            return {"error": f"execution failed: {exc}"}

    if tool_name == "shell_classify":
        try:
            cls_req = ClassifyRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_classify")
            return {"error": "invalid arguments"}
        return (await classify_route(cls_req)).model_dump()

    if tool_name == "shell_get_pending":
        try:
            pending_req = GetPendingRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_get_pending")
            return {"error": "invalid arguments"}
        return (await get_pending_route(pending_req)).model_dump()

    if tool_name == "shell_audit":
        try:
            audit_req = AuditRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_audit")
            return {"error": "invalid arguments"}
        return (await audit_route(audit_req)).model_dump()

    if tool_name == "shell_list_script_approvals":
        try:
            list_req = ScriptApprovalsRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_list_script_approvals")
            return {"error": "invalid arguments"}
        return (await list_script_approvals_route(list_req)).model_dump()

    if tool_name == "shell_list_extra_path_dirs":
        try:
            list_dirs_req = ExtraPathDirsRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_list_extra_path_dirs")
            return {"error": "invalid arguments"}
        return (await _list_extra_path_dirs(list_dirs_req.include_revoked)).model_dump()

    if tool_name == "shell_health":
        return (await health_route()).model_dump()

    if tool_name == "shell_status":
        try:
            status_req = ShellStatusRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_status")
            return {"error": "invalid arguments"}
        return (await shell_status_route(status_req)).model_dump()

    if tool_name == "shell_wait":
        try:
            wait_req = ShellWaitRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_wait")
            return {"error": "invalid arguments"}
        return (await shell_wait_route(wait_req)).model_dump()

    if tool_name == "shell_monitor":
        try:
            monitor_req = ShellMonitorRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_monitor")
            return {"error": "invalid arguments"}
        return (await shell_monitor_route(monitor_req)).model_dump()

    if tool_name == "mcp_restart":
        return await _mcp_restart_tool(arguments)

    if tool_name == "shell_kill":
        try:
            kill_req = ShellKillRequest(**arguments)
        except Exception:
            logger.exception("Invalid arguments for shell_kill")
            return {"error": "invalid arguments"}
        return (await shell_kill_route(kill_req)).model_dump()

    return {"error": f"unknown tool: {tool_name}", "available": list(TOOLS.keys())}
