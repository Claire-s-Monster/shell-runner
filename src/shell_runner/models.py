"""Pydantic v2 request/response models for shell-runner HTTP API."""

from __future__ import annotations

import os
from typing import Literal

from pydantic import BaseModel, Field

from shell_runner.persistence import ApprovalDecision

# Maximum subprocess timeout in seconds. Configurable via env to support
# long-running commands (e.g. 30-min builds) while keeping a runaway-guard.
DEFAULT_MAX_TIMEOUT_S = 3600  # 1 hour
MAX_TIMEOUT_S = int(os.environ.get("SHELL_RUNNER_MAX_TIMEOUT_S", str(DEFAULT_MAX_TIMEOUT_S)))

# issue #119: where a prompt stands after shell_execute(approval_wait_s) waited on it.
ExecutePromptState = Literal[
    "approved", "denied", "expired", "consumed", "waiting", "rewrite_suggested"
]


class ExecuteRequest(BaseModel):
    command: str
    cwd: str
    timeout_s: int = Field(
        default=30,
        ge=1,
        le=MAX_TIMEOUT_S,
        description=(
            "Subprocess timeout in seconds. Max is configurable via "
            "SHELL_RUNNER_MAX_TIMEOUT_S (default 3600s = 1h)."
        ),
    )
    agent_id: str
    approve_token: str | None = None
    wait_secret: str | None = Field(
        default=None,
        description=(
            "The prompt.wait_secret the shell_execute call that created the prompt returned. "
            "Required with approve_token, and on the token-less re-issue that runs an approved "
            "prompt: an approval is useless without it (#183)."
        ),
    )
    output_mode: Literal["inline", "file", "summarize"] = "inline"
    run_in_background: bool = Field(
        default=False,
        description=(
            "If True, spawn the subprocess and return immediately with a job_id. "
            "Use shell_status(job_id) to poll and shell_kill(job_id) to terminate. "
            "T3/T4 approval flow still applies before spawn."
        ),
    )
    detach: bool = Field(
        default=False,
        description=(
            "If True, run the command as a transient systemd unit that survives a "
            "server restart, and return decision='running' plus a job_id (like "
            "run_in_background). timeout_s is ignored: the unit's RuntimeMaxSec is "
            "the only ceiling. Approvals are bound to this value: an approve_token "
            "only works with the same detach value, and template/verb approvals "
            "never apply to detach."
        ),
    )
    approval_wait_s: float | None = Field(
        default=None,
        allow_inf_nan=False,
        description=(
            "On prompt_required (a human reviews the command in the desktop banner), wait "
            "up to this many seconds for the decision; pass 15 (issues #119, #176). Clamped "
            "to [0, 15] and to an 18s per-call deadline; None or 0 returns at once. Keep "
            "re-issuing the identical call silently (it re-attaches to the same prompt) "
            "until the state is approved (then re-issue once to run), denied (stop; the "
            "command is banned) or expired (re-issue for a fresh prompt). If a waiting "
            "reply has slots_busy true, wait retry_after_s seconds before re-issuing."
        ),
    )


class ExecutePromptInfo(BaseModel):
    id: str
    raw_cmd: str
    template: str
    category: str | None
    tier: int
    why: str
    next_steps: str = ""
    detach: bool = False
    # #183: capability for shell_wait(prompt_id) and approve_token runs; returned only to
    # the call that created the prompt (None on a re-attached call).
    wait_secret: str | None = None
    # issue #119: reattached is True when this call reused an identical open prompt;
    # state and waited_s are set only when approval_wait_s made the call wait.
    reattached: bool = False
    state: ExecutePromptState | None = None
    waited_s: float | None = None
    # issue #181: every wait slot was taken, so no real wait happened; poll again only
    # after retry_after_s (jittered exponential back-off per agent and prompt).
    slots_busy: bool = False
    retry_after_s: float | None = None


class ExecuteResponse(BaseModel):
    decision: Literal[
        "executed",
        "denied",
        "prompt_required",
        "reformulate_suggested",
        "rewrite_suggested",
        "running",
    ]
    tier: int
    matched_rule: str | None
    exit_code: int | None
    stdout: str
    stderr: str
    stdout_full_path: str | None
    stderr_full_path: str | None
    duration_ms: int
    telemetry_id: str
    prompt: ExecutePromptInfo | None = None
    job_id: str | None = None
    # issue #42 — a factual note about the fate of an already-consumed
    # one-shot approval (e.g. it was spent on a command that failed without
    # taking effect). This field NEVER proposes an alternative command or any
    # way around a gate — see commit 016a52c, which removed a `suggestions`
    # field for exactly that reason. It only reports what happened to an
    # approval the human already granted.
    approval_note: str | None = None
    # issue #46 — a factual note about how the command was routed (e.g. it
    # was diverted to the background job path after outliving the inline
    # budget). Like approval_note, this field NEVER proposes an alternative
    # command or any way around a gate — it only reports what happened.
    execution_note: str | None = None
    # issue #219 — decision="rewrite_suggested": nothing was executed and no prompt exists.
    # The command is an equivalence-rewritable form of a routine read that classifies at T2
    # or lower on its own; re-issue exactly suggested_command (with suggested_cwd if set),
    # or suggested_commands one by one, in order. Never set for T0/banned/gated commands.
    suggested_command: str | None = None
    suggested_cwd: str | None = None
    suggested_commands: list[str] | None = None
    rewrite_reason: str | None = None
    next_steps: str | None = None


class ClassifyRequest(BaseModel):
    command: str
    cwd: str
    agent_id: str


class ClassifyResponse(BaseModel):
    command_tier: int
    agent_cap: int
    effective_tier: int
    decision_preview: Literal["would_execute", "would_deny", "would_prompt", "unknown"]
    template: str
    category: str | None
    matched_rule: str | None
    segments: list[dict]
    # issue #181: the exact command was denied by the user and is permanently banned
    banned: bool = False
    # issue #121: the cwd is unusable (outside the allowed roots, missing, or not a
    # directory); the message is the same one shell_execute reports in stderr
    cwd_error: str | None = None
    # issue #244: advisory notes for writes to policy.toml mode=flag protected paths;
    # never changes the decision or tier
    flag_notes: list[str] = []
    # issue #247: read-only approve_script preview for a command that would otherwise prompt.
    # "would_auto_run": a rule matches the current script pin (effective_tier is then
    # AUTO_CAPPED, as for a template approval); "script_changed": the template has rules but
    # none for the current script; "unknown": the match cannot be decided without running
    # anything or within the preview's row/byte/time bounds. None (the default): no script
    # rule applies, or the command is denied, banned or has an unusable cwd; nothing is hashed.
    # ADVISORY: "would_auto_run" means a rule matches, not a guarantee; /execute can still
    # prompt or refuse (an unspent one-shot grant is consumed first and needs its wait_secret,
    # detach, a later cap or ban, or a pre-spawn re-check).
    script_approval: Literal["would_auto_run", "script_changed", "unknown"] | None = None
    script_approval_id: int | None = None


class ScriptChange(BaseModel):
    """How a prompt's script pins differ from the nearest active approve_script rule."""

    approval_id: int
    approved_at: str | None = None
    changed: list[str] = []
    added: list[str] = []
    removed: list[str] = []
    # the earlier approval's SHA-256 of each changed path, and the prompt's SHA-256 of each
    # changed or added path
    old_sha256: dict[str, str] = {}
    new_sha256: dict[str, str] = {}
    # changed/added/removed paths beyond the server's per-list cap (counted before capping)
    omitted: int = 0


class PendingPromptDetail(BaseModel):
    """Full detail of a pending prompt, so an approver can see what they are
    deciding on before and after approving (issue #37).

    `normalized_template` is the form that approve_template /
    approve_template_global / approve_verb actually promote — it may be
    materially broader than `raw_cmd`, because the normalizer collapses
    absolute paths into placeholders. `scope_warning` is set when that
    widening is present.
    """

    id: str
    agent_id: str
    cwd: str
    raw_cmd: str
    normalized_template: str
    command_tier: int
    matched_rule_category: str | None = None
    created_at: str | None = None
    expires_at: str | None = None
    approve_decision: str | None = None
    approved_at: str | None = None
    consumed_at: str | None = None
    scope_warning: str | None = None
    # server-authoritative: approve_template/_global/approve_verb are refused when True
    reuse_blocked: bool = False
    reuse_block_reason: str | None = None
    detach: bool = False
    # issue #153: the command has a usable approve_script pin (a script file whose content
    # can be bound); the banner offers "Approve script" only then.
    script_pinned: bool = False
    # why approve_script is withheld when the command runs a script that cannot be pinned
    # (bounded, no script content); null otherwise
    script_unpinnable_reason: str | None = None
    # issue #157: spawn PATH dirs outside the trusted set that make approve_script unavailable
    # (null when none, and when the command is not otherwise script-approvable); the banner
    # trusts them via POST /extra_path_dirs
    untrusted_path_dirs: list[str] | None = None
    # the prompt's pinned {realpath: sha256} script map, and how it differs from the nearest
    # active approve_script rule of the same template (null when unpinned / no difference)
    # bounded (server MAX_PENDING_PINS) so /pending stays under the notifier's response cap;
    # script_pins_omitted counts the pins left out
    script_pins: dict[str, str] | None = None
    script_pins_omitted: int = 0
    # {link path: realpath it must still resolve to}: the symlink constraints of the pin
    script_links: dict[str, str] | None = None
    # the combined (folder pin) sha256 an approve_script would bind; null when unpinned
    script_pin_sha256: str | None = None
    script_change: ScriptChange | None = None
    # issue #219 phase 2: the human "Should be routine" decision may be offered (server-side
    # gate: a live prompt that is not T0/banned, agent-gated, protected/write-targeting,
    # env-altering, detached or flagged). The banner and web UI show the action only then.
    routine_eligible: bool = False


class ApproveRequest(BaseModel):
    prompt_id: str
    decision: ApprovalDecision
    promote_to_tier: int | None = None
    reason: str | None = None
    approver_agent_id: str | None = None


class ApproveResponse(BaseModel):
    applied: bool
    approve_token: str | None
    template_promoted: bool
    catalog_entry_id: str | None
    verb_promoted: bool = False
    promoted_tier: int | None = None
    # issue #37 — echo back what this approval actually acted on, so a wrong
    # approval (e.g. an agent silently rewrote the command before submitting)
    # is at least detectable after the fact.
    approved: PendingPromptDetail | None = None
    scope_warning: str | None = None
    # issue #153: the script_approvals row an approve_script created
    script_approval_id: int | None = None
    # issue #181: a deny wrote the command's permanent ban, even when the prompt was already
    # consumed/expired (applied is True then too: it includes a successful ban write).
    ban_written: bool = False
    # issue #219 phase 2: what a decision "routine" found. "match": the prompt resolved as
    # rewrite_suggested (nothing runs, no token); "no_match": approved once (approve_token
    # set), template logged as a rule candidate. routine_canonical: the suggested command.
    routine_outcome: Literal["match", "no_match"] | None = None
    routine_canonical: str | None = None


class GetPendingRequest(BaseModel):
    """Inspect pending prompts. Omit prompt_id to list all outstanding ones."""

    prompt_id: str | None = None
    include_resolved: bool = False


class GetPendingResponse(BaseModel):
    prompts: list[PendingPromptDetail]
    # issue #140 — uncapped counts of live pending prompts (undecided, unconsumed,
    # unexpired), set only when listing; None for a single prompt_id lookup.
    total: int | None = None
    total_t4: int | None = None


class AuditRequest(BaseModel):
    """Read-only query over shell_calls (shell_audit). since/until accept
    ISO-8601 or a relative age such as '24h' / '7d'."""

    agent_id: str | None = None
    agent_id_prefix: str | None = None
    since: str | None = None
    until: str | None = None
    decision: str | None = None
    flagged_only: bool = False
    # issue #104: the reusable rule that promoted the call (rows/summary modes)
    approval_rule_kind: Literal["template", "template_global", "verb", "script"] | None = None
    approval_rule_outcome: Literal["honoured", "manifest_not_approved", "script_changed"] | None = (
        None
    )
    mode: Literal[
        "rows", "summary", "revocations", "decisions", "routine_candidates", "placeholder_rules"
    ] = "rows"
    limit: int = 100
    # prompt_id: modes "revocations" (issue #100) and "decisions" (issue #106);
    # ignored with a note elsewhere.
    prompt_id: str | None = None
    # mode="decisions" only (issue #106); ignored with a note in other modes.
    approver_agent_id: str | None = None
    effective_decision: ApprovalDecision | None = None
    rule_kind: Literal["template", "template_global", "verb", "script"] | None = None
    cause: (
        Literal[
            "deny",
            "approve_once",
            "approve_template",
            "approve_template_global",
            "approve_verb",
            "approve_script",
            "replaced",
            "revoked",
            "unknown",  # revocations migrated from before causes were recorded
        ]
        | None
    ) = None


class AuditResponse(BaseModel):
    mode: Literal[
        "rows", "summary", "revocations", "decisions", "routine_candidates", "placeholder_rules"
    ]
    count: int
    truncated: bool
    rows: list[dict] | None = None
    totals: dict | None = None  # placeholder_rules mode: per-kind and overall rule counts
    # placeholder_rules mode: verb rules whose source prompt is gone (cannot be classified)
    verb_rules_unidentified: list[dict] | None = None
    verb_rules_unidentified_truncated: bool | None = None
    summary: list[dict] | None = None
    revocations: int | None = None  # summary mode: rule revocations in the window
    decisions: int | None = None  # summary mode: prompt decisions in the window
    notes: list[str] = Field(default_factory=list)


class ScriptApprovalsRequest(BaseModel):
    """List approve_script rules (issue #153). Read-only."""

    include_revoked: bool = False


class ScriptApprovalInfo(BaseModel):
    id: int
    template: str
    paths: list[str]  # realpaths of the pinned files
    sha256: str  # short (12 hex) FOLDER pin digest: one value over every pinned file below
    # {realpath: full sha256} of each pinned file (capped; the rest is counted in pins_omitted)
    pins: dict[str, str] = Field(default_factory=dict)
    pins_omitted: int = 0
    # {link path: realpath it must still resolve to}: the symlink constraints the rule enforces
    links: dict[str, str] = Field(default_factory=dict)
    created_at: str
    approved_by: str | None = None
    source_prompt_id: str | None = None
    revoked_at: str | None = None
    # False when revoked or when the source prompt's latest decision is no longer approve_script
    active: bool = True


class ScriptApprovalsResponse(BaseModel):
    approvals: list[ScriptApprovalInfo]


class RevokeScriptApprovalRequest(BaseModel):
    """Revoke one approve_script rule (issue #153); approver rules as for approvals."""

    id: int
    approver_agent_id: str | None = None
    reason: str | None = None


class RevokeScriptApprovalResponse(BaseModel):
    revoked: bool
    approval: ScriptApprovalInfo | None = None


class DenyBansRequest(BaseModel):
    """List permanent deny bans (issue #181). HTTP only; never an MCP tool."""

    limit: int | None = None


class DenyBanInfo(BaseModel):
    command_key: str
    command: str
    cwd: str | None = None
    prompt_id: str | None = None
    denied_at: str
    denied_by: str | None = None


class DenyBansResponse(BaseModel):
    bans: list[DenyBanInfo]


class RevokeDenyBanRequest(BaseModel):
    """Lift one deny ban by command_key or by the command text (issue #181)."""

    command_key: str | None = None
    command: str | None = None
    approver_agent_id: str | None = None
    # Optional guard: lift the ban only if it still stems from this denied prompt, so a
    # newer denial of the same command is not removed by a stale listing.
    prompt_id: str | None = None


class RevokeDenyBanResponse(BaseModel):
    revoked: bool
    ban: DenyBanInfo | None = None


class AddExtraPathDirRequest(BaseModel):
    """Trust a PATH dir for approve_script pinning (issue #157); approver rules as for approvals."""

    path: str
    approver_agent_id: str | None = None
    reason: str | None = None
    prompt_id: str | None = None


class ExtraPathDirInfo(BaseModel):
    id: int
    path: str
    added_at: str
    added_by: str | None = None
    reason: str | None = None
    source_prompt_id: str | None = None
    revoked_at: str | None = None
    revoked_by: str | None = None


class AddExtraPathDirResponse(BaseModel):
    added: bool
    dir: ExtraPathDirInfo | None = None
    note: str | None = None
    # the prompt_id's refreshed state when one was given and is still pending
    prompt: PendingPromptDetail | None = None


class ExtraPathDirsRequest(BaseModel):
    include_revoked: bool = False


class ExtraPathDirsResponse(BaseModel):
    dirs: list[ExtraPathDirInfo]


class RevokeExtraPathDirRequest(BaseModel):
    id: int
    approver_agent_id: str | None = None
    reason: str | None = None


class RevokeExtraPathDirResponse(BaseModel):
    revoked: bool
    dir: ExtraPathDirInfo | None = None


class JobScopeHealth(BaseModel):
    """Job cgroup placement (#270)."""

    mode: Literal["on", "fallback", "off"]
    job_slice: str
    detached_slice: str


class HealthResponse(BaseModel):
    """Service health snapshot.

    total_calls_24h: every shell_calls row in the last 24h, including
        passive 'observed_externally' /observe telemetry.
    observed_24h: the subset of total_calls_24h with decision =
        'observed_externally' (passive telemetry, not a gating decision).
    denied_rate_24h / prompt_rate_24h: fraction of *gated* calls (i.e.
        total_calls_24h - observed_24h) that were denied / required a
        prompt. Passive observations are excluded from the denominator so
        these rates reflect actual gating behavior.
    sandbox: whether this process runs with a read-only / and /usr
        (ProtectSystem=strict, issue #82): 'enforced', 'absent' (not
        enforced), or 'disabled' (SHELL_RUNNER_SANDBOX=0). Computed once at
        startup; informational only, it does not affect status.
    """

    status: Literal["ok", "degraded"]
    total_calls_24h: int
    observed_24h: int
    denied_rate_24h: float
    prompt_rate_24h: float
    p50_latency_ms: int
    p99_latency_ms: int
    catalog_size: int
    pending_prompts: int
    sandbox: Literal["enforced", "absent", "disabled"]
    last_error: str | None = None
    # Max event-loop wake-up delay over the last ~60 s (None: monitor not running).
    event_loop_lag_ms: float | None = None
    # Offloaded classify calls still executing, including timed-out ones (issue #131).
    classify_inflight: int = 0
    # Offloaded classify calls submitted but waiting for a free worker.
    classify_queued: int = 0
    # Job cgroup placement (#270): mode on|fallback|off plus the configured slices. Env/host
    # state only; never touches the DB.
    job_scope: JobScopeHealth = Field(
        default_factory=lambda: JobScopeHealth(
            mode="off", job_slice="sr-jobs.slice", detached_slice="sr-detached.slice"
        )
    )


class ObserveRequest(BaseModel):
    command: str
    cwd: str
    agent_id: str
    exit_code: int | None = None
    duration_ms: int | None = None


class ObserveResponse(BaseModel):
    telemetry_id: str
    classified_tier: int
    normalized_template: str


# ---------------------------------------------------------------------------
# Background job models
# ---------------------------------------------------------------------------

JobStatus = Literal["running", "completed", "failed", "killed", "timed_out", "unit_missing"]


class ShellStatusRequest(BaseModel):
    job_id: str


class ShellStatusResponse(BaseModel):
    job_id: str
    status: JobStatus
    started_at: str
    finished_at: str | None
    exit_code: int | None
    duration_ms: int | None
    stdout_tail: str
    stderr_tail: str
    stdout_full_path: str | None
    stderr_full_path: str | None
    # shell_monitor jobs only: the most recent events parsed from events.jsonl.
    events: list[dict] | None = None


class ShellWaitRequest(BaseModel):
    # Exactly one of job_id (background job) or prompt_id (pending approval).
    job_id: str | None = None
    prompt_id: str | None = Field(
        default=None,
        description="Pending prompt to wait on; requires agent_id (the prompt's creator).",
    )
    agent_id: str | None = Field(
        default=None,
        description="Required with prompt_id; must equal the agent_id that created the prompt.",
    )
    wait_secret: str | None = Field(
        default=None,
        description=(
            "Required with prompt_id: the prompt.wait_secret returned by the shell_execute "
            "call that created the prompt (#183)."
        ),
    )
    wait_s: float = Field(
        default=15,
        allow_inf_nan=False,
        description="Max seconds to wait for the job to finish (clamped to [0, 15]; 0 = check once).",
    )
    result_contains: list[str] | None = Field(
        default=None,
        description=(
            "If set, lines from the output tails containing ANY of these strings (plain "
            "case-sensitive substring match, no regex) are returned once the job is done."
        ),
    )
    max_result_lines: int = Field(
        default=25,
        description="Cap on matched_lines (clamped to [1, 100]).",
    )


class ShellWaitResponse(BaseModel):
    job_id: str | None = None
    prompt_id: str | None = None
    state: Literal["done", "waiting", "error", "approved", "denied", "expired", "rewrite_suggested"]
    # Set only for state="approved", and only to the agent that created the prompt.
    approve_token: str | None = None
    job_status: JobStatus | None = None
    exit_code: int | None = None
    elapsed_s: float = 0.0
    matched_lines: list[str] = Field(default_factory=list)
    stdout_full_path: str | None = None
    stderr_full_path: str | None = None
    error: str | None = None
    # issue #181: all wait slots were busy, so only a single check was made.
    slots_busy: bool = False
    retry_after_s: float | None = None
    next_steps: str | None = None
    # state="rewrite_suggested" (issue #219 phase 2): the form a human found for the prompt,
    # as on ExecuteResponse
    suggested_command: str | None = None
    suggested_cwd: str | None = None
    suggested_commands: list[str] | None = None
    rewrite_reason: str | None = None


class ShellMonitorRequest(BaseModel):
    agent_id: str = Field(description="Caller identity; logged only, never gated.")
    unit: str | None = Field(
        default=None,
        description="systemd USER unit to watch; '.service' is appended if no suffix is given.",
    )
    log_path: str | None = Field(
        default=None, description="Log file to follow (must be under an allowed root)."
    )
    patterns: list[str] = Field(
        default_factory=list,
        description="Regexes (max 20, each <= 500 chars); matching log lines become events.",
    )
    preset: str | None = Field(default=None, description="Named pattern set added to patterns.")
    until: str | None = Field(
        default=None,
        description=(
            "'unit_exit' (default when unit is set), 'pattern:<regex>' or 'log_idle:<seconds>'."
        ),
    )
    from_start: bool = Field(
        default=False,
        description="Read an already-existing log from its beginning instead of its end.",
    )
    timeout_s: int = Field(default=3600, ge=1, le=21600)
    max_events: int = Field(default=200, ge=1, le=1000)
    unit_grace_s: int = Field(
        default=15,
        ge=0,
        le=300,
        description="How long a not-yet-existing unit may be absent before unit_missing.",
    )


class ShellMonitorResponse(BaseModel):
    job_id: str | None = None
    status: Literal["running", "error"]
    log_path_resolved: str | None = None
    unit_resolved: str | None = None
    until: str | None = None
    events_path: str | None = None
    error: str | None = None
    # Set when log_path was rejected, so the caller can see where it may point.
    allowed_roots: list[str] = Field(default_factory=list)


class ShellKillRequest(BaseModel):
    job_id: str
    sig: str = Field(
        default="SIGTERM",
        description="Signal name to send, e.g. SIGTERM or SIGKILL.",
    )


class ShellKillResponse(BaseModel):
    killed: bool
    sig: str | None = None
    reason: str | None = None
    escalated: bool = False
