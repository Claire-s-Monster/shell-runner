"""MCP tool registry for shell-runner.

Defines the TOOLS dict used by server.py's /mcp JSON-RPC endpoint to serve
tools/list responses and route tools/call dispatches.  The actual HTTP routing
(method + path) metadata is preserved for reference but is no longer used at
runtime — dispatch goes directly to the FastAPI route handlers in-process.
"""

from __future__ import annotations

from typing import Any

# ---------------------------------------------------------------------------
# Tool registry — name → schema metadata
# ---------------------------------------------------------------------------

TOOLS: dict[str, dict[str, Any]] = {
    "shell_execute": {
        "description": (
            "Execute a shell command with sandboxing. Returns decision "
            "(executed|denied|prompt_required|rewrite_suggested|running), exit_code, stdout, "
            "stderr, telemetry_id. "
            "rewrite_suggested means nothing ran and no prompt was created: the command has an "
            "equivalent form that needs no approval (git -C DIR ARGS -> git ARGS with cwd DIR; "
            "a ;/&& compound -> separate calls; a trailing 2>&1 dropped). Re-issue exactly "
            "suggested_command (with cwd=suggested_cwd when set), or each of suggested_commands "
            "as its own call in order (with && the original stopped at the first failure; "
            "keeping that is now your job); next_steps says which. "
            "For T3/T4 commands, returns prompt_required with a prompt (id, next_steps): a "
            "human reviews the command in the desktop banner. Pass approval_wait_s=15 and keep "
            "re-issuing the identical call (it re-attaches to the same prompt) until "
            "prompt.state is 'approved' (then re-issue once more, with wait_secret set to the "
            "prompt.wait_secret the call that created the prompt returned, to run it), "
            "'denied' or "
            "'expired'. Stop on 'denied' (the exact command is then banned for every agent "
            "until the user lifts it); on 'expired' re-issue the identical call (same command, "
            "cwd, agent_id and detach, no approve_token) to open a fresh prompt. "
            "prompt.next_steps says what to do; if a non-terminal prompt reply has "
            "prompt.slots_busy true, no wait happened: wait prompt.retry_after_s seconds "
            "before re-issuing (terminal states approved/denied/expired need no back-off). "
            "Stop re-issuing once decision is executed or running; if running, poll its job_id. "
            "Do this silently: do not ask the user in chat to confirm or announce "
            "the approval, and do not give up early; the user needs time to read the command. "
            "Only a human decides (agents cannot approve, deny or revoke, #183); once "
            "approved, shell_wait(prompt_id, agent_id, wait_secret) also returns the "
            "approve_token (wait_secret is prompt.wait_secret of the call that created the "
            "prompt) for a re-call with the identical command, cwd and agent_id plus "
            "approve_token and wait_secret. "
            "Set run_in_background=true to spawn asynchronously and get a job_id. "
            "Output is only returned inline if the command finishes within the inline budget "
            "(default 20s, configurable via SHELL_RUNNER_INLINE_BUDGET_S) — a command that is "
            "still running when the budget elapses is automatically diverted to the background "
            "job path instead of being killed: the response comes back with decision='running' "
            "plus a job_id to poll via shell_status, and an execution_note explaining the "
            "divert (issue #46). execution_note is also set, without any divert, when the "
            "command writes to a policy.toml mode=flag protected path: it then carries a "
            "non-blocking advisory ('agent-gate: <path> in <repo> is a flagged protected "
            "path (mode=flag)') and never changes the decision. timeout_s still bounds the command's total life regardless of "
            "whether it ran inline or was diverted. "
            "An approval is consumed when the command is dispatched, not when it succeeds — "
            "a command writing to a busy SQLite database should set PRAGMA busy_timeout "
            "itself, since the sqlite3 CLI defaults busy_timeout to 0."
        ),
        "schema": {
            "type": "object",
            "required": ["command", "cwd", "agent_id"],
            "properties": {
                "command": {"type": "string", "description": "Shell command to execute"},
                "cwd": {"type": "string", "description": "Working directory (must exist)"},
                "agent_id": {"type": "string", "description": "Caller agent identifier"},
                "timeout_s": {
                    "type": "integer",
                    "default": 30,
                    "minimum": 1,
                    "maximum": 3600,
                    "description": (
                        "Total time the command is allowed to run. A value above the inline "
                        "budget (default 20s, SHELL_RUNNER_INLINE_BUDGET_S) is safe and does not "
                        "truncate the command. Results return inline if it finishes within the "
                        "budget; if still running when the budget elapses, the response comes "
                        "back with decision='running' plus a job_id to poll via shell_status."
                    ),
                },
                "approve_token": {
                    "type": ["string", "null"],
                    "description": (
                        "Token from shell_wait(prompt_id) once a human approved the prompt; "
                        "required to execute T3/T4 commands via the token path"
                    ),
                },
                "wait_secret": {
                    "type": ["string", "null"],
                    "description": (
                        "The prompt.wait_secret the call that created the prompt returned; "
                        "required with approve_token and on the token-less re-issue that runs "
                        "an approved prompt (an approval is refused without it)"
                    ),
                },
                "output_mode": {
                    "type": "string",
                    "enum": ["inline", "file", "summarize"],
                    "default": "inline",
                    "description": (
                        "'file' runs the command detached and returns a job_id "
                        "(poll via shell_status); use for long-running commands."
                    ),
                },
                "run_in_background": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "If true, spawn asynchronously. Returns decision=running and job_id. "
                        "Use shell_status(job_id) to poll, shell_kill(job_id) to terminate."
                    ),
                },
                "detach": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "If true, run as a transient systemd unit that survives a server "
                        "restart. Implies a background job: returns decision=running and "
                        "job_id. timeout_s is IGNORED; the unit's RuntimeMaxSec (default 4h) "
                        "is the only ceiling. Approvals are bound to this value: an "
                        "approve_token is valid only when re-calling with the same detach "
                        "value, and template/verb approvals never auto-approve a detach "
                        "(approve_template/approve_verb become one-shot). Number of "
                        "concurrent detached jobs is capped (SHELL_RUNNER_MAX_DETACHED)."
                    ),
                },
                "approval_wait_s": {
                    "type": ["number", "null"],
                    "description": (
                        "If the command needs approval (a human reviews it in the desktop "
                        "banner), wait up to this many seconds for the decision (clamped to "
                        "[0, 15] and to an 18s per-call deadline); pass 15. Omit or 0 to "
                        "return at once. On state 'approved' re-issue the identical call "
                        "once to run it; on 'waiting' silently re-issue it to keep waiting "
                        "(it re-attaches to the same prompt; do not give up early); on "
                        "'expired' re-issue to open a fresh prompt; stop on 'denied'. If "
                        "prompt.slots_busy is true and the state is not final ('waiting' or "
                        "null) no wait happened: wait prompt.retry_after_s seconds before re-issuing. A "
                        "final state (approved, denied, expired, consumed) overrides "
                        "retry_after_s: act on that state, no back-off."
                    ),
                },
            },
        },
    },
    "shell_classify": {
        "description": (
            "Preview the classification of a command without executing it. "
            "Useful for agents to self-check before commit."
        ),
        "schema": {
            "type": "object",
            "required": ["command", "cwd", "agent_id"],
            "properties": {
                "command": {"type": "string"},
                "cwd": {"type": "string"},
                "agent_id": {"type": "string"},
            },
        },
    },
    "shell_approve_pending": {
        "description": (
            "HUMAN-ONLY (#183): always refuses. Prompt decisions are made by a human in "
            "the desktop banner or web UI; agents cannot approve or deny. Raise the prompt "
            "with shell_execute and wait (approval_wait_s=15, or shell_wait(prompt_id))."
        ),
        "schema": {
            "type": "object",
            "required": ["prompt_id", "decision"],
            "properties": {
                "prompt_id": {"type": "string"},
                "decision": {
                    "type": "string",
                    "enum": [
                        "approve_once",
                        "approve_template",
                        "approve_template_global",
                        "approve_verb",
                        "approve_script",
                        "routine",
                        "deny",
                    ],
                    "description": (
                        "routine (issue #219) is the human's 'Should be routine': the server "
                        "looks for the nearest form of the command that runs without approval; "
                        "found = the prompt resolves as rewrite_suggested (nothing runs, no "
                        "rule), none = approve once and log a rule candidate. "
                        "approve_verb promotes the command's VERB for the current cwd "
                        "subtree + agent to the given tier (poll-free auto-exec for later "
                        "variants of that verb in that directory). approve_script (issue "
                        "#153) runs the prompt once AND stores a persistent, global rule "
                        "keyed on the normalized template plus the realpath(s) and sha256 "
                        "of the script file(s) it runs: later identical-template runs of "
                        "the same unchanged file(s) auto-execute for every agent; changed "
                        "content, another path or other arguments prompt again. NOT bound: "
                        "values the template collapses (numbers, paths -> placeholders) "
                        "and files the script sources. Refused (error, never downgraded) "
                        "when the command runs no pinnable script file, or has an env "
                        "assignment prefix (FOO=1 ./x.sh, PATH=...) or an env/exec/sudo-"
                        "style wrapper. Denying or re-deciding the source prompt revokes "
                        "the rule. Listed with shell_list_script_approvals; revoked by a "
                        "human only."
                    ),
                },
                "promote_to_tier": {"type": ["integer", "null"]},
                "reason": {"type": ["string", "null"]},
                "approver_agent_id": {
                    "type": "string",
                    "description": "Ignored (#183): the tool always refuses.",
                },
            },
        },
    },
    "shell_get_pending": {
        "description": (
            "Read-only inspection of pending T3/T4 approval prompts. Returns "
            "raw_cmd, normalized_template, cwd, agent_id, command_tier and a "
            "scope_warning for each prompt (and untrusted_path_dirs, the spawn PATH dirs "
            "that make approve_script unavailable, or null). Omit prompt_id to list all outstanding "
            "prompts; the list also carries total and total_t4 (uncapped counts of "
            "live pending prompts, overall and tier 4). Exists because the approver is otherwise deciding blind "
            "(issue #37), and because normalization can silently widen what "
            "approve_template promotes — e.g. 'rm -f /repo/.git/index.lock' "
            "becomes 'rm -f <cwd_path>', granting auto-'rm -f' on ANY absolute "
            "path. Mutates nothing; safe to call before every approval."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "prompt_id": {
                    "type": ["string", "null"],
                    "description": ("Specific prompt to inspect; omit to list all outstanding."),
                },
                "include_resolved": {
                    "type": "boolean",
                    "description": (
                        "Also include prompts already approved/denied/consumed. Default false."
                    ),
                },
            },
        },
    },
    "shell_audit": {
        "description": (
            "Read-only audit query over the shell_calls log, to measure agent behaviour. "
            "mode='rows' (default) returns newest-first rows: ts, agent_id, cwd, raw_cmd, "
            "command_tier, final_tier, decision, matched_rule_category, matched_rule_pattern, "
            "exit_code, approval_rule_kind/approval_rule_id/approval_rule_text/"
            "approval_rule_outcome (the template/verb rule that promoted the call, or that "
            "matched but was blocked by a changed runner manifest; text is a snapshot), "
            "plus approver_agent_id/approve_decision when a decided prompt matches "
            "the same agent_id+raw_cmd+cwd within its lifetime. mode='summary' returns, per "
            "agent_id: total_calls, by_decision, denied_count, prompt_count, first_ts, last_ts, "
            "plus top-level `revocations` and `decisions` counts for the window. "
            "mode='decisions' lists, newest first, up to `limit` applied prompt decisions "
            "(default 100); `truncated` signals more rows, so raise `limit` or narrow with "
            "since/until to see more (refused 409 re-decisions are not recorded): id, prompt_id, decided_at, "
            "approver_agent_id, reason, requested_decision, effective_decision, "
            "previous_decision, prompt_state (live|consumed|expired|missing), prompt_updated, "
            "revoked_rules; there since/until/prompt_id/approver_agent_id/effective_decision "
            "filter and all other filters are ignored with a note. mode='revocations' lists, "
            "newest first (commit order), the reusable rules (template, template_global, verb, "
            "script) removed when a prompt was denied, re-decided, its rule replaced by a newer "
            "one, or a script approval revoked (cause 'revoked'): "
            "ts, prompt_id, approver_agent_id, rule_kind, rule_id, rule_text, rule_agent_id, "
            "cwd_prefix, reason, cause (the decision, or 'replaced'), rule_prompt_id (the prompt "
            "that created the rule); there agent_id/agent_id_prefix match the approver or the "
            "rule's agent, prompt_id/rule_kind/cause filter (ignored with a note in other "
            "modes), and decision/flagged_only are ignored with a note. "
            "mode='routine_candidates' (issue #219) aggregates the human 'Should be routine' "
            "decisions per normalized template, busiest first, in `summary`: template, count, "
            "distinct_agents, agents, first_ts, last_ts, match_count, no_match_count, "
            "top_suggestion (the most common suggested form), example_raw_cmd, and for a "
            "template with 3 or more no-match hits proposed_rule (a catalog-style regex "
            "sketch for a reviewed PR; read-only, nothing is applied). agent_id, "
            "agent_id_prefix, since, until and limit apply; other filters are ignored with a "
            "note. mode='placeholder_rules' (issue #221) lists the active stored template and "
            "verb rules that still contain a path placeholder (they match any path in that "
            "category), most-used first: kind, rule_id, template (verb rules: verb, cwd_prefix and "
            "the template of the prompt they were approved from), agent_id, approved_at, "
            "approved_by, tokens, hits (honoured calls), last_used, plus `totals`. Read-only; "
            "agent_id, agent_id_prefix and limit apply. Other filters are "
            "optional and combine with AND. since/until take ISO-8601 or a "
            "relative age ('30m', '24h', '7d', '2w'). decision is an exact match, e.g. "
            "executed|denied|prompt_required|rewrite_suggested|running|observed_externally. "
            "flagged_only "
            "applies only if the database has a 'flagged' column; otherwise it is ignored "
            "and `notes` says so. Since #183 the approver id of a new decision is the "
            "kernel-authenticated human surface ('banner' or 'ui'); older rows hold the "
            "self-asserted id of the time. NOTE: Claude Code caches tools/list, so a "
            "new session is needed to see this tool after the server gains it."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": ["string", "null"], "description": "Exact agent_id"},
                "agent_id_prefix": {
                    "type": ["string", "null"],
                    "description": "Match agent_ids starting with this (case-sensitive)",
                },
                "since": {
                    "type": ["string", "null"],
                    "description": "Inclusive lower bound: ISO-8601 or relative ('24h', '7d')",
                },
                "until": {
                    "type": ["string", "null"],
                    "description": "Inclusive upper bound: ISO-8601 or relative ('24h', '7d')",
                },
                "decision": {
                    "type": ["string", "null"],
                    "description": "Exact decision, e.g. executed|denied|prompt_required",
                },
                "flagged_only": {
                    "type": "boolean",
                    "default": False,
                    "description": "Only flagged calls (needs a 'flagged' column; else ignored)",
                },
                "approval_rule_kind": {
                    "type": ["string", "null"],
                    "enum": ["template", "template_global", "verb", "script", None],
                    "description": "Only calls promoted by this kind of reusable rule",
                },
                "approval_rule_outcome": {
                    "type": ["string", "null"],
                    "enum": ["honoured", "manifest_not_approved", "script_changed", None],
                    "description": (
                        "Only calls whose matching rule was honoured / manifest-blocked / "
                        "an approve_script rule whose script content changed"
                    ),
                },
                "mode": {
                    "type": "string",
                    "enum": [
                        "rows",
                        "summary",
                        "revocations",
                        "decisions",
                        "routine_candidates",
                        "placeholder_rules",
                    ],
                    "default": "rows",
                },
                "prompt_id": {
                    "type": ["string", "null"],
                    "description": "mode=revocations or decisions only: exact prompt id",
                },
                "approver_agent_id": {
                    "type": ["string", "null"],
                    "description": "mode=decisions only: exact approver agent_id",
                },
                "effective_decision": {
                    "type": ["string", "null"],
                    "enum": [
                        "deny",
                        "approve_once",
                        "approve_template",
                        "approve_template_global",
                        "approve_verb",
                        "approve_script",
                        "routine",
                        None,
                    ],
                    "description": "mode=decisions only: decision actually applied",
                },
                "rule_kind": {
                    "type": ["string", "null"],
                    "enum": ["template", "template_global", "verb", "script", None],
                    "description": "mode=revocations only: kind of revoked rule",
                },
                "cause": {
                    "type": ["string", "null"],
                    "enum": [
                        "deny",
                        "approve_once",
                        "approve_template",
                        "approve_template_global",
                        "approve_verb",
                        "approve_script",
                        "replaced",
                        "revoked",
                        "unknown",
                        None,
                    ],
                    "description": "mode=revocations only: decision that caused the revocation",
                },
                "limit": {
                    "type": "integer",
                    "default": 100,
                    "minimum": 1,
                    "maximum": 1000,
                    "description": "Max rows (rows mode) or agents (summary mode); capped at 1000",
                },
            },
        },
    },
    "shell_list_script_approvals": {
        "description": (
            "Read-only list of approve_script rules (issue #153), newest first: id, template, "
            "paths (realpaths of the pinned script files), pins ({realpath: full sha256} per "
            "pinned file, capped; pins_omitted counts the rest), links ({link path: realpath "
            "it must still resolve to} for pinned symlinks), sha256 (short FOLDER pin "
            "digest over all of them: an edited, added or removed pinned file re-prompts; "
            "other files in the folder are not pinned), created_at, approved_by (the human surface since #183), source_prompt_id and "
            "revoked_at. A rule is global (every agent) and never expires: it auto-executes "
            "a command whose normalized template matches and whose script realpath(s) and "
            "content are exactly the pinned ones. Revoked rules are listed only with "
            "include_revoked=true. Like /pending, the underlying endpoint is unauthenticated."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "include_revoked": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also list revoked rules",
                },
            },
        },
    },
    "shell_revoke_script_approval": {
        "description": (
            "HUMAN-ONLY (#183): always refuses. Revoking an approve_script rule is done by a "
            "human (decision socket: banner/web UI); agents cannot revoke."
        ),
        "schema": {
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "integer", "description": "script approval id"},
                "approver_agent_id": {
                    "type": "string",
                    "description": "Ignored (#183): the tool always refuses.",
                },
                "reason": {"type": ["string", "null"]},
            },
        },
    },
    "shell_list_extra_path_dirs": {
        "description": (
            "Read-only list of the PATH dirs the approver trusted for approve_script pinning "
            "(issue #157; trusted by a human via the banner only, #183), newest first. Revoked ones "
            "only with include_revoked=true."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "include_revoked": {"type": "boolean", "default": False},
            },
        },
    },
    "shell_revoke_extra_path_dir": {
        "description": (
            "HUMAN-ONLY (#183): always refuses. Revoking a trusted PATH dir is done by a "
            "human (decision socket: banner/web UI); agents cannot revoke."
        ),
        "schema": {
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "integer", "description": "trusted PATH dir id"},
                "approver_agent_id": {
                    "type": "string",
                    "description": "Ignored (#183): the tool always refuses.",
                },
                "reason": {"type": ["string", "null"]},
            },
        },
    },
    "shell_health": {
        "description": (
            "Get shell-runner server health: total/denied/prompt rates, latency, "
            "catalog size, pending prompt count."
        ),
        "schema": {"type": "object", "properties": {}},
    },
    "shell_status": {
        "description": (
            "Poll the status of a background job started with shell_execute(run_in_background=true). "
            "Returns status (running|completed|failed|killed|timed_out|unit_missing), exit_code, "
            "stdout/stderr tails, and full log paths. For shell_monitor jobs, stdout is the "
            "events.jsonl stream and `events` holds the most recent parsed events."
        ),
        "schema": {
            "type": "object",
            "required": ["job_id"],
            "properties": {
                "job_id": {
                    "type": "string",
                    "description": "Job ID returned by shell_execute with run_in_background=true",
                },
            },
        },
    },
    "shell_wait": {
        "description": (
            "Wait up to wait_s (max 15); runs no command. Pass exactly one of job_id or "
            "prompt_id. job_id mode: wait for a background job to reach a terminal state. "
            "Returns state (done|waiting|error), the raw job_status, exit_code, "
            "elapsed_s and full log paths. If result_contains is given and the job is done, "
            "matched_lines holds the matching lines from the stdout/stderr tails (never a raw "
            "tail). state='waiting' means the job is still running: call shell_wait again. "
            "prompt_id mode (requires agent_id, which must be the agent that got the "
            "prompt_required): wait for a human to decide the prompt in the desktop banner or "
            "web UI. Returns state "
            "approved (with approve_token, single-use, for shell_execute), denied (stop), "
            "expired (re-issue the identical shell_execute call to open a fresh prompt) or "
            "waiting (call again); any other agent_id gets state=error. If slots_busy is true "
            "and state is still 'waiting', all wait slots were taken and only a single check "
            "was made: wait retry_after_s seconds before calling again. A final state "
            "(approved, denied, expired, done) needs no back-off."
        ),
        "schema": {
            "type": "object",
            "properties": {
                "job_id": {
                    "type": "string",
                    "description": "Job ID returned by shell_execute with run_in_background=true",
                },
                "prompt_id": {
                    "type": "string",
                    "description": "Prompt ID from a prompt_required shell_execute response",
                },
                "agent_id": {
                    "type": "string",
                    "description": (
                        "Required with prompt_id: the agent_id that created the prompt"
                    ),
                },
                "wait_secret": {
                    "type": "string",
                    "description": (
                        "Required with prompt_id: prompt.wait_secret from the shell_execute "
                        "call that created the prompt (returned only to that call)"
                    ),
                },
                "wait_s": {
                    "type": "number",
                    "default": 15,
                    "description": "Max seconds to wait, clamped to [0, 15]; 0 checks once",
                },
                "result_contains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 10,
                    "description": (
                        "Plain case-sensitive substrings (max 10 items, each 1-256 chars); "
                        "output lines containing any of them are returned"
                    ),
                },
                "max_result_lines": {
                    "type": "integer",
                    "default": 25,
                    "description": "Max matched_lines returned, clamped to [1, 100]",
                },
            },
        },
    },
    "shell_monitor": {
        "description": (
            "Watch a systemd --user unit and/or follow a log file in the background; read-only, "
            "auto-executes and never prompts (no command is run, so no approval tier applies). "
            "Returns a job_id immediately: poll it with shell_wait (result_contains matches "
            "event lines) or shell_status (events). Events are JSON lines "
            "(kind line|unit|note|terminal); the terminal event is ALWAYS emitted last, with "
            "state completed|failed|timed_out|killed|unit_missing and a reason. "
            "until: 'unit_exit' (default when unit is set), 'pattern:<regex>' (a unit that "
            "exits first without the pattern is failed, never success) or 'log_idle:<seconds>'. "
            "log_path must be under a cwd root, /tmp or a configured monitor dir (credential "
            "dirs and files are always refused). shell_kill stops a monitor."
        ),
        "schema": {
            "type": "object",
            "required": ["agent_id"],
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Caller agent identifier (telemetry only; not gated)",
                },
                "unit": {
                    "type": ["string", "null"],
                    "description": (
                        "systemd USER unit; '.service' is appended if no unit suffix is given"
                    ),
                },
                "log_path": {
                    "type": ["string", "null"],
                    "description": "Absolute path of a log file to follow (it may not exist yet)",
                },
                "patterns": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": 20,
                    "description": "Regexes (each <= 500 chars); matching log lines become events",
                },
                "preset": {
                    "type": ["string", "null"],
                    "description": "Named pattern set (built-in: errors, pytest; or from monitor.toml)",
                },
                "until": {
                    "type": ["string", "null"],
                    "description": (
                        "unit_exit | pattern:<regex> | log_idle:<seconds>; required without a unit"
                    ),
                },
                "from_start": {
                    "type": "boolean",
                    "default": False,
                    "description": "Read an already-existing log from its start instead of its end",
                },
                "timeout_s": {
                    "type": "integer",
                    "default": 3600,
                    "minimum": 1,
                    "maximum": 21600,
                    "description": "Stop with state timed_out after this long",
                },
                "max_events": {
                    "type": "integer",
                    "default": 200,
                    "minimum": 1,
                    "maximum": 1000,
                    "description": "Max line events recorded (a note marks truncation)",
                },
                "unit_grace_s": {
                    "type": "integer",
                    "default": 15,
                    "minimum": 0,
                    "maximum": 300,
                    "description": "How long a not-yet-existing unit may be absent before unit_missing",
                },
            },
        },
    },
    "mcp_restart": {
        "description": (
            "Restart a registered MCP server (git, pixi-task, quality-assurance, "
            "session-intelligence, shell-runner) via its systemd --user unit. Runs the "
            "server's preflight commands and a throwaway smoke instance first; on failure "
            "returns status='preflight_failed' with step and output_tail and leaves the live "
            "unit untouched. Otherwise restarts and polls MCP health (<=60s): "
            "status='healthy' or 'unhealthy' (with journal_tail). Restarting shell-runner "
            "itself is deferred via systemd-run and returns status='restarting' with a "
            "state_file to read after reconnecting; it is refused while background jobs are "
            "running unless force=true. Available to ALL agent_ids including primary "
            "(deliberate exception to the primary DENY cap: targets come from a fixed "
            "registry and no command string is accepted); the human gate is the Claude "
            "Code permission prompt for this tool."
        ),
        "schema": {
            "type": "object",
            "required": ["server"],
            "properties": {
                "server": {
                    "type": "string",
                    "description": "Registry name, e.g. git, pixi-task, shell-runner",
                },
                "force": {
                    "type": "boolean",
                    "default": False,
                    "description": "shell-runner only: restart even if background jobs run",
                },
                "skip_preflight": {
                    "type": "boolean",
                    "default": False,
                    "description": "Skip preflight commands and the smoke instance",
                },
                "agent_id": {
                    "type": "string",
                    "description": "Caller agent identifier (telemetry only; not gated)",
                },
            },
        },
    },
    "shell_kill": {
        "description": (
            "Send a signal to a running background job. "
            "Defaults to SIGTERM; use sig='SIGKILL' for forceful termination."
        ),
        "schema": {
            "type": "object",
            "required": ["job_id"],
            "properties": {
                "job_id": {"type": "string", "description": "Job ID to terminate"},
                "sig": {
                    "type": "string",
                    "default": "SIGTERM",
                    "description": "Signal name, e.g. SIGTERM or SIGKILL",
                },
            },
        },
    },
}
