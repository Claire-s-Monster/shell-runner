"""Tier classifier for shell-runner MCP server.

Combines normalizer output with catalog rules to assign a final tier to a shell
command. Handles per-segment pipe evaluation and per-agent caps.

Public API:
    classify(command, cwd, agent_id, *, env=None) -> ClassificationResult
    lookup_agent_cap(agent_id) -> Tier
    PERMISSIVENESS: dict[Tier, int]
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace

from . import agent_gate, path_guard, peer_auth, rules, script_pin
from .catalog import (
    T0_DENY,
    T1_AUTO_LOG,
    T2_AUTO_CAPPED,
    T4_ALWAYS_APPROVE,
    Rule,
    Tier,
    compiled_for,
)
from .normalizer import EMBEDDED_SUBSTITUTION, UNNORMALIZABLE_WARNINGS, Segment, normalize
from .shellprep import template_has_sentinel

# ---------------------------------------------------------------------------
# Permissiveness map — higher = more permissive (more autonomous, less oversight)
# ---------------------------------------------------------------------------

PERMISSIVENESS: dict[Tier, int] = {
    Tier.AUTO_LOG: 4,  # most permissive: auto-execute, log only
    Tier.AUTO_CAPPED: 3,  # auto-execute with resource caps
    Tier.APPROVE_ONCE: 2,  # interactive once, then learn
    Tier.ALWAYS_APPROVE: 1,  # interactive every time
    Tier.DENY: 0,  # never execute
}

# Sentinel permissiveness for ALWAYS_APPROVE agent cap: no restriction.
# When an agent cap is ALWAYS_APPROVE it means "fully trusted — no ceiling."
# Using a value above all PERMISSIVENESS values ensures min() never picks the cap.
_CAP_ALWAYS_APPROVE_PERM = 999


def _cap_permissiveness(tier: Tier) -> int:
    """Return the permissiveness value for cap-combine purposes.

    ALWAYS_APPROVE cap is treated as uncapped (perm=999) so it never restricts
    a command's own tier. All other tiers use the standard PERMISSIVENESS map.
    """
    if tier == Tier.ALWAYS_APPROVE:
        return _CAP_ALWAYS_APPROVE_PERM
    return PERMISSIVENESS[tier]


# ---------------------------------------------------------------------------
# Agent cap registry
# ---------------------------------------------------------------------------

DEFAULT_AGENT_CAP = Tier.AUTO_CAPPED

KNOWN_AGENT_CAPS: dict[str, Tier] = {
    "primary": Tier.DENY,
    "focused-shell-runner": Tier.APPROVE_ONCE,
    # Domain-specialized agents that need full access for their core function
    "focused-ghc-ci-analyzer": Tier.ALWAYS_APPROVE,
    "focused-deployment-manager": Tier.ALWAYS_APPROVE,
    "focused-project-generator": Tier.ALWAYS_APPROVE,
    "focused-patch-generator": Tier.ALWAYS_APPROVE,
    "comprehensive-mcp-generator": Tier.ALWAYS_APPROVE,
    "comprehensive-conda-ci-orchestrator": Tier.ALWAYS_APPROVE,
    # Code modification agents
    "focused-code-modifier": Tier.AUTO_CAPPED,
    # META agents
    "META-agent-creator-master": Tier.ALWAYS_APPROVE,
    "META-agent-manager-master": Tier.ALWAYS_APPROVE,
}


PRIMARY_IDENTITY = "primary"


def is_primary_identity(agent_id: str | None) -> bool:
    """Return True if agent_id names the primary / DENY-capability session.

    Accepts the bare "primary" plus the "primary-<suffix>" and "primary:<suffix>"
    family, so a real primary session that qualifies its id with a session
    discriminator (e.g. "primary-session-482f1f98") is still recognised.
    Matching is case-insensitive and ignores surrounding whitespace.

    This deliberately does NOT consult KNOWN_AGENT_CAPS. That registry falls
    back to DEFAULT_AGENT_CAP (AUTO_CAPPED) for unrecognised agents — a
    permissive default that is right for *execution* and exactly backwards for
    deciding who may *approve*. Routing the approver guard through it made a
    genuine suffixed primary id fail the guard while an omitted id skipped it
    entirely (issue #36), and let a suffixed id claim AUTO_CAPPED execute
    rights that the bare "primary" is denied.

    Prefix matching does not widen the attack surface: agent_id is self-asserted
    either way, so anything that could claim "primary-x" could already claim
    "primary". Since #183 decisions never consult it: the approver is the
    kernel-authenticated human surface on the decision socket. It only keeps
    primary ids from executing (is_reserved_primary_id).
    """
    if not agent_id:
        return False
    candidate = agent_id.strip().lower()
    if candidate == PRIMARY_IDENTITY:
        return True
    return candidate.startswith((f"{PRIMARY_IDENTITY}-", f"{PRIMARY_IDENTITY}:"))


def is_reserved_primary_id(agent_id: str | None) -> bool:
    """Return True if agent_id is empty, a primary identity, or a human decision surface's
    approver id (``banner``/``ui`` and any configured one, #183). Reserved ids can never
    execute commands, so a decision recorded under them is always a human's."""
    if not agent_id or is_primary_identity(agent_id):
        return True
    return agent_id.strip().lower() in peer_auth.human_approver_ids()


def lookup_agent_cap(agent_id: str | None) -> Tier:
    """Return the tier cap for the given agent_id.

    None, empty string, and any primary identity (see is_primary_identity)
    all resolve to Tier.DENY. Unrecognized agent IDs fall back to
    DEFAULT_AGENT_CAP.
    """
    if agent_id is None or is_reserved_primary_id(agent_id):
        return Tier.DENY
    known = KNOWN_AGENT_CAPS.get(agent_id)
    if known is not None:
        return known
    configured = rules.configured_default_agent_cap()
    return configured if configured is not None else DEFAULT_AGENT_CAP


def denial_reason(
    command_tier: Tier,
    matched_rule: Rule | None,
    agent_id: str | None,
) -> str:
    """Stderr text for a denied command.

    A rule-level denial (command_tier == DENY) names the rule. Otherwise the
    agent cap caused the denial, so blaming whichever rule happened to match
    (e.g. `ls`) would mislead; say why the agent_id is denied instead.
    """
    if command_tier == Tier.DENY and matched_rule is not None:
        return f"DENIED by {matched_rule.pattern!r}: {matched_rule.reason}"
    if is_reserved_primary_id(agent_id):
        who = f"agent_id {agent_id!r} is" if agent_id else "agent_id is empty; empty ids are"
        return (
            f"DENIED: {who} reserved for the approving primary session or a human "
            "decision surface (#183) and cannot "
            "execute commands. Pass your Claude Code session UUID (or a "
            "subagent-specific id) as agent_id instead."
        )
    return f"DENIED: agent {agent_id!r} has DENY cap"


# ---------------------------------------------------------------------------
# Public dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SegmentClassification:
    """Classification result for a single pipeline segment."""

    segment: Segment
    tier: Tier
    matched_rule: Rule | None
    decision_step: str  # "T0_raw" | "T0_template" | "T4" | "T2" | "T1" | "T3_fallthrough"


@dataclass(frozen=True)
class ApprovalRuleMatch:
    """The reusable approval rule behind a promotion (issue #104), as telemetry records it."""

    kind: str  # 'template' | 'template_global' | 'verb'
    rule_id: int
    text: str  # snapshot of the template, or 'verb @ cwd_prefix' (ids change on replace)
    outcome: str  # 'honoured' | 'manifest_not_approved'
    # issue #156: Persistence.rule_epoch() read BEFORE the rule was looked up; the dispatcher
    # re-reads it before the spawn. Not telemetry, so it is left out of comparisons.
    epoch: int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class ClassificationResult:
    """Final classification result including agent cap application."""

    tier: Tier  # effective tier after agent cap
    command_tier: Tier  # tier from segments alone (before cap)
    agent_cap: Tier
    matched_rule: Rule | None  # rule from the deciding (lowest-permissiveness) segment
    template: str  # normalized template
    segments: tuple[SegmentClassification, ...]
    normalizer_warnings: tuple[str, ...]
    decision_path: tuple[str, ...]
    protected_matches: tuple[rules.PathMatch, ...] = field(default_factory=tuple)
    flagged: bool = False  # command wrote to a protected path (denied or flag-only)
    # path_guard flagged the command: persisted template/verb approvals must not lower it
    path_guarded: bool = False
    # some segment matched a non-promotable (inline code) rule: persisted approvals
    # must not lower it and reusable approval decisions degrade to one-shot
    non_promotable: bool = False
    # issue #95: the command runs a script whose content cannot be bound (variable path,
    # unknown stdin producer, eval, ...): every approval is refused (fail closed)
    script_unpinnable: bool = False
    # the command left after folding a leading `cd DIR &&` (what `segments` describes)
    folded_command: str | None = None
    # issue #104: the template/verb rule that promoted the command (outcome 'honoured') or
    # that matched it but was blocked by a changed runner manifest ('manifest_not_approved')
    approval_rule: ApprovalRuleMatch | None = None
    # issue #98: the command loads code through environment variables (PYTHONPATH=..., BASH_ENV,
    # a relative PATH, ...): approve_once only, never matched by or promoted to a reusable rule
    non_durable_reason: str | None = None
    # issue #244: advisory notes for writes to policy.toml mode=flag protected paths. Never
    # part of a verdict: no tier, decision or approval reads it.
    flag_notes: tuple[str, ...] = ()

    @property
    def protected_path_json(self) -> str | None:
        """JSON for shell_calls.protected_path_match, or None when nothing matched."""
        if not self.protected_matches:
            return None
        return json.dumps([m.as_dict() for m in self.protected_matches])


# ---------------------------------------------------------------------------
# Segment classifier (internal)
# ---------------------------------------------------------------------------


_GENERIC_HELP_VERSION_CATEGORY = "generic-help-version"

# Verbs for which `<verb> <subcmd> --help` is known to only print help. Anything
# that executes its positional argument (sh, python, npx, `pixi exec pkg`, ...)
# is deliberately absent: with an unknown verb the second token may be code.
_HELP_SUBCMD_VERBS = (
    "git|pixi|cargo|uv|gh|conda|mamba|rattler-build|docker|podman|"
    "systemctl|journalctl|kubectl|rustup|pip"
)

# The verb is the normalised verb: a bare name, never a path (no '/'). Only the
# long forms are accepted; -h and -V mean different things across tools.
#
# Rule (a) is verb-generic, so it excludes verbs that execute/evaluate their
# argument or escalate privileges (defense in depth: a shell builtin or wrapper
# given `--help` may still be parsed or dispatched in surprising ways).
_HELP_EXCLUDED_VERBS = "source|eval|exec|command|builtin|trap|sudo|doas|su|pkexec"

_GENERIC_HELP_VERSION_RULES = (
    Rule(
        pattern=rf"^(?!(?:{_HELP_EXCLUDED_VERBS})\s)[A-Za-z0-9][A-Za-z0-9._+-]*\s+--(?:version|help)$",
        tier=Tier.AUTO_CAPPED,
        category=_GENERIC_HELP_VERSION_CATEGORY,
        reason="bare `<verb> --version|--help` only prints information",
    ),
    Rule(
        pattern=rf"^(?:{_HELP_SUBCMD_VERBS})\s+[a-z][a-z0-9-]*\s+--help$",
        tier=Tier.AUTO_CAPPED,
        category=_GENERIC_HELP_VERSION_CATEGORY,
        reason="`<verb> <subcmd> --help` for allowlisted verbs only prints help",
    ),
)


def _classify_template(template: str) -> tuple[Tier, Rule | None, str]:
    """Evaluate a normalized template against catalog rules (T0-template, T4, T2, T1).

    Returns (tier, matched_rule, decision_step).
    Evaluation order: T0 template -> T4 -> T2 -> T1 -> T3 fallthrough.
    """
    # T0 template-target (catches normalizer markers like <subshell_exec_unsafe>)
    for rule in T0_DENY:
        if rule.match_target == "template" and compiled_for(rule).search(template):
            return Tier.DENY, rule, "T0_template"

    # T4 before T2 -- prevents T2's broad `gh api \S+` matching T4-worthy POST/DELETE
    for rule in T4_ALWAYS_APPROVE:
        if compiled_for(rule).match(template):
            return Tier.ALWAYS_APPROVE, rule, "T4"

    # T2
    for rule in T2_AUTO_CAPPED:
        if compiled_for(rule).match(template):
            return Tier.AUTO_CAPPED, rule, "T2"

    # T1
    for rule in T1_AUTO_LOG:
        if compiled_for(rule).match(template):
            return Tier.AUTO_LOG, rule, "T1"

    # Generic help/version probes. Only reached when no specific rule matched,
    # so any T0/T4/T2/T1 rule (including DENY) has already won.
    for rule in _GENERIC_HELP_VERSION_RULES:
        if compiled_for(rule).match(template):
            return Tier.AUTO_CAPPED, rule, "T2"

    # No match -> T3 fall-through (unknown command; discovery entry point)
    return Tier.APPROVE_ONCE, None, "T3_fallthrough"


# Wrapper verbs that exec their trailing command, mapped to the options that
# consume a following value token (so the value is not mistaken for the command).
_WRAPPER_VALUE_OPTS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "-C", "-S", "--unset", "--chdir", "--split-string"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "nohup": frozenset(),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "exec": frozenset({"-a"}),
    "command": frozenset(),
    "xargs": frozenset({"-n", "-I", "-P", "-L", "-s", "-d", "-E", "-a"}),
}
_ENV_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_]\w*=")
_TIMEOUT_DURATION_RE = re.compile(r"^(?:<n>|\d[\d.]*[smhd]?)$")


def _wrapped_command(parts: list[str]) -> str | None:
    """Template of the command a wrapper verb executes, or None.

    Skips the wrapper's own options (and their values), `VAR=<arg>` assignments
    for env, and the duration for timeout. `env -S <string>` is not parsed.
    """
    if len(parts) < 2 or parts[0] not in _WRAPPER_VALUE_OPTS:
        return None
    wrapper, value_opts = parts[0], _WRAPPER_VALUE_OPTS[parts[0]]
    need_duration = wrapper == "timeout"
    i = 1
    while i < len(parts):
        tok = parts[i]
        if tok == "--":
            i += 1
            break
        if tok in value_opts:
            # The normalizer splits the usual `-I {}` replace-str into `{` `}`.
            braces = tok == "-I" and parts[i + 1 : i + 3] == ["{", "}"]
            i += 3 if braces else 2
        elif tok.startswith("-") or (wrapper == "env" and _ENV_ASSIGNMENT_RE.match(tok)):
            i += 1
        elif need_duration and _TIMEOUT_DURATION_RE.match(tok):
            need_duration = False
            i += 1
        elif tok == "<n>":
            # Numeric flag the normalizer folded: `xargs -0`, legacy `nice -5`.
            i += 1
        else:
            break
    return " ".join(parts[i:]) or None


def _classify_segment(template: str) -> tuple[Tier, Rule | None, str]:
    """Classify a single normalized segment template.

    Extends _classify_template with:
    - T0 raw-target rules applied per-segment (catches `sudo` in pipe position)
    - xargs sub-command escalation (classifies the xargs argument as a sub-command)

    Returns (tier, matched_rule, decision_step).
    """
    # Run T0 raw-target rules against the segment template.
    # Each segment is an independent command unit, so `^\s*sudo\b` etc. apply
    # to the segment's own template regardless of its position in a pipeline.
    for rule in T0_DENY:
        if rule.match_target == "raw" and compiled_for(rule).search(template):
            return Tier.DENY, rule, "T0_raw"

    parts = template.split()

    # Wrapper escalation: `env|nice|nohup|timeout|exec|command|xargs ... <cmd>`
    # runs <cmd>; if <cmd> is itself T4 (e.g. `python3 -c`), so is the wrapper.
    # Only escalates -- a wrapped command never gets a more permissive tier.
    inner = _wrapped_command(parts)
    if inner is not None:
        inner_tier, inner_rule, inner_step = _classify_segment(inner)
        if inner_tier in (Tier.ALWAYS_APPROVE, Tier.DENY):
            return inner_tier, inner_rule, inner_step

    # xargs sub-command escalation: `xargs <verb> [args]` -- classify the
    # sub-verb to determine the effective tier of the composed command.
    # Without this, `xargs rm` would match T1 `^xargs\s+\S+$` (too permissive).
    if parts and parts[0] == "xargs" and len(parts) >= 2:
        sub_verb = parts[1]
        sub_tier, sub_rule, sub_step = _classify_template(sub_verb)
        if sub_tier != Tier.AUTO_LOG and sub_step != "T3_fallthrough":
            # Sub-command has a known tier that is not T1 -- use it
            return sub_tier, sub_rule, sub_step
        if sub_step == "T3_fallthrough":
            # Unknown sub-command -- escalate to T3
            return Tier.APPROVE_ONCE, None, "T3_fallthrough"

    return _classify_template(template)


# ---------------------------------------------------------------------------
# Stub segment helper for T0_raw short-circuit
# ---------------------------------------------------------------------------


def _stub_segment(command: str) -> Segment:
    """Create a minimal Segment when no normalized segments are available."""
    verb = command.strip().split()[0] if command.strip() else ""
    return Segment(
        template=command,
        verb=verb,
        operator_to_next=None,
        is_subshell=False,
        is_background=False,
    )


# ---------------------------------------------------------------------------
# Public classify function
# ---------------------------------------------------------------------------


def _rules_deny_rule(verdict: rules.RulesVerdict) -> tuple[Rule, str] | None:
    """Synthetic DENY Rule (and decision-path note) for a deny verdict, else None."""
    if verdict.config_error is not None:
        return (
            Rule(
                pattern="rules_config_error",
                tier=Tier.DENY,
                category="rules_config_error",
                reason=f"rules config error in {verdict.config_error}",
            ),
            "rules_config_error (fail closed)",
        )
    if verdict.deny is not None:
        d = verdict.deny
        return (
            Rule(
                pattern=d.pattern,
                tier=Tier.DENY,
                category="config_deny",
                match_target="raw",
                source="manual",
                reason=d.reason or f"denied by rules file {d.source_file}",
            ),
            f"config_deny match: {d.pattern!r} ({d.source_file})",
        )
    m = verdict.denying_match
    if m is not None:
        why = f"; {m.reason}" if m.reason else ""
        return (
            Rule(
                pattern=f"protected_path:{m.glob}",
                tier=Tier.DENY,
                category="protected_path",
                source="manual",
                reason=f"write to protected path {m.path} (glob {m.glob!r} in {m.source_file}){why}",
            ),
            f"protected_path match: {m.path} ({m.glob!r})",
        )
    return None


def classify(
    command: str,
    cwd: str,
    agent_id: str | None,
    *,
    env: dict[str, str] | None = None,
) -> ClassificationResult:
    """Classify a command: catalog rules first, the agent gate (agent_gate.py: T0 on
    gate-dir writes, pushes to development/main and history-writing git verbs in
    deny-protected repos), then user rules files (rules.py).

    A rules-file deny (config deny pattern, deny-mode protected write, or a
    rules config error -- fail closed) forces DENY unless the catalog already
    denied. Protected-path matches are attached for audit regardless of outcome.
    """
    result = _classify_catalog(command, cwd, agent_id, env=env)
    result = _apply_agent_gate(result, command, cwd, env)
    verdict = rules.evaluate(command, cwd)
    path = list(result.decision_path)
    for m in verdict.matches:
        path.append(f"protected_path {m.kind}: {m.path} ({m.glob!r}, mode={m.mode})")
    result = replace(
        result,
        protected_matches=verdict.matches,
        flagged=verdict.flagged,
        decision_path=tuple(path),
    )
    deny = None if result.command_tier == Tier.DENY else _rules_deny_rule(verdict)
    if deny is not None:
        rule, note = deny
        result = replace(
            result,
            tier=Tier.DENY,
            command_tier=Tier.DENY,
            matched_rule=rule,
            decision_path=(*result.decision_path, note),
        )
    result = _apply_path_guard(result, command, cwd, env)
    plan = script_pin.analyze(command, cwd)
    if plan.blocks_reuse:
        # issue #95: a script file's content is not part of the template, so no
        # reusable (template/verb) approval may cover it; tiers are unchanged.
        # (A runner's manifest/makefile is pinned for one-shot approvals only.)
        note = "script content not pinned by reusable approvals: non-promotable"
        if plan.unpinnable:
            note = f"script_unpinnable: {plan.reasons[0]}; approve_once only (unbound)"
        result = replace(
            result,
            non_promotable=True,
            script_unpinnable=plan.unpinnable,
            decision_path=(*result.decision_path, note),
        )
    if plan.non_durable:
        reason = "; ".join(plan.non_durable)
        result = replace(
            result,
            non_promotable=True,
            non_durable_reason=reason,
            decision_path=(*result.decision_path, f"non_durable: {reason}; approve_once only"),
        )
        result = _require_approval(result)
    if EMBEDDED_SUBSTITUTION in result.normalizer_warnings:
        # issue #117 step 2: a `$VAR` / `$(..)` inside a larger word is restored into the
        # template, but a reusable approval of that shape would still be a blanket one for
        # the word's substitution, so it never auto-executes and is approve-once only.
        result = replace(
            result,
            non_promotable=True,
            decision_path=(
                *result.decision_path,
                "embedded_substitution: masked part inside a larger word; approve_once only",
            ),
        )
        result = _require_approval(result)
    unnormalizable = [w for w in result.normalizer_warnings if w in UNNORMALIZABLE_WARNINGS]
    if unnormalizable:
        # issue #117: the raw command is the template, so a catalog rule (e.g. `echo`)
        # would classify text whose masked part was never classified: never auto-run.
        result = replace(
            result,
            non_promotable=True,
            decision_path=(
                *result.decision_path,
                f"{unnormalizable[0]}: command not normalizable; approve_once only",
            ),
        )
        result = _require_approval(result)
    if template_has_sentinel(result.template):
        # issue #117: the masked `$(..)` / `$VAR` part of this command was never
        # classified, so the base tier says nothing about it: never auto-execute.
        result = _require_approval(
            result,
            "leaked masking sentinel in template (#117): unclassified part, never auto-executes",
        )
    labels = path_guard.write_labels(command)
    if labels:
        result = replace(result, decision_path=(*result.decision_path, *labels))
    if result.flag_notes and Tier.DENY in (result.tier, result.command_tier):
        result = replace(result, flag_notes=())  # #244: a denied command carries no advisory
    return result


def _apply_agent_gate(
    result: ClassificationResult, command: str, cwd: str, env: dict[str, str] | None
) -> ClassificationResult:
    """Agent gate (agent_gate.py): a T0 that no approval lowers.

    The gate's rule replaces the matched rule unless the catalog already denied (its
    rule then stays, as with rules-file denies); the gate note is recorded either way.
    """
    verdict, flag_notes = agent_gate.evaluate_with_notes(command, cwd, env)
    if verdict is None:
        return replace(result, flag_notes=flag_notes) if flag_notes else result
    note = f"{verdict.category}: {verdict.reason} -> DENY"
    rule = result.matched_rule
    if result.command_tier != Tier.DENY or rule is None:
        rule = Rule(
            pattern=f"agent_gate:{verdict.category}",
            tier=Tier.DENY,
            category=verdict.category,
            source="manual",
            reason=verdict.reason,
            promotable=False,
        )
    return replace(
        result,
        tier=Tier.DENY,
        command_tier=Tier.DENY,
        matched_rule=rule,
        path_guarded=True,
        non_promotable=True,
        decision_path=(*result.decision_path, note),
    )


def _is_agent_gate_rule(rule: Rule | None) -> bool:
    return rule is not None and rule.category.startswith("agent_gate")


def _require_approval(
    result: ClassificationResult, why: str = "non_durable"
) -> ClassificationResult:
    """Defence in depth (#98, #117): such a command never auto-runs.

    Raises the tiers to at least APPROVE_ONCE; never lowers one, and DENY stays DENY.
    """
    floor = PERMISSIVENESS[Tier.APPROVE_ONCE]

    def raised(tier: Tier) -> Tier:
        return Tier.APPROVE_ONCE if PERMISSIVENESS[tier] > floor else tier

    tier, command_tier = raised(result.tier), raised(result.command_tier)
    if (tier, command_tier) == (result.tier, result.command_tier):
        return result
    return replace(
        result,
        tier=tier,
        command_tier=command_tier,
        decision_path=(
            *result.decision_path,
            f"{why}: tier raised to {Tier.APPROVE_ONCE.name}",
        ),
    )


def _apply_path_guard(
    result: ClassificationResult, command: str, cwd: str, env: dict[str, str] | None
) -> ClassificationResult:
    """Tighten (never loosen) the tier for redirects / recursive search (issue #75)."""
    finding = path_guard.evaluate(
        command,
        cwd,
        env,
        segment_count=len(result.segments),
        folded_command=result.folded_command,
    )
    if finding is None:
        return result
    # Marked even when the catalog was already as strict: persisted approvals key on
    # the shared template and must never lower a guarded command.
    result = replace(result, path_guarded=result.path_guarded or finding.guarded)
    if finding.git_matches:
        result = replace(
            result,
            flagged=True,
            protected_matches=(*result.protected_matches, *finding.git_matches),
            decision_path=(
                *result.decision_path,
                *(
                    f"protected_path write: {m.path} ({m.glob!r}, builtin)"
                    for m in finding.git_matches
                ),
            ),
        )
    stricter = PERMISSIVENESS[result.command_tier] - PERMISSIVENESS[finding.tier]
    # a git-dir write always carries its own matched_rule, even at an equal tier
    # (but never displaces the agent gate's DENY rule)
    if stricter < 0 or (stricter == 0 and not finding.git_matches):
        return result
    if _is_agent_gate_rule(result.matched_rule):
        return result
    rule = Rule(
        pattern=f"path_guard:{finding.category}",
        tier=finding.tier,
        category=finding.category,
        source="manual",
        reason=finding.reason,
    )
    tier = finding.tier
    if PERMISSIVENESS[result.tier] < PERMISSIVENESS[tier]:
        tier = result.tier
    return replace(
        result,
        tier=tier,
        command_tier=finding.tier,
        matched_rule=rule,
        decision_path=(
            *result.decision_path,
            f"path_guard: {finding.reason} -> {finding.tier.name}",
        ),
    )


def _classify_catalog(
    command: str,
    cwd: str,
    agent_id: str | None,
    *,
    env: dict[str, str] | None = None,
) -> ClassificationResult:
    """Catalog-only classification (no user rules files).

    Steps:
      1. Normalize the command.
      2. Resolve agent cap.
      3. T0 raw scan -- short-circuit if matched.
      4. Classify each segment.
      5. Pipe-combine (least permissive segment wins).
      6. Apply agent cap (least permissive of command_tier and cap).
         ALWAYS_APPROVE cap is treated as uncapped (no restriction).
    """
    decision_path: list[str] = []

    # Step 1: Normalize
    normalized = normalize(command, cwd, env=env)
    decision_path.append(f"normalized: {normalized.template!r}")
    decision_path.extend(w for w in normalized.parse_warnings if w.startswith("cd folded: "))

    # Step 2: Resolve agent cap
    agent_cap = lookup_agent_cap(agent_id)
    decision_path.append(f"agent_cap({agent_id!r}) = {agent_cap.name}")

    # Step 3: T0 raw scan -- short-circuit on first match
    raw_scan = (command, normalized.folded_command or command)
    for t0_rule in T0_DENY:
        if t0_rule.match_target == "raw" and any(compiled_for(t0_rule).search(c) for c in raw_scan):
            decision_path.append(f"T0_raw match: {t0_rule.pattern!r}")
            stub = normalized.segments[0] if normalized.segments else _stub_segment(command)
            return ClassificationResult(
                tier=Tier.DENY,
                command_tier=Tier.DENY,
                agent_cap=agent_cap,
                matched_rule=t0_rule,
                template=normalized.template,
                segments=(
                    SegmentClassification(
                        segment=stub,
                        tier=Tier.DENY,
                        matched_rule=t0_rule,
                        decision_step="T0_raw",
                    ),
                ),
                normalizer_warnings=normalized.parse_warnings,
                decision_path=tuple(decision_path),
            )

    # Step 4: Per-segment classification
    seg_classifications: list[SegmentClassification] = []
    standalone = (
        len(normalized.segments) == 1
        and normalized.folded_command is None
        and not normalized.segments[0].is_background
        and not normalized.segments[0].is_subshell
    )
    for seg in normalized.segments:
        tier, rule, step = _classify_segment(seg.template)
        if (
            not standalone
            and rule is not None
            and rule.category == "codex-gate"
            and seg.template.startswith("codex-review ")
        ):
            # #255: the codex-review T2 rule covers a standalone invocation only; a leading
            # `cd X &&` fold, a trailing `&`, a pipe/list or a subshell keeps T3
            tier, rule, step = Tier.APPROVE_ONCE, None, "T3_codex_review_not_standalone"
        seg_classifications.append(
            SegmentClassification(segment=seg, tier=tier, matched_rule=rule, decision_step=step)
        )
        decision_path.append(f"segment {seg.verb!r}: {step} -> {tier.name}")

    # Step 5: Pipe-combine -- least permissive segment wins
    command_tier_seg = min(seg_classifications, key=lambda s: PERMISSIVENESS[s.tier])
    command_tier = command_tier_seg.tier
    matched_rule = command_tier_seg.matched_rule
    decision_path.append(
        f"pipe combined -> {command_tier.name} (from segment {command_tier_seg.segment.verb!r})"
    )

    # Step 6: Apply agent cap -- least permissive of (command_tier, agent_cap).
    # ALWAYS_APPROVE cap means the agent is fully trusted: the cap never restricts.
    # We use PERMISSIVENESS for the command side and _cap_permissiveness for the cap
    # side, taking the minimum to find the more restrictive of the two.
    cmd_perm = PERMISSIVENESS[command_tier]
    cap_perm = _cap_permissiveness(agent_cap)
    final_tier = command_tier if cmd_perm <= cap_perm else agent_cap
    if final_tier != command_tier:
        decision_path.append(f"agent cap escalated: {command_tier.name} -> {final_tier.name}")

    return ClassificationResult(
        tier=final_tier,
        command_tier=command_tier,
        agent_cap=agent_cap,
        matched_rule=matched_rule,
        template=normalized.template,
        segments=tuple(seg_classifications),
        normalizer_warnings=normalized.parse_warnings,
        decision_path=tuple(decision_path),
        non_promotable=any(
            s.matched_rule is not None and not s.matched_rule.promotable
            for s in seg_classifications
        ),
        folded_command=normalized.folded_command,
    )
