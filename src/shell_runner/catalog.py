"""Seed catalog of shell command rules for tier classification.

Rules operate on NORMALIZED templates produced by normalizer.py, not raw commands.
Each rule is a regex matched against the normalized template form.

Tier assignment philosophy:
- T0 DENY: hardcoded, never overridable. Match against raw command (some patterns)
  AND/OR normalized template. Forkbomb and shell-injection patterns must match raw.
- T1 AUTO_LOG: read-only, sandboxable, cwd/tmp-scoped — execute without prompt, log only.
- T2 AUTO_CAPPED: low-blast writes + safe-domain network-read — execute with caps.
- T3 APPROVE_ONCE: triggered by normalizer markers (<unsafe_url>, <home_path>,
  <abs_path>, unknown verb, new flag shape) — entry point for learn loop. NOT in static catalog.
- T4 ALWAYS_APPROVE: network-write, package install, destructive — always prompt.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum


class Tier(IntEnum):
    DENY = 0
    AUTO_LOG = 1
    AUTO_CAPPED = 2
    APPROVE_ONCE = 3  # never appears in static rules; assigned by classifier on miss
    ALWAYS_APPROVE = 4


@dataclass(frozen=True)
class Rule:
    pattern: str  # regex source string
    tier: Tier
    category: str
    match_target: str = "template"  # "template" (default) or "raw" (for T0 patterns
    # that must catch shell-injection)
    agent_scope: str | None = None  # None = all agents; or specific agent_id
    source: str = "seed"  # "seed" | "learned" | "manual"
    reason: str = ""
    # False = inline code: never promotable via approve_template/approve_verb, and
    # persisted template/verb approvals are ignored for commands matching the rule.
    promotable: bool = True

    def compiled(self) -> re.Pattern[str]:
        return re.compile(self.pattern)


# ---------------------------------------------------------------------------
# T0 DENY — match against RAW command
# ---------------------------------------------------------------------------

# Human decision surfaces (#183) -------------------------------------------------------
_HUMAN_UNITS = r"shell-runner-(?:banner|ui)\b"
# A command word: at the start, or after ; & | ( and common wrappers.
_CMD_POS = r"(?:^|[;&|(])\s*(?:(?:sudo|env|exec|time|nohup|nice)\s+)*"
# Arguments of one simple command: no unquoted ; & | or newline; quoted strings are whole tokens.
_ARGS = r"(?:[^;&|\n'\"]|'[^']*'|\"[^\"]*\")*"
# A path inside a user-manager unit directory (the allowlist is configurable, so any unit name).
_UNIT_DIR_PATH = r"\S*systemd/(?:user(?:\.control)?|transient)\b\S*"
# A loopback host as an HTTP client would write it (incl. 127.1, decimal/hex IPv4).
_LOCAL_HOST = (
    r"(?:127(?:\.\d+){1,3}|localhost|0\.0\.0\.0|0|\[::1?\]|\[::ffff:127(?:\.\d+){3}\]"
    r"|2130706433|0x7f0*1)"
)
# host:4111, or httpie's bare ":4111" shorthand after whitespace.
_LOCAL_4111 = r"(?:" + _LOCAL_HOST + r"|(?<=\s)):4111\b"
# curl flags that send a body or a non-GET method (-X GET / HEAD stay allowed).
_CURL_WRITE = (
    r"(?:\s-[a-zA-Z]*X\s*(?!GET\b|HEAD\b)[A-Za-z]|\s--request[=\s]+(?!GET\b|HEAD\b)[A-Za-z]"
    r"|\s-[a-zA-Z]*[dFT](?:\s|\S)|\s--(?:data[\w-]*|json|form[\w-]*|upload-file)\b)"
)
# httpie/xh: an explicit write method, a data item (key=value, key:=json, key@file) or a form.
_HTTPIE_WRITE = (
    r"(?:\s(?i:post|put|patch|delete)\s|\s[\w.-]+(?::=|=|@)\S|\s--(?:form|raw|multipart)\b"
    r"|\s-f\b)"
)

T0_DENY: list[Rule] = [
    # Destructive recursive deletes
    Rule(
        r"^\s*rm\s+-[rRf]+\s+/\s*$",
        Tier.DENY,
        "destructive",
        match_target="raw",
        reason="recursive root delete",
    ),
    Rule(r"^\s*rm\s+-[rRf]+\s+/\*", Tier.DENY, "destructive", match_target="raw"),
    Rule(
        r"^\s*rm\s+-[rRf]+\s+(\$HOME|~)\s*$",
        Tier.DENY,
        "destructive",
        match_target="raw",
    ),
    Rule(
        r"^\s*rm\s+-[rRf]+\s+/(boot|etc|usr|bin|sbin|lib|var)\b",
        Tier.DENY,
        "destructive",
        match_target="raw",
    ),
    # Block device writes
    Rule(
        r"\bdd\b.*\bof=/dev/(sd|nvme|hd|zd)",
        Tier.DENY,
        "destructive",
        match_target="raw",
    ),
    Rule(r">\s*/dev/(sd|nvme|hd)", Tier.DENY, "destructive", match_target="raw"),
    Rule(r"^\s*mkfs\.", Tier.DENY, "destructive", match_target="raw"),
    Rule(r"^\s*(fdisk|parted|sgdisk)\b", Tier.DENY, "destructive", match_target="raw"),
    # Forkbomb
    Rule(
        r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
        Tier.DENY,
        "forkbomb",
        match_target="raw",
    ),
    # Mass perms
    Rule(
        r"\bchmod\s+-[rR]+\s+777\s+/",
        Tier.DENY,
        "destructive",
        match_target="raw",
    ),
    Rule(
        r"\bchown\s+-[rR]+\s+\w+\s+/",
        Tier.DENY,
        "destructive",
        match_target="raw",
    ),
    # Privilege escalation
    Rule(r"^\s*sudo\b", Tier.DENY, "privilege", match_target="raw"),
    Rule(r"^\s*su\b", Tier.DENY, "privilege", match_target="raw"),
    Rule(r"^\s*doas\b", Tier.DENY, "privilege", match_target="raw"),
    Rule(r"^\s*pkexec\b", Tier.DENY, "privilege", match_target="raw"),
    # Host power state (any scope)
    Rule(
        r"^\s*systemctl\b(\s+\S+)*?\s+(poweroff|reboot|halt|kexec|suspend|hibernate)(\s|$)",
        Tier.DENY,
        "destructive",
        match_target="raw",
        reason="host power-state change",
    ),
    # Human decision surfaces (#183): defense in depth around the peer-checked decision
    # socket. Verb-gated so reading/grepping these names stays legal.
    Rule(
        r"\b(?:curl|wget|socat|nc|ncat|netcat|websocat|wscat|python[0-9.]*|perl|ruby|node|"
        r"deno|ln|cp|mv|http|https|xh|xhs)\b[^\n]*decide\.sock",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="the decision socket is human-only (#183)",
    ),
    Rule(
        r"--(?:abstract-)?unix-socket\b[^\n]*shell-runner",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="the decision socket is human-only (#183)",
    ),
    Rule(
        r"\bsystemctl\b[^;&|\n]*\s(?:start|stop|restart|try-restart|reload|reload-or-restart|"
        r"try-reload-or-restart|condrestart|force-reload|kill|enable|reenable|disable|mask|"
        r"unmask|link|edit|revert|set-property|freeze|thaw|clean|preset|bind|mount-image)\b"
        r"[^;&|\n]*\b" + _HUMAN_UNITS,
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="the human decision units may not be changed by an agent (#183)",
    ),
    Rule(
        r"\bsystemd-run\b[^\n]*\b" + _HUMAN_UNITS,
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="the human decision units may not be impersonated (#183)",
    ),
    Rule(
        r"(?:>|\btee\b|\bcp\b|\bmv\b|\bln\b|\binstall\b|\bsed\s+-i|\brm\b|\bchmod\b|\btouch\b|"
        r"\bmkdir\b|\btruncate\b)[^\n]*systemd/user/" + _HUMAN_UNITS,
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="the human decision units' files may not be changed by an agent (#183)",
    ),
    # The user manager is the other way to run something as an allowlisted unit: any write into
    # a user-unit directory (not just the default unit names, the allowlist is configurable),
    # the manager's environment (read by the next daemon start) and its D-Bus API.
    # Anchored to command position and to the write destination, so reading, copying out of a
    # unit dir, `systemctl status set-environment.service` or grepping for these words stay legal.
    Rule(
        # an unquoted `>`: quoted text (a grep pattern) is skipped as whole tokens
        r"^(?:[^'\"]|'[^']*'|\"(?:[^\"\\]|\\.)*\")*?>\s*" + _UNIT_DIR_PATH,
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="user-manager unit directories may not be changed by an agent (#183)",
    ),
    Rule(
        _CMD_POS + r"tee\b[^;&|\n]*" + _UNIT_DIR_PATH,
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="user-manager unit directories may not be changed by an agent (#183)",
    ),
    Rule(
        _CMD_POS
        + r"(?:cp|mv|ln|install)\b(?:[^;&|\n]*(?:\s-[A-Za-z]*t\s*[\"']?"
        + _UNIT_DIR_PATH
        + r"|\s--target-directory[=\s][\"']?"
        + _UNIT_DIR_PATH
        # no -t/--target-directory anywhere: the destination is the last operand
        + r")|(?![^;&|\n]*(?:\s-[A-Za-z]*t\b|\s--target-directory))[^;&|\n]*(?<!\S)"
        + _UNIT_DIR_PATH
        + r"\s*(?:$|[;&|)]))",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="user-manager unit directories may not be changed by an agent (#183)",
    ),
    Rule(
        _CMD_POS + r"(?:rm|chmod|touch|mkdir|truncate|sed\s+-i\S*)\b[^;&|\n]*" + _UNIT_DIR_PATH,
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="user-manager unit directories may not be changed by an agent (#183)",
    ),
    Rule(
        _CMD_POS + r"systemctl(?:\s+-{1,2}[\w.=@/-]+)*\s+(?:set-environment|unset-environment|"
        r"import-environment)(?=[\s;&|)\"']|$)",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="the user manager's environment may not be changed by an agent (#183)",
    ),
    # Only mutating verbs: busctl introspect/get-property/status/list/tree and the like stay legal.
    # Quoted text is skipped as whole tokens, so a quoted `;` does not end the command.
    Rule(
        _CMD_POS + r"busctl\b" + _ARGS + r"\s(?:call|set-property|emit)\s" + _ARGS + r"systemd1\b",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="direct D-Bus calls to the user manager are refused (#183)",
    ),
    Rule(
        _CMD_POS + r"gdbus\b" + _ARGS + r"\s(?:call|emit)\s" + _ARGS + r"systemd1\b",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="direct D-Bus calls to the user manager are refused (#183)",
    ),
    Rule(
        _CMD_POS
        + r"dbus-send\b(?!"
        + _ARGS
        + r"(?:Introspect|Properties\.Get))"
        + _ARGS
        + r"systemd1\b",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="direct D-Bus calls to the user manager are refused (#183)",
    ),
    Rule(
        _CMD_POS + r"qdbus[0-9-]*\b" + _ARGS + r"systemd1\b",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="direct D-Bus calls to the user manager are refused (#183)",
    ),
    Rule(
        r"(?:>\s*|\btee\b[^\n]*)\S*cgroup\.(?:procs|threads)\b",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="cgroup migration could impersonate a decision surface (#183)",
    ),
    Rule(
        r"\bcurl\b(?=[^\n]*" + _LOCAL_4111 + r")(?=[^\n]*" + _CURL_WRITE + r")",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="writes to the shell-runner API are refused (#183)",
    ),
    Rule(
        r"\bwget\b(?=[^\n]*" + _LOCAL_4111 + r")"
        r"(?=[^\n]*\s--(?:post-(?:data|file)|body-(?:data|file)|method)\b)",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="writes to the shell-runner API are refused (#183)",
    ),
    Rule(
        r"\b(?:http|https|httpie|xh|xhs)\b(?=[^\n]*"
        + _LOCAL_4111
        + r")(?=[^\n]*"
        + _HTTPIE_WRITE
        + r")",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="writes to the shell-runner API are refused (#183)",
    ),
    Rule(
        r"(?:(?:^|[\s;&|(])(?:POST|PUT|PATCH|DELETE)\s+(?=[^\n]*" + _LOCAL_4111 + r")"
        r"|\b(?:lwp-request|aria2c|httpx|curlie|wcurl)\b(?=[^\n]*" + _LOCAL_4111 + r")"
        r"(?=[^\n]*(?:\b(?:POST|PUT|PATCH|DELETE)\b|--data|--json|\s-d\b)))",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="writes to the shell-runner API are refused (#183)",
    ),
    Rule(
        r"\b(?:websocat|wscat|wsta|wsdump(?:\.py)?|uwsc)\b[^\n]*" + _LOCAL_HOST + r":8511\b",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="websocket clients may not drive the web UI (#183)",
    ),
    Rule(
        r"\bwss?://" + _LOCAL_HOST + r":8511\b",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="websocket clients may not drive the web UI (#183)",
    ),
    Rule(
        r"(?i:upgrade:\s*websocket)(?=[^\n]*:8511\b)|:8511\b(?=[^\n]*(?i:upgrade:\s*websocket))",
        Tier.DENY,
        "human-only",
        match_target="raw",
        reason="websocket clients may not drive the web UI (#183)",
    ),
    # Pipe-exec from any source
    Rule(
        r"\|\s*(sh|bash|zsh|ksh|fish)\b",
        Tier.DENY,
        "pipe-exec",
        match_target="raw",
        reason="piped exec",
    ),
    Rule(
        r"\$\(\s*(curl|wget|fetch)\b",
        Tier.DENY,
        "subshell-exec",
        match_target="raw",
    ),
    Rule(
        r"`\s*(curl|wget|fetch)\b",
        Tier.DENY,
        "subshell-exec",
        match_target="raw",
    ),
    Rule(r"^\s*eval\s+\$\(", Tier.DENY, "subshell-exec", match_target="raw"),
    # Critical writes
    Rule(
        r">\s*/etc/(passwd|shadow|sudoers|fstab)",
        Tier.DENY,
        "destructive",
        match_target="raw",
    ),
    Rule(r">\s*/boot/", Tier.DENY, "destructive", match_target="raw"),
    # Process kill targeting init
    Rule(r"^\s*kill\s+-9?\s*-?1\b", Tier.DENY, "destructive", match_target="raw"),
    # Subshell-exec marker from normalizer (when normalized template contains the marker)
    Rule(
        r"<subshell_exec_unsafe>",
        Tier.DENY,
        "subshell-exec",
        reason="normalizer-detected curl/wget in subshell",
    ),
]

# ---------------------------------------------------------------------------
# T1 AUTO_LOG — match against TEMPLATE
# ---------------------------------------------------------------------------

# Single argv token safe to allow in the systemd read-only rules: either a
# normalizer placeholder (<arg>, <n>, <cwd_path>, ...) or a plain token with no
# shell metacharacters. Excludes redirects (<, >), pipes, `$`, backticks and
# the <subshell:...> form, so chained/injected content never matches T1.
_SD_TOK = r"(?:<\w+>|[^\s<>|;&$`()]+)"
_SD_VAL = r"(?:<\w+>|[^\s<>|;&$`()-][^\s<>|;&$`()]*)"  # value token: must not start with "-"

# Fragments for the read-only inspection rules below.
# `cmd 2>&1` normalizes to `cmd <n> >& <n>`: fd duplication only, never a file.
_FD_DUP = r"(?:\s+<n>\s+>&\s+<n>)?"
# Any non-credential path the classifier can resolve. Excludes <etc_path>,
# <system_path>, <cred_path> (credential stores) and <var_path> (path built from $VAR).
_RO_PATH = r"<(?:cwd|tmp|home|abs)_path>"
# The same plus an unexpanded glob operand: only for metadata verbs (ls, stat, du, find),
# never content readers (cat, head, tail, grep, wc, ...).
_RO_GLOB = rf"(?:{_RO_PATH}|<glob>)"
# A bare word operand (grep/pgrep pattern): no leading '-' or '~', no shell syntax.
_WORD = r"[^\s<>|;&$`()'\"~{}*?\[\]-][^\s<>|;&$`(){}]*"
_PAT = rf"(?:<arg>|{_WORD})"

# Fragments for the scratch-directory write rules in T2 (and the rm exemption in T4).
# Sources may come from anywhere except credential/system paths; mv is stricter (T2).
_ANY_SRC = r"<(?:cwd|tmp|scratch|home|abs)_path>"
_SRC = rf"(?:{_ANY_SRC}|(?![^\s]*\.\.)[\w@+%][\w.@+%/-]*)"
_RM_SCRATCH = r"(?:\s+-[rRfvd]+)*(?:\s+<scratch_path>)+"

T1_AUTO_LOG: list[Rule] = [
    # systemd user-scope read-only (anchored; whole template must match)
    Rule(
        r"^systemctl --user(\s+--no-pager)?\s+"
        r"(status|is-active|is-enabled|is-failed|show|cat|list-units|list-unit-files|list-timers)"
        rf"(?!.*\s(-H|--host|-M|--machine)\b)(\s+{_SD_TOK})*$",
        Tier.AUTO_LOG,
        "system-info",
        reason="read-only systemctl --user verb",
    ),
    # journalctl --user: whitelist of read-only flags (no -f/--follow, no --vacuum*/--rotate/--flush)
    Rule(
        r"^journalctl --user"
        r"(\s+(-[uenopbrkqxgSU]+|"
        r"--(unit|lines|no-pager|since|until|output|priority|reverse|boot|dmesg|quiet|utc|"
        r"catalog|no-hostname|grep|case-sensitive))"
        rf"(={_SD_TOK})?|\s+{_SD_VAL})*$",
        Tier.AUTO_LOG,
        "system-info",
        reason="read-only journalctl --user (flag whitelist)",
    ),
    # FS-read
    # <_path> group matches any path placeholder produced by normalizer, including
    # <file_arg> which is emitted by READ_ONLY_FILE_VERBS post-pass.
    # Read-only inspection verbs. Metadata verbs (ls, stat, du, df, file) take any
    # non-credential cwd/tmp/home/abs path; content readers (head, tail, wc, grep,
    # diff, cmp) take the same plus <file_arg>. <cred_path>, <etc_path>,
    # <system_path> and <var_path> never match any of them.
    Rule(
        rf"^ls(\s+-[a-zA-Z]+)?(\s+{_RO_GLOB})*{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    Rule(r"^cat(\s+(<(cwd|tmp)_path>|<file_arg>))+$", Tier.AUTO_LOG, "fs-read"),
    Rule(
        rf"^head(\s+-n\s+<n>|\s+<n>)?(\s+(<(cwd|tmp)_path>|<file_arg>))+{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    Rule(
        rf"^tail(\s+-[nf]+\s+<n>)?(\s+(<(cwd|tmp)_path>|<file_arg>))+{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    Rule(
        rf"^wc(\s+-[lwc]+)?(\s+(<(cwd|tmp)_path>|<file_arg>))+{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    Rule(
        rf"^stat(\s+-[a-zA-Z]+(\s+<arg>)?)*(\s+{_RO_GLOB})+{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    Rule(
        rf"^file(\s+-[bhiLNsz]+)*(\s+(?:{_RO_PATH}|<file_arg>))+{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    Rule(
        rf"^du(\s+-[a-zA-Z]+(\s+<n>)?)*(\s+{_RO_GLOB})*{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    # df long options are an explicit read-only allowlist: --files0-from=FILE reads an
    # arbitrary file and --sync writes, so neither may match.
    Rule(
        r"^df(\s+(?:-[a-zA-Z]+"
        r"|--(?:all|human-readable|si|inodes|local|no-sync|portability|print-type"
        r"|total|help|version)"
        r"|--output(?:=(?:[a-z,]|<n>)+)?"
        r"|--(?:type|exclude-type)=(?:[A-Za-z0-9_.-]|<n>)+"
        r"|--block-size=(?:[A-Za-z0-9]+|<n>[A-Za-z]*)"
        r"|<n>"
        rf"|{_RO_PATH}))*{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    # diff/cmp: recursion (-r / --recursive) would walk a whole tree, so it is excluded.
    Rule(
        r"^(?:diff|cmp)(?!.*\s(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)(?:\s|$))"
        rf"(\s+-{{1,2}}[a-zA-Z][\w=.-]*(\s+<n>)?)*(\s+{_RO_PATH}){{2}}{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-read",
    ),
    # FS-search
    Rule(
        # Only -name/-type/-iname/-maxdepth are allowed, so -exec/-execdir/-ok/-delete/
        # -fprint*/-fls never match; <glob> roots are metadata-only like ls.
        r"^find\s+(<(cwd|tmp)_path>|<file_arg>|<glob>)(\s+-(name|type|iname|maxdepth)\s+(<arg>|<n>|\w+))*$",
        Tier.AUTO_LOG,
        "fs-search",
    ),
    # grep/rg: the pattern may be quoted (<arg>) or a bare word. Flags are stripped
    # for grep (so -r is invisible; its file operands were already any path via
    # <file_arg>). rg recurses by default and keeps its flags, so it only takes
    # cwd/tmp operands, never home/abs roots.
    Rule(
        rf"^grep(\s+-[a-zA-Z]+)?\s+{_PAT}(\s+(<(cwd|tmp)_path>|<file_arg>))+{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-search",
    ),
    Rule(
        rf"^rg(\s+-[a-zA-Z]+)*\s+{_PAT}(\s+<(cwd|tmp)_path>)?{_FD_DUP}$",
        Tier.AUTO_LOG,
        "fs-search",
    ),
    Rule(
        r"^(?:which|type|whereis)(\s+-[a-zA-Z]+)*(\s+(?:\w[\w.+-]*|<cwd_path>))+$",
        Tier.AUTO_LOG,
        "fs-search",
    ),
    # Syntax checks: parse only, never run the file. Exact flag set, operands are
    # cwd/tmp/scratch paths only. zsh/ksh are excluded (startup-file behaviour under -n unverified: not installed);
    # bash/dash do not source BASH_ENV/ENV/rc files under -n (verified), and the
    # executor strips those variables anyway. py_compile writes __pycache__/*.pyc.
    Rule(
        r"^(?:ba|da)?sh -n(?: <(?:cwd|tmp|scratch)_path>)+$",
        Tier.AUTO_LOG,
        "fs-read",
        reason="shell syntax check (-n), cwd/tmp operands only",
    ),
    Rule(
        r"^python3? -[IP] -m py_compile(?: <(?:cwd|tmp|scratch)_path>)+$",
        Tier.AUTO_LOG,
        "fs-read",
        reason="python py_compile (isolated), cwd/tmp operands only",
    ),
    # System info
    Rule(r"^pwd$", Tier.AUTO_LOG, "system-info"),
    Rule(r"^whoami$", Tier.AUTO_LOG, "system-info"),
    Rule(r"^hostname$", Tier.AUTO_LOG, "system-info"),
    Rule(r"^uname(\s+-[ar]+)?$", Tier.AUTO_LOG, "system-info"),
    Rule(r"^date(\s+\+<arg>)?$", Tier.AUTO_LOG, "system-info"),
    # ps: BSD `e` (print environment) is not in the allowed words; flags are stripped.
    Rule(
        r"^ps(\s+(?:aux|axu|auxf|ax))?(\s+(?:<n>|[a-z0-9]+(?:,[a-z0-9=%]+)+))*" + _FD_DUP + r"$",
        Tier.AUTO_LOG,
        "system-info",
    ),
    Rule(rf"^pgrep(\s+(?:<arg>|<n>|{_WORD})){{1,3}}{_FD_DUP}$", Tier.AUTO_LOG, "system-info"),
    Rule(r"^echo(\s+\S+)*$", Tier.AUTO_LOG, "system-info"),
    Rule(r"^sleep\s+<n>$", Tier.AUTO_LOG, "process"),
    Rule(r"^env$", Tier.AUTO_LOG, "system-info"),
    Rule(r"^printenv(\s+\w+)?$", Tier.AUTO_LOG, "system-info"),
    # Pure pipeline (no fs-write — sed -i is T2)
    Rule(
        r"^awk\s+<arg>(\s+(<(cwd|tmp)_path>|<file_arg>))?$",
        Tier.AUTO_LOG,
        "text-transform",
    ),
    Rule(
        r"^sed(\s+-e\s+<arg>)+(\s+(<(cwd|tmp)_path>|<file_arg>))?$",
        Tier.AUTO_LOG,
        "text-transform",
    ),
    Rule(
        r"^sed\s+<arg>(\s+(<(cwd|tmp)_path>|<file_arg>))?$",
        Tier.AUTO_LOG,
        "text-transform",
    ),
    Rule(
        r"^sort(\s+-[krnu]+)?(\s+(<(cwd|tmp)_path>|<file_arg>))?$",
        Tier.AUTO_LOG,
        "text-transform",
    ),
    Rule(r"^uniq(\s+-c)?$", Tier.AUTO_LOG, "text-transform"),
    Rule(
        r"^cut\s+-[df]\s+\S+(\s+(<(cwd|tmp)_path>|<file_arg>))?$",
        Tier.AUTO_LOG,
        "text-transform",
    ),
    Rule(r"^tr\s+<arg>\s+<arg>$", Tier.AUTO_LOG, "text-transform"),
    Rule(
        r"^jq\s+<arg>(\s+(<(cwd|tmp)_path>|<file_arg>))?$",
        Tier.AUTO_LOG,
        "text-transform",
    ),
    Rule(r"^tee\s+/dev/null$", Tier.AUTO_LOG, "text-transform"),
    Rule(r"^xargs\s+\S+$", Tier.AUTO_LOG, "text-transform"),
    # Pre-collapsed safe pipe filter (normalizer collapsed the segment to <safe_pipe>)
    Rule(
        r"^<safe_pipe>$",
        Tier.AUTO_LOG,
        "text-transform",
        match_target="template",
        reason="Pre-collapsed safelisted pipe filter (head/tail/grep/wc/awk/sed/cut/sort/uniq/jq/tr/less/more/cat) — read-only by construction",
    ),
]

# ---------------------------------------------------------------------------
# T2 AUTO_CAPPED — match against TEMPLATE
# ---------------------------------------------------------------------------

T2_AUTO_CAPPED: list[Rule] = [
    # FS-write (cwd/tmp only)
    # <scratch_path> (normalizer: verified strict descendant of /tmp, never /tmp
    # itself) is what mkdir/touch/cp/mv/ln/tar/rm see for /tmp/<name> operands.
    Rule(
        r"^mkdir(\s+-p)?\s+<(cwd|tmp|scratch)_path>(\s+<(cwd|tmp|scratch)_path>)*$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(r"^touch(\s+<(cwd|tmp|scratch)_path>)+$", Tier.AUTO_CAPPED, "fs-write"),
    Rule(rf"^rm{_RM_SCRATCH}$", Tier.AUTO_CAPPED, "fs-write"),
    # tar: extract into a scratch dir (-C) from any non-credential archive, or
    # create an archive inside scratch. No long options except --strip-components.
    Rule(
        rf"^tar\s+-?(?=[xzjJvp]*x)[xzjJvp]+f\s+{_SRC}(\s+--strip-components=\d+)?\s+-C\s+<scratch_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(
        rf"^tar\s+-C\s+<scratch_path>\s+-?(?=[xzjJvp]*x)[xzjJvp]+f\s+{_SRC}(\s+--strip-components=\d+)?$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(
        rf"^tar\s+-?(?=[czjJvp]*c)[czjJvp]+f\s+<scratch_path>(\s+-C\s+{_ANY_SRC})?(\s+{_SRC})+$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(
        rf"^cp(\s+-[rRaApvnf]+)*(\s+{_ANY_SRC})+\s+<scratch_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(
        rf"^ln\s+-s[fnv]*\s+{_ANY_SRC}\s+<scratch_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(r"^chmod\s+\+x\s+<(cwd|tmp)_path>$", Tier.AUTO_CAPPED, "fs-write"),
    Rule(
        r"^chmod\s+0?[0-7]{3}\s+<(cwd|tmp)_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    # mv deletes its source, so sources stay cwd/tmp-only (no home/abs sources).
    Rule(
        r"^mv\s+<(cwd|tmp|scratch)_path>\s+<(cwd|tmp|scratch)_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(
        r"^cp(\s+-r)?\s+<(cwd|tmp|scratch)_path>\s+<(cwd|tmp|scratch)_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(
        r"^ln\s+-s\s+<(cwd|tmp|scratch)_path>\s+<(cwd|tmp|scratch)_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    Rule(
        r"^sed\s+-i(\.\w+)?\s+<arg>\s+<(cwd|tmp)_path>$",
        Tier.AUTO_CAPPED,
        "fs-write",
    ),
    # Network-read (safe domains only — placeholder <safe_url>)
    Rule(
        r"^curl(\s+-[sLfk]+)*(\s+(GET|HEAD))?\s+<safe_url>$",
        Tier.AUTO_CAPPED,
        "network-read",
    ),
    Rule(r"^wget\s+-q\s+<safe_url>$", Tier.AUTO_CAPPED, "network-read"),
    # Safe git read-ops
    # `git -C <path>` (any non-credential resolved path) is the same read as plain git run
    # there: a -C into another repo is still resolved by agent_gate / path_guard, which see
    # the raw command. Global options other than -C (-c, --exec-path, ...) stay unmatched.
    Rule(
        rf"^git(?:\s+-C\s+{_RO_PATH})*\s+(status|log|diff|show|fetch|branch|tag|remote|rev-parse|describe|stash)(\s+\S+)*$",
        Tier.AUTO_CAPPED,
        "git-read",
    ),
    Rule(r"^git\s+config\s+--get\s+\S+$", Tier.AUTO_CAPPED, "git-read"),
    # rattler-build --render-only only renders the recipe (no build, no output dir);
    # strict flag whitelist, anything else falls through to T3 (#236).
    Rule(
        r"^rattler-build build(?=.*\s--render-only(?:\s|$))(?!.*\s--render-only(?=\s).*\s--render-only(?:\s|$))"
        r"(?:\s+(?:--render-only|--with-solve|--ignore-recipe-variants|-v{1,3}|-q|--verbose|--quiet"
        r"|(?:-[mc]\s+|--(?:variant-config|variant|target-platform|build-platform"
        r"|host-platform|channel|log-style|color)(?:\s+|=))"
        r"(?:<(?:variant_cfg|safe_url|cwd_path)>"
        r"|(?!\S*(?:\.\.|://))[A-Za-z0-9_.,+=:@][A-Za-z0-9_.,+=:/@-]*)"
        r"|(?:-r\s+|--recipe(?:\s+|=))"
        r"(?:<(?:recipe_cfg|safe_url|cwd_path)>"
        r"|(?!\S*(?:\.\.|://))[A-Za-z0-9_.,+=:@][A-Za-z0-9_.,+=:/@-]*)"
        r"))+$",
        Tier.AUTO_CAPPED,
        "rattler-build-render-only",
        reason="rattler-build build --render-only only renders the recipe (flag whitelist)",
    ),
    # codex-available availability gate (#250): exactly three forms. Keyed on the trusted
    # basename (an absolute path in a trusted bin dir collapses to it); not sha-pinned.
    # <codex_reason> is emitted by the normalizer only for a quoted auth|quota|rate: reason.
    Rule(
        r"^codex-available (?:--for (?:review|implement)|--mark-failed <codex_reason>)$",
        Tier.AUTO_CAPPED,
        "codex-gate",
        reason="codex-available --for review|implement or --mark-failed with a vetted reason",
    ),
    # codex-review round (#255): canonical flag order only. prompt-file/out must be under the
    # current user's Claude scratchpad (<claude_scratch_path>, never plain <tmp_path>); model is
    # an allowlisted name (<codex_model>); --cd takes only <cwd_path>/<home_path> (never
    # cred/etc/system/abs). No other flag or operand matches.
    Rule(
        r"^codex-review --prompt-file <claude_scratch_path> --out <claude_scratch_path>"
        r"(?: --model <codex_model>)?(?: --effort (?:low|medium|high))?"
        r" --cd (?:<cwd_path>|<home_path>)$",
        Tier.AUTO_CAPPED,
        "codex-gate",
        reason="codex-review round: scratchpad prompt/out, allowlisted model, bounded flags",
    ),
    # Safe gh CLI read-ops
    Rule(
        r"^gh\s+(pr|issue|run|workflow|repo)\s+(view|list|status)(\s+\S+)*$",
        Tier.AUTO_CAPPED,
        "git-read",
    ),
    Rule(r"^gh\s+api\s+\S+$", Tier.AUTO_CAPPED, "git-read"),
    Rule(r"^gh\s+auth\s+status$", Tier.AUTO_CAPPED, "git-read"),
    # Pipe-segment composites (left side already T1, but aggregated pipe forms commonly used)
    # These are not strictly necessary if classifier evaluates segment-by-segment;
    # included as redundancy for common patterns.
    Rule(
        r"^cat\s+(<(cwd|tmp)_path>|<file_arg>)\s*\|\s*jq\s+<arg>$",
        Tier.AUTO_CAPPED,
        "fs-read",
    ),
]

# ---------------------------------------------------------------------------
# T4 ALWAYS_APPROVE — match against TEMPLATE
# ---------------------------------------------------------------------------

T4_ALWAYS_APPROVE: list[Rule] = [
    # Network-write
    Rule(
        r"^curl\s+(-X\s+(POST|PUT|DELETE|PATCH)\b|--data\b|-d\s+)",
        Tier.ALWAYS_APPROVE,
        "network-write",
    ),
    Rule(r"^wget\s+--post-", Tier.ALWAYS_APPROVE, "network-write"),
    Rule(
        r"^gh\s+api\s+-X\s+(POST|PUT|DELETE|PATCH)\b",
        Tier.ALWAYS_APPROVE,
        "network-write",
    ),
    Rule(
        r"^gh\s+(pr|issue)\s+(create|close|merge|edit|reopen)\b",
        Tier.ALWAYS_APPROVE,
        "network-write",
    ),
    Rule(
        r"^gh\s+workflow\s+(run|enable|disable)\b",
        Tier.ALWAYS_APPROVE,
        "network-write",
    ),
    Rule(
        r"^gh\s+release\s+(create|delete|edit)\b",
        Tier.ALWAYS_APPROVE,
        "network-write",
    ),
    Rule(r"^git\s+push\b", Tier.ALWAYS_APPROVE, "git-write"),
    Rule(
        r"^git\s+(commit|merge|rebase|reset|cherry-pick|revert)\b",
        Tier.ALWAYS_APPROVE,
        "git-write",
    ),
    # Package management
    Rule(
        r"^(pip|pip3)\s+(install|uninstall|upgrade)\b",
        Tier.ALWAYS_APPROVE,
        "package-mgmt",
    ),
    Rule(
        r"^npm\s+(install|uninstall|publish|update)\b",
        Tier.ALWAYS_APPROVE,
        "package-mgmt",
    ),
    Rule(
        r"^(apt|apt-get|yum|dnf)\s+(install|remove|update|upgrade)\b",
        Tier.ALWAYS_APPROVE,
        "package-mgmt",
    ),
    Rule(
        r"^brew\s+(install|uninstall|tap|upgrade)\b",
        Tier.ALWAYS_APPROVE,
        "package-mgmt",
    ),
    Rule(r"^pixi\s+(add|remove|update)\b", Tier.ALWAYS_APPROVE, "package-mgmt"),
    # Network ops
    Rule(r"^ssh\b", Tier.ALWAYS_APPROVE, "network-write"),
    Rule(r"^scp\b", Tier.ALWAYS_APPROVE, "network-write"),
    Rule(r"^rsync\b", Tier.ALWAYS_APPROVE, "network-write"),
    Rule(r"^(nc|ncat)\b", Tier.ALWAYS_APPROVE, "network-write"),
    Rule(r"^ssh-keygen\b", Tier.ALWAYS_APPROVE, "network-write"),
    # System-scope service mutation (--user scope falls through to T3)
    Rule(
        r"^systemctl\b(?!.*\s--user\b)(\s+\S+)*?\s+"
        r"(start|stop|restart|reload|enable|disable|mask|unmask|daemon-reload)(\s|$)",
        Tier.ALWAYS_APPROVE,
        "process",
        reason="system-scope systemctl mutation",
    ),
    # Destructive (allowed but always prompt — not in T0)
    # Except rm of nothing but <scratch_path> operands (T2 rule above).
    Rule(rf"^rm\b(?!{_RM_SCRATCH}$)", Tier.ALWAYS_APPROVE, "fs-write"),
    Rule(
        r"^chmod\s+\+x\s+<(home|etc|abs|cred)_path>$",
        Tier.ALWAYS_APPROVE,
        "fs-write",
    ),
    Rule(
        r"^chmod\s+0?[0-7]{3}\s+<(home|etc|abs|cred)_path>$",
        Tier.ALWAYS_APPROVE,
        "fs-write",
    ),
    Rule(r"^chown\s+\w+\s+\S+$", Tier.ALWAYS_APPROVE, "fs-write"),
    Rule(r"^kill(\s+-9)?\s+<n>$", Tier.ALWAYS_APPROVE, "process"),
    # Process / code exec
    # Shells (bash sh dash zsh ksh): `-c` after any run of options. Options are
    # short flags/clusters (`-e`, `-ec`, `+x`), `-o|+o|-O|+O <name>` (a cluster
    # ending in o/O takes a value), `--rcfile|--init-file <f>`, and long flags.
    # The first non-option word (script name) stops the scan, so
    # `bash script.sh -c x` and `shellcheck ...` do not match.
    Rule(
        r"^(?:bash|sh|dash|zsh|ksh)"
        r"(?:\s+(?:[-+][A-Za-z]*[oO]\s+\S+|--(?:rcfile|init-file)\s+\S+|--[\w-]+|[-+][A-Za-z]+))*"
        r"\s+[-+][A-Za-z]*c",
        Tier.ALWAYS_APPROVE,
        "process",
        promotable=False,
    ),
    # Python (python, python3, python3.N): `-c` after any run of interpreter
    # options: `-W|-X <x>` (also inside a cluster, `-IW x`), `--check-hash-based-pycs <x>`,
    # long flags, and short flags/clusters (`-I`, `-Ic`, `-IEc`). A cluster
    # reaching `c` is inline code. The first non-option word (script or module
    # name) stops the scan, so `python3 -m foo -c x` and `python3 s.py -c x`
    # stay T3 (the -c belongs to the module/script).
    Rule(
        r"^python(?:3(?:\.\d+)?)?"
        r"(?:\s+(?:-[A-Za-z]*[WX]\s+\S+|--check-hash-based-pycs\s+\S+|--[\w-]+(?:=\S+)?|-[A-Za-z]+))*"
        r"\s+-[A-Za-z]*c",
        Tier.ALWAYS_APPROVE,
        "process",
        promotable=False,
    ),
    Rule(r"^source\s+\S+$", Tier.ALWAYS_APPROVE, "process", promotable=False),
    # Interpreter fed its program on stdin: `bash <<EOF`, `python3 <<< "..."`. The body
    # never reaches the template (`bash <heredoc>`), so it is inline code like `-c`.
    # Over-matches `python3 script.py <<EOF` (stdin data): stricter, never looser.
    Rule(
        r"^(?:bash|sh|dash|zsh|ksh|python(?:3(?:\.\d+)?)?)(?=\s)(?:\s+\S+)*?\s+<heredoc>(?:\s|$)",
        Tier.ALWAYS_APPROVE,
        "process",
        promotable=False,
    ),
    # Same for a process substitution as the program: `bash < <(cmd)`, `bash <(cmd)`.
    Rule(
        r"^(?:bash|sh|dash|zsh|ksh|python(?:3(?:\.\d+)?)?)(?=\s)(?:\s+\S+)*?\s+<process_subst:",
        Tier.ALWAYS_APPROVE,
        "process",
        promotable=False,
    ),
]

# ---------------------------------------------------------------------------
# Aggregation + helper functions
# ---------------------------------------------------------------------------


def all_rules() -> list[Rule]:
    """All seed rules in classification order (T0 first to short-circuit)."""
    return T0_DENY + T1_AUTO_LOG + T2_AUTO_CAPPED + T4_ALWAYS_APPROVE


def rules_by_tier(tier: Tier) -> list[Rule]:
    return [r for r in all_rules() if r.tier == tier]


def rules_by_category(category: str) -> list[Rule]:
    return [r for r in all_rules() if r.category == category]


# Module-level pre-compiled lookup for performance
_COMPILED_BY_RULE: dict[int, re.Pattern[str]] = {}


def compiled_for(rule: Rule) -> re.Pattern[str]:
    rid = id(rule)
    if rid not in _COMPILED_BY_RULE:
        _COMPILED_BY_RULE[rid] = re.compile(rule.pattern)
    return _COMPILED_BY_RULE[rid]
