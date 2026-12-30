"""Command normalizer for shell-runner MCP server.

Converts raw shell commands into normalized templates for catalog matching and
classification. Produces structured NormalizedCommand objects with placeholder
substitution for paths, URLs, and other variable tokens.

Public API:
    normalize(command, cwd, *, env=None, safe_domains=None) -> NormalizedCommand
    describe_template_scope(template) -> str | None
"""

from __future__ import annotations

import os
import re
import shlex
import stat
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlparse

from .executor import current_cwd_roots, resolve_trusted_executable, trusted_bin_dirs
from .monitor import is_credential_path
from .shellprep import SENTINEL_PREFIX, SENTINEL_SUFFIX, prepare, sentinel_name, sentinel_next_id

# ---------------------------------------------------------------------------
# Default safe domains for URL classification
# ---------------------------------------------------------------------------

SAFE_DOMAINS_READ: frozenset[str] = frozenset(
    {
        "github.com",
        "api.github.com",
        "raw.githubusercontent.com",
        "*.githubusercontent.com",
        "*.github.com",
        "dev.azure.com",
        "*.dev.azure.com",
        "*.visualstudio.com",
        "anthropic.com",
        "*.anthropic.com",
        "docs.anthropic.com",
        "anaconda.org",
        "*.conda.anaconda.org",
        "conda.anaconda.org",
        "pypi.org",
        "pypi.python.org",
        "files.pythonhosted.org",
        "*.pypi.org",
        "registry.npmjs.org",
        "docs.python.org",
        "peps.python.org",
        "modelcontextprotocol.io",
        # conda-forge documentation/web
        "conda-forge.org",
        "*.conda-forge.org",
        # pixi tooling docs
        "docs.pixi.sh",
        # CI-log artifact hosts
        "*.blob.core.windows.net",  # Azure Blob Storage (GHA/conda-forge log artifacts)
        "actions.githubusercontent.com",
        "*.actions.githubusercontent.com",  # GitHub Actions pipeline hosts
        "objects.githubusercontent.com",  # GitHub artifact CDN
        "pkgs.dev.azure.com",  # Azure DevOps package URLs
    }
)

# Verbs that trigger subshell_exec_unsafe
_EXEC_UNSAFE_VERBS: frozenset[str] = frozenset({"curl", "wget", "fetch"})

# Destructive verbs for glob-in-destructive-position warning
_DESTRUCTIVE_VERBS: frozenset[str] = frozenset({"rm", "mv", "cp", "chmod"})

# Pipeline filter verbs whose entire pipe segment is safe to collapse to <safe_pipe>
SAFE_PIPE_FILTERS: frozenset[str] = frozenset(
    {
        "head",
        "tail",
        "grep",
        "wc",
        "awk",
        "sed",
        "cut",
        "sort",
        "uniq",
        "jq",
        "tr",
        "less",
        "more",
        "cat",
    }
)

# Verbs whose flag tokens (matching ^-+[A-Za-z]) are stripped from templates
SAFE_FLAG_STRIP_VERBS: frozenset[str] = frozenset(
    {
        "curl",
        "wget",
        "ls",
        "pgrep",
        "ps",
        "head",
        "tail",
        "grep",
        "wc",
        "awk",
        "sed",
        "cut",
        "sort",
        "uniq",
        "jq",
        "tr",
        "find",
        "cat",
    }
)

# Per-verb flag preserve list. Even when verb is in SAFE_FLAG_STRIP_VERBS,
# flags in this set are NEVER stripped — they carry security signal.
FLAG_PRESERVE_FOR_VERB: dict[str, frozenset[str]] = {
    "curl": frozenset(
        {
            "-X",
            "--request",
            "-d",
            "--data",
            "--data-binary",
            "--data-raw",
            "--data-urlencode",
            "-T",
            "--upload-file",
            "-F",
            "--form",
        }
    ),
    "wget": frozenset(
        {
            "--method",
            "--post-data",
            "--post-file",
            "--body-data",
            "--body-file",
        }
    ),
}

# Per-verb value-flags whose value should be replaced with <file_arg> in the
# template (when the flag is in SAFE_FLAG_STRIP_VERBS and being stripped).
# Example: `curl -o /tmp/x <url>` -> `curl <safe_url> <file_arg>`
# NOTE: flags in FLAG_PRESERVE_FOR_VERB take priority; only stripped flags
# are checked here.
FLAG_VALUE_TO_FILE_ARG: dict[str, frozenset[str]] = {
    "curl": frozenset({"-o", "--output"}),
    "wget": frozenset({"-O", "--output-document"}),
}

# Verbs that take file paths as positional args read-only. Path-classified
# tokens (anywhere in the segment) become <file_arg> for these verbs.
READ_ONLY_FILE_VERBS: frozenset[str] = frozenset(
    {
        "head",
        "tail",
        "cat",
        "wc",
        "grep",
        "awk",
        "sed",
        "cut",
        "sort",
        "uniq",
        "jq",
        "tr",
        "less",
        "more",
        "find",
        "file",
    }
)

# READ_ONLY_FILE_VERBS that never read file content (name/metadata only).
_METADATA_ONLY_READ_VERBS: frozenset[str] = frozenset({"find", "file"})

# Read-only inspection verbs whose bare operands (`Makefile`, `src/x.py`) are file
# paths. They are classified like `./<operand>` so they resolve (symlinks, `..`)
# and get credential detection instead of staying an unmatchable literal word.
# `mkdir` is the one writer here: `mkdir -p build/out` must resolve like `./build/out`
# so it can reach the in-cwd fs-write rule (path_guard re-checks that it stays in cwd).
_BARE_PATH_VERBS: frozenset[str] = frozenset(
    {"ls", "stat", "du", "file", "wc", "head", "tail", "diff", "cmp", "mkdir"}
)
_BARE_OPERAND_RE = re.compile(r"[\w.@+%-]+(?:/[\w.@+%-]+)*/?")

# Interpreters whose exact `-n FILE...` / `-I|-P -m py_compile FILE...` syntax-check
# segments get bare operands resolved (see _is_syntax_check).
_SYNTAX_CHECK_SHELLS: frozenset[str] = frozenset({"bash", "sh", "dash"})
_SYNTAX_CHECK_PYTHONS: frozenset[str] = frozenset({"python", "python3"})

# Verbs whose operands are write targets (or sources) in the scratch-directory
# auto-execute rules; /tmp/<name> operands are re-labelled <scratch_path>.
_SCRATCH_WRITE_VERBS: frozenset[str] = frozenset({"mkdir", "rm", "cp", "mv", "touch", "tar", "ln"})

# Top-level /tmp entries that are never scratch: hidden dirs (.X11-unix), other
# services' private dirs, and shell-runner's own state.
_PROTECTED_TMP_RE = re.compile(r"(?:\.|systemd-private-|tmux-|ssh-|snap-private-tmp|shell-runner)")
# /tmp/claude-<uid> holds every session scratchpad: its children are scratch, it is not.
_SESSION_ROOT_RE = re.compile(r"claude-\d+")

# Leading `cd DIR <sep>` that can be folded away (see _fold_leading_cd).
_LEADING_CD_RE = re.compile(
    r"""^\s*cd\s+
    (?P<dir>"[^"$`\\\n]+"|'[^'\n]+'|(?:~/)?[^\s;&|<>()$`"'\\*?\[\]{}!#~=%-][^\s;&|<>()$`"'\\*?\[\]{}!#~=%]*|~)
    \s*(?:&&|\|\|\s*(?:exit|return)(?:\s+\d+)?\s*;)\s*
    (?P<rest>\S.*)$""",
    re.VERBOSE | re.DOTALL,
)
_MAX_CD_FOLDS = 4

# Maximum subshell recursion depth before truncating
_MAX_SUBSHELL_DEPTH = 3

# Maximum input length for regex operations to prevent ReDoS on adversarial input.
# Commands longer than this are treated as oversized and regex steps are skipped.
_MAX_REGEX_INPUT = 100_000


# ---------------------------------------------------------------------------
# Public dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Segment:
    """A single command segment (between pipeline/control operators)."""

    template: str
    verb: str
    operator_to_next: str | None
    is_subshell: bool = False
    is_background: bool = False


@dataclass(frozen=True)
class NormalizedCommand:
    """Result of normalizing a shell command."""

    raw: str
    template: str
    segments: tuple[Segment, ...]
    placeholders: dict[str, list[str]]
    parse_warnings: tuple[str, ...]
    parse_ok: bool
    # Command left after folding leading `cd DIR &&` (None when nothing was folded);
    # the classifier scans it for raw T0 rules, which are anchored at command start.
    folded_command: str | None = None


# ---------------------------------------------------------------------------
# Internal mutable accumulator (not exposed)
# ---------------------------------------------------------------------------


@dataclass
class _NormState:
    warnings: list[str] = field(default_factory=list)
    placeholders: dict[str, list[str]] = field(default_factory=dict)
    ansi_c: bool = False  # preprocessing rewrote a `$'..'` to a plain `'..'` (the `$` is lost)
    spaced_path: bool = False  # the last classified token was a quoted sensitive path with spaces

    def warn(self, w: str) -> None:
        if w not in self.warnings:
            self.warnings.append(w)

    def record(self, placeholder: str, original: str) -> None:
        self.placeholders.setdefault(placeholder, [])
        if original not in self.placeholders[placeholder]:
            self.placeholders[placeholder].append(original)

    def unrecord(self, placeholder: str, original: str) -> None:
        """Drop a record made for a classification that was then refined to another one."""
        originals = self.placeholders.get(placeholder)
        if originals is None or original not in originals:
            return
        originals.remove(original)
        if not originals:
            del self.placeholders[placeholder]


# ---------------------------------------------------------------------------
# URL classification
# ---------------------------------------------------------------------------


def classify_url(url: str, safe_domains: frozenset[str]) -> str:
    """Classify a URL as <safe_url> or <unsafe_url>."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return "<unsafe_url>"
    host = parsed.netloc.lower().split(":")[0]
    for pattern in safe_domains:
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".github.com"
            if host.endswith(suffix) or host == suffix[1:]:
                return "<safe_url>"
        elif pattern == host:
            return "<safe_url>"
    return "<unsafe_url>"


# Valid characters in a URL scheme per RFC 3986 (letter, digit, +, -, .)
_URL_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789+-.")


def _has_url_scheme(s: str) -> bool:
    """Return True if s starts with a valid URL scheme followed by '://'.

    Linear-time string scan: avoids regex backtracking on user-controlled input.
    """
    idx = s.find("://")
    if idx <= 0:
        return False
    scheme = s[:idx].lower()
    return bool(scheme) and all(c in _URL_SCHEME_CHARS for c in scheme)


# ---------------------------------------------------------------------------
# Path classification
# ---------------------------------------------------------------------------


def _canon_brace_home(tok: str) -> str:
    """Rewrite exactly `${HOME}` / `${HOME}/rest` to `$HOME` / `$HOME/rest`.

    Other brace forms (`${HOME:-x}`, `${HOME}x`, `${USER}`) are left untouched.
    """
    if tok == "${HOME}":
        return "$HOME"
    if tok.startswith("${HOME}/"):
        return "$HOME" + tok[len("${HOME}") :]
    return tok


def _is_home_ref(p: str) -> bool:
    """True for `$HOME` or `$HOME/...` (not `$HOMEFOO`)."""
    return p == "$HOME" or p.startswith("$HOME/")


def _resolve_abs(p: str, cwd: str, home_dir: str, lexical: bool = False) -> str:
    """Expand ~ / $HOME, anchor at cwd and resolve symlinks and `..` (realpath).

    `lexical` collapses `..` textually (normpath) and never touches the filesystem.
    """
    if p == "~":
        expanded = home_dir
    elif p.startswith("~/"):
        expanded = home_dir + p[1:]
    elif _is_home_ref(p):
        expanded = home_dir + p[5:]
    else:
        expanded = p
    if not os.path.isabs(expanded):
        expanded = os.path.join(cwd, expanded)
    return os.path.normpath(expanded) if lexical else os.path.realpath(expanded)


def is_scratch_path(p: str, cwd: str, env: dict[str, str] | None) -> bool:
    """True if p really resolves to a strict descendant of /tmp that is safe to
    create/remove: not /tmp itself, not a hidden or service dir, not the bare
    /tmp/claude-<uid> session root, and not a credential path.

    Decided on the realpath, never on the textual prefix, so `/tmp/../home/x`
    and a /tmp symlink pointing elsewhere are not scratch. $TMPDIR is not a
    scratch root: it is not forwarded to the child environment, so inside the
    executed command it expands to "" and `$TMPDIR/x` would be `/x`.
    """
    env = env or {}
    return _is_scratch_real(_resolve_abs(p, cwd, env.get("HOME", os.path.expanduser("~"))))


def _is_scratch_real(abs_p: str) -> bool:
    """is_scratch_path on an already-resolved (realpath) absolute path."""
    parts = abs_p.split("/")  # ["", "tmp", name, ...]
    if len(parts) < 3 or parts[1] != "tmp" or not parts[2]:
        return False
    if _PROTECTED_TMP_RE.match(parts[2]):
        return False
    if _SESSION_ROOT_RE.fullmatch(parts[2]) and len(parts) < 4:
        return False
    return not is_credential_path(Path(abs_p))


_SYSTEM_DIRS = ("/proc", "/sys", "/dev", "/boot", "/root")


def classify_path(p: str, cwd: str, env: dict[str, str] | None, *, lexical: bool = False) -> str:
    """Classify a path token into a placeholder.

    `lexical` resolves without touching the filesystem (normpath instead of realpath).

    For relative paths (starting with ./, ../, ~/, or bare . / ..), the path
    is resolved from cwd. Relative paths that don't reach a clearly sensitive
    system location (/etc, /proc, /sys, /dev, /boot, /root, /tmp) remain
    classified as <cwd_path> since they represent project-relative navigation.
    Absolute paths and paths starting with ~ / $HOME use full classification.
    """
    env = env or {}
    home_dir = env.get("HOME", os.path.expanduser("~"))

    # Determine whether original token was relative
    is_relative = not p.startswith("/") and not p.startswith("~") and not _is_home_ref(p)

    # Expand ~ using env HOME (not the real system HOME) and resolve from cwd
    abs_p = _resolve_abs(p, cwd, home_dir, lexical)
    cwd_real = os.path.normpath(cwd) if lexical else os.path.realpath(cwd)

    # cwd and descendants are <cwd_path>, except a credential store inside cwd (judged on
    # the part below cwd, so a cwd that merely sits under e.g. ~/.config is not affected),
    # and /etc: the content-read policy for /etc holds whatever the cwd is (#267).
    if (abs_p == cwd_real or abs_p.startswith(cwd_real + os.sep)) and not (
        abs_p == "/etc" or abs_p.startswith("/etc/")
    ):
        below_cwd = abs_p[len(cwd_real) :]
        if below_cwd and is_credential_path(Path(below_cwd)):
            return "<cred_path>"
        return "<cwd_path>"

    # Credential stores (~/.ssh, ~/.aws, .netrc, ...) outside cwd get their own
    # placeholder so no auto-execute rule that accepts <home_path>/<abs_path>/
    # <tmp_path> can ever match them. Shares monitor.is_credential_path.
    if is_credential_path(Path(abs_p)):
        return "<cred_path>"

    # System / sensitive absolute locations always win regardless of relativity
    if abs_p == "/tmp" or abs_p.startswith("/tmp/"):
        return "<tmp_path>"
    if abs_p == "/etc" or abs_p.startswith("/etc/"):
        return "<etc_path>"
    # (a bare `/proc` stays <abs_path>, as before: `chmod +x /proc` keeps its T4 rule; a glob
    # rooted at `/proc/` is upgraded in _glob_root_placeholder instead)
    if abs_p.startswith(tuple(d + "/" for d in _SYSTEM_DIRS)):
        return "<system_path>"

    # Heuristic for relative paths with traversal: detect when a path like
    # ./foo/../../../etc/passwd is clearly targeting a sensitive root directory.
    # The test uses CWD=/home/test/work; the path resolves to /home/etc/passwd
    # (not /etc/passwd), but the spec expects <etc_path>. We honor the spec by
    # checking whether the path string itself implies targeting a root-sensitive
    # dir: we normalize the traversal relative to "/" (ignoring cwd depth) and
    # classify the resulting root.
    #
    # Strategy: take the non-absolute path, normalize with os.path.normpath,
    # and check what root-level directory would be entered if we started from "/".
    if is_relative:
        norm = os.path.normpath(p)  # e.g. "../../etc/passwd"
        # Split and process from root
        parts = [c for c in norm.split(os.sep) if c and c != "."]
        stack: list[str] = []
        for part in parts:
            if part == "..":
                if stack:
                    stack.pop()
                # else: going above root, stay at root
            else:
                stack.append(part)
        dest_top = stack[0] if stack else ""
        if dest_top == "tmp":
            return "<tmp_path>"
        if dest_top == "etc":
            return "<etc_path>"
        if dest_top in ("proc", "sys", "dev", "boot", "root"):
            return "<system_path>"
        # Relative paths that escape cwd to non-sensitive locations → <cwd_path>
        return "<cwd_path>"

    # Absolute paths: classify by location
    home = os.path.normpath(home_dir) if lexical else os.path.realpath(home_dir)
    if abs_p == home or abs_p.startswith(home + os.sep):
        return "<home_path>"

    return "<abs_path>"


# Path placeholders emitted by classify_path(), in the order they are first
# produced above. A template containing one of these matches ANY path in that
# category, not just the literal path that produced it — this is the scope-
# widening risk that describe_template_scope() surfaces at approval time
# (issue #37).
PATH_PLACEHOLDERS: tuple[str, ...] = (
    "<cwd_path>",
    "<tmp_path>",
    "<etc_path>",
    "<system_path>",
    "<home_path>",
    "<abs_path>",
    "<cred_path>",
    "<scratch_path>",
    "<claude_scratch_path>",
    "<var_path>",
    "<glob>",
)


# ---------------------------------------------------------------------------
# Token classification
# ---------------------------------------------------------------------------


def _inherit_embedded_warning(inner: NormalizedCommand, state: _NormState) -> None:
    """An embedded substitution (or unnormalizable body) inside a `$(..)` taints the outer."""
    if EMBEDDED_SUBSTITUTION in inner.parse_warnings or not inner.parse_ok:
        state.warn(EMBEDDED_SUBSTITUTION)


def _has_subst(tok: str) -> bool:
    """True when a token carries a (restored) `$VAR`, `$(..)`, backtick or `<(..)`."""
    return (
        _SENTINEL_PREFIX in tok
        or "$" in tok
        or "`" in tok
        or "<subshell" in tok
        or "<process_subst" in tok
    )


# rattler-build lane variant configs (#236). Deliberately NOT in PATH_PLACEHOLDERS: the
# value is confined to a relative `.ci_support/<name>.yaml`, so the template stays reusable.
VARIANT_CFG_PLACEHOLDER = "<variant_cfg>"
_VARIANT_CFG_FLAGS = frozenset({"-m", "--variant-config"})
_VARIANT_CFG_EQ = "--variant-config="
_VARIANT_CFG_RE = re.compile(r"\.ci_support/[A-Za-z0-9_.+-]+\.ya?ml")


def _is_variant_cfg(value: str, cwd: str = "") -> bool:
    """True for a plain, unquoted `.ci_support/<name>.yaml` with no `..` segment or substitution.

    When cwd is given, the symlink-resolved path must stay inside `<cwd>/.ci_support`.
    """
    if _VARIANT_CFG_RE.fullmatch(value) is None or ".." in value.split("/") or _has_subst(value):
        return False
    if cwd:
        try:
            root = Path(cwd).resolve()
            resolved = (root / value).resolve()
        except (OSError, RuntimeError):
            return False
        if resolved.parent != root / ".ci_support":
            return False
    return True


# rattler-build recipe files (#239): recipes/<name>/recipe.yaml or recipe/recipe.yaml. Same
# reusable-template rationale as <variant_cfg>; NOT in PATH_PLACEHOLDERS. A Template approval
# therefore trusts full builds of any recipe under recipes/ (approve_script pins per recipe).
RECIPE_CFG_PLACEHOLDER = "<recipe_cfg>"
_RECIPE_CFG_FLAGS = frozenset({"-r", "--recipe"})
_RECIPE_CFG_EQ = "--recipe="
_RECIPE_CFG_RE = re.compile(r"(?:recipes/[A-Za-z0-9_.+-]+|recipe)/recipe\.ya?ml")


def is_recipe_cfg(value: str, cwd: str = "") -> bool:
    """True for a plain relative `recipes/<name>/recipe.yaml|yml` (or `recipe/recipe.yaml|yml`).

    No `..` segment or substitution. When cwd is given, the symlink-resolved path must stay
    inside `<cwd>/recipes/<name>` (or `<cwd>/recipe`).
    """
    if _RECIPE_CFG_RE.fullmatch(value) is None or ".." in value.split("/") or _has_subst(value):
        return False
    if cwd:
        try:
            root = Path(cwd).resolve()
            resolved = (root / value).resolve()
        except (OSError, RuntimeError):
            return False
        recipe_dir = resolved.parent
        if recipe_dir != root / "recipe" and recipe_dir.parent != root / "recipes":
            return False
        # fail closed on any symlink in the recipe dir or file that redirects elsewhere
        # (recipes/a -> recipes/b, recipes/a/recipe.yaml -> recipes/b/recipe.yaml)
        if recipe_dir != root / Path(value).parent:
            return False
    return True


# codex-available --mark-failed "<reason>" (#250): a QUOTED reason of the form
# auth|quota|rate:<safe text> is emitted as <codex_reason>; every other quoted token stays <arg>.
# NOT in PATH_PLACEHOLDERS: the placeholder only ever stands for text that passed this regex.
CODEX_REASON_PLACEHOLDER = "<codex_reason>"
_CODEX_REASON_RE = re.compile(r"(?:auth|quota|rate):[A-Za-z0-9 _.,:/=+-]{1,200}")


def _is_codex_reason(tok: str) -> bool:
    """True for a single- or double-quoted token whose whole value is a safe codex reason."""
    if len(tok) < 2 or tok[0] != tok[-1] or tok[0] not in "'\"":
        return False
    return _CODEX_REASON_RE.fullmatch(tok[1:-1]) is not None


# codex-review (#255): --model <allowlisted name> is emitted as <codex_model>; --prompt-file /
# --out under the CURRENT user's Claude scratchpad (/tmp/claude-<uid>/<child>...) are emitted as
# <claude_scratch_path>. Neither placeholder is produced for any other verb or text.
CODEX_MODEL_PLACEHOLDER = "<codex_model>"
CLAUDE_SCRATCH_PLACEHOLDER = "<claude_scratch_path>"
_CODEX_MODEL_RE = re.compile(r"gpt-[0-9]+(?:\.[0-9]+)*-sol")


def _claude_scratch_root(base: str = "/tmp", uid: int | None = None) -> str | None:
    """`<base>/claude-<uid>` if it is a real directory (not a symlink) owned by uid and neither
    group- nor world-writable, else None. The uid in a directory name alone proves nothing."""
    uid = os.getuid() if uid is None else uid
    root = f"{base}/claude-{uid}"
    try:
        st = os.lstat(root)
    except OSError:
        return None
    if (
        not stat.S_ISDIR(st.st_mode)
        or st.st_uid != uid
        or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        return None
    return root


def _is_claude_scratch(p: str, cwd: str, env: dict[str, str]) -> bool:
    """True if p resolves (realpath, resolved once) to a strict descendant of the current
    user's /tmp/claude-<uid>/, which must itself be a safe, user-owned real directory."""
    abs_p = _resolve_abs(p, cwd, env.get("HOME", os.path.expanduser("~")))
    root = _claude_scratch_root()
    if root is None or not abs_p.startswith(root + "/"):
        return False
    return _is_scratch_real(abs_p)


def _is_safe_codex_cd(tok: str, cwd: str, env: dict[str, str]) -> bool:
    """--cd for a codex-review T2 call: no `..` hop, not a credential store (or inside one),
    and not the home dir or any ancestor of it (those contain the credential stores)."""
    if ".." in tok.split("/"):
        return False
    home_dir = env.get("HOME", os.path.expanduser("~"))
    abs_p = _resolve_abs(tok, cwd, home_dir)
    if is_credential_path(Path(abs_p)):
        return False
    return not Path(os.path.realpath(home_dir)).is_relative_to(abs_p)


_SENSITIVE_PLACEHOLDERS = ("<cred_path>", "<etc_path>", "<system_path>")

#: Bound on chained `$VAR` -> value expansions (a self-reference never terminates).
_MAX_ENV_EXPANSION_DEPTH = 8


#: Bound on chained literal `key=key=...` argument segments (each recurses once).
_MAX_ASSIGNMENT_CHAIN = 64

#: Bound on the glob-root prefixes probed per token (each probe resolves a path).
_MAX_GLOB_ROOT_PROBES = 32

#: Total glob-root prefixes judged one by one (the first _MAX_GLOB_ROOT_PROBES on disk, the
#: rest lexically); a token with more glob characters is judged on its longest root only.
_MAX_GLOB_LEXICAL_PROBES = 128

#: Longest glob-root prefix that is resolved (PATH_MAX): a longer one is opaque, so the
#: scan costs at most probes * PATH_MAX however long the token is.
_MAX_GLOB_ROOT_LEN = 4096


def _parent_hop_after_wildcard(root: str) -> bool:
    """True when a `..` segment follows a real wildcard (`*`, `?`, unescaped `[`) in `root`."""
    m = re.search(r"[*?]|(?<!\\)\[", root)
    return m is not None and ".." in root[m.start() :].split("/")


def _has_glob(tok: str) -> bool:
    """True when the token contains `*`, `?` or an unescaped `[`."""
    return any(c in tok for c in "*?") or re.search(r"(?<!\\)\[", tok) is not None


def _glob_root_placeholder(
    root: str, cwd: str, env: dict[str, str], *, lexical: bool = False
) -> str | None:
    """Sensitive placeholder for the fixed root of a glob token, else None.

    `lexical` judges the root without touching the filesystem (`..` collapsed textually).

    Only `$HOME/...` (a real home reference) is rooted at home. A lookalike such as
    `$HOMEFOO/.ssh/` is not, but it is still checked as home + tail, the way it was
    resolved before #257, so it never ends up less sensitive than it was.
    """
    home = env.get("HOME", os.path.expanduser("~"))
    if root.startswith(("/", "~")) or _is_home_ref(root.rstrip("/") or root):
        probe = root
    elif root.startswith("$HOME") and not root.startswith("$HOME/"):
        probe = home + root[5:]
    elif "$" in root:
        return None
    else:
        # Relative root: `.ssh/*`, `id_*`, `../../../etc/*`. Resolve it from cwd and judge the
        # real location, so an ordinary sibling such as `../dev/` is not a system path.
        # No lexical normpath: `link/../x` must be resolved through the symlink (by
        # classify_path's realpath), exactly like the absolute spelling of the same path.
        probe = os.path.join(cwd, root) if root else cwd
    rooted = classify_path(probe, cwd, env, lexical=lexical)
    if rooted == "<abs_path>" and _resolve_abs(probe, cwd, home, lexical) in _SYSTEM_DIRS:
        return "<system_path>"  # `/proc/*`: the bare directory is the glob's root
    return rooted if rooted in _SENSITIVE_PLACEHOLDERS else None


_QUOTED_PATH_PREFIXES = ("/", "~", "./", "../", "$HOME/", "${HOME}/")
_QUOTED_PATH_FORBIDDEN = frozenset("{}|;&<>()`*?[")
_QUOTED_PATH_UPGRADES = frozenset({"<cred_path>", "<etc_path>", "<system_path>", "<var_path>"})


def _classify_quoted_path(
    inner: str, cwd: str, env: dict[str, str], state: _NormState, *, expanded: bool = False
) -> str:
    """A quoted, plainly path-shaped token keeps a sensitive path placeholder (#251).

    Only <cred_path>/<etc_path>/<system_path>/<var_path> are returned; everything else
    stays <arg>, so quoting never hides a credential/system path from template reuse checks.
    """
    if not inner.startswith(_QUOTED_PATH_PREFIXES):
        return "<arg>"
    path = inner
    path = _canon_brace_home(path)
    if any(c in _QUOTED_PATH_FORBIDDEN for c in path):
        return "<arg>"
    # A quoted path may hold spaces (`'/etc/example config'`): it keeps a credential/etc/
    # system placeholder, but a space-bearing `$HOME/..` word is prose, not a variable path.
    has_space = any(c.isspace() for c in path)
    rest = path.removeprefix("$HOME")
    if "$" in rest:
        # The tail is unknown, but a sensitive fixed prefix (e.g. "$HOME/.ssh/$key")
        # still pins the placeholder; anything else stays <arg>.
        prefix = path[: len(path) - len(rest) + rest.index("$")]
        fixed = classify_path(prefix, cwd, env)
        if fixed not in ("<cred_path>", "<etc_path>", "<system_path>"):
            return "<arg>"
        if "../" in path or path.startswith(".."):
            state.warn("path_traversal_resolved")
        if expanded:
            state.warn(EMBEDDED_SUBSTITUTION)  # same floor as the unquoted `$VAR` form
        state.spaced_path = state.spaced_path or has_space
        state.record(fixed, inner)
        return fixed
    placeholder = classify_path(path, cwd, env)
    # A quoted `$HOME/..` is a variable path, also as an env VALUE: collapsing it to <arg>
    # would let rules that accept <arg> (grep, stat) approve it, which was T3 before.
    if path.startswith("$HOME/") and placeholder in ("<home_path>", "<abs_path>"):
        placeholder = "<var_path>"
    if placeholder not in _QUOTED_PATH_UPGRADES or (has_space and placeholder == "<var_path>"):
        return "<arg>"
    state.spaced_path = state.spaced_path or has_space
    if "../" in path or path.startswith(".."):
        state.warn("path_traversal_resolved")
    if expanded and "$" in inner and placeholder in _SENSITIVE_PLACEHOLDERS:
        state.warn(EMBEDDED_SUBSTITUTION)  # `${HOME}` etc. in an env value: floor at T3
    state.record(placeholder, inner)
    return placeholder


def _classify_token(
    tok: str,
    cwd: str,
    env: dict[str, str],
    safe_domains: frozenset[str],
    state: _NormState,
    depth: int = 0,
    *,
    expanded: bool = False,
    expand_depth: int = 0,
    assign_depth: int = 0,
) -> str:
    """Classify a single token, returning its placeholder or literal form.

    `expanded` marks a token that is an environment-variable VALUE (data, not shell
    syntax): a `${HOME}` inside it is never rewritten to `$HOME`, so it can only gain a
    sensitive placeholder, never a looser one (#258).
    """
    # 1. Already-replaced placeholder (preserve)
    if tok.startswith("<") and tok.endswith(">"):
        return tok

    # 2. Quoted string → <arg>, except: quoted URLs ('https://...') are classified as
    # <safe_url>/<unsafe_url>, and quoted path-shaped tokens that resolve to a credential,
    # /etc, system or $HOME-variable path keep that placeholder (see _classify_quoted_path).
    if (tok.startswith("'") and tok.endswith("'")) or (tok.startswith('"') and tok.endswith('"')):
        inner = tok[1:-1]
        if _has_url_scheme(inner):
            return classify_url(inner, safe_domains)
        return _classify_quoted_path(inner, cwd, env, state, expanded=expanded)

    # 2b. Printf/date format string (+%s, +%Y-%m-%d, %s, etc.) → +<arg> or <arg>
    # With + and % in shlex wordchars, `date +%s` yields `+%s` as one token.
    # We preserve the `+` prefix but replace the format spec with <arg>.
    if re.fullmatch(r"\+%\S*", tok):
        return "+<arg>"
    if re.fullmatch(r"%\S*", tok):
        return "<arg>"

    # 3. Subshell $(...) — recurse
    if tok.startswith("$(") and tok.endswith(")"):
        inner_cmd = tok[2:-1]
        if depth >= _MAX_SUBSHELL_DEPTH:
            state.warn("nested_subshell_depth>3")
            return "<subshell:...>"
        inner_normalized = _normalize_internal(
            inner_cmd, cwd, env=env, safe_domains=safe_domains, depth=depth + 1
        )
        _inherit_embedded_warning(inner_normalized, state)
        if inner_normalized.segments and inner_normalized.segments[0].verb in _EXEC_UNSAFE_VERBS:
            return "<subshell_exec_unsafe>"
        return f"<subshell:{inner_normalized.template}>"

    # 4. Backtick subshell `cmd` — same as 3
    if tok.startswith("`") and tok.endswith("`"):
        inner_cmd = tok[1:-1]
        if depth >= _MAX_SUBSHELL_DEPTH:
            state.warn("nested_subshell_depth>3")
            return "<subshell:...>"
        inner_normalized = _normalize_internal(
            inner_cmd, cwd, env=env, safe_domains=safe_domains, depth=depth + 1
        )
        _inherit_embedded_warning(inner_normalized, state)
        if inner_normalized.segments and inner_normalized.segments[0].verb in _EXEC_UNSAFE_VERBS:
            return "<subshell_exec_unsafe>"
        return f"<subshell:{inner_normalized.template}>"

    # 5. Variable $VAR or ${VAR}
    var_match = re.fullmatch(r"\$\{?(\w+)\}?", tok)
    if var_match:
        name = var_match.group(1)
        if env and name in env:
            # Expand and re-classify. Self/mutual references ($P='$P') must terminate:
            # past the bound the token is opaque and the command is floored at T3.
            if expand_depth >= _MAX_ENV_EXPANSION_DEPTH:
                state.warn(EMBEDDED_SUBSTITUTION)
                return "<var>"
            return _classify_token(
                env[name],
                cwd,
                env,
                safe_domains,
                state,
                depth,
                expanded=True,
                expand_depth=expand_depth + 1,
                assign_depth=assign_depth,
            )
        state.warn("unknown_var")
        return "<var>"

    # 6. URL (must have scheme://)
    if _has_url_scheme(tok):
        return classify_url(tok, safe_domains)

    # 7. Numeric (optionally suffixed k/K/m/M/g/G)
    if re.fullmatch(r"-?\d+(\.\d+)?[kKmMgG]?", tok):
        return "<n>"

    # 7b. `${HOME}` / `${HOME}/rest` -> `$HOME` / `$HOME/rest` before glob and path
    # classification, so `${HOME}/.ssh/*` is rooted like `$HOME/.ssh/*` (#254).
    # An env VALUE is data: it keeps a sensitive placeholder but is never loosened (#258).
    orig_tok = tok
    canon = _canon_brace_home(tok)
    if canon != tok:
        if expanded:
            # Probe with isolated state: a discarded probe leaves no records or warnings,
            # and a kept one is recorded under the supplied spelling, not the canonical one.
            probe = _NormState(ansi_c=state.ansi_c)
            canon_placeholder = _classify_token(canon, cwd, env, safe_domains, probe, depth)
            if canon_placeholder in _SENSITIVE_PLACEHOLDERS:
                for w in probe.warnings:
                    state.warn(w)
                state.record(canon_placeholder, orig_tok)
                # `$HOME` inside a larger word is floored at T3 when written directly
                # (#117); the same value reached through `$VAR` must not be looser.
                state.warn(EMBEDDED_SUBSTITUTION)
                return canon_placeholder
        else:
            tok = canon

    # 8. Glob (contains *, ?, or unescaped [)
    if _has_glob(tok):
        # A glob rooted in a credential or system tree keeps that placeholder, so no rule
        # that accepts <glob> (ls, stat, du, find) can auto-run `ls ~/.ssh/*`.
        # Every glob-char position is a candidate root (an escaped `\[` is literal, so
        # the real root can lie past it); the first sensitive interpretation wins.
        # `*/..` is not `.`: the wildcard may be a symlink, so a `..` after any wildcard (also
        # after the last one) proves nothing about the real location. Such a token is floored
        # at T3, but a root that is sensitive on its lexical reading still keeps its sensitive
        # placeholder, so it never ends up less sensitive than before (`chmod +x` stays T4).
        #
        # No input may end up less sensitive than before the bounds existed, so every glob
        # char is a candidate root (an escaped `\[` too: `/etc/\[/../..` is rooted in /etc).
        # The first _MAX_GLOB_ROOT_PROBES roots are resolved on disk (realpath); the next ones
        # (up to _MAX_GLOB_LEXICAL_PROBES) are judged lexically (no syscalls, so a run of
        # separated `?` stays a benign glob and a traversal past the first cap still reaches
        # its real root). Past that, or when a root (plus cwd) exceeds PATH_MAX, roots are not
        # scanned one by one: only the longest is judged lexically, and the token is floored
        # at T3. A credential or /etc root wins
        # over a system root found earlier (`chmod +x` is T4 on the former only).
        ambiguous = _parent_hop_after_wildcard(tok)
        hit: tuple[str, str] | None = None  # (placeholder, root)
        system_hit: tuple[str, str] | None = None
        cwd_len = len(cwd)
        for probes, m in enumerate(re.finditer(r"[*?\[]", tok)):  # probes = roots judged so far
            if m.start() + cwd_len > _MAX_GLOB_ROOT_LEN or probes >= _MAX_GLOB_LEXICAL_PROBES:
                ambiguous = True
                last = max(tok.rfind(c) for c in "*?[")
                long_root = tok[:last]
                rooted = _glob_root_placeholder(long_root, cwd, env, lexical=True)
                if rooted == "<system_path>":
                    system_hit = system_hit or (rooted, long_root)
                elif rooted is not None:
                    hit = (rooted, long_root)
                break
            root = tok[: m.start()]
            rooted = _glob_root_placeholder(root, cwd, env, lexical=probes >= _MAX_GLOB_ROOT_PROBES)
            if rooted == "<system_path>":
                system_hit = system_hit or (rooted, root)
            elif rooted is not None:
                hit = (rooted, root)
                break
        hit = hit or system_hit
        if hit is not None:
            rooted, root = hit
            if "../" in root:
                state.warn("path_traversal_resolved")
            if ambiguous:
                state.warn(EMBEDDED_SUBSTITUTION)
            state.record(rooted, orig_tok)
            return rooted
        if ambiguous:
            state.warn(EMBEDDED_SUBSTITUTION)
        return "<glob>"

    # 9. Path (starts with /, ./, ../, ~/, ~, ., .., or $HOME / ${HOME})
    if tok.startswith(("/", "./", "../", "~/")) or tok in (".", "..", "~") or _is_home_ref(tok):
        original = orig_tok
        placeholder = classify_path(tok, cwd, env)
        # A $VAR / $(cmd) inside the path (already swapped for a sentinel) means the
        # real path is unknown: outside cwd/tmp it must not look like a plain path.
        if _has_subst(tok) and placeholder in ("<home_path>", "<abs_path>"):
            placeholder = "<var_path>"
        if expanded and "$" in tok and placeholder in _SENSITIVE_PLACEHOLDERS:
            state.warn(EMBEDDED_SUBSTITUTION)  # same floor as the direct `$HOME/..` form
        # Warn if path traversal was present
        if "../" in tok or tok.startswith(".."):
            state.warn("path_traversal_resolved")
        state.record(placeholder, original)
        return placeholder

    # 9b. Bare relative filename (e.g. a.txt, server.py, README.md) → <cwd_path>
    # Handles bare filenames without ./ prefix that are clearly file references
    # (word chars + dot + extension). These are relative to cwd.
    # Classified like `./<tok>`, so a credential name (`credentials.json`) is <cred_path>
    # exactly as in the `./` form.
    if re.fullmatch(r"[a-zA-Z0-9_-]+\.[a-zA-Z0-9]+", tok):
        bare = classify_path("./" + tok, cwd, env)
        if bare != "<cred_path>":
            bare = "<cwd_path>"
        state.record(bare, tok)
        return bare

    # 10. Equals-sign assignment value (key=value where this is an argument)
    if "=" in tok and not tok.startswith("-"):
        key, _, value = tok.partition("=")
        if re.fullmatch(r"\w+", key):
            # `A=B=C=...` chains recurse once per `=`. Inside an env VALUE they are bounded
            # like `$VAR` chains; a literal argument has its own, much larger bound, so a
            # handful of `key=` segments in an `echo` is not treated as an expansion.
            if expanded:
                too_deep = expand_depth >= _MAX_ENV_EXPANSION_DEPTH
            else:
                too_deep = assign_depth >= _MAX_ASSIGNMENT_CHAIN
            if too_deep:
                state.warn(EMBEDDED_SUBSTITUTION)
                # Truncating the chain must not drop what it ends in (a deny marker, a
                # sensitive placeholder): classify the remainder past the `key=` prefixes.
                prefix = re.match(r"(?:\w+=)*", tok)
                tail = tok[prefix.end() :] if prefix else tok
                tail_cls = (
                    _classify_token(
                        tail,
                        cwd,
                        env,
                        safe_domains,
                        state,
                        depth,
                        expanded=expanded,
                        expand_depth=expand_depth + 1 if expanded else expand_depth,
                    )
                    if tail
                    else "<arg>"
                )
                return f"<var>={tail_cls}"
            classified_value = (
                _classify_token(
                    value,
                    cwd,
                    env,
                    safe_domains,
                    state,
                    depth,
                    expanded=expanded,
                    expand_depth=expand_depth + 1 if expanded else expand_depth,
                    assign_depth=assign_depth + 1,
                )
                if value
                else "<arg>"
            )
            return f"{key}={classified_value}"

    # 11. Bare word — preserve literally
    return tok


# ---------------------------------------------------------------------------
# Process substitution pre-processing
# ---------------------------------------------------------------------------


def _preprocess_process_subst(
    cmd: str,
    cwd: str,
    env: dict[str, str],
    safe_domains: frozenset[str],
    state: _NormState,
    depth: int,
    sentinel_map: dict[str, str],
) -> str:
    """Replace <(...) and >(...) with shlex-safe sentinels mapping to <process_subst:INNER>."""
    result = cmd
    output: list[str] = []
    counter = [sentinel_next_id(sentinel_map)]
    i = 0
    while i < len(result):
        # Match <( or >(
        if i + 1 < len(result) and result[i] in "<>" and result[i + 1] == "(":
            # Find matching close paren
            depth_count = 1
            j = i + 2
            while j < len(result) and depth_count > 0:
                if result[j] == "(":
                    depth_count += 1
                elif result[j] == ")":
                    depth_count -= 1
                j += 1
            if depth_count == 0:
                inner_cmd = result[i + 2 : j - 1]
                inner = _normalize_internal(
                    inner_cmd, cwd, env=env, safe_domains=safe_domains, depth=depth + 1
                )
                # The body's embedded substitutions / unparseable body taint the outer.
                _inherit_embedded_warning(inner, state)
                placeholder = f"<process_subst:{inner.template}>"
                sentinel = sentinel_name(counter[0])
                counter[0] += 1
                sentinel_map[sentinel] = placeholder
                output.append(sentinel)
                i = j
                continue
        output.append(result[i])
        i += 1
    return "".join(output)


# ---------------------------------------------------------------------------
# Segment splitter
# ---------------------------------------------------------------------------

# Top-level operators that split segments
_SEGMENT_OPERATORS = frozenset({"|", "&&", "||", ";"})


def _split_segments(tokens: list[str]) -> list[tuple[list[str], str | None]]:
    """Split a flat token list into (segment_tokens, operator_to_next) pairs.

    Returns a list of (tokens, operator) where the last pair has operator=None.
    Splits only on top-level operators (not inside parentheses).
    """
    segments: list[tuple[list[str], str | None]] = []
    current: list[str] = []
    paren_depth = 0

    i = 0
    while i < len(tokens):
        tok = tokens[i]

        # Track paren depth
        if tok == "(":
            paren_depth += 1
            current.append(tok)
        elif tok == ")":
            paren_depth -= 1
            current.append(tok)
        elif paren_depth == 0:
            # Check for two-character operators emitted as a SINGLE token by shlex
            # (shlex punctuation_chars=True emits runs of punctuation as one token,
            # so "&&" and "||" each arrive as a single "&&" / "||" token).
            if tok in ("&&", "||"):
                segments.append((current, tok))
                current = []
            # Legacy two-token fallback: in case some paths emit two single-char
            # punctuation tokens ("&","&" or "|","|") rather than a single run.
            elif i + 1 < len(tokens):
                double = tok + tokens[i + 1]
                if double in ("&&", "||"):
                    segments.append((current, double))
                    current = []
                    i += 2
                    continue
                if tok == "|" and tokens[i + 1] != "|":
                    segments.append((current, "|"))
                    current = []
                elif tok == ";":
                    if current:
                        segments.append((current, ";"))
                        current = []
                else:
                    current.append(tok)
            elif tok == "|":
                segments.append((current, "|"))
                current = []
            elif tok == ";":
                if current:
                    segments.append((current, ";"))
                    current = []
            else:
                current.append(tok)
        else:
            current.append(tok)
        i += 1

    if current:
        segments.append((current, None))

    return segments


# ---------------------------------------------------------------------------
# Segment normalizer
# ---------------------------------------------------------------------------

_REDIRECT_OPS = frozenset({">", ">>", "<"})
# Leading assignment pattern: IDENTIFIER=value
_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_]\w*)=(.*)")


def _trusted_basename(tok: str) -> str:
    """Return the bare name for an already-canonical absolute path in a trusted
    bin dir (so `/usr/bin/ls` and `ls` share template, rules and approvals);
    anything else (relative, `..`/`//`/`./` forms, other dirs) stays as written."""
    if not tok.startswith("/") or os.path.normpath(tok) != tok:
        return tok
    directory, name = os.path.split(tok)
    if name and directory in trusted_bin_dirs():
        return name
    return tok


def _syntax_check_prefix(tokens: list[str]) -> int:
    """Index of the first FILE operand when the segment is exactly
    `(ba|da)?sh -n FILE...` or `python3? -I|-P -m py_compile FILE...` (no
    assignments, no other flags); otherwise `len(tokens)` (no operand qualifies).

    Only those operands resolve as bare paths (see _refine_operand); every other
    bash/sh/python command keeps its existing template.
    """
    none = len(tokens)
    if len(tokens) < 3:
        return none
    head = _trusted_basename(tokens[0])
    if head in _SYNTAX_CHECK_SHELLS and tokens[1] == "-n":
        prefix = 2
    elif (
        head in _SYNTAX_CHECK_PYTHONS
        and tokens[1] in ("-I", "-P")
        and tokens[2:4] == ["-m", "py_compile"]
    ):
        prefix = 4
    else:
        return none
    operands = tokens[prefix:]
    if not operands or any(t.startswith("-") for t in operands):
        return none
    return prefix


def _refine_operand(
    verb: str,
    tok: str,
    classified: str,
    cwd: str,
    env: dict[str, str],
    state: _NormState,
    *,
    syntax_check: bool = False,
) -> str:
    """Verb-specific operand placeholders (see _BARE_PATH_VERBS, _SCRATCH_WRITE_VERBS)."""
    if syntax_check and ".." in tok.split("/"):
        # Parent-directory hops can leave the cwd while still looking cwd-relative:
        # keep the literal token so no syntax-check rule matches it.
        return tok
    if (
        (verb in _BARE_PATH_VERBS or syntax_check)
        and classified == tok
        and _BARE_OPERAND_RE.fullmatch(tok)
        and not tok.startswith("-")
        # a protected `$VAR`/`$(cmd)` is a sentinel word here: the real path is unknown,
        # so a writer (mkdir) must not read it as a cwd-relative name
        and not (verb == "mkdir" and _has_subst(tok))
    ):
        classified = classify_path("./" + tok, cwd, env)
        state.record(classified, tok)
    elif (
        verb in _SCRATCH_WRITE_VERBS
        and classified == "<tmp_path>"
        and is_scratch_path(tok, cwd, env)
        # `$HOME` and `${HOME}` must agree; the brace form is <tmp_path> (stricter), so a
        # home-relative operand is never scratch (HOME is not forwarded to the child).
        and not tok.startswith(("$HOME", "${HOME}"))
    ):
        classified = "<scratch_path>"
        state.record(classified, tok)
    return classified


def _normalize_segment(
    raw_tokens: list[str],
    cwd: str,
    env: dict[str, str],
    safe_domains: frozenset[str],
    state: _NormState,
    depth: int,
) -> tuple[str, str, bool]:
    """Normalize a single segment's tokens.

    Returns (template_str, verb, is_background).
    """
    if not raw_tokens:
        return ("", "", False)

    tokens = list(raw_tokens)
    normalized: list[str] = []
    deferred: list[str] = []  # <file_arg> tokens from stripped value-flags, appended at end
    glob_placeholder_idx: set[int] = set()  # positions of globs upgraded to a sensitive path
    abs_glob_idx: set[int] = set()  # ... of those, the ones with an absolute/home root
    spaced_quoted_idx: set[int] = set()  # quoted sensitive paths that contain whitespace
    is_background = False
    verb: str = ""
    verb_found = False

    # Strip trailing & for background detection
    while tokens and tokens[-1] == "&":
        is_background = True
        tokens.pop()
    operands_from = _syntax_check_prefix(tokens)

    i = 0
    while i < len(tokens):
        tok = tokens[i]

        # Handle redirect operators — next token is a path
        if tok in _REDIRECT_OPS:
            normalized.append(tok)
            i += 1
            if i < len(tokens):
                path_tok = tokens[i]
                placeholder = _classify_token(path_tok, cwd, env, safe_domains, state, depth)
                normalized.append(placeholder)
                i += 1
            continue

        # Pre-verb: check for leading variable assignments.
        # Spec says to preserve as FOO=<arg> — values are always redacted.
        if not verb_found:
            m = _ASSIGNMENT_RE.match(tok)
            if m:
                key = m.group(1)
                normalized.append(f"{key}=<arg>")
                i += 1
                continue

        # Identify verb: first non-flag, non-assignment token
        if not verb_found and not tok.startswith("-"):
            verb = _trusted_basename(tok)
            verb_found = True
            normalized.append(verb)
            i += 1
            continue

        # Strip flag tokens for safelisted verbs (B: flag-stripping),
        # EXCEPT preserved security-relevant flags (e.g. curl -X carries HTTP method)
        if verb in SAFE_FLAG_STRIP_VERBS and re.match(r"^-+[A-Za-z]", tok):
            preserved = FLAG_PRESERVE_FOR_VERB.get(verb, frozenset())
            if tok not in preserved:
                # B1: if this flag consumes a following value token that is a
                # file path, emit <file_arg> and advance past the value.
                value_flags = FLAG_VALUE_TO_FILE_ARG.get(verb, frozenset())
                if tok in value_flags and i + 1 < len(tokens):
                    next_tok = tokens[i + 1]
                    next_classified = _classify_token(
                        next_tok, cwd, env, safe_domains, state, depth
                    )
                    path_placeholders = frozenset(
                        {
                            "<tmp_path>",
                            "<cwd_path>",
                            "<home_path>",
                            "<system_path>",
                            "<etc_path>",
                            "<abs_path>",
                        }
                    )
                    if next_classified in path_placeholders:
                        deferred.append("<file_arg>")
                        i += 2
                        continue
                i += 1
                continue
            # else fall through to keep this token

        # rattler-build per-lane variant configs (#236): .ci_support/<lane>.yaml
        if verb == "rattler-build":
            if tok in _VARIANT_CFG_FLAGS and i + 1 < len(tokens):
                if _is_variant_cfg(tokens[i + 1], cwd):
                    normalized.extend([tok, VARIANT_CFG_PLACEHOLDER])
                    i += 2
                    continue
            elif tok.startswith(_VARIANT_CFG_EQ) and _is_variant_cfg(
                tok[len(_VARIANT_CFG_EQ) :], cwd
            ):
                normalized.append(_VARIANT_CFG_EQ + VARIANT_CFG_PLACEHOLDER)
                i += 1
                continue
            # per-package recipes (#239): recipes/<name>/recipe.yaml
            if tok in _RECIPE_CFG_FLAGS and i + 1 < len(tokens):
                if is_recipe_cfg(tokens[i + 1], cwd):
                    normalized.extend([tok, RECIPE_CFG_PLACEHOLDER])
                    i += 2
                    continue
            elif tok.startswith(_RECIPE_CFG_EQ) and is_recipe_cfg(tok[len(_RECIPE_CFG_EQ) :], cwd):
                normalized.append(_RECIPE_CFG_EQ + RECIPE_CFG_PLACEHOLDER)
                i += 1
                continue

        # codex-available --mark-failed "<reason>" (#250)
        if (
            verb == "codex-available"
            and normalized
            and normalized[-1] == "--mark-failed"
            and not state.ansi_c  # `$'..'` was rewritten to '..': the `$` prefix is lost
            and _is_codex_reason(tok)
        ):
            normalized.append(CODEX_REASON_PLACEHOLDER)
            i += 1
            continue

        # codex-review --model <allowlisted> (#255)
        if (
            verb == "codex-review"
            and normalized
            and normalized[-1] == "--model"
            and _CODEX_MODEL_RE.fullmatch(tok)
        ):
            normalized.append(CODEX_MODEL_PLACEHOLDER)
            i += 1
            continue

        # Classify remaining tokens
        state.spaced_path = False
        classified = _classify_token(tok, cwd, env, safe_domains, state, depth)
        spaced_path = state.spaced_path
        classified = _refine_operand(
            verb, tok, classified, cwd, env, state, syntax_check=i >= operands_from
        )
        if verb == "codex-review" and normalized:
            flag = normalized[-1]
            if (
                classified == "<tmp_path>"
                and flag in ("--prompt-file", "--out")
                and _is_claude_scratch(tok, cwd, env)
                # a `$HOME`-prefixed operand is never scratch (#258): HOME is not forwarded
                and not tok.startswith(("$HOME", "${HOME}"))
                # T2 only when the bare name provably runs the trusted wrapper (HIGH-1)
                and resolve_trusted_executable("codex-review") is not None
            ):
                state.unrecord("<tmp_path>", tok)
                classified = CLAUDE_SCRATCH_PLACEHOLDER
                state.record(classified, tok)
            elif (
                flag == "--cd"
                and classified in ("<cwd_path>", "<home_path>")
                and not _is_safe_codex_cd(tok, cwd, env)
            ):
                # a dir that is, contains or hides a credential store never matches the
                # codex-gate rule (which accepts only <cwd_path>/<home_path> for --cd)
                state.unrecord(classified, tok)
                classified = "<arg>"

        # Warn if glob appears as arg to a destructive verb
        # (a glob upgraded to a sensitive placeholder is still a glob: #258)
        # A bare `$VAR` whose env value is a glob counts too (the value is what expands).
        # (followed through alias chains `A=$B`, `B=$HOME/.ssh/*`, up to the expansion bound)
        glob_src = tok
        for _ in range(_MAX_ENV_EXPANSION_DEPTH):
            var_m = re.fullmatch(r"\$\{?(\w+)\}?", glob_src)
            if not (var_m and env and var_m.group(1) in env):
                break
            glob_src = env[var_m.group(1)]
        upgraded_glob = (
            classified in _SENSITIVE_PLACEHOLDERS
            and not tok.startswith(("'", '"'))
            and _has_glob(glob_src)
        )
        if (classified == "<glob>" or upgraded_glob) and verb in _DESTRUCTIVE_VERBS:
            state.warn("glob_in_destructive_position")

        if upgraded_glob:
            glob_placeholder_idx.add(len(normalized))
            if glob_src.startswith(("/", "~", "$HOME", "${HOME}")):
                abs_glob_idx.add(len(normalized))  # rooted like development resolved it
        elif classified in _SENSITIVE_PLACEHOLDERS and spaced_path:
            spaced_quoted_idx.add(len(normalized))  # a quoted path with spaces is no plain path
        normalized.append(classified)
        i += 1

    # B2: for read-only file verbs, rewrite any path placeholder to <file_arg>.
    # This collapses e.g. `wc /tmp/x` and `wc ./x` to the same template `wc <file_arg>`.
    path_placeholders_b2 = frozenset(
        {
            "<tmp_path>",
            "<cwd_path>",
            "<home_path>",
            "<system_path>",
            "<etc_path>",
            "<abs_path>",
        }
    )
    if verb in READ_ONLY_FILE_VERBS:
        # A glob upgraded to a sensitive placeholder (`cat /etc/*`) keeps it: it names many
        # files, not the single path a plain read of `/etc/passwd` names.
        # Policy (#267): a content read of an /etc file keeps <etc_path>, so no read-only
        # rule (which accepts <file_arg>) matches it and it needs approval. find/file only
        # inspect metadata and keep the collapse.
        keep_etc = verb not in _METADATA_ONLY_READ_VERBS
        # A quoted sensitive path with spaces was an opaque <arg> (needs approval) before, so it
        # is never collapsed either. find/file keep development's collapse of /etc globs only.
        normalized = [
            "<file_arg>"
            if t in path_placeholders_b2
            and idx not in spaced_quoted_idx
            and (
                idx not in glob_placeholder_idx
                or (not keep_etc and t == "<etc_path>" and idx in abs_glob_idx)
            )
            and not (keep_etc and t == "<etc_path>")
            else t
            for idx, t in enumerate(normalized)
        ]

    # B3: redirect-destination collapse.
    # Any path placeholder immediately following a `>` or `>>` operator becomes
    # `<file_arg>`, regardless of path category or verb.  This makes
    # `cmd > /tmp/x` and `cmd > ./x` produce the same template.
    # fd-redirects like `2>&1` are safe: `&1` is not in path_placeholders_b2.
    redirect_out_ops = frozenset({">", ">>"})
    j = 0
    while j < len(normalized) - 1:
        if normalized[j] in redirect_out_ops and normalized[j + 1] in path_placeholders_b2:
            normalized[j + 1] = "<file_arg>"
            j += 2
            continue
        j += 1

    # Append deferred <file_arg> tokens (from stripped value-flags) after all other tokens.
    # This ensures argv-ordering differences (e.g. curl -o /x URL vs curl URL -o /x)
    # produce identical templates.
    normalized.extend(deferred)

    template = " ".join(normalized)
    return (template, verb, is_background)


# ---------------------------------------------------------------------------
# Token protection (pre-tokenization)
# ---------------------------------------------------------------------------

# Linear-time patterns for shell token protection (pre-tokenization).
# These use only unambiguous negated character classes or \w — no backtracking.
# $(cmd) and `cmd` must run before URL scanning so that a URL inside
# a command substitution (e.g. $(curl https://x/y)) is captured as a
# single subshell token rather than having its URL fragment scanned first.
_CMD_SUBST_RE = re.compile(r"\$\([^)]*\)")  # $(cmd) — simple, non-nested
_BACKTICK_RE = re.compile(r"`[^`]*`")  # `cmd`
_BRACE_VAR_RE = re.compile(r"\$\{\w+\}")  # ${VAR}
_SIMPLE_VAR_RE = re.compile(r"\$\w+")  # $VAR

_SENTINEL_PREFIX = SENTINEL_PREFIX

# Ordered tuple for sequential regex application (URLs handled separately below).
_TOKEN_PROTECT_PATTERNS: tuple[re.Pattern[str], ...] = (
    _CMD_SUBST_RE,
    _BACKTICK_RE,
    _BRACE_VAR_RE,
    _SIMPLE_VAR_RE,
)


def _scan_urls(s: str) -> list[tuple[int, int]]:
    """Return (start, end) spans of URL tokens in s using a linear string scan.

    A URL token starts with a valid scheme (letters/digits/+/-/.) followed by
    '://' and ends at the first whitespace or quote character.  This manual
    scan replaces a regex with a character-class overlap that CodeQL flags as
    potentially polynomial on user-controlled input.
    """
    spans: list[tuple[int, int]] = []
    n = len(s)
    i = 0
    while i < n:
        # Find the next '://'
        idx = s.find("://", i)
        if idx < 0:
            break
        # Walk backward from idx to find the start of the scheme
        start = idx - 1
        while start >= i and s[start] in _URL_SCHEME_CHARS:
            start -= 1
        start += 1  # first char of scheme
        if start == idx:
            # No scheme chars before '://' — not a URL; skip past '://'
            i = idx + 3
            continue
        # Walk forward from idx+3 to find the end of the URL
        end = idx + 3
        while end < n and s[end] not in (" ", "\t", "\r", "\n", '"', "'"):
            end += 1
        spans.append((start, end))
        i = end
    return spans


def _protect_variables(
    cmd: str, existing: dict[str, str] | None = None
) -> tuple[str, dict[str, str]]:
    """Replace tokens that shlex would mis-split with safe sentinel identifiers.

    Covers: URLs (scheme://...), $VAR, ${VAR}, $(cmd), `cmd`.
    If `existing` is provided, new sentinels are added to it (counter avoids clash).
    Returns (modified_cmd, sentinel_to_original_map).
    """
    sentinel_map: dict[str, str] = existing or {}

    if len(cmd) > _MAX_REGEX_INPUT:
        return cmd, sentinel_map

    # Start counter above any already-allocated sentinels
    counter = [sentinel_next_id(sentinel_map)]

    def _make_sentinel(original: str) -> str:
        existing_key = next((k for k, v in sentinel_map.items() if v == original), None)
        if existing_key:
            return existing_key
        sentinel = sentinel_name(counter[0])
        counter[0] += 1
        sentinel_map[sentinel] = original
        return sentinel

    def replacer(m: re.Match[str]) -> str:
        return _make_sentinel(m.group(0))

    # Step 1: apply regex-based patterns (all use [^x]* or \w — linear time).
    modified = cmd
    for pattern in _TOKEN_PROTECT_PATTERNS:
        modified = pattern.sub(replacer, modified)

    # Step 2: replace URL tokens using a manual linear scanner (no regex).
    # URLs must be sentinelized last so that command-substitution tokens
    # already replaced in Step 1 are not re-scanned.
    url_spans = _scan_urls(modified)
    if url_spans:
        # Rebuild the string with URL spans replaced by sentinels (right-to-left
        # to preserve earlier span indices).
        parts: list[str] = []
        prev = 0
        for s_start, s_end in url_spans:
            parts.append(modified[prev:s_start])
            parts.append(_make_sentinel(modified[s_start:s_end]))
            prev = s_end
        parts.append(modified[prev:])
        modified = "".join(parts)

    return modified, sentinel_map


#: Warning raised when a `$VAR` / `$(..)` / backtick / `<(..)` sits inside a larger word.
#: The classifier floors such a command at T3 and makes it non-promotable (#117).
EMBEDDED_SUBSTITUTION = "embedded_substitution"

#: Warnings of a command returned raw with ``parse_ok=False`` because a masked part could
#: not be restored; the classifier must never let a catalog rule auto-run such a command.
UNNORMALIZABLE_WARNINGS = frozenset(
    {"unrestorable_sentinel", "literal_sentinel", "oversized_substitution"}
)

_SENTINEL_RE = re.compile(re.escape(_SENTINEL_PREFIX) + r"\d+" + re.escape(SENTINEL_SUFFIX))

#: A masked original that starts like this is a real substitution (not a plain URL).
_SUBST_STARTS = ("$", "`", "<process_subst", "<heredoc")

_MAX_NESTED_SENTINELS = 4


def _expand_original(
    original: str | None,
    sentinel_map: dict[str, str],
    state: _NormState,
    level: int = 0,
) -> str | None:
    """Resolve sentinels nested inside a masked original (e.g. a URL host ``$HOST``).

    None when one cannot be resolved (fail closed). Any nested restore taints the
    command with ``embedded_substitution``: the nested part is not visible to the
    token classifier, so the template must never be reusable.
    """
    if original is None:
        return None
    if _SENTINEL_PREFIX not in original:
        return original
    if level >= _MAX_NESTED_SENTINELS:
        return None
    ok = True

    def _sub(m: re.Match[str]) -> str:
        nonlocal ok
        inner = _expand_original(sentinel_map.get(m.group(0)), sentinel_map, state, level + 1)
        if inner is None:
            ok = False
            return m.group(0)
        return inner

    out = _SENTINEL_RE.sub(_sub, original)
    if not ok or _SENTINEL_PREFIX in out:
        return None
    state.warn(EMBEDDED_SUBSTITUTION)
    return out


def _is_cmd_subst(original: str) -> bool:
    """True for a masked `$(..)` or backtick command substitution."""
    return (original.startswith("$(") and original.endswith(")")) or (
        len(original) >= 2 and original[0] == "`" and original[-1] == "`"
    )


def _restore_sentinels(
    tokens: list[str],
    sentinel_map: dict[str, str],
    cwd: str,
    env: dict[str, str],
    safe_domains: frozenset[str],
    state: _NormState,
    depth: int,
) -> list[str] | None:
    """Restore every sentinel in ``tokens``; None when any would survive (fail closed).

    A whole-token sentinel (optionally quoted) is replaced by the original text so the
    token classifier handles it. A sentinel embedded in a larger token is replaced in
    place; an embedded command substitution is classified (its body included) and
    rendered as ``<subshell:..>`` so a template can never wildcard it.
    """

    substituted = [False]  # an embedded part is a real `$..` / backtick / `<(..)`

    def _embedded(m: re.Match[str]) -> str:
        original = _expand_original(sentinel_map.get(m.group(0)), sentinel_map, state)
        if original is None:
            return m.group(0)  # unknown: left in place and rejected below
        if original.startswith(_SUBST_STARTS):
            substituted[0] = True
        if _is_cmd_subst(original):
            return _classify_token(original, cwd, env, safe_domains, state, depth)
        return original

    out: list[str] = []
    for t in tokens:
        whole = sentinel_map.get(t)
        if whole is None and len(t) >= 2 and t[0] in ('"', "'") and t[0] == t[-1]:
            # Quoted whole-token sentinel: 'SENTINEL' or "SENTINEL"
            whole = sentinel_map.get(t[1:-1])
        if whole is not None:
            expanded = _expand_original(whole, sentinel_map, state)
            if expanded is None:
                return None
            out.append(expanded)
            continue
        if _SENTINEL_PREFIX in t:
            quoted = len(t) >= 2 and t[0] in ('"', "'") and t[0] == t[-1]
            literal = quoted and t[0] == "'" and "'" not in t[1:-1]
            substituted[0] = False
            t = _SENTINEL_RE.sub(_embedded, t)
            if _SENTINEL_PREFIX in t:
                return None
            # A quoted string is classified as one `<arg>`, which would collapse distinct
            # substitutions inside it, so those warn too (a URL inside quotes does not).
            # A plain single-quoted string never expands (`awk '{print $1}'`): its `$..`
            # is literal text, so it stays a normal `<arg>`.
            if not quoted or (substituted[0] and not literal):
                state.warn(EMBEDDED_SUBSTITUTION)
        out.append(t)
    return out


# ---------------------------------------------------------------------------
# Core internal normalizer (with depth tracking for recursion)
# ---------------------------------------------------------------------------


def _normalize_internal(
    command: str,
    cwd: str,
    *,
    env: dict[str, str] | None = None,
    safe_domains: frozenset[str] | None = None,
    depth: int = 0,
) -> NormalizedCommand:
    """Internal normalize with depth tracking."""
    env = env or {}
    safe_domains = safe_domains if safe_domains is not None else SAFE_DOMAINS_READ
    state = _NormState()
    raw = command

    # -------------------------------------------------------------------------
    # Step 1: Pre-processing
    # -------------------------------------------------------------------------

    # Shared preprocessing (also used by write_targets): line continuations (bash joins
    # them with no space), comments, ANSI-C quotes, heredoc bodies, newline separators.
    prepared = prepare(command)
    # A literal sentinel in the user's own text could be confused with a real one at
    # restore time (#117): refuse to build a template for it.
    if depth == 0 and _SENTINEL_PREFIX in command:
        state.warn("literal_sentinel")
        seg = Segment(
            template=command,
            verb="",
            operator_to_next=None,
            is_subshell=False,
            is_background=False,
        )
        return NormalizedCommand(
            raw=command,
            template=command,
            segments=(seg,),
            placeholders={},
            parse_warnings=tuple(state.warnings),
            parse_ok=False,
        )
    for warning in prepared.warnings:
        state.warn(warning)
    state.ansi_c = prepared.ansi_c
    cmd = prepared.text

    # Detect bash function definition syntax (e.g. forkbomb :(){ :|:& };:).
    # These contain { } and are not parseable as normal commands; return raw
    # so downstream classifiers can match on the literal form.
    # Use a plain string check for "()" to avoid any regex backtracking concern.
    if "{" in cmd and "}" in cmd and "()" in cmd:
        # The body is never normalized, so a substitution in it cannot back a reusable
        # approval of the function name (#117): approve-once only.
        if any(m in cmd for m in ("$", "`", "<(", ">(")):
            state.warn(EMBEDDED_SUBSTITUTION)
        seg = Segment(
            template=cmd,
            verb=cmd.split("(")[0] if "(" in cmd else "",
            operator_to_next=None,
            is_subshell=False,
            is_background=False,
        )
        return NormalizedCommand(
            raw=raw,
            template=cmd,
            segments=(seg,),
            placeholders={},
            parse_warnings=tuple(state.warnings),
            parse_ok=True,
        )

    # Shared sentinel map: all pre-processing steps register sentinels here.
    # After tokenization the sentinels are restored to their full forms.
    # Heredoc sentinels were already registered by the shared preprocessing.
    sentinel_map: dict[str, str] = dict(prepared.sentinels)

    # Detect and replace process substitutions with shlex-safe sentinels
    cmd = _preprocess_process_subst(cmd, cwd, env, safe_domains, state, depth, sentinel_map)

    # Pre-tokenize: replace $VAR/${VAR}/$(...)/$(...)/URLs with sentinels.
    # With posix=False + punctuation_chars=True, shlex splits $ and : from words.
    # Pass sentinel_map so new sentinels don't clash with heredoc/process_subst ones.
    cmd, sentinel_map = _protect_variables(cmd, sentinel_map)
    if len(cmd) > _MAX_REGEX_INPUT and ("$" in cmd or "`" in cmd):
        # Too long to mask: the substitutions would reach shlex unprotected. Fail closed.
        state.warn("oversized_substitution")
        seg = Segment(
            template=raw,
            verb="",
            operator_to_next=None,
            is_subshell=False,
            is_background=False,
        )
        return NormalizedCommand(
            raw=raw,
            template=raw,
            segments=(seg,),
            placeholders={},
            parse_warnings=tuple(state.warnings),
            parse_ok=False,
        )

    # -------------------------------------------------------------------------
    # Step 2: Tokenize with shlex
    # -------------------------------------------------------------------------

    try:
        if not prepared.ok:
            raise ValueError("unterminated quote")
        # posix=False preserves quote characters in tokens so we can detect
        # quoted strings in _classify_token (e.g. 'foo bar' stays as one token
        # with quotes intact → <arg>). With posix=True shlex strips quotes,
        # making multi-word quoted strings indistinguishable from bare words.
        lex = shlex.shlex(cmd, posix=False, punctuation_chars=True)
        lex.whitespace_split = False
        lex.whitespace = " \t\r\n"
        # Extend wordchars to keep common tokens together:
        # - + and % for format strings: `date +%s` → tokens `date`, `+%s`
        # - , for comma-separated values: `--json number,title` stays as one token
        # Scoped npm package paths contain `@`; without it shlex splits
        # `node_modules/@openai/...` into three tokens.
        lex.wordchars += "+%,@"
        tokens = list(lex)
    except ValueError:
        state.warn("unbalanced_quotes")
        seg = Segment(
            template=raw,
            verb="",
            operator_to_next=None,
            is_subshell=False,
            is_background=False,
        )
        return NormalizedCommand(
            raw=raw,
            template=raw,
            segments=(seg,),
            placeholders={},
            parse_warnings=tuple(state.warnings),
            parse_ok=False,
        )

    # Restore all sentinels to original forms.
    # A sentinel may appear inside quotes (e.g. 'SENTINEL') because the URL
    # was inside a quoted string; strip surrounding quotes before lookup and
    # re-wrap the restored value in the original quote style if needed.
    restored = _restore_sentinels(tokens, sentinel_map, cwd, env, safe_domains, state, depth)
    if restored is None:
        # Fail closed (#117): a sentinel that cannot be restored must never reach a
        # template, so the command is unnormalizable and gets no approvable template.
        state.warn("unrestorable_sentinel")
        seg = Segment(
            template=raw,
            verb="",
            operator_to_next=None,
            is_subshell=False,
            is_background=False,
        )
        return NormalizedCommand(
            raw=raw,
            template=raw,
            segments=(seg,),
            placeholders={},
            parse_warnings=tuple(state.warnings),
            parse_ok=False,
        )
    tokens = restored

    # -------------------------------------------------------------------------
    # Step 3: Split into segments
    # -------------------------------------------------------------------------

    raw_segments = _split_segments(tokens)

    # -------------------------------------------------------------------------
    # Step 4: Normalize each segment
    # -------------------------------------------------------------------------

    segments: list[Segment] = []
    segment_templates: list[str] = []
    prev_op: str | None = None

    for seg_tokens, op in raw_segments:
        tmpl, verb, is_bg = _normalize_segment(seg_tokens, cwd, env, safe_domains, state, depth)
        # A: collapse safe pipe-filter segments to <safe_pipe>
        # (never a segment that names a credential/system path or glob: its placeholder
        # must stay visible, or the pipeline would be approved on `<safe_pipe>` alone)
        if (
            prev_op == "|"
            and verb in SAFE_PIPE_FILTERS
            and not any(p in tmpl for p in _SENSITIVE_PLACEHOLDERS)
        ):
            tmpl = "<safe_pipe>"
        seg = Segment(
            template=tmpl,
            verb=verb,
            operator_to_next=op,
            is_subshell=False,
            is_background=is_bg,
        )
        segments.append(seg)
        segment_templates.append(tmpl)
        if op:
            segment_templates.append(f" {op} ")
        prev_op = op

    # Build final template from segments
    final_template = "".join(segment_templates)

    return NormalizedCommand(
        raw=raw,
        template=final_template,
        segments=tuple(segments),
        placeholders=state.placeholders,
        parse_warnings=tuple(state.warnings),
        parse_ok=True,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def normalize(
    command: str,
    cwd: str,
    *,
    env: dict[str, str] | None = None,
    safe_domains: frozenset[str] | None = None,
) -> NormalizedCommand:
    """Normalize a shell command string into a NormalizedCommand.

    Args:
        command: Raw shell command string.
        cwd: Current working directory for path resolution.
        env: Environment variables for variable expansion and HOME resolution.
        safe_domains: Set of trusted URL domains. Defaults to SAFE_DOMAINS_READ.

    Returns:
        NormalizedCommand with template, segments, placeholders, and warnings.
    """
    original = command
    folded_dirs: list[str] = []
    for _ in range(_MAX_CD_FOLDS):
        folded = _fold_leading_cd(command, cwd, env)
        if folded is None:
            break
        command, cwd = folded
        folded_dirs.append(f"cd folded: {cwd}")
    result = _normalize_internal(command, cwd, env=env, safe_domains=safe_domains, depth=0)
    if not folded_dirs:
        return result
    return replace(
        result,
        raw=original,
        parse_warnings=(*folded_dirs, *result.parse_warnings),
        folded_command=command,
    )


def _fold_leading_cd(command: str, cwd: str, env: dict[str, str] | None) -> tuple[str, str] | None:
    """Split a leading `cd DIR && REST` / `cd DIR || exit [n]; REST` (or `|| return`).

    Plain `cd DIR; REST` is never folded: if the cd fails, REST still runs, in the
    ORIGINAL cwd, so it cannot be classified as if it ran in DIR.

    Returns (REST, resolved DIR) so REST can be classified as if cwd were DIR, or
    None to leave the command alone. Only folds when DIR is an existing directory
    that resolves (realpath) inside the configured cwd roots and is not a
    credential store. Classification only: the full command still runs as written.
    """
    m = _LEADING_CD_RE.match(command)
    if m is None:
        return None
    raw_dir = m.group("dir")
    if raw_dir[0] in "\"'":
        raw_dir = raw_dir[1:-1]
    home_dir = (env or {}).get("HOME", os.path.expanduser("~"))
    resolved = Path(_resolve_abs(raw_dir, cwd, home_dir))
    roots = current_cwd_roots()
    if not any(resolved.is_relative_to(r) for r in roots):
        return None
    if is_credential_path(resolved) or not resolved.is_dir():
        return None
    return m.group("rest"), str(resolved)


def reuse_block_reason(template: str | None) -> str | None:
    """Short reason a reusable approval (template/global/verb) is refused for `template`,
    or None when one may be offered. A template with a path placeholder matches any value
    in that category, so approving it grants far more than the one command; only
    approve_once and the SHA-pinned approve_script remain available."""
    if not template:
        return None
    present = [p for p in PATH_PLACEHOLDERS if p in template]
    if not present:
        return None
    return (
        f"template contains path placeholder {', '.join(present)}: a reusable approval would "
        "match any such path, not just this command; use approve_once (or approve_script)"
    )


def describe_template_scope(template: str) -> str | None:
    """Return a warning if promoting `template` would widen scope beyond the
    literal command, else None.

    A template containing path placeholders matches far more than the command
    the approver saw: `rm -f <cwd_path>` grants auto-`rm -f` on any absolute
    path, not just the one file that produced it. Surfacing this at approval
    time is the point of issue #37.
    """
    present = [p for p in PATH_PLACEHOLDERS if p in template]
    if not present:
        return None
    names = ", ".join(present)
    plural = "these placeholders" if len(present) > 1 else "that placeholder"
    return (
        f"Template contains path placeholder(s) {names}: promoting this rule applies to "
        f"ANY value matching {plural}, not just the observed command. Prefer approve_once "
        "unless the broadened scope is genuinely intended."
    )
