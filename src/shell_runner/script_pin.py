"""Script-content binding for commands that run a script file (issue #95).

Approvals match on raw_cmd/cwd/agent_id, so a script could be rewritten between
approval and execution. This module (1) analyzes a command and finds every script
file it runs, so the classifier can mark it non-promotable (and fail closed when the
script cannot be named statically), and (2) pins the script contents (sha256) when
a prompt is created and re-checks them before the approved command runs.

Detected: interpreters (`bash|sh|zsh|dash|ksh|mksh|ash|fish|python*|node|perl|ruby|
php [options] FILE`, `-c` bodies parsed recursively), `. FILE`, direct execution of
a path outside the trusted bin dirs, stdin scripts (`< FILE`, `cat FILE | bash`),
`awk|sed -f FILE`, `make` (the makefile it reads), `pixi|uv|npm|yarn|pnpm run` (the
task manifest), `python -m LOCALMOD`, `find -exec CMD`, all through compound forms
(`{ }`, `( )`, if/while/for, `!`, `time`) and wrappers (env, nohup, timeout, sudo,
...). Inline code (`-c`, `-e`), installed `-m` modules (entry point only under approve_script,
see below) and the `bash -n` syntax check run no local script file and are not pinned.

Anything that runs a script whose content cannot be bound statically (variables,
globs, `~user`, unknown producers on stdin, `eval`, `xargs`, unparseable wrapper
chains, bare `. name`) is *unpinnable*: it is refused every reusable and script approval
(fail closed); approve_once still runs it once, without a content binding (issue #177).

Hash-to-run window (approve_script, issue #153). Guaranteed: each pinned file is hashed
from one open descriptor and its (st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns) is taken
from that same descriptor (a file that changes while being hashed is unreadable). The
executor re-checks those stats just before the spawn (changed: nothing is spawned), right
after the spawn (changed: the child is killed) and when the command exits (changed: the
result is failed with exit code -4 and a note). Stats are a fast pre-check only: a same-size
rewrite within one kernel timestamp tick leaves them identical, so when they match the
pinned files are re-hashed and compared with the pin (pin_content_unchanged); content is
authoritative. A swap or rewrite in any of those windows is therefore never reported as a
good run. Pinned files that are, or sit in a directory that is, world-writable are refused.
Stored copy (issues #158, #160): for the simple shapes seal_plan accepts, approve_script copies
the verified bytes into the server's script store (script_store), and every run executes that
copy (`bash STORE_ENTRY`, or `python -c BOOT` running it as __main__) after re-hashing it, so a
swap of the original after the check cannot change what runs. Every other shape stays
detect-only: the interpreter reads the files by path, so a swap that
lands after the pre-spawn check can execute its bytes for the instant before the post-spawn
check kills the run (detected and failed afterwards, not prevented). In both cases a guard
that finds a pinned file changed revokes the rule behind the run. Commands run as the server's
own uid, so the owner's files stay editable by the agent between approvals (only
world-writability is refused). Only approve_script runs are guarded: the approve_once pin
(pin_matches) keeps the old hash-then-open window.

Script folder (approve_script, issue #153 finding 2). An interpreter that runs a script file
loads more than that file: python puts the script directory on sys.path (a new ./json.py
shadows the stdlib; with -I, python 3.11+ does not, but a script may still open or path-insert
its siblings), bash `. ./lib.sh`, node `require('./lib')`. approve_script therefore also pins
every source file in the script's directory (non-recursive; the pin is the whole path map,
so a created, removed or edited matching file stops the rule from matching): python .py .pyc .pth .so plus sub-packages (a subdirectory with __init__.py,
recursively); shell .sh plus every file a literal `source`/`.` in the script (and in the files
it sources) names, a non-literal one refuses; node .js .mjs .cjs .json; bun/deno add .ts-family;
ruby .rb; perl .pl .pm; php .php .inc; lua .lua; Rscript .R. csh/tcsh/tclsh/wish/osascript
scripts are refused. `python -m pkg` pins the package directory recursively and the working
directory like a script folder when pkg is under the working directory (or a cd base).
`python -m X` for an installed module (not under the working directory) pins ONLY the entry
point: the module file, or pkg/__main__.py plus pkg/__init__.py (and the __init__.py of each
parent package), plus the working directory like a script folder. X is resolved by the
interpreter that will run it (its realpath-independent head, run as `-I` with a timeout), not
by the server's own Python. Refused: X not found, built-in or frozen, compiled or bytecode-only,
a namespace package without __main__, an unlocatable interpreter, or a file/directory that is
world-writable. The rest of the installed package, its dependencies, .pth files and the
interpreter's other search path entries are NOT covered.
__pycache__, .git, node_modules, .venv, venv, .tox, .mypy_cache, .pytest_cache and .ruff_cache
are never pinned, and a script inside one is refused. A folder over MAX_FOLDER_FILES files or
MAX_FOLDER_BYTES bytes makes the command unpinnable (a normal prompt). NOT covered: modules
resolved elsewhere on the search path (site-packages beyond a `python -m` entry point, the stdlib
install, node_modules, PATH),
files other than those named above, files a script creates and then loads during the same run,
and a stdin script (`bash < FILE`) or a directly executed file, which pin the file only.
"""

from __future__ import annotations

import ast
import contextlib
import errno
import hashlib
import itertools
import json
import os
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import threading
import time
import tomllib
import warnings
from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from . import script_store
from .executor import (
    TRUSTED_SYSTEM_BIN_DIRS,
    SealPlan,
    db_extra_dirs,
    path_entry_real,
    spawn_path,
    static_trusted_path_dirs,
    trusted_bin_dirs,
    untrusted_path_dirs,
)
from .shellprep import SENTINEL_PREFIX
from .write_targets import _ASSIGN_RE, _cd_directory, _extend_bases, _is_punct, _tokenize

UNPINNABLE = "UNPINNABLE"  # script_sha256 sentinel: never matches (approve_once runs unbound)
MISSING = "missing"
UNREADABLE = "unreadable"
_UNHASHED = frozenset({MISSING, UNREADABLE})
LINK_PREFIX = "symlink:"  # key of a pinned head link in ScriptPin.paths: {prefix+path: realpath}
MAX_SCRIPT_BYTES = 64 << 20  # larger files are treated as unreadable (bounded hashing)
# Directly executed native tools can be substantially larger than text scripts.  Keep
# their hashing bounded too, but high enough for current self-contained Codex binaries.
MAX_ELF_BYTES = 512 << 20
_WARNINGS_LOCK = threading.Lock()
_MAX_DEPTH = 3  # nested `-c` bodies
_MAX_WRAP = 12
MAX_TOTAL_BYTES = 64 << 20  # total non-large-ELF bytes hashed per command
MAX_FILES = 32  # existing files hashed per command; over budget the command is unpinnable
MAX_MISSING_FILES = 256  # absent candidates pinned as MISSING per command (bounds stat work)
# approve_script folder pin (finding 2): source files next to the script, hashed on their own budget
MAX_FOLDER_FILES = 200
MAX_FOLDER_BYTES = 5 << 20
MAX_FOLDER_ENTRIES = 5000  # directory entries looked at per folder ref (bounds the scan)
_FOLDER_MAX_DEPTH = 8
_FOLDER_KINDS = frozenset({"folder", "dir", "tree"})
# rattler-build recipe dir (#239): every file regardless of suffix (the empty suffix matches
# all names); _FOLDER_SKIP still excludes VCS/cache dirs and the folder caps still apply.
_RECIPE_DIR_SUFFIXES = ("",)
_FOLDER_SKIP = frozenset(
    {
        "__pycache__",
        ".git",
        "node_modules",
        ".venv",
        "venv",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)
_UNRESOLVABLE_CHARS = "$`*?[{\n\0"
_OVER_BUDGET = "over_budget"
_MAKEFILES = ("GNUmakefile", "makefile", "Makefile")
_SUSPECT_RE = re.compile(
    r"\b(?:bash|sh|zsh|dash|ksh|mksh|ash|fish|python[\d.]*|pypy[\d.]*|node|perl[\d.]*|ruby[\d.]*"
    r"|php[\d.]*|awk"
    r"|gawk|mawk|nawk|sed|make|pixi|uv|npm|yarn|pnpm|find|eval|source|xargs|csh|tcsh|lua[\d.]*"
    r"|luajit|Rscript|tclsh[\d.]*|wish|deno|bun|osascript|go)\b|^\s*\.\s"
)


# --- interpreter option grammar --------------------------------------------------


@dataclass(frozen=True)
class _Interp:
    value: str = ""  # short flags taking a value (attached or next word)
    attached: str = ""  # short flags whose argument is the rest of the word
    inline: str = ""  # short flags: the next operand is code
    module: str = ""  # short flags: the next operand is a module name
    noexec: str = ""  # short flags: nothing is executed (syntax check)
    stdin: str = ""  # short flags: the script is read from stdin
    file_flags: str = ""  # short flags whose value is the script file
    long_value: frozenset[str] = frozenset()
    long_inline: frozenset[str] = frozenset()
    shell: bool = False
    preload_flags: str = ""  # short flags whose value is a file loaded before the script
    long_preload_flags: frozenset[str] = frozenset()
    include_flags: str = ""  # short flags whose value is a module search directory
    # inline code (-c/-e) is scanned for local loads: python | node | ruby | lua | r | php | deno
    lang: str = ""
    chdir_flags: str = ""  # short flags whose value is the directory the script runs in
    pragma_flags: str = ""  # short flags whose attached value is `use` code (perl -M/-m)
    # options are parsed after the -e code (node, perl, ruby); python's -c ends option parsing
    options_after_code: bool = False
    # short flags whose value is code, repeatable, with the operand still a script (lua -e)
    code_flags: str = ""
    code_then_script: bool = False  # an operand after code_flags is still a script (lua)
    config_flags: str = ""  # short flags whose value is a config file (php -c)
    define_flags: str = ""  # short flags whose value is NAME=VALUE (php -d)
    opaque_inline: bool = False  # inline code is another language: unpinnable (csh -c)
    unpin_options: bool = False  # option grammar not modelled: any leading option is unpinnable
    cli: str = ""  # has subcommands handled by _Analyzer: bun | deno
    implicit_files: tuple[str, ...] = ()  # cwd files the interpreter loads on its own
    # (implicit file, long options that make the interpreter skip it)
    implicit_off: tuple[tuple[str, frozenset[str]], ...] = ()
    unsafe_flags: str = ""  # short flags whose value makes the command unpinnable (php -z)
    risky_flags: str = ""  # short flags that make the command non-durable (luajit -j, -O)
    # when set, any long option outside this set is unpinnable (php)
    long_allow: frozenset[str] | None = None
    opaque_heredoc: bool = False  # a heredoc/here-string script is another language: unpinnable

    def collects(self, ch: str) -> bool:
        """Whether short flag `ch` carries a value that _option_values records."""
        return any(
            ch in group
            for group in (
                self.preload_flags,
                self.include_flags,
                self.chdir_flags,
                self.code_flags,
                self.config_flags,
                self.define_flags,
                self.unsafe_flags,
            )
        )


_SHELL = _Interp(
    value="oO",
    inline="c",
    noexec="n",
    stdin="s",
    long_value=frozenset({"--rcfile", "--init-file"}),
    shell=True,
)
_PYTHON = _Interp(
    value="WX",
    inline="c",
    module="m",
    long_value=frozenset({"--check-hash-based-pycs"}),
    lang="python",
)
_NODE = _Interp(
    value="r",
    inline="ep",
    long_value=frozenset(
        {"--require", "--import", "--loader", "--experimental-loader", "--input-type"}
    ),
    long_inline=frozenset({"--eval", "--print"}),
    preload_flags="r",
    long_preload_flags=frozenset({"--require", "--import", "--loader", "--experimental-loader"}),
    lang="node",
    options_after_code=True,
)
_PERL = _Interp(
    value="I",
    attached="MmixCFdDV",
    inline="eE",
    include_flags="I",
    pragma_flags="Mm",
    options_after_code=True,
)
_RUBY = _Interp(
    value="rICEX",
    attached="ixKTWF",
    inline="e",
    preload_flags="r",
    include_flags="I",
    chdir_flags="CX",
    lang="ruby",
    options_after_code=True,
)
_PHP = _Interp(
    value="dczStfF",
    inline="rBRE",
    noexec="lvimh",
    file_flags="fF",
    config_flags="c",
    define_flags="d",
    unsafe_flags="z",
    lang="php",
    options_after_code=True,  # php keeps parsing options after `-r CODE` / `-f FILE`
    long_allow=frozenset({"--version", "--help", "--info", "--modules", "--ini"}),
)
_FISH = _Interp(value="dDoC", inline="c", noexec="n")
_CSH = _Interp(inline="c", noexec="n", stdin="st", opaque_inline=True, opaque_heredoc=True)
_LUA = _Interp(value="l", code_flags="e", code_then_script=True, preload_flags="l", lang="lua")
# -j (jit/profiler/dump modules) and -O load code: approve-once only. `-j cmd` takes the next
# word, `-Oopt` its attached text
_LUAJIT = replace(_LUA, value="lj", attached="O", risky_flags="jO")
_RSCRIPT = _Interp(
    code_flags="e",
    lang="r",
    implicit_files=(".Rprofile", ".Renviron"),
    implicit_off=(
        (".Rprofile", frozenset({"--vanilla", "--no-init-file"})),
        (".Renviron", frozenset({"--vanilla", "--no-environ"})),
    ),
)
_BUN_LONG_VALUE = frozenset(
    {"--preload", "--require", "--import", "--define", "--loader", "--port", "--shell"}
    | {"--cwd", "--config", "--env-file", "--tsconfig-override", "--install", "--conditions"}
)
_BUN = _Interp(
    value="rdlc",
    inline="ep",
    long_value=_BUN_LONG_VALUE,
    long_inline=frozenset({"--eval", "--print"}),
    preload_flags="r",
    long_preload_flags=frozenset({"--preload", "--require", "--import"}),
    lang="bun",
    options_after_code=True,
    cli="bun",
    implicit_files=("bunfig.toml",),
)
_DENO = _Interp(cli="deno", lang="deno")
# tclsh, wish, osascript: file operand only
_OPAQUE = _Interp(unpin_options=True, opaque_heredoc=True)
_FAMILIES = {
    "node": _NODE,
    "nodejs": _NODE,
    "perl": _PERL,
    "ruby": _RUBY,
    "php": _PHP,
    "fish": _FISH,
    "csh": _CSH,
    "tcsh": _CSH,
    "lua": _LUA,
    "luajit": _LUAJIT,
    "Rscript": _RSCRIPT,
    "deno": _DENO,
    "bun": _BUN,
    "osascript": _OPAQUE,
}
_SHELL_RE = re.compile(r"^(?:bash|sh|zsh|dash|ksh|ksh93|mksh|ash|rbash)$")
_PYTHON_RE = re.compile(r"^(?:python|pypy)[\d.]*$")
_VERSIONED_RE = re.compile(r"^(?:perl5|ruby\d|php\d|lua\d)(?:\.\d+)*$")
_TCL_RE = re.compile(r"^(?:tclsh|wish)[\d.]*$")


def _family(name: str) -> _Interp | None:
    if _SHELL_RE.match(name):
        return _SHELL
    if _PYTHON_RE.match(name):
        return _PYTHON
    if _VERSIONED_RE.match(name):
        return _FAMILIES[name.rstrip("0123456789.")]
    if _TCL_RE.match(name):
        return _OPAQUE
    return _FAMILIES.get(name)


def _scan_options(spec: _Interp, args: list[str]) -> tuple[str, str | None]:
    """Classify an interpreter invocation.

    Returns (kind, operand): file | inline | module | stdin | stdin! (explicitly
    requested) | none (nothing runs); operand is the file / code / module name.
    """
    inline = module = noexec = stdin = code = False
    i = 0
    operand: str | None = None
    while i < len(args):
        a = args[i]
        if a == "--":
            operand = args[i + 1] if i + 1 < len(args) else None
            break
        if a == "-":
            return "stdin!", None
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name in spec.long_inline and eq:
                return "inline", val  # --eval=CODE
            inline = inline or name in spec.long_inline
            i += 2 if name in spec.long_value and not eq else 1
        elif a.startswith("+"):
            i += 2 if a in ("+o", "+O") else 1
        elif a.startswith("-"):
            flags = a[1:]
            step = 1
            for pos, ch in enumerate(flags):
                rest = flags[pos + 1 :]
                if ch in spec.file_flags:
                    val = rest or (args[i + 1] if i + 1 < len(args) else "")
                    return ("file", val) if val else ("none", None)
                if ch in spec.code_flags:
                    code = True  # the code is collected by _option_values; skip its value
                    step = 1 if rest else 2
                    break
                if rest and not spec.shell and (ch in spec.inline or ch in spec.module):
                    # `-cCODE` / `-mmod`: the rest of the word is the operand
                    return ("inline" if ch in spec.inline else "module"), rest
                inline = inline or ch in spec.inline
                module = module or ch in spec.module
                noexec = noexec or ch in spec.noexec
                stdin = stdin or ch in spec.stdin
                if ch in spec.attached:
                    break
                if ch in spec.value:
                    step = 1 if rest else 2
                    break
            i += step
        else:
            operand = a
            break
    if operand is not None:
        if inline:
            return "inline", operand
        if module:
            return "module", operand
        if noexec or (code and not spec.code_then_script):
            return "none", None
        return ("stdin!", None) if stdin else ("file", operand)
    if inline or module or noexec or code:
        return "none", None
    return ("stdin!", None) if stdin else ("stdin", None)


@dataclass
class _Options:
    """What the interpreter options name: preload files, include dirs, chdir targets."""

    preload: list[str] = field(default_factory=list)
    include: list[str] = field(default_factory=list)
    chdir: list[str] = field(default_factory=list)
    code: list[str] = field(default_factory=list)  # lua/Rscript -e code words
    files: list[str] = field(default_factory=list)  # files named by ini settings (php -d)
    configs: list[str] = field(default_factory=list)  # config files (php -c)
    flags: list[str] = field(default_factory=list)  # long option names seen
    ini_search: list[str] = field(default_factory=list)  # php -d include_path=
    unsafe: list[str] = field(default_factory=list)  # reasons the options are unpinnable
    risky: list[str] = field(default_factory=list)  # reasons the options are non-durable


_LIB_PRAGMA_RE = re.compile(r"lib(?:=|\s)")
_PHP_FILE_SETTINGS = frozenset({"auto_prepend_file", "auto_append_file"})
_PHP_EXTENSION_SETTINGS = frozenset({"extension", "zend_extension"})


def _php_define(value: str) -> tuple[str, str]:
    """(name, value) of a php `-d NAME=VALUE`: whitespace and one pair of quotes removed."""
    name, _, setting = value.partition("=")
    setting = setting.strip()
    if len(setting) >= 2 and setting[0] == setting[-1] and setting[0] in "'\"":
        setting = setting[1:-1].strip()
    return name.strip().lower(), setting


def _record_value(spec: _Interp, ch: str, value: str, out: _Options) -> None:
    """File `value` of short flag `ch` into the matching _Options list."""
    if ch in spec.code_flags:
        out.code.append(value)
    elif ch in spec.preload_flags:
        out.preload.append(value)
    elif ch in spec.chdir_flags:
        out.chdir.append(value)
    elif ch in spec.include_flags:
        out.include.append(value)
    elif ch in spec.config_flags:
        out.configs.append(value)
    elif ch in spec.unsafe_flags:
        out.unsafe.append(f"-{ch} {value} loads a code extension that cannot be pinned")
    else:  # define_flags: only the ini settings that load a file or code matter
        name, setting = _php_define(value)
        if name in _PHP_FILE_SETTINGS and setting:
            out.files.append(setting)
        elif name == "include_path":
            out.ini_search.append(setting)
        elif name in _PHP_EXTENSION_SETTINGS:
            out.unsafe.append(f"-d {name} loads a code extension that cannot be pinned")


def _short_option_values(spec: _Interp, args: list[str], i: int, out: _Options) -> int:
    """Collect the values of the flags of interest in the short cluster `args[i]`; words used."""
    a = args[i]
    for pos, ch in enumerate(a[1:]):
        rest = a[pos + 2 :]
        if ch in spec.risky_flags:
            out.risky.append(f"-{ch} loads code that cannot be pinned")
            return 1 if rest or ch in spec.attached else 2
        if spec.collects(ch):
            value = rest or (args[i + 1] if i + 1 < len(args) else "")
            if value:
                _record_value(spec, ch, value, out)
            return 1 if rest else 2
        if ch in spec.pragma_flags and _LIB_PRAGMA_RE.match(rest):
            out.include.append(rest)  # perl -Mlib=DIR adds an include directory
            return 1
        if ch in spec.inline and spec.options_after_code:
            # no attached text: the code is the next word; `-eCODE`: the rest of the cluster
            # is code, never more options
            return 1 if rest else 2
        if ch in spec.attached:
            return 1
        if ch in spec.value:
            return 1 if rest else 2
    return 1


def _option_values(spec: _Interp, args: list[str]) -> _Options:
    """Preload files, include dirs and chdir targets named by the options before the operand."""
    out = _Options()
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("-") or a in ("-", "--"):
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            out.flags.append(name)
            if spec.long_allow is not None and name not in spec.long_allow:
                out.unsafe.append(f"{name} is not a known-harmless option and may load code")
            if name in spec.long_preload_flags:
                value = val if eq else (args[i + 1] if i + 1 < len(args) else "")
                if value:
                    out.preload.append(value)
            takes_value = name in spec.long_value or (
                name in spec.long_inline and spec.options_after_code
            )
            i += 2 if takes_value and not eq else 1
        else:
            i += _short_option_values(spec, args, i, out)
    return out


_INCLUDE_REASON = "-I puts a caller-chosen directory on the module search path"
_INI_SEARCH_REASON = "-d include_path puts a caller-chosen directory on the include search path"
_IMPLICIT_SCANS = {".Renviron": "env", "bunfig.toml": "bunfig"}
_PHP_INI_NAMES = ("php-cli.ini", "php.ini")  # `-c DIR`: php-cli.ini wins over php.ini
# an ini key that loads code (checked line by line, so no regex can backtrack on padding)
_PHP_INI_KEY_RE = re.compile(
    r"[ \t]*(?:auto_prepend_file|auto_append_file|zend_extension|extension)[ \t]*=([^\n]*)", re.I
)


def _php_ini_loads_code(text: str) -> bool:
    """Whether php ini `text` sets auto_prepend_file/auto_append_file/an extension to a value."""
    for line in text.splitlines():
        m = _PHP_INI_KEY_RE.fullmatch(line)
        value = m[1].strip() if m is not None else ""
        if value and value[0] not in ";#" and value.strip("\"'") != "":
            return True  # (anything but an empty value or a bare comment fails closed)
    return False


_BUNFIG_PRELOAD_RE = re.compile(r"\bpreload\b", re.I)
_UNKNOWN_BASE_IMPORT = "inline code imports a module, but the cd/pushd target is not known"


def _node_modules_reason(kind: str, value: str) -> str:
    return f"node {kind} {value!r} resolves through node_modules"


_PATH_PREFIXES = ("./", "../", "/")
# (suffixes tried after the path as given, index file tried inside a directory)
_NODE_RESOLVE = ((".js", ".json", ".mjs", ".cjs"), ("index.js", "index.json"))
_BUN_RESOLVE = (
    (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".json"),
    tuple(f"index{s}" for s in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json")),
)
_RESOLVE = {
    "node": _NODE_RESOLVE,
    "deno": _NODE_RESOLVE,
    "bun": _BUN_RESOLVE,
    "ruby": ((".rb",), ()),
    "lua": ((".lua",), ("init.lua",)),
    "luamod": ((".lua",), ("init.lua",)),
}
# inline-import resolution kind per JS-family interpreter (deno keeps node's rules)
_NODE_KIND = {"node": "node", "deno": "node", "bun": "bun"}
# module-search resolution never tries the name as given (lua `require` / `-l`)
_MODULE_ONLY = frozenset({"luamod"})
# bun's own candidate order is not modelled: every existing candidate is pinned
_PIN_ALL_CANDIDATES = frozenset({"bun"})
_OPTION_PATH_PREFIXES = (*_PATH_PREFIXES, "~/")
_JS_BLOCK_OR_LINE_COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)
_RUBY_KEYWORD_RE = re.compile(r"(?<![\w.:@$])(?:require_relative|require|load)\b")
_URL_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")  # http:, https:, npm:, jsr:, data:, file:, ...
# string-literal argument of a lua / R / php load call: group 1 the name, group 2 an open paren
_LUA_CALL_RE = re.compile(r"(?<![\w.:])(require|dofile|loadfile)\b\s*(\()?\s*")
_R_CALL_RE = re.compile(r"(?<![\w.])((?:sys\.)?source)\s*(\()\s*(?:file\s*=\s*)?")
_PHP_CALL_RE = re.compile(r"\b(require|include)(?:_once)?\b\s*(\()?\s*", re.I)
_STR_LITERAL_RE = re.compile(r"""(['"])([^'"\\\n]*)\1""")
_NODE_CALL_RE = re.compile(r"\b(?:require|import)\s*\(\s*")  # require( / import(
_NODE_LITERAL_RE = re.compile(r"""(['"])([^'"\\\n]*)\1\s*[,)]""")  # the whole call argument
_NODE_STATIC_RE = re.compile(r"""\b(?:from|import)\s*(['"])([^'"\\\n]*)\1""")
_RUBY_REQ_RE = re.compile(
    r"""(?<![\w.:@$])(require_relative|require|load)\b\s*(?:\(\s*)?(['"])([^'"\n]+)\2"""
)
_PY_IMPORT_RE = re.compile(r"\bimport\b")
_EXPORT_RE = re.compile(r"^export\s+")
_ENV_FILE_MAX = 8 << 20
_NODE_BUILTINS = frozenset(
    {"assert", "async_hooks", "buffer", "child_process", "cluster", "console", "constants"}
    | {"crypto", "dgram", "diagnostics_channel", "dns", "domain", "events", "fs", "http"}
    | {"http2", "https", "inspector", "module", "net", "os", "path", "perf_hooks", "process"}
    | {"punycode", "querystring", "readline", "repl", "stream", "string_decoder", "sys"}
    | {"timers", "tls", "trace_events", "tty", "url", "util", "v8", "vm", "wasi"}
    | {"worker_threads", "zlib", "assert/strict", "dns/promises", "fs/promises"}
    | {"inspector/promises", "path/posix", "path/win32", "readline/promises", "stream/consumers"}
    | {"stream/promises", "stream/web", "timers/promises", "util/types"}
)


# Names that evaluate code or import by string (issue #123). Any use, call or not, counts:
# `f = exec; f(...)` and `from importlib import import_module as im` must not slip through.
_PY_LOADER_NAMES = frozenset({"run_module", "run_path", "exec_module", "load_module"}) | {
    "spec_from_file_location"
}
# Reflection that can reach any of the above by a computed string.
_PY_REFLECT_NAMES = frozenset({"getattr", "vars", "globals", "locals", "setattr"})
_PY_STRING_IMPORT_NAMES = (
    frozenset({"exec", "eval", "compile", "__import__", "import_module", "__builtins__"})
    | _PY_LOADER_NAMES
    | _PY_REFLECT_NAMES
)
# Attribute spellings: `.compile` alone is too common (`re.compile`), so it only counts
# when its base is not an imported `re`/`regex` (see `_is_string_import_ref`).
_PY_STRING_IMPORT_ATTRS = (
    frozenset({"exec", "eval", "__import__", "import_module", "__builtins__"})
    | _PY_LOADER_NAMES
    | {"__dict__", "__globals__"}
)
# String constants that name a risky thing outright (`getattr(b, "exec")`, `d["eval"]`).
_PY_STRING_IMPORT_CONSTS = _PY_STRING_IMPORT_NAMES | {"builtins", "importlib", "runpy"}
_PY_REGEX_MODULES = frozenset({"re", "regex"})
# Text fallback for code the ast cannot see whole (unparseable, or rewritten by shell
# expansion): substring match on purpose, so `__builtins__` and `evaluate` both count.
_PY_TEXT_RISK_RE = re.compile(
    r"exec|eval|__import__|import_module|builtins|getattr|setattr|vars|globals|locals"
    r"|run_module|run_path|load_module|spec_from_file_location|(?<!re\.)(?<!regex\.)compile"
)
_PY_QUOTED_RE = re.compile(r"""'[^'\n]*'|"[^"\n]*\"""")
_PY_SHELL_EXPANSION_RE = re.compile(r"[$`]")


def _string_import_reason(refs: list[str]) -> str:
    return (
        f"inline python code uses {', '.join(refs)}: it can import modules by string, so the "
        "modules it loads cannot all be pinned (one-time approval only)"
    )


class _Bindings:
    """What the names in a parsed snippet are bound to, as far as an ast walk can tell.

    Used to trust a `__import__("m")` / `import_module("m")` callee only when it is verifiably
    the real thing: the builtin, or the function imported from `importlib`.
    """

    def __init__(self, tree: ast.AST) -> None:
        self.modules: dict[str, str] = {}  # local name -> module it was imported as
        self.from_importlib: set[str] = set()  # `from importlib import import_module`
        self.rebound: set[str] = set()  # names (re)defined by anything but those imports
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.modules[a.asname or a.name.split(".")[0]] = (
                        a.name if a.asname else a.name.split(".")[0]
                    )
            elif isinstance(node, ast.ImportFrom):
                for a in node.names:
                    if node.level == 0 and node.module == "importlib" and not a.asname:
                        self.from_importlib.add(a.name)
                    else:
                        self.rebound.add(a.asname or a.name)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.rebound.add(node.name)
            elif isinstance(node, ast.arg):
                self.rebound.add(node.arg)
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                self.rebound.add(node.id)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self.rebound.add(node.name)

    def is_module(self, node: ast.AST, names: frozenset[str]) -> bool:
        """`node` is a plain name imported as one of the modules `names` and never rebound."""
        return (
            isinstance(node, ast.Name)
            and node.id not in self.rebound
            and self.modules.get(node.id) in names
        )

    def is_real_loader(self, func: ast.AST) -> bool:
        if isinstance(func, ast.Name):
            if func.id in self.rebound:
                return False
            return func.id == "__import__" or (
                func.id == "import_module" and "import_module" in self.from_importlib
            )
        return (
            isinstance(func, ast.Attribute)
            and func.attr == "import_module"
            and self.is_module(func.value, frozenset({"importlib"}))
        )


def _literal_string_import(call: ast.Call, bindings: _Bindings) -> str | None:
    """The module name of a `__import__("m")` / `importlib.import_module("m")` call whose
    callee is verifiably the real loader and whose only argument is a plain absolute string
    literal, else None (an unverified callee is left to be flagged risky)."""
    if call.keywords or len(call.args) != 1 or not bindings.is_real_loader(call.func):
        return None
    arg = call.args[0]
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value:
        return None if arg.value.startswith(".") else arg.value
    return None


def _is_string_import_ref(node: ast.AST, bindings: _Bindings) -> str | None:
    """The risky name `node` refers to (exec, eval, import_module, ...), else None."""
    if isinstance(node, ast.Name) and node.id in _PY_STRING_IMPORT_NAMES:
        return node.id
    if isinstance(node, ast.Attribute):
        if node.attr in _PY_STRING_IMPORT_ATTRS:
            return node.attr
        # any `.compile` except on an imported regex module (`re.compile`); this also catches
        # aliased builtins (`import builtins as b; b.compile`) and `__import__("builtins")`
        if node.attr == "compile":
            return None if bindings.is_module(node.value, _PY_REGEX_MODULES) else "compile"
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node.value.strip() in _PY_STRING_IMPORT_CONSTS
    ):
        return node.value.strip()  # reflective lookup by name
    # a rename hides later calls (`import_module as im`); a plain name is seen at its uses
    if isinstance(node, ast.alias) and node.asname and node.name in _PY_STRING_IMPORT_NAMES:
        return node.name
    return None


def _scan_python(code: str) -> tuple[set[str], list[str]] | None:
    """(dotted names a level-0 `import` or a literal `__import__`/`import_module` call in
    `code` could load, risky string-evaluated imports that cannot be resolved); None if
    unparseable. ast only, nothing is executed."""
    try:
        # catch_warnings() swaps the process-global filters list: serialize it, as
        # classify() runs on several worker threads.
        with _WARNINGS_LOCK, warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return None
    names: set[str] = set()
    risky: set[str] = set()
    bindings = _Bindings(tree)
    resolved: set[int] = set()  # callee nodes of literal-string imports, handled as imports
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module)
            names.update(f"{node.module}.{a.name}" for a in node.names if a.name != "*")
        elif isinstance(node, ast.Call) and (literal := _literal_string_import(node, bindings)):
            names.add(literal)
            resolved.add(id(node.func))
            resolved.add(id(node.args[0]))  # the module name itself is not a reflective lookup
    for node in ast.walk(tree):
        if id(node) not in resolved and (ref := _is_string_import_ref(node, bindings)):
            risky.add(ref)
    return names, sorted(risky)


def _python_imports(code: str) -> set[str] | None:
    """Dotted names a level-0 `import` in `code` could load (ast, no exec); None if unparseable."""
    scan = _scan_python(code)
    return None if scan is None else scan[0]


def _python_import_files(names: set[str]) -> list[str]:
    """Relative files the imports `names` could load from the cwd."""
    files: list[str] = []
    for name in sorted(names):
        parts = name.split(".")
        for k in range(1, len(parts) + 1):
            stem = "/".join(parts[:k])
            files += [f"{stem}.py", f"{stem}/__init__.py"]
    return list(dict.fromkeys(files))


def _node_specifiers(code: str, *, expanded: bool = True) -> tuple[list[str], bool]:
    """(string-literal module specifiers in `code`, whether one is not statically knowable).

    A `require(` / `import(` argument that is not a single plain string literal, or a literal
    containing `$` when the shell expands the code word (`expanded`), makes the code dynamic.
    """
    specs: list[str] = []
    dynamic = False
    for view in _js_views(code):
        for m in _NODE_CALL_RE.finditer(view):
            lit = _NODE_LITERAL_RE.match(view, m.end())
            if lit is None:
                dynamic = True
            else:
                specs.append(lit[2])
        specs += [m[2] for m in _NODE_STATIC_RE.finditer(view)]
    return specs, dynamic or (expanded and any("$" in s for s in specs))


def _strip_js_comments_quoted(code: str) -> str:
    """`code` with comments replaced by a space, honouring '...', "..." and `...` literals."""
    out: list[str] = []
    i, n = 0, len(code)
    quote = ""
    while i < n:
        ch = code[i]
        if quote:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 1
            elif ch == quote or (ch == "\n" and quote != "`"):
                quote = ""
        elif ch in "'\"`":
            quote = ch
            out.append(ch)
        elif code.startswith("//", i):
            end = code.find("\n", i)
            i = n if end < 0 else end - 1
            out.append(" ")
        elif code.startswith("/*", i):
            end = code.find("*/", i + 2)
            i = n if end < 0 else end + 1
            out.append(" ")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _js_views(code: str) -> list[str]:
    """Texts to scan for module specifiers: raw, and with comments removed.

    A `/*` or quote inside a regex literal can fool any comment stripper, so the code is
    scanned as written, comment-stripped string-aware, and comment-stripped string-blind;
    a specifier found in any view counts (fail closed).
    """
    return [
        code,
        _strip_js_comments_quoted(code),
        _JS_BLOCK_OR_LINE_COMMENT_RE.sub(" ", code),
    ]


def _is_node_builtin(spec: str) -> bool:
    return spec.startswith("node:") or spec in _NODE_BUILTINS


def _is_remote(spec: str) -> bool:
    """A URL-style specifier (http:, npm:, jsr:, data:, ...) other than `node:` builtins."""
    return _URL_RE.match(spec) is not None and not spec.startswith("node:")


def _ruby_requires(code: str) -> list[str]:
    """Operands of `require_relative` / `load` / `require './x'` (could load a local file)."""
    return [
        m[3]
        for m in _RUBY_REQ_RE.finditer(code)
        if m[1] != "require" or m[3].startswith(_PATH_PREFIXES)
    ]


def _ruby_dynamic(code: str, *, expanded: bool) -> bool:
    """Whether a require/load/require_relative in `code` has an operand not known statically.

    Anything but a plain string literal (variable, interpolation, shell-expanded `$`) counts.
    """
    literal_at = {m.start(): m for m in _RUBY_REQ_RE.finditer(code)}
    for kw in _RUBY_KEYWORD_RE.finditer(code):
        m = literal_at.get(kw.start())
        if m is None or (m[2] == '"' and "#{" in m[3]) or (expanded and "$" in m[3]):
            return True
    return False


def _call_closes(tail: str, paren: bool) -> bool:
    """Whether the text after a literal call argument ends the call (no concatenation)."""
    if paren:
        return tail[:1] in (",", ")")
    return not tail or tail[0] in ";)_" or tail[0].isalpha() or tail.startswith("?>")


def _call_literals(code: str, call_re: re.Pattern[str]) -> tuple[list[tuple[str, str]], bool]:
    """((call name, literal argument) per load call, whether one is not a plain literal)."""
    found: list[tuple[str, str]] = []
    dynamic = False
    for m in call_re.finditer(code):
        lit = _STR_LITERAL_RE.match(code, m.end())
        if lit is None or "$" in lit[2] or not _call_closes(code[lit.end() :].lstrip(), bool(m[2])):
            dynamic = True
        else:
            found.append((m[1].lower(), lit[2]))
    return found, dynamic


class _LuaModule(str):
    """A lua module stem: searched as ./STEM.lua and ./STEM/init.lua, not as given."""


def _lua_module_path(name: str) -> str:
    """File stem `require name` / `lua -l name` searches ('a.b' is a/b)."""
    return _LuaModule(name if "/" in name else name.replace(".", "/"))


# inline code that changes where modules are searched, or loads a file/library indirectly:
# unpinnable (a literal native-library load, `package.loadlib` / `dyn.load` / `dl`, included)
_LUA_SEARCH_RE = re.compile(r"\bpackage\s*(?:\.\s*(?:c?path|searchers|loaders|loadlib)\b|\[)")
_R_INDIRECT_RE = re.compile(
    r"\.libPaths\s*\(|(?<![\w.])parse\s*\((?![^)]*\btext\s*=)"
    r"|\bdo\.call\s*\(\s*[\"']?(?:sys\.)?source\b"
    r"|\bdyn\.load\s*\(|\blibrary\.dynam\s*\("
)
_PHP_SEARCH_RE = re.compile(
    r"\bset_include_path\s*\(|\bini_set\s*\([^)]*include_path|(?<![\w$])dl\s*\(", re.I
)
# a URL / stream wrapper scheme (http:, phar:, data:, php:, ftp:, file:); two or more characters
# so a drive letter (`C:/x`) and a relative `./a:b` or `/a:b` path are not one
_SCHEME_RE = re.compile(r"[A-Za-z][\w+.-]+:")


def _lua_loads(code: str) -> tuple[list[str], bool]:
    calls, dynamic = _call_literals(code, _LUA_CALL_RE)
    paths: list[str] = []
    for name, value in calls:
        if name != "require":
            paths.append(value)
        elif "=" in value:  # only `-l g=mod` has a global-name prefix, never `require`
            dynamic = True
        else:
            paths.append(_lua_module_path(value))
    return paths, dynamic or _LUA_SEARCH_RE.search(code) is not None


def _r_loads(code: str) -> tuple[list[str], bool]:
    calls, dynamic = _call_literals(code, _R_CALL_RE)
    remote = any(_SCHEME_RE.match(v) for _, v in calls)
    return [v for _, v in calls], dynamic or remote or _R_INDIRECT_RE.search(code) is not None


def _php_loads(code: str) -> tuple[list[str], bool]:
    calls, dynamic = _call_literals(code, _PHP_CALL_RE)
    remote = any(_SCHEME_RE.match(v) for _, v in calls)
    return [v for _, v in calls], dynamic or remote or _PHP_SEARCH_RE.search(code) is not None


_LOAD_SCANNERS = {"lua": _lua_loads, "r": _r_loads, "php": _php_loads}


def _heredoc_bodies(text: str) -> list[str]:
    """The bodies of the `<<WORD` heredocs in the command text (here-strings excluded)."""
    lines = text.split("\n")
    bodies: list[str] = []
    i = 0
    while i < len(lines):
        openers = _HEREDOC_OPEN_RE.findall(lines[i])
        i += 1
        for quoted_s, quoted_d, bare in openers:
            delim = quoted_s or quoted_d or bare
            body: list[str] = []
            while i < len(lines) and lines[i].strip() != delim:
                body.append(lines[i])
                i += 1
            i += 1
            bodies.append("\n".join(body))
    return bodies


_HEREDOC_OPEN_RE = re.compile(r"""<<(?!<)-?[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|\\?([\w.-]+))""")


def _dotenv_assignment(line: str) -> str | None:
    """`NAME=value` (quotes and a leading `export` removed) for a dotenv line, else None."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    key, eq, value = _EXPORT_RE.sub("", s, count=1).partition("=")
    if not eq:
        return key.strip()
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return f"{key.strip()}={value}"


def _path_stat(path: str) -> os.stat_result | None:
    """The gate for metadata probes of a path named by a pinned command (reads: _open_regular).

    The path comes from the command being pinned, on purpose (script_pin hashes and scans
    the files a command would run). It is normalised here (`..` and symlinks resolved,
    embedded NUL refused) and only ever stat'ed: never opened, executed or written. The
    answer is advisory (a probe for candidates); every read re-checks on its own fd.
    None when it cannot be stat'ed (absent, a NUL byte, a loop, no permission).
    """
    try:
        return os.stat(os.path.realpath(os.path.abspath(path)))
    except (OSError, ValueError):  # ValueError: embedded NUL
        return None


def _is_regular(path: str) -> bool:
    """Whether `path` (normalised) is a regular file; same answer as os.path.isfile."""
    st = _path_stat(path)
    return st is not None and stat.S_ISREG(st.st_mode)


def _is_directory(path: str) -> bool:
    """Whether `path` (normalised) is a directory; same answer as os.path.isdir."""
    st = _path_stat(path)
    return st is not None and stat.S_ISDIR(st.st_mode)


def _path_exists(path: str) -> bool:
    """Whether `path` (normalised) exists; same answer as os.path.exists."""
    return _path_stat(path) is not None


_BUN_DOTENV_REASON = (
    "bun loads a dotenv file (.env, .env.local, .env.<name>[.local]) in the working "
    "directory, which can set loader variables and is not scanned"
)


def _is_dotenv_name(name: str) -> bool:
    """`.env` or `.env.<anything>` (covers .env.local, .env.<NODE_ENV>, .env.<NODE_ENV>.local)."""
    return name == ".env" or name.startswith(".env.")


class _NotRegularError(OSError):
    """The opened object is not a regular file (directory, FIFO, device, socket)."""


def _open_regular(path: str) -> tuple[int, os.stat_result]:
    """The one gate every read of a command-named path goes through: (fd, fstat of that fd).

    The path comes from the command being pinned, on purpose. It is normalised (`..` and
    symlinks resolved, NUL refused with ValueError), opened read-only and non-blocking
    without following a final symlink (O_NOFOLLOW), and the regular-file check runs with
    fstat on the descriptor that is then read, so a swap between check and read cannot
    redirect the read to a different object. Never written or executed. Raises OSError
    (_NotRegularError for a non-regular file); the caller owns the returned fd.
    """
    real = os.path.realpath(os.path.abspath(path))
    fd = os.open(real, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise _NotRegularError(errno.EINVAL, "not a regular file", real)
    except BaseException:
        os.close(fd)
        raise
    return fd, st


# What the risk scans of one analyze() read: realpath -> sha256 of the bytes scanned (MISSING
# for an absent file, _SCAN_CHANGED when two reads disagreed). compute_pin compares it with the
# digests it hashes afterwards, so a file rewritten between its inspection and its hashing
# never gets a pin that was not the inspected content.
_SCAN_CHANGED = "scan-changed"
_SCANNED = threading.local()


def _note_scan(real: str, digest: str) -> None:
    log: dict[str, str] | None = getattr(_SCANNED, "log", None)
    if log is not None and log.setdefault(real, digest) != digest:
        log[real] = _SCAN_CHANGED


class PreviewBoundError(Exception):
    """The read-only /classify preview ran out of its time or byte budget (issue #247)."""


_PREVIEW = threading.local()


@contextlib.contextmanager
def preview_bound(deadline_s: float, max_bytes: int) -> Iterator[None]:
    """Bound every file read of this thread's analysis/hashing to `max_bytes` and `deadline_s`.

    Past either, the read raises PreviewBoundError, so a preview running in a shared pool
    worker ends on its own deadline instead of occupying the worker (issue #247, M3)."""
    _PREVIEW.state = [time.monotonic() + deadline_s, max_bytes]
    try:
        yield
    finally:
        _PREVIEW.state = None


def _preview_charge(nbytes: int = 0) -> None:
    state: list[float] | None = getattr(_PREVIEW, "state", None)
    if state is None:
        return
    state[1] -= nbytes
    if time.monotonic() > state[0] or state[1] < 0:
        raise PreviewBoundError("preview budget exceeded")


def _read_capped(path: str) -> bytes | None:
    """The whole file `path` (b"" when it is absent or not a regular file), None when it is
    over the scan cap or exists but cannot be read (permission, symlink loop, I/O error): a
    file is never scanned in part, and one that cannot be inspected is never treated as empty."""
    _preview_charge()
    try:
        real = os.path.realpath(os.path.abspath(path))
        fd, _ = _open_regular(path)
    except (FileNotFoundError, NotADirectoryError):
        _note_scan(real, MISSING)
        return b""
    except _NotRegularError:
        return b""
    except (OSError, ValueError):
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(_ENV_FILE_MAX + 1)
    except OSError:
        return None
    if len(data) > _ENV_FILE_MAX:
        return None
    _preview_charge(len(data))
    _note_scan(real, hashlib.sha256(data).hexdigest())
    return data


_AWK_INCLUDE_DEPTH = 16
_AWK_LONG_VALUE = frozenset(
    {"--file", "--include", "--source", "--field-separator", "--assign", "--exec"}
)
# the only long options (exact full spelling) a pinned awk command may use; gawk accepts
# unambiguous abbreviations (`--loa=`, `--incl`), which would slip past exact name checks
_AWK_LONG_KNOWN = _AWK_LONG_VALUE | {
    "--version",
    "--help",
    "--posix",
    "--traditional",
    "--re-interval",
    "--characters-as-bytes",
    "--non-decimal-data",
    "--use-lc-numeric",
    "--lint",
    "--csv",
    "--sandbox",
    "--bignum",
}
_AWK_SHORT_VALUE = "FvfeilE"  # short flags taking a value (attached or next word)
_AWK_DIRECTIVE_RE = re.compile(r"^[ \t]*@(include|load)\b[ \t]*(.*)$", re.M)
_AWK_NAME_RE = re.compile(r"""(["'])([^"'\n]+)\1[ \t]*(?:#.*)?$""")


def _awk_includes(text: str) -> tuple[list[str], bool]:
    """(literal `@include` names in awk source, False if an @load or a non-literal @include)."""
    names: list[str] = []
    for m in _AWK_DIRECTIVE_RE.finditer(text):
        lit = _AWK_NAME_RE.match(m[2])
        if m[1] == "load" or lit is None:
            return names, False
        names.append(lit[2])
    return names, True


def _awk_short_cluster(args: list[str], i: int, out: list[str]) -> int:
    """Copy the short cluster `args[i]` to `out`, spelling its `W` option as `--opt`; words used."""
    a = args[i]
    for pos, ch in enumerate(a[1:]):
        rest = a[pos + 2 :]
        if ch == "W":
            if pos:
                out.append(a[: pos + 1])
            opt = rest or (args[i + 1] if i + 1 < len(args) else "")
            used = 1 if rest else 2
            out.append(f"--{opt}" if opt else "--?")  # `--?` is unknown, so refused
            if "--" + opt.partition("=")[0] in _AWK_LONG_VALUE and "=" not in opt:
                out += args[i + used : i + used + 1]  # `-W file x`: the value is the next word
                used += 1
            return used
        if ch in _AWK_SHORT_VALUE:
            used = 1 if rest else 2
            out += args[i : i + used]
            return used
    out.append(a)
    return 1


def _awk_normalize(args: list[str]) -> list[str]:
    """Spell gawk/mawk `-W opt[=val]` as the equivalent `--opt[=val]` (same checks, same names)."""
    out: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--", "-") or not a.startswith("-"):
            out += args[i:]
            break
        if a.startswith("--"):
            name, eq, _ = a.partition("=")
            used = 2 if name in _AWK_LONG_VALUE and not eq else 1
            out += args[i : i + used]
        else:
            used = _awk_short_cluster(args, i, out)
        i += used
    return out


def _awk_scan(args: list[str]) -> tuple[bool, str | None]:
    """(whether the options are unpinnable, the first operand) of an awk command's args.

    Unpinnable: gawk -l / --load (a compiled extension) or any long option outside the exact
    known full-spelling set (an abbreviation of --load / --include would not be recognised).
    """
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return False, args[i + 1] if i + 1 < len(args) else None
        if a.startswith("--"):
            name, eq, _ = a.partition("=")
            if name not in _AWK_LONG_KNOWN:
                return True, None
            i += 2 if name in _AWK_LONG_VALUE and not eq else 1
        elif a.startswith("-") and a != "-":
            step = 1
            for pos, ch in enumerate(a[1:]):
                if ch == "l":
                    return True, None
                if ch in _AWK_SHORT_VALUE:
                    step = 1 if a[pos + 2 :] else 2
                    break
            i += step
        else:
            return False, a
    return False, None


def _env_file_reasons(path: str, cwd: str) -> list[str] | None:
    """Why each loader variable in the dotenv file `path` makes a command non-durable.

    None when the file is too large to scan completely (it is never scanned in part).
    """
    data = _read_capped(path)
    if data is None:
        return None
    reasons: list[str] = []
    for line in data.decode("utf-8", "replace").splitlines():
        assignment = _dotenv_assignment(line)
        reason = loader_env_reason(assignment, cwd) if assignment else None
        if reason:
            reasons.append(reason)
    return reasons


# --- wrapper commands ------------------------------------------------------------


@dataclass(frozen=True)
class _Wrapper:
    noarg: str = ""
    val: str = ""
    long_noarg: frozenset[str] = frozenset()
    long_val: frozenset[str] = frozenset()
    positional: int = 0  # operands before the wrapped command (timeout DURATION, ...)
    no_positional_with: str = ""  # this value flag replaces the positional operand
    assign: bool = False  # accepts VAR=val
    unpin: str = ""  # short flags that make the wrapped command unknowable
    long_unpin: frozenset[str] = frozenset()
    none_flags: str = ""  # short flags after which no command follows (query mode)
    body_flag: str = ""  # short flag whose value is shell code (flock -c)


_WRAPPERS: dict[str, _Wrapper] = {
    "env": _Wrapper(
        noarg="i0v",
        val="uC",
        long_noarg=frozenset({"--ignore-environment", "--null", "--debug", "--verbose"}),
        long_val=frozenset({"--unset", "--chdir"}),
        unpin="SC",  # -S string, -C DIR (directory change)
        long_unpin=frozenset({"--split-string", "--chdir"}),
        assign=True,
    ),
    "command": _Wrapper(noarg="p", none_flags="vV"),
    "builtin": _Wrapper(),
    "exec": _Wrapper(noarg="cl", val="a"),
    "nice": _Wrapper(val="n", long_val=frozenset({"--adjustment"})),
    "nohup": _Wrapper(),
    "timeout": _Wrapper(
        noarg="v",
        val="sk",
        long_noarg=frozenset({"--foreground", "--preserve-status", "--verbose"}),
        long_val=frozenset({"--signal", "--kill-after"}),
        positional=1,
    ),
    "setsid": _Wrapper(noarg="cfw", long_noarg=frozenset({"--ctty", "--fork", "--wait"})),
    "stdbuf": _Wrapper(val="ioe", long_val=frozenset({"--input", "--output", "--error"})),
    "sudo": _Wrapper(
        noarg="EHnSbiskKAPVe",
        val="ugCDhprtUT",
        long_noarg=frozenset(
            {
                "--preserve-env",
                "--login",
                "--shell",
                "--set-home",
                "--non-interactive",
                "--stdin",
                "--background",
                "--reset-timestamp",
                "--remove-timestamp",
                "--askpass",
                "--preserve-groups",
                "--edit",
            }
        ),
        long_val=frozenset(
            {
                "--user",
                "--group",
                "--chdir",
                "--host",
                "--prompt",
                "--role",
                "--type",
                "--other-user",
                "--command-timeout",
                "--close-from",
            }
        ),
        assign=True,
        none_flags="lv",
        unpin="D",  # -D DIR / --chdir change the directory the script resolves in
        long_unpin=frozenset({"--chdir"}),
    ),
    "doas": _Wrapper(noarg="nLs", val="uC"),
    "ionice": _Wrapper(
        noarg="t",
        val="cn",
        long_noarg=frozenset({"--ignore"}),
        long_val=frozenset({"--class", "--classdata"}),
        none_flags="p",
    ),
    "chrt": _Wrapper(noarg="firbomRva", val="TPD", positional=1, none_flags="p"),
    "taskset": _Wrapper(noarg="a", val="c", positional=1, no_positional_with="c", none_flags="p"),
    "flock": _Wrapper(
        noarg="xsuonF",
        val="wE",
        long_noarg=frozenset(
            {"--shared", "--exclusive", "--unlock", "--nonblock", "--nb", "--close", "--no-fork"}
        ),
        long_val=frozenset({"--timeout", "--wait", "--conflict-exit-code"}),
        positional=1,
        body_flag="c",
    ),
    "time": _Wrapper(noarg="pavq", val="fo"),
}

# systemd-run is unwrapped by _systemd_run (its options are too rich for _Wrapper).
_SDRUN_NOARG = frozenset(
    {"--user", "--system", "--scope", "--collect", "--wait", "--pipe", "--pty", "--quiet"}
    | {"--no-block", "--remain-after-exit", "--same-dir", "--send-sighup", "--no-ask-password"}
)
_SDRUN_VAL = frozenset(
    {"--unit", "--property", "--description", "--slice", "--setenv", "--uid", "--gid", "--nice"}
    | {"--working-directory", "--service-type"}
)
_SDRUN_SHORT_VAL = {"u": "--unit", "p": "--property", "E": "--setenv"}
_SDRUN_SHORT_NOARG = frozenset("GPtqrd")
# Resource-limit properties only; anything else (ExecStartPre=, EnvironmentFile=,
# WorkingDirectory=, BindPaths=, ...) can change what runs or where.
_SDRUN_PROPERTIES = frozenset(
    {"MemoryMax", "MemoryHigh", "CPUQuota", "CPUWeight", "TasksMax", "Nice", "IOWeight"}
    | {"TimeoutSec", "RuntimeMaxSec"}
)


def _sdrun_value(name: str, value: str) -> str | None:
    """Reason a systemd-run option value is unacceptable, else None."""
    if name == "--property" and value.partition("=")[0] not in _SDRUN_PROPERTIES:
        return f"systemd-run property {value.partition('=')[0]!r} can change what runs"
    return None


def _systemd_run(args: list[str]) -> tuple[str, list[str], str | None, bool]:
    """(status, rest, workdir, in_cwd): `cmd` (rest = wrapped command) or `unpin` (rest = [reason]).

    `in_cwd` is True when the command runs in the caller's cwd (--scope, --same-dir/-d);
    with neither that nor a workdir the command's directory is unknown (the manager's
    default: the user's home, or `/`).
    """
    n = len(args)
    i = 0
    workdir: str | None = None
    same_dir = scope = False
    fail = ("unpin", ["unsupported systemd-run option or no command to pin"], None, False)
    while i < n:
        a = args[i]
        if a == "--":
            i += 1
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name in _SDRUN_NOARG and not eq:
                same_dir = same_dir or name == "--same-dir"
                scope = scope or name == "--scope"
                i += 1
                continue
            if name not in _SDRUN_VAL or (not eq and i + 1 >= n):
                return fail
            val = val if eq else args[i + 1]
            i += 1 if eq else 2
        elif a.startswith("-") and a != "-":
            flags = a[1:]
            name, val, step = "", "", 1
            for pos, ch in enumerate(flags):
                if ch in _SDRUN_SHORT_NOARG:
                    same_dir = same_dir or ch == "d"
                    continue
                rest = flags[pos + 1 :]
                if ch not in _SDRUN_SHORT_VAL or not (rest or i + 1 < n):
                    return fail
                name, val, step = _SDRUN_SHORT_VAL[ch], rest or args[i + 1], 1 if rest else 2
                break
            i += step
            if not name:
                continue
        else:
            break
        reason = _sdrun_value(name, val)
        if reason:
            return "unpin", [reason], None, False
        if name == "--working-directory":
            workdir = val
    if i >= n or (workdir is not None and same_dir):
        return fail
    return "cmd", args[i:], workdir, same_dir or scope


def _skip_wrapper(
    w: _Wrapper, args: list[str], assigns: list[str] | None = None
) -> tuple[str, list[str]]:
    """(status, rest): cmd (rest = wrapped command), none, unpin, or body (rest = [code]).

    VAR=val operands the wrapper skips are appended to `assigns` when given.
    """
    positional = w.positional
    seen: set[str] = set()
    i = 0
    n = len(args)
    while i < n:
        a = args[i]
        if a == "--":
            i += 1
            break
        if (w.assign and _ASSIGN_RE.match(a)) or a == "-" or re.fullmatch(r"-\d+", a):
            if assigns is not None and _ASSIGN_RE.match(a):
                assigns.append(a)
            i += 1
        elif a.startswith("--"):
            name, eq, _ = a.partition("=")
            if name in w.long_unpin or not (name in w.long_val or name in w.long_noarg):
                return "unpin", []
            i += 2 if name in w.long_val and not eq else 1
        elif a.startswith("-"):
            flags = a[1:]
            step = 1
            for pos, ch in enumerate(flags):
                rest = flags[pos + 1 :]
                if ch in w.unpin:
                    return "unpin", []
                if ch in w.none_flags:
                    return "none", []
                if w.body_flag and ch == w.body_flag:
                    return "body", [rest or (args[i + 1] if i + 1 < n else "")]
                if ch in w.val:
                    seen.add(ch)
                    step = 1 if rest else 2
                    break
                if ch not in w.noarg:
                    return "unpin", []
            i += step
        else:
            break
    if w.no_positional_with and w.no_positional_with in seen:
        positional = 0
    rest_words = args[i:]
    if len(rest_words) < positional:
        return "none", []
    rest_words = rest_words[positional:]
    return ("cmd", rest_words) if rest_words else ("none", [])


# --- command splitting -----------------------------------------------------------

_PREFIX = frozenset(
    {"{", "!", "if", "then", "elif", "else", "while", "until", "do", "time", "coproc"}
)
_SKIP = frozenset({"for", "case", "select", "fi", "done", "esac", "}"})
_CLOSERS = frozenset({"}", "done", "fi", "esac"})


@dataclass
class _Simple:
    words: list[str] = field(default_factory=list)
    redirs: list[tuple[str, str | None]] = field(default_factory=list)
    piped_from: _Simple | None = None
    pipe_unknown: bool = False  # piped from a group / unidentifiable producer


def _split_commands(tokens: list[str]) -> list[_Simple]:
    """Simple commands with their redirects and pipeline predecessor."""
    out: list[_Simple] = []
    cur = _Simple()
    n = len(tokens)
    i = 0
    parens = 0
    while i < n:
        tok = tokens[i]
        i += 1
        if tok in ("<(", ">("):
            # process substitution: the outer command keeps the marker word, the
            # inner command is analyzed as a command of its own
            cur.words.append(tok)
            out.append(cur)
            cur = _Simple()
            parens += 1
        elif not _is_punct(tok):
            cur.words.append(tok)
        elif "<" in tok or ">" in tok:
            nxt = tokens[i] if i < n and not _is_punct(tokens[i]) else None
            if cur.words and cur.words[-1].isdigit():
                cur.words.pop()  # fd number of `2>file`
            i += 1 if nxt is not None else 0
            is_dup = tok.endswith("&") and nxt is not None and (nxt.isdigit() or nxt == "-")
            cur.redirs.append((tok, None if is_dup else nxt))
        else:
            prev = cur
            nonempty = bool(prev.words or prev.redirs)
            parens += tok.count("(")
            unmatched_close = tok.count(")") > parens
            parens = max(parens - tok.count(")"), 0)
            if nonempty and not unmatched_close:  # an unmatched `)` ends a case pattern
                out.append(prev)
            cur = _Simple()
            if tok in ("|", "|&"):
                if nonempty and not (prev.words and prev.words[0] in _CLOSERS):
                    cur.piped_from = prev
                else:
                    cur.pipe_unknown = True
    if cur.words or cur.redirs:
        out.append(cur)
    return out


# Issue #98: environment variables through which a process loads attacker-chosen code.
# A command that sets one is non-durable: approve_once only, never a reusable rule.
_LOADER_ENV_VARS = frozenset(
    {"BASH_ENV", "ENV", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "RUBYOPT"}
    | {"PERL5OPT", "PERL5LIB", "LD_PRELOAD", "LD_LIBRARY_PATH"}
    | {"NODE_PATH", "RUBYLIB", "PYTHONUSERBASE", "GEM_PATH", "LD_AUDIT"}
    | {"R_PROFILE_USER", "R_PROFILE", "R_ENVIRON_USER", "R_ENVIRON", "PHPRC", "PHP_INI_SCAN_DIR"}
    | {"AWKPATH", "AWKLIBPATH", "BUN_OPTIONS", "R_LIBS", "R_LIBS_USER", "R_LIBS_SITE"}
    | {"PERL5DB", "TCLLIBPATH", "TCL_LIBRARY", "TK_LIBRARY"}
    # Issue #116: environment roots that move package-manager config or the interpreter.
    | {"VIRTUAL_ENV", "CONDA_PREFIX", "XDG_CONFIG_HOME"}
)
# Issue #116: package-manager env vars can name a python, script shell, index, registry, cache or
# config file, so every one is non-durable unless it is in _PM_ENV_BENIGN.  npm reads
# npm_config_* case-insensitively.
_LOADER_ENV_RE = re.compile(
    r"LUA_(?:INIT|PATH|CPATH)(?:_\d_\d)?"  # LUA_INIT_5_4, LUA_PATH_5_3
    r"|(?:UV|YARN|PNPM|PIP|COREPACK|PIXI)_\w+"
    r"|(?i:npm_config_)\w+"
)
# Exempt from the prefix rule.  Each only changes output or interactivity and cannot name a
# path, URL, registry, script, cache or config file.  Keep this list minimal; fail closed.
_PM_ENV_BENIGN = frozenset(
    {
        "UV_NO_PROGRESS",  # hides the progress bar
        "PIP_DISABLE_PIP_VERSION_CHECK",  # skips the self-update nag
        "PIP_NO_INPUT",  # disables interactive prompts
        "npm_config_loglevel",  # log verbosity only
    }
)
_SAFE_PATH_REFS = frozenset({"$PATH", "${PATH}"})
_WORLD_WRITABLE_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
_PATH_REASON = "PATH contains a relative, empty, expanding, world-writable or cwd component"
_ALLEXPORT_REASON = "allexport exports every assigned variable (set -a / -o allexport)"
# Marks a `$` that is a literal character (single-quoted or backslash-escaped), not an expansion.
_LITERAL_DOLLAR = "\x00"


def _plain_abs(path: str) -> str:
    """normpath without resolving symlinks, with a single leading slash."""
    return "/" + posixpath.normpath(path).lstrip("/")


def _is_under(path: str, root: str) -> bool:
    return path == root or path.startswith(root.rstrip("/") + "/")


def _unsafe_abs_dir(part: str, cwd: str) -> bool:
    """Whether absolute PATH component `part` is (under) a world-writable dir or the cwd."""
    roots = list(_WORLD_WRITABLE_DIRS)
    if cwd.startswith("/") and _plain_abs(cwd) != "/":
        roots.append(_plain_abs(cwd))
    norm = _plain_abs(part)
    return any(_is_under(norm, root) for root in roots)


def _unsafe_path_value(value: str, cwd: str = "") -> bool:
    """Whether a PATH value has an unsafe component.

    Unsafe: '.', empty, relative, a `$` expansion other than a live `$PATH`/`${PATH}`, or a
    directory that is (under) /tmp, /var/tmp, /dev/shm or the command's cwd.
    """
    for part in value.split(":"):
        if part in _SAFE_PATH_REFS:
            continue
        if not part or "$" in part or not part.startswith("/") or _unsafe_abs_dir(part, cwd):
            return True
    return False


_RAW_PIECE_RE = re.compile(
    r"""'([^']*)'|"((?:\\.|[^"\\])*)"|\\(.)|([^\s;&|()<>'"\\]+)|([\s;&|()<>]+)""", re.S
)
_DQ_ESCAPE_RE = re.compile(r'\\([$`"\\\n])')


def _cooked_words(text: str) -> list[str]:
    """Words of the raw command text, unquoted like shlex but with literal `$` marked.

    A `$` that is single-quoted or backslash-escaped becomes _LITERAL_DOLLAR, so only a
    `$` that the shell really expands (unquoted or in double quotes) stays a `$`.
    """
    words: list[str] = []
    cur: list[str] | None = None
    for m in _RAW_PIECE_RE.finditer(text):
        group = m.lastindex or 4
        if group == 5:  # whitespace / operator: ends the word
            if cur is not None:
                words.append("".join(cur))
            cur = None
            continue
        piece = m.group(group)
        if group == 2:
            piece = _DQ_ESCAPE_RE.sub(
                lambda e: _LITERAL_DOLLAR if e[1] == "$" else ("" if e[1] == "\n" else e[1]), piece
            )
        elif group in (1, 3):
            piece = piece.replace("$", _LITERAL_DOLLAR)
        if cur is None:
            cur = []
        cur.append(piece)
    if cur is not None:
        words.append("".join(cur))
    return words


@dataclass
class _RawWord:
    """One shell word of the raw command text, with what its quoting means."""

    shlex: str = ""  # unquoted like shlex (the form the tokenizer hands to the analysis)
    bash: str = ""  # unquoted like bash (`\$` in double quotes is `$`)
    expands: bool = False  # an unquoted / double-quoted, unescaped `$` or backtick
    subst: bool = False  # ... that is a command substitution (`$(` or backtick)
    ansi: bool = False  # contains `$'...'` (escapes decoded by the shell)
    quoted: bool = False  # any quoting or backslash (a quoted heredoc delimiter)


@dataclass
class _Heredoc:
    delimiter: str
    strip_tabs: bool
    quoted: bool
    body: str = ""


@dataclass
class _ShellScan:
    words: list[_RawWord] = field(default_factory=list)
    heredocs: list[_Heredoc] = field(default_factory=list)
    ok: bool = True  # False: quoting could not be followed (callers scan naively)


_WORD_END = frozenset(" \t\r\f\v;&|()<>")


class _ShellScanner:
    """Quote-aware scan of command text: words (single / double quotes, backslashes,
    `$'..'`, `$".."`) and heredocs (a quoted delimiter makes the body literal)."""

    def __init__(self, text: str) -> None:
        self.t = text
        self.i = 0
        self.scan = _ShellScan()
        self.cur: _RawWord | None = None
        self.expect: bool | None = None  # after `<<` / `<<-`: the next word is the delimiter
        self.strip = False
        self.pending: list[_Heredoc] = []

    def run(self) -> _ShellScan:
        n = len(self.t)
        while self.i < n and self.scan.ok:
            c = self.t[self.i]
            if c == "\n":
                self.end_word()
                self.i += 1
                self.read_bodies()
            elif c == "<":
                self.redirect()
            elif c in _WORD_END:
                self.end_word()
                self.i += 1
            elif c == "#" and self.cur is None:
                end = self.t.find("\n", self.i)
                self.i = n if end < 0 else end
            else:
                self.word_char(c)
        self.end_word()
        return self.scan

    def redirect(self) -> None:
        self.end_word()
        if self.t.startswith("<<<", self.i):
            self.i += 3
        elif self.t.startswith("<<", self.i):
            if "((" in self.t[: self.i] or "$[" in self.t[: self.i]:
                self.scan.ok = False  # `<<` may be an arithmetic shift: stay strict
                return
            self.strip = self.t.startswith("<<-", self.i)
            self.i += 3 if self.strip else 2
            self.expect = True
        else:
            self.i += 1

    def end_word(self) -> None:
        word, self.cur = self.cur, None
        if word is None:
            return
        self.scan.words.append(word)
        if self.expect:
            self.expect = None
            doc = _Heredoc(word.bash, self.strip, word.quoted)
            self.scan.heredocs.append(doc)
            self.pending.append(doc)

    def read_bodies(self) -> None:
        lines = self.t[self.i :].split("\n")
        used = 0
        for doc in self.pending:
            body: list[str] = []
            while used < len(lines):
                line = lines[used]
                used += 1
                if (line.lstrip("\t") if doc.strip_tabs else line) == doc.delimiter:
                    break
                body.append(line)
            doc.body = "\n".join(body)
        self.pending = []
        self.i = min(len(self.t), self.i + sum(len(x) + 1 for x in lines[:used]))

    def word(self) -> _RawWord:
        if self.cur is None:
            self.cur = _RawWord()
        return self.cur

    def add(self, bash: str, shlex: str | None = None) -> None:
        w = self.word()
        w.bash += bash
        w.shlex += bash if shlex is None else shlex

    def mark(self, *, subst: bool) -> None:
        w = self.word()
        w.expands = True
        w.subst = w.subst or subst

    def word_char(self, c: str) -> None:
        if c == "\\":
            self.backslash()
        elif c == "'":
            self.single()
        elif c == '"':
            self.double()
        elif c == "$":
            self.dollar()
        else:
            if c == "`":
                self.mark(subst=True)
            self.add(c)
            self.i += 1

    def backslash(self) -> None:
        nxt = self.t[self.i + 1 : self.i + 2]
        self.i += 2
        if nxt == "\n":  # line continuation
            return
        self.word().quoted = True
        self.add(nxt or "\\")

    def single(self) -> None:
        end = self.t.find("'", self.i + 1)
        if end < 0:
            self.scan.ok = False
            return
        self.word().quoted = True
        self.add(self.t[self.i + 1 : end])
        self.i = end + 1

    def double(self) -> None:
        self.word().quoted = True
        self.i += 1
        n = len(self.t)
        while self.i < n:
            c = self.t[self.i]
            if c == '"':
                self.i += 1
                return
            if c == "\\" and self.i + 1 < n:
                self.dq_escape(self.t[self.i + 1])
                self.i += 2
                continue
            after = self.after_dollar() if c == "$" else ""
            if c == "`" or after in ("(", "{"):
                self.scan.ok = False  # nested quoting inside the expansion: stay strict
                return
            if after and after in _DQ_EXPANDING_AFTER_DOLLAR:
                self.mark(subst=False)  # any other `$` is literal inside double quotes
            self.add(c)
            self.i += 1
        self.scan.ok = False

    def after_dollar(self) -> str:
        """First char after the `$` at `self.i`, past any `\\<newline>` continuations ("" at end)."""
        j = self.i + 1
        while self.t[j : j + 2] == "\\\n":
            j += 2
        return self.t[j : j + 1]

    def dq_escape(self, nxt: str) -> None:
        if nxt in '$`"\\':
            self.add(nxt, nxt if nxt in '"\\' else "\\" + nxt)
        elif nxt == "\n":  # line continuation: joined, as in bash and shellprep
            self.add("")
        else:
            self.add("\\" + nxt)

    def dollar(self) -> None:
        nxt = self.t[self.i + 1 : self.i + 2]
        if nxt == "'":  # ANSI-C quoting: escapes decoded by the shell
            end = self.i + 2
            while end < len(self.t) and self.t[end] != "'":
                end += 2 if self.t[end] == "\\" else 1
            w = self.word()
            w.ansi = w.quoted = True
            if end >= len(self.t):
                self.scan.ok = False
            self.add(self.t[self.i + 2 : end])
            self.i = end + 1
        elif nxt == '"':  # locale translation: a double-quoted string
            self.i += 1
            self.double()
        else:
            self.mark(subst=nxt == "(")
            self.add("$")
            self.i += 1


# Characters after which a `$` inside double quotes expands: name start, digits, special
# parameters (`@ * # ? - $ ! 0`) and legacy arithmetic `$[`. `(` and `{` bail out earlier.
# End of input is excluded separately: a bare trailing `$` is literal.
_DQ_EXPANDING_AFTER_DOLLAR = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789@*#?-$!["
)


def _scan_shell(text: str) -> _ShellScan:
    return _ShellScanner(text).run()


# `NAME=value` or the append form `NAME+=value` (write_targets._ASSIGN_RE only has the first)
_ASSIGN_OR_APPEND_RE = re.compile(r"^[A-Za-z_]\w*\+?=")
_DECLARATIONS = frozenset({"export", "declare", "typeset", "local", "readonly"})
_DECLARES_EXPORTED = frozenset({"declare", "typeset", "local"})  # exported only with -x
# make command-line variable operands: = := ::= ?= += !=  (`!=` runs the value in a shell)
_MAKE_ASSIGN_RE = re.compile(r"^([A-Za-z_]\w*)(\+|::?|\?|!)?=(.*)$", re.S)


def _is_loader_var(name: str) -> bool:
    if name in _PM_ENV_BENIGN or name.lower() == "npm_config_loglevel":
        return False
    return name in _LOADER_ENV_VARS or _LOADER_ENV_RE.fullmatch(name) is not None


def loader_env_reason(assignment: str, cwd: str = "") -> str | None:
    """Why `NAME=value` / `NAME+=value` / bare `NAME` makes a command non-durable, else None.

    A bare name (no `=`) is only checked against the loader list: its value is inherited
    or set earlier, so it is unknown. For `PATH+=`, the existing value counts as $PATH.
    `cwd` is the command's directory: a PATH component under it is unsafe.
    """
    name, eq, value = assignment.partition("=")
    append = name.endswith("+") and bool(eq)
    name = name.removesuffix("+") if append else name
    if _is_loader_var(name):
        return f"{name} can redirect code loading or package-manager config through the environment"
    if name == "HOME" and eq:  # `~` expands from HOME: the pin hashed a different file
        return "HOME is reassigned, which changes how `~` resolves"
    if name == "PATH" and eq and _unsafe_path_value(f"$PATH{value}" if append else value, cwd):
        return _PATH_REASON
    return None


def _make_assignments(args: list[str]) -> list[str]:
    """make operands `NAME<op>value` as `NAME=value` / `NAME+=value`; `!=` becomes `$(...)`."""
    out: list[str] = []
    for arg in args:
        m = _MAKE_ASSIGN_RE.match(arg)
        if m:
            name, op, value = m.groups()
            if op == "!":
                value = f"$({value})"  # shell output: not a known value
            out.append(f"{name}{'+' if op == '+' else ''}={value}")
    return out


def _scan_builtin(args: list[str], value_flags: str) -> tuple[dict[str, str], list[str]]:
    """(flag -> value, operands) of a builtin; `value_flags` take an attached or next-word value."""
    values: dict[str, str] = {}
    operands: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            operands += args[i:]
            break
        if not arg.startswith("-") or len(arg) == 1:
            operands.append(arg)
            continue
        for pos, ch in enumerate(arg[1:]):
            if ch in value_flags:
                rest = arg[pos + 2 :]
                if not rest and i < len(args):
                    rest, i = args[i], i + 1
                values[ch] = rest
                break
    return values, operands


def _read_targets(args: list[str]) -> list[str]:
    values, operands = _scan_builtin(args, "dinNptua")
    return [*operands, *([values["a"]] if "a" in values else [])]


def _mapfile_targets(args: list[str]) -> list[str]:
    return _scan_builtin(args, "dnOsuCc")[1][:1]  # only the array name


def _printf_targets(args: list[str]) -> list[str]:
    value = _scan_builtin(args[:2], "v")[0].get("v")
    return [value] if value else []


_TARGET_BUILTINS = {
    "read": _read_targets,
    "mapfile": _mapfile_targets,
    "readarray": _mapfile_targets,
    "printf": _printf_targets,
}


def _sets_allexport(args: list[str]) -> bool:
    """Whether `set ARGS` turns on allexport: an `a` in a `-` cluster, or `-o allexport`."""
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--" or not arg.startswith(("-", "+")) or len(arg) == 1:
            break  # positional parameters start here
        if arg.startswith("-") and "a" in arg[1:]:
            return True
        if arg.endswith("o"):
            # `-o NAME` / `+o NAME` (also clustered, `-eo NAME`): the next word is an option name
            if arg.startswith("-") and args[i + 1 : i + 2] == ["allexport"]:
                return True
            i += 1
        i += 1
    return False


# Builtins whose assigned variable is not (statically) the one named: refused outright.
_VARIABLE_WRITING_BUILTINS = frozenset({"let", "getopts"})
_COPROC_REASON = "coproc assigns shell variables (NAME, NAME_PID) the check cannot see"


def _sensitive_var(name: str) -> bool:
    """Whether writing variable `name` changes how later words resolve or run (PATH, HOME,
    CDPATH, IFS, ENV, BASH_ENV, ..., or a loader / interpreter-prefixed name)."""
    return (
        name in _SENSITIVE_LOOP_VARS
        or name.startswith(_SENSITIVE_VAR_PREFIXES)
        or _is_loader_var(name)
    )


def _builtin_reasons(words: list[str]) -> list[str]:
    """Why `set` / `read` / `printf -v` / `mapfile` make a command non-durable (may be empty).

    `set -a` / `set -o allexport` exports everything assigned later; the others write input
    into a variable, which is dangerous when it is a loader variable or PATH.
    """
    words = _unwrap_builtins(words)
    if not words:
        return []
    head, args = words[0], words[1:]
    if head == "set":
        return [_ALLEXPORT_REASON] if _sets_allexport(args) else []
    if head in _VARIABLE_WRITING_BUILTINS:
        # the variable they assign is computed (let / getopts) or fresh (coproc): not tracked
        return [f"{head} assigns shell variables the check cannot see"]
    if head == "wait" and any(
        a.startswith("-") and not a.startswith("--") and "p" in a for a in args
    ):
        return ["wait -p assigns a shell variable the check cannot see"]
    scan = _TARGET_BUILTINS.get(head)
    reasons: list[str] = []
    for target in scan(args) if scan else []:
        name = target.partition("[")[0]
        reason = loader_env_reason(name)
        if reason is None and _sensitive_var(name):
            reason = f"{name} is overwritten by {head}"
        if reason:
            reasons.append(reason)
    return reasons


def _unwrap_builtins(words: list[str]) -> list[str]:
    """Drop leading `builtin` / `command [-p]` so the wrapped builtin can be inspected."""
    i = 0
    while i < len(words) and words[i] in ("builtin", "command"):
        i += 1
        while i < len(words) and words[i] == "-p":
            i += 1
    return words[i:]


def _exported_assignments(words: list[str]) -> list[str]:
    """Operands of export/declare/typeset/local/readonly that can set a loader variable.

    NAME=val / NAME+=val operands count when the variable ends up exported (export, or
    -x on declare/typeset/local), and always for a loader variable or PATH, which are
    normally exported already. A bare NAME operand of a loader variable always counts:
    its value was set earlier or is inherited, so it is unknown.
    """
    words = _unwrap_builtins(words)
    if not words or words[0] not in _DECLARATIONS:
        return []
    flags = [a for a in words[1:] if a.startswith("-") and not _ASSIGN_OR_APPEND_RE.match(a)]
    exported = words[0] == "export" or (
        words[0] in _DECLARES_EXPORTED and any("x" in f for f in flags if not f.startswith("--"))
    )
    found: list[str] = []
    for operand in (a for a in words[1:] if a not in flags):
        name = operand.partition("=")[0].removesuffix("+")
        if operand == name:  # bare NAME
            keep = _is_loader_var(name)
        else:
            keep = bool(_ASSIGN_OR_APPEND_RE.match(operand)) and (
                exported or _is_loader_var(name) or name in ("PATH", "HOME")
            )
        if keep:
            found.append(operand)
    return found


def _leads_with_coproc(words: list[str]) -> bool:
    """Whether `coproc` is the command word (after reserved words / `VAR=val` prefixes)."""
    for word in words:
        if word == "coproc":
            return True
        if word not in _PREFIX and not _ASSIGN_OR_APPEND_RE.match(word):
            return False
    return False


def _strip_reserved(words: list[str], assigns: list[str] | None = None) -> list[str]:
    """Drop reserved words / grouping and leading VAR=val; [] when nothing runs.

    The dropped VAR=val words are appended to `assigns` when given.
    """
    w = list(words)
    while w:
        head = w[0]
        if head in _PREFIX:
            w.pop(0)
            if head == "time":
                while w and w[0] == "-p":
                    w.pop(0)
        elif head in _SKIP:
            return []
        elif head == "function":
            w = w[w.index("{") + 1 :] if "{" in w else []
        elif _ASSIGN_OR_APPEND_RE.match(head):
            if assigns is not None:
                assigns.append(head)
            w.pop(0)
        else:
            break
    return w


# --- analysis --------------------------------------------------------------------


@dataclass(frozen=True)
class ScriptRef:
    """A file (or search) the command depends on.

    kind: file (operand is the path), module (dotted python module), search (first
    existing of `names` in directory `operand`), upward (names searched from
    directory `operand` up to the root).
    """

    operand: str
    bases: tuple[str, ...]
    kind: str = "file"
    names: tuple[str, ...] = ()
    required: bool = True  # a missing file makes the approval unusable
    # False for a runner's manifest/makefile (make, pixi run, ...): pinned for one-shot
    # approvals, but template/verb approvals of the runner stay honoured
    script: bool = True
    # A literal command path may name a large native executable rather than a text script.
    direct_executable: bool = False
    # approve_script (#153): the un-resolved path a bare / trusted-dir head was found at.
    # It is pinned as well as its realpath, so retargeting a link prompts.
    via: str = ""
    # approve_script folder pins (kinds folder | dir | tree): `names` are the source-file
    # suffixes. folder: the directory holding the file `operand`; dir: the directory `operand`
    # (top level only); tree: the directory `operand`, recursively. `packages`: a dir/folder
    # also pins its sub-packages (subdirectories with an __init__.py) recursively.
    packages: bool = False


@dataclass
class Plan:
    refs: list[ScriptRef] = field(default_factory=list)
    unpinnable: bool = False
    reasons: list[str] = field(default_factory=list)
    # issue #98: code-loading environment variables; still pinned, but never reusable
    non_durable: list[str] = field(default_factory=list)
    # realpath -> sha256 of the bytes the risk scans read (see _note_scan); not part of identity
    scanned: dict[str, str] = field(default_factory=dict, compare=False)

    @property
    def blocks_reuse(self) -> bool:
        """Reusable (template/verb) approvals must not cover this command."""
        return self.unpinnable or any(r.script for r in self.refs)


def _literal(text: str) -> bool:
    """Whether `text` is a statically known path (no expansion applies to it)."""
    if not text or any(c in text for c in _UNRESOLVABLE_CHARS):
        return False
    if text.startswith(("<(", ">(")):
        return False
    return not (text.startswith("~") and text != "~" and not text.startswith("~/"))


def _trusted_name(head: str) -> str | None:
    """Bare command name for `head` (no slash, or inside a trusted bin dir), else None."""
    if "/" not in head:
        return head
    if posixpath.dirname(head) in _head_bin_dirs():
        return posixpath.basename(head)
    return None


# Files under these roots are system software: never pinned through head resolution.
_SYSTEM_ROOTS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64")


def _extra_bin_dirs() -> list[str]:
    """The user tool dirs (~/.local/bin, ~/.pixi/bin, ... and the DB-trusted PATH dirs of
    issue #157): the trusted bin dirs that are not system dirs. A PATH entry that is a
    symlink to a DB-trusted dir counts too."""
    dirs = [d for d in trusted_bin_dirs() if d not in TRUSTED_SYSTEM_BIN_DIRS]
    stored = db_extra_dirs()
    if stored:
        dirs.extend(stored)
        dirs.extend(
            os.path.normpath(e)
            for e in spawn_path().split(":")
            if e.startswith("/") and path_entry_real(e) in stored
        )
    return dirs


def _head_bin_dirs() -> list[str]:
    """The dirs whose executables, named by absolute path, count as the bare verb: the
    trusted bin dirs plus the DB-trusted PATH dirs (issue #157), so an absolute head there
    is pinned exactly like a PATH-resolved one, in wrappers and xargs alike."""
    return [*trusted_bin_dirs(), *_extra_bin_dirs()]


def user_tool_head(head: str) -> str | None:
    """The path a bare or trusted-bin-dir head is found at when that is a configured user
    tool dir (~/.local/bin, ...), whatever it links to; None otherwise."""
    if "/" in head:
        candidate: str | None = head if posixpath.dirname(head) in _head_bin_dirs() else None
    else:
        candidate = shutil.which(head, path=spawn_path())
    if candidate is None:
        return None
    candidate = os.path.normpath(candidate)
    return candidate if os.path.dirname(candidate) in _extra_bin_dirs() else None


def resolve_head(head: str) -> str | None:
    """The file a bare or trusted-bin-dir command head runs, if approve_script may pin it.

    Issue #153: such heads emit no ScriptRef (they count as the bare verb). A bare name is
    resolved the way the spawned shell does, on the PATH the executor gives the child.
    The result is kept only when it lies in one of the configured extra bin dirs (not a
    system dir, not the server's own environment) and its realpath is a regular file
    outside the system roots, so /usr/bin tools never become script-approvable.
    """
    candidate = user_tool_head(head)
    if candidate is None:
        return None
    real = os.path.realpath(candidate)
    if any(_is_under(real, root) for root in _SYSTEM_ROOTS) or not _is_regular(real):
        return None
    return candidate


_XARGS_VALUE = frozenset(
    {"-n", "-I", "-P", "-L", "-s", "-d", "-E", "-a", "--max-args", "--replace", "--max-procs"}
    | {"--max-lines", "--delimiter", "--arg-file", "--eof", "--max-chars", "--process-slot-var"}
)
# xargs tails whose work is chosen by stdin (target/task names): never pinnable
_XARGS_RUNNERS = frozenset(
    {"make", "pixi", "uv", "npm", "yarn", "pnpm", "npx", "bunx", "pnpx", "go", "uvx", "pip"}
    | {"pip3", "awk", "gawk", "mawk", "nawk"}
)
_PIXI_VALUE = frozenset(
    {"--manifest-path", "-e", "--environment", "--color", "--pypi-keyring-provider", "--auth-file"}
    | {"--concurrent-solves", "--concurrent-downloads"}
)
_PIXI_GLOBAL_FLAGS = frozenset(
    {"--verbose", "--quiet", "--no-progress", "--help", "-h", "--version", "-V"}
)


_PIXI_RUN_FLAGS = _PIXI_GLOBAL_FLAGS | {
    "--frozen",
    "--locked",
    "--no-lockfile-update",
    "--no-install",
    "--clean-env",
}


def _pixi_unknown_global(args: list[str], flags: frozenset[str] = _PIXI_GLOBAL_FLAGS) -> bool:
    """Whether an option before the pixi subcommand/task is unknown (so it could be misparsed)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" or not a.startswith("-") or a == "-":
            return False
        name, eq, _ = a.partition("=")
        if name in _PIXI_VALUE:
            i += 1 if eq else 2
        elif name in flags or re.fullmatch(r"-(v+|q+)", a):
            i += 1
        else:
            return True
    return False


def _unknown_leading_flag(args: list[str], flags: frozenset[str], values: frozenset[str]) -> bool:
    """Whether an option before the subcommand/script is outside the known boolean/value flags."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" or not a.startswith("-") or a == "-":
            return False
        name, eq, _ = a.partition("=")
        if name in values:
            i += 1 if eq else 2
        elif name in flags:
            i += 1
        else:
            return True
    return False


def _leading_has(args: list[str], targets: frozenset[str], values: frozenset[str]) -> bool:
    """Whether one of the `targets` options appears before the first operand (or `--`)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" or not a.startswith("-") or a == "-":
            return False
        name, eq, val = a.partition("=")
        if name in targets and not (eq and val == "false"):
            return True
        i += 1 if eq or name not in values else 2
    return False


def _scan_flag_values(
    args: list[str], collect: frozenset[str], values: frozenset[str], *, whole: bool
) -> list[tuple[str, str]]:
    """(option, value) of the `collect` options (`--x=v` or `--x v`) up to `--`.

    Without `whole` the scan also stops at the first operand (options before the script).
    """
    got: list[tuple[str, str]] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if not a.startswith("-") or a == "-":
            if not whole:
                break
            i += 1
            continue
        name, eq, val = a.partition("=")
        if name in collect:
            got.append((name, val if eq else (args[i + 1] if i + 1 < len(args) else "")))
        i += 1 if eq or (name not in collect and name not in values) else 2
    return got


_UV_VALUE = frozenset(
    {"--directory", "--project", "--with", "--with-editable", "--with-requirements", "--python"}
    | {"-p", "--package", "--env-file", "--index", "--default-index", "--index-url", "-i"}
    | {"--extra-index-url", "--group", "--extra", "--no-group", "--exclude-newer"}
    | {"--find-links", "-f", "--cache-dir", "--config-file", "--color", "--python-preference"}
    | {"--refresh-package", "--reinstall-package", "--upgrade-package", "-P"}
    | {"--no-extra", "--only-group", "--index-strategy", "--keyring-provider", "--resolution"}
    | {"--prerelease", "--link-mode", "--config-setting", "-C", "--no-build-package"}
    | {"--no-binary-package", "--allow-insecure-host", "--fork-strategy", "--python-platform"}
    | {"--constraints", "-c", "--overrides", "--build-constraints", "-b", "--torch-backend"}
    | {"--no-install-package"}
)
# uv options accepted before `run` / before the script; any other one fails closed
_UV_GLOBAL_VALUE = frozenset(
    {"--color", "--directory", "--project", "--config-file", "--cache-dir"}
    | {"--allow-insecure-host", "--python-preference"}
)
_UV_GLOBAL_FLAGS = frozenset(
    {"-q", "--quiet", "-qq", "-v", "--verbose", "-vv", "-vvv", "--native-tls", "--offline"}
    | {"--no-progress", "--no-config", "-n", "--no-cache", "--preview", "--no-preview"}
    | {"--no-python-downloads", "--managed-python", "--no-managed-python", "-h", "--help"}
    | {"-V", "--version"}
)
_UV_RUN_FLAGS = _UV_GLOBAL_FLAGS | (
    {"--frozen", "--locked", "--no-sync", "--isolated", "--all-extras", "--no-dev", "--dev"}
    | {"--only-dev", "--all-groups", "--no-default-groups", "--all-packages", "--no-project"}
    | {"--no-env-file", "-m", "--module", "-s", "--gui-script", "--exact", "--no-editable"}
    | {"--active", "--no-active", "--no-index", "-U", "--upgrade", "--reinstall", "--refresh"}
    | {"--no-build-isolation", "--no-build", "--no-binary", "--only-binary", "--compile-bytecode"}
    | {"--no-install-project", "--no-install-workspace", "--no-sources", "--inexact"}
    | {"--verify-hashes", "--script"}  # --script is boolean: the next operand is the script
)
# Not allowlisted, so refused: --script-shell, --shell-mode, --node-options, --userconfig,
# --use-yarnrc, --config.* (they change the shell, node binary or config file that runs it)
_NODE_PM_FLAGS = {
    "npm": frozenset(
        {"-s", "--silent", "--workspaces", "-ws", "--if-present", "--ignore-scripts"}
        | {"--include-workspace-root", "-d", "-dd", "-ddd", "--verbose", "-q", "--quiet"}
        | {"--color", "--no-color", "--foreground-scripts", "-h", "--help", "-v", "--version"}
        | {"--json", "--offline", "--prefer-offline", "--prefer-online", "--no-audit"}
        | {"--no-fund", "--production", "--no-progress", "--no-update-notifier", "--audit"}
        | {"--fund", "--update-notifier", "--progress"}
    ),
    "yarn": frozenset(
        {"-s", "--silent", "--verbose", "--offline", "--frozen-lockfile", "--immutable"}
        | {"--json", "--non-interactive", "--no-progress", "--prefer-offline", "--production"}
        | {"--ignore-engines", "--ignore-scripts", "--check-files", "-h", "--help", "-v"}
        | {"--version", "--no-default-rc"}
    ),
    "pnpm": frozenset(
        {"-r", "--recursive", "-w", "--workspace-root", "-s", "--silent", "--if-present"}
        | {"--parallel", "--stream", "--aggregate-output", "--no-bail", "--sort", "--no-sort"}
        | {"--reverse", "--report-summary", "--color", "--no-color", "-h", "--help", "-v"}
        | {"--version", "--offline", "--prefer-offline", "--frozen-lockfile", "--fail-if-no-match"}
        | {"--ignore-scripts", "--ignore-workspace", "--include-workspace-root"}
    ),
}
_NODE_PM_VALUES = {
    "npm": frozenset({"--prefix", "-w", "--workspace", "--registry", "--cache", "--loglevel"}),
    "yarn": frozenset({"--cwd", "--registry", "--network-timeout", "--network-concurrency"}),
    "pnpm": frozenset(
        {"-C", "--dir", "-F", "--filter", "--filter-prod", "--reporter", "--loglevel"}
        | {"--workspace-concurrency", "--resume-from", "--registry"}
    ),
}
_NPM_VALUE = frozenset(_NODE_PM_VALUES["npm"])
# flags npm parses AFTER the script name: the leading allowlist minus whatever selects
# workspaces; --prefix/-w/--workspace are collected and pinned separately
_NPM_ALL_WORKSPACES = frozenset({"--workspaces", "-ws", "--include-workspace-root"})
_NPM_TRAILING_FLAGS = _NODE_PM_FLAGS["npm"] - _NPM_ALL_WORKSPACES
_NPM_TRAILING_VALUE = frozenset({"--loglevel"})
_NPM_SELECT = frozenset({"--prefix", "-w", "--workspace"})
_PNPM_SELECT = frozenset({"-F", "--filter", "--filter-prod"})
_PNPM_RECURSIVE = frozenset({"-r", "--recursive"})
_UV_FILE_FLAGS = frozenset(
    {"--with-requirements", "-c", "--constraints", "--overrides", "--config-file"}
    | {"-b", "--build-constraints"}
)
_UV_ALWAYS_PATH = frozenset({"--find-links", "-f", "--with-editable"})
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".zip")
_UV_PATHISH_FLAGS = frozenset({"--python", "-p", "--with", "--with-editable", "--find-links", "-f"})
_UV_MODULE = frozenset({"-m", "--module"})
_UV_INDEX_FLAGS = frozenset(
    {"--index", "--default-index", "--index-url", "-i", "--extra-index-url"}
)
_UV_SCRIPT_FLAGS = frozenset({"--script", "-s"})
_UV_DIR_FLAGS = frozenset({"--directory", "--project"})
_UV_COLLECT = (
    frozenset({"--directory", "--project", "--env-file"})
    | _UV_FILE_FLAGS
    | _UV_PATHISH_FLAGS
    | _UV_INDEX_FLAGS
)
# uv / pip subcommands that only read or manage state outside the pinned project (#116 PR3)
_UV_PASSIVE = frozenset(
    {"python", "cache", "self", "help", "format", "init"} | {"generate-shell-completion"}
)
_UV_TOOL_PASSIVE = frozenset({"list", "dir", "uninstall", "update-shell"})
_UV_PIP_PASSIVE = frozenset({"list", "show", "freeze", "check", "tree", "uninstall"})
_PIP_PASSIVE = frozenset(
    {"list", "show", "freeze", "check", "uninstall", "cache", "debug", "help", "inspect"}
)
_PIP_CONFIG_PASSIVE = frozenset(
    {"list", "get", "debug"}
)  # the others write config or exec an editor
_PIP_RE = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$")  # pip, pip3, pip3.12
_UV_LOCK_READERS = frozenset({"tree", "export", "version"})  # lock and sync unless --frozen
_UV_PROJECT_SUBS = frozenset({"sync", "build", "lock", "add", "remove", "venv"} | _UV_LOCK_READERS)
_PY_VERSION_RE = re.compile(r"^[A-Za-z0-9<>=!][\w.+@*<>=!,\- ]*$")
_UV_CONFIG_FILES = ("pyproject.toml", "uv.toml")
_UV_PROJECT_FILES = (*_UV_CONFIG_FILES, "uv.lock", "setup.cfg", ".python-version")
_UV_VENV_FILES = (*_UV_CONFIG_FILES, ".python-version")
_UV_RUN_PROJECT_FILES = ("uv.lock", "setup.cfg", ".python-version")  # pyproject/uv.toml: manifest
_UV_NO_PROJECT = frozenset({"--no-project"})
_UV_NO_INSTALL_PROJECT = frozenset({"--no-install-project"})
_BUILD_COMPANIONS = ("build.rs", "CMakeLists.txt", "meson.build")  # native builds a backend runs
_UV_SELECT_FLAGS = frozenset({"--all-packages", "--package", "--workspace"})
_UV_RUN_ONLY = frozenset({"--script", "-s", "-m", "--module", "--gui-script"})
_UV_PROJECT_FLAGS = (_UV_RUN_FLAGS - _UV_RUN_ONLY) | {
    "--dry-run",
    "--check",
    "--sdist",
    "--wheel",
    "--clear",
    "--seed",
    "--allow-existing",
    "--relocatable",
    "--no-readme",
    "--workspace",
    "--no-build-logs",
    "--editable",
    "--raw",
    "--no-hashes",
    "--no-header",
    "--short",
    "--no-dedupe",
    "--outdated",
    "--invert",
    "--show-sizes",
    "--no-emit-project",
    "--no-emit-workspace",
}
_UV_PROJECT_VALUE = (
    _UV_VALUE
    | {"-r", "--requirement", "--requirements", "--out-dir", "-o", "--output-file"}
    | {"--bump", "--output-format", "--format", "--depth", "--prune", "--no-emit-package"}
    | {
        "--bounds",
        "--git",
        "--rev",
        "--tag",
        "--branch",
        "--optional",
        "--python-version",
    }
)
_UV_TOOL_FLAGS = _UV_RUN_FLAGS - _UV_RUN_ONLY
_UV_TOOL_VALUE = _UV_VALUE | {"--from"}
_UV_PIP_FLAGS = _UV_GLOBAL_FLAGS | {
    "--system",
    "--break-system-packages",
    "--user",
    "--no-deps",
    "--reinstall",
    "--refresh",
    "-U",
    "--upgrade",
    "--no-index",
    "--no-build-isolation",
    "--no-build",
    "--exact",
    "--strict",
    "--dry-run",
    "--compile-bytecode",
    "--no-compile-bytecode",
    "--no-sources",
    "--require-hashes",
    "--verify-hashes",
    "--no-verify-hashes",
    "--universal",
    "--no-header",
    "--generate-hashes",
    "--no-annotate",
    "--all-extras",
    "--emit-index-url",
    "--emit-find-links",
    "--no-strip-extras",
    "--no-strip-markers",
    "--emit-build-options",
    "--emit-index-annotation",
}
_UV_PIP_VALUE = (
    _UV_VALUE
    | {"-r", "--requirement", "-e", "--editable", "--target", "--prefix"}
    | {
        "-o",
        "--output-file",
        "--python-version",
        "--no-binary",
        "--only-binary",
        "--no-emit-package",
        "--annotation-style",
        "--constraint",
        "--override",
    }
)
_PIP_FLAGS = frozenset(
    {"-q", "--quiet", "-qq", "-v", "--verbose", "-vv", "-vvv", "--no-color", "--isolated"}
    | {"--disable-pip-version-check", "--no-cache-dir", "--no-input", "--no-deps", "--pre"}
    | {"--upgrade", "-U", "--force-reinstall", "--ignore-installed", "-I", "--use-pep517"}
    | {"--no-build-isolation", "--no-use-pep517", "--require-hashes", "--no-index", "--compile"}
    | {"--no-warn-script-location", "--no-warn-conflicts", "--prefer-binary", "--no-compile"}
    | {"--dry-run", "--ignore-requires-python", "--require-virtualenv", "--user", "--no-clean"}
    | {"--break-system-packages", "--no-python-version-warning", "-h", "--help", "-V"}
    | {"--version", "--check-build-dependencies"}
)
_PIP_VALUE = frozenset(
    {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url"}
    | {"--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--root"}
    | {"--src", "--trusted-host", "--proxy", "--retries", "--timeout", "--cache-dir", "--cert"}
    | {"--exists-action", "--client-cert", "--upgrade-strategy", "--progress-bar", "--log"}
    | {"--root-user-action", "--python-version", "--platform", "--implementation", "--abi"}
    | {"--only-binary", "--no-binary", "-C", "--config-settings", "-d", "--dest", "-w"}
    | {"--wheel-dir"}
)
# options that send the install outside the pinned project (system, target dir, user site)
_PY_NON_DURABLE = frozenset(
    {"--system", "--target", "-t", "--prefix", "--root", "--user", "--break-system-packages"}
    | {"--src"}
)
_PY_REQ_FLAGS = frozenset(
    {"-r", "--requirement", "--requirements", "-c", "--constraint", "--constraints"}
    | {"--overrides", "--override", "-b", "--build-constraints", "--with-requirements"}
)
_PY_ALWAYS_LOCAL = frozenset({"-e", "--editable", "--with-editable", "--git"})
_REQ_FILE_OPTIONS = frozenset({"-r", "--requirement", "-c", "--constraint", "--constraints"})
_REQ_BENIGN_OPTIONS = frozenset(
    {"--no-binary", "--only-binary", "--pre", "--prefer-binary", "--no-index", "--hash"}
    | {"--trusted-host", "--use-feature", "--require-hashes", "--no-deps"}
)
_REQ_MAX_FILES = 32  # requirements files followed per command
_PY_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".zip", ".tar", ".tar.bz2", ".tar.xz", ".egg")
_PY_SCHEME_RE = re.compile(r"[a-z][a-z0-9+.-]*:", re.I)
_PY_EXTRAS_RE = re.compile(r"\[[\w,.\- ]*\]")
# PEP 440 prefix matching: `==1.2.*` / `!=1.*` (a trailing `.*` after a release, only for `==`
# and `!=`; not `===`, `>=`, a bare `*` or `==*`).
_PY_WILDCARD_RE = re.compile(r"((?<![=!<>~])[=!]=\s*[\w!+\-]+(?:\.[\w!+\-]+)*)\.\*(?=[\s,;)]|$)")
_PY_LOCAL_TOOL_KEYS = frozenset({"path", "directory", "editable", "git", "url", "workspace"})
_UV_INDEX_KEYS = frozenset({"index-url", "extra-index-url", "default-index", "url", "index"})
_LOCK_LOCAL_SOURCES = frozenset({"path", "directory", "editable", "virtual"})


def _py_spec_local(spec: str) -> bool:
    """Whether a pip/uv requirement or install argument is code the pins do not cover: a path,
    `.`, an archive, a URL / VCS spec, or a PEP 508 direct reference (`name @ url`)."""
    head = spec.split(";", 1)[0].strip()
    if not head:
        return False
    return (
        "/" in head
        or "\\" in head
        or head.startswith((".", "~"))
        or _PY_SCHEME_RE.match(head) is not None
        or head.lower().endswith(_PY_ARCHIVE_SUFFIXES)
        or ("@" in head and ":" in head.partition("@")[2])
    )


def _spec_literal(spec: str) -> bool:
    """Like `_literal`, but a requirement may carry `[extras]` and a URL its `?query`."""
    plain = _PY_WILDCARD_RE.sub(r"\1", _PY_EXTRAS_RE.sub("", spec))
    if "?" in plain and "://" not in plain:
        return False
    return _literal(plain.replace("?", ""))


def _local_index(value: str) -> bool:
    """A package index given as a `file:` URL or a bare path instead of a remote URL."""
    low = value.strip().lower()
    return low.startswith("file:") or "://" not in low


def _str_list(node: object) -> list[str]:
    return [x for x in node if isinstance(x, str)] if isinstance(node, list) else []


def _source_entry_local(node: object) -> bool:
    if isinstance(node, dict):
        return bool(node.keys() & _PY_LOCAL_TOOL_KEYS)
    return isinstance(node, list) and any(_source_entry_local(n) for n in node)


def _uv_scalar_risk(key: str, value: str) -> str | None:
    """Why a string setting of a uv config table makes the command non-durable, else None."""
    low = value.strip().lower()
    if key in ("find-links", "find_links") and not low.startswith(("http://", "https://")):
        return "find-links names a local directory or file"
    if key in _UV_INDEX_KEYS and _local_index(value):
        return f"{key} names a local index"
    return None


def _uv_pip_system_risk(name: str, node: object) -> str | None:
    """`[pip]` settings that send installs to the system, a prefix or a target directory."""
    if name in ("system", "break-system-packages") and node is True:
        return f"pip.{name} installs outside the pinned project"
    if name in ("target", "prefix") and isinstance(node, str):
        return f"pip.{name} installs outside the pinned project"
    return None


def _is_dep_key(name: str) -> bool:
    return "dependencies" in name or name == "dependency-metadata"


def _uv_conf_risks(conf: dict[str, object]) -> tuple[list[str], list[str]]:
    """(reasons it is non-durable, interpreter paths to pin) for a parsed uv.toml / [tool.uv].

    Each node carries its key and whether it sits under a dependency table (`*dependencies*`,
    `dependency-metadata`) at any depth."""
    reasons: list[str] = []
    pythons: list[str] = []
    stack: list[tuple[str, bool, object]] = [("", False, conf)]
    while stack:
        key, dep, node = stack.pop()
        if isinstance(node, dict):
            for name, child in node.items():
                if name == "sources":
                    entries = child.values() if isinstance(child, dict) else [child]
                    if any(_source_entry_local(e) for e in entries):
                        reasons.append("sources name a path, git, URL or workspace package")
                elif name == "workspace" and isinstance(child, dict) and "members" in child:
                    reasons.append("workspace.members lists local packages")
                elif key == "pip" and (risk := _uv_pip_system_risk(name, child)) is not None:
                    reasons.append(risk)
                else:
                    stack.append((name, dep or _is_dep_key(name), child))
        elif isinstance(node, list):
            stack.extend((key, dep, child) for child in node)
        elif isinstance(node, str):
            if (reason := _uv_scalar_risk(key, node)) is not None:
                reasons.append(reason)
            elif dep and _py_spec_local(node):
                reasons.append("a dependency names local code, a URL or a git repository")
            elif key == "python" and ("/" in node or node.startswith((".", "~"))):
                pythons.append(node)
    return list(dict.fromkeys(reasons)), pythons


def _virtual_project(doc: dict[str, object]) -> bool:
    """A uv project that is not built or installed: `[tool.uv] package = false`, or no
    `[build-system]` (and no `package = true`)."""
    tool = doc.get("tool")
    uv = tool.get("uv") if isinstance(tool, dict) else None
    package = uv.get("package") if isinstance(uv, dict) else None
    return package is False or ("build-system" not in doc and package is not True)


def _table(node: object, *path: str) -> dict[str, object]:
    for key in path:
        node = node.get(key) if isinstance(node, dict) else None
    return node if isinstance(node, dict) else {}


def _hatch_hook_files(doc: dict[str, object]) -> list[str]:
    """Script files hatch's custom build / metadata hooks run (`path =`, default
    hatch_build.py); hatchling loads hatch_build.py from the project root without being asked."""
    hatch = _table(doc, "tool", "hatch")
    tables = [_table(hatch, "build", "hooks"), _table(hatch, "metadata", "hooks")]
    tables += [_table(t, "hooks") for t in _table(hatch, "build", "targets").values()]
    out = ["hatch_build.py"]
    for hooks in tables:
        path = _table(hooks, "custom").get("path")
        if isinstance(path, str) and path:
            out.append(path)
    return list(dict.fromkeys(out))


def _build_hook_risks(doc: dict[str, object]) -> list[str]:
    """In-tree build code a pyproject.toml declares: hooks, custom commands, extensions."""
    out: list[str] = []
    hatch = _table(doc, "tool", "hatch")
    targets = _table(hatch, "build", "targets")
    if (
        _table(hatch, "build", "hooks")
        or _table(hatch, "metadata", "hooks")
        or any(_table(t, "hooks") for t in targets.values())
    ):
        out.append("[tool.hatch] declares build or metadata hooks")
    setuptools = _table(doc, "tool", "setuptools")
    dynamic = _table(setuptools, "dynamic")
    if {"cmdclass", "ext-modules", "ext_modules"} & setuptools.keys() or any(
        "attr" in _table(v) for v in dynamic.values()
    ):
        out.append("[tool.setuptools] declares cmdclass, extensions or an attr import")
    pdm = _table(doc, "tool", "pdm", "build")
    if {"setup-script", "run-setuptools"} & pdm.keys():
        out.append("[tool.pdm.build] runs a setup script")
    if "build" in _table(doc, "tool", "poetry"):
        out.append("[tool.poetry] declares a build script")
    tool = _table(doc, "tool")
    if {"scikit-build", "maturin"} & tool.keys():
        out.append("[tool.scikit-build] / [tool.maturin] builds native code")
    return out


def _pyproject_risks(doc: dict[str, object]) -> list[str]:
    """Reasons a build of this pyproject.toml runs code that is not pinned."""
    out: list[str] = []
    build = doc.get("build-system")
    if isinstance(build, dict):
        if "backend-path" in build:
            out.append("[build-system] backend-path names in-tree build code")
        if any(_py_spec_local(r) for r in _str_list(build.get("requires"))):
            out.append("[build-system] requires names local code, a URL or a git repository")
    specs: list[str] = []
    project = doc.get("project")
    if isinstance(project, dict):
        specs += _str_list(project.get("dependencies"))
        optional = project.get("optional-dependencies")
        for group in optional.values() if isinstance(optional, dict) else ():
            specs += _str_list(group)
    groups = doc.get("dependency-groups")
    for group in groups.values() if isinstance(groups, dict) else ():
        specs += _str_list(group)
    if any(_py_spec_local(s) for s in specs):
        out.append("a dependency names local code, a URL or a git repository")
    return out


def _lock_risks(doc: dict[str, object]) -> list[str]:
    """Reasons a uv.lock resolves something that is not a registry package (the project itself,
    `editable = "."` / `virtual = "."`, is the pinned project)."""
    packages = doc.get("package")
    out: list[str] = []
    for pkg in packages if isinstance(packages, list) else ():
        source = pkg.get("source") if isinstance(pkg, dict) else None
        for key, value in source.items() if isinstance(source, dict) else ():
            local_registry = key == "registry" and (
                not isinstance(value, str) or _local_index(value)
            )
            if (
                key in ("git", "url")
                or local_registry
                or (key in _LOCK_LOCAL_SOURCES and value != ".")
            ):
                out.append(f"has a {key} source")
    return list(dict.fromkeys(out))


def _opt_scan(
    args: list[str], flags: frozenset[str], values: frozenset[str], *, stop: bool
) -> tuple[list[tuple[str, str]], list[str]] | None:
    """(options as (name, value), operands) of a uv/pip command line; None for an option outside
    the allowlists. `stop` ends the options at the first operand (the rest are operands)."""
    opts: list[tuple[str, str]] = []
    operands: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            operands += args[i + 1 :]
            break
        if not a.startswith("-") or a == "-":
            if stop:
                operands += args[i:]
                break
            operands.append(a)
            i += 1
            continue
        name, eq, val = a.partition("=")
        if name in values:
            if not eq and i + 1 >= len(args):
                return None
            opts.append((name, val if eq else args[i + 1]))
            i += 1 if eq else 2
        elif name in flags:
            opts.append((name, ""))
            i += 1
        elif not a.startswith("--") and a[:2] in values:  # `-rreq.txt`
            opts.append((a[:2], a[2:]))
            i += 1
        else:
            return None
    return opts, operands


def _dir_values(opts: list[tuple[str, str]], flag: str) -> list[str]:
    return [value for name, value in opts if name == flag]


def _python_flag_values(args: list[str]) -> list[str]:
    """Values of `--python X` / `--python=X` / `-p X` / `-pX` among raw uv arguments."""
    out: list[str] = []
    for i, a in enumerate(args):
        if a in ("--python", "-p") and i + 1 < len(args):
            out.append(args[i + 1])
        elif a.startswith("--python="):
            out.append(a.partition("=")[2])
        elif a.startswith("-p") and not a.startswith("--") and len(a) > 2:
            out.append(a[2:])
    return out


def _req_lines(text: str) -> list[str]:
    """The logical lines of a requirements file: continuations joined, comments dropped. As in
    pip's join_lines, a comment line is never continued."""
    joined: list[str] = []
    pending: list[str] = []
    for raw in text.splitlines():
        comment = raw.lstrip().startswith("#")
        if raw.endswith("\\") and not comment:
            pending.append(raw.strip("\\"))
            continue
        joined.append("".join([*pending, " " + raw if comment else raw]))
        pending = []
    if pending:
        joined.append("".join(pending))
    lines = (re.sub(r"(^|\s)#.*$", "", line).strip() for line in joined)
    return [line for line in lines if line]


_REQ_CODING_RE = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")


def _req_encoding_risk(text: str) -> bool:
    """A declared source encoding (pip honours it) or a non-ASCII character before the first
    option line: the file may be decoded differently by the installer."""
    lines = text.splitlines()
    if any(_REQ_CODING_RE.match(line) for line in lines[:2]):
        return True
    for line in lines:
        if line.lstrip().startswith("-"):
            return False
        if not line.isascii():
            return True
    return False


def _req_option(line: str) -> tuple[str, str]:
    """(option, value) of a requirements-file option line (`-r f`, `--index-url=u`, `-e./x`)."""
    if line.startswith("--"):
        m = re.match(r"(--[^\s=]+)(?:\s*=\s*|\s+)?(.*)$", line)
        return (m.group(1), m.group(2).strip()) if m else (line, "")
    return line[:2], line[2:].strip()


_NPM_RUN = frozenset(
    {"run", "run-script", "rum", "urn", "test", "t", "tst", "start", "stop", "restart"}
)
_PM_VALUE = _NODE_PM_VALUES["yarn"] | _NODE_PM_VALUES["pnpm"] | {"--prefix"}
_PM_NON_RUN = frozenset(
    {"remove", "rm", "init", "config", "cache", "info", "why", "list", "ls", "unlink", "versions"}
    | {"outdated", "audit", "global", "workspaces", "login", "logout", "owner", "team", "tag"}
    | {"bin", "autoclean", "check", "licenses", "node", "set", "plugin", "dlx", "exec"}
    | {"create", "prune", "fetch", "store", "env", "patch", "root"}
)
# Subcommands that fetch dependencies and run package.json lifecycle scripts (#116): they pin
# package.json, the lockfile and the project config like a run, and a local file:/link: dependency
# makes them non-durable. A bare `yarn` / `pnpm` is an install.
_PM_INSTALL = frozenset(
    {"install", "i", "ci", "add", "rebuild", "pack", "publish", "version", "update", "up"}
    | {"upgrade", "dedupe", "link", "import", "patch-commit", "install-test", "it", "rb"}
    | {"remove", "rm", "uninstall", "un", "prune", "fetch"}
)
_NPM_INSTALL = _PM_INSTALL | frozenset(
    {"in", "ins", "inst", "insta", "instal", "isnt", "isntall", "clean-install", "cit"}
    | {"install-ci-test", "udpate", "ddp", "find-dupes", "ln", "r", "unlink"}
)
# subcommands that run arbitrary code (create-* packages, a shell, an editor) and are unpinnable
_PM_EXEC_LIKE = {
    "npm": frozenset({"init", "create", "innit", "explore", "edit"}),
    "yarn": frozenset({"create"}),
    "pnpm": frozenset({"create", "recursive", "m", "multi"}),
    "bun": frozenset({"create", "pm"}),
}
_BUN_INSTALL = _PM_INSTALL - {"upgrade"}
# options that swap the shell, node binary or config file a lifecycle script runs with
_PM_CONFIG_FLAGS = frozenset(
    {"--script-shell", "--shell-mode", "--node-options", "--userconfig", "--globalconfig"}
    | {"--use-yarnrc", "--config", "--npmrc"}
)
_PM_DIR_FLAGS = frozenset({"--prefix", "--cwd", "--dir", "-C"})
_PM_CONFIG_FILES = {
    "npm": (".npmrc",),
    "yarn": (".yarnrc.yml", ".yarnrc", ".npmrc"),
    "pnpm": (".npmrc", "pnpm-workspace.yaml"),
    "bun": ("bunfig.toml",),
}
_PM_SCRIPT_FILES = {"pnpm": (".pnpmfile.cjs", ".pnpmfile.mjs")}
_PM_LOCKFILES = {
    "npm": ("package-lock.json", "npm-shrinkwrap.json"),
    "yarn": ("yarn.lock",),
    "pnpm": ("pnpm-lock.yaml",),
    "bun": ("bun.lock", "bun.lockb"),
}
_PKG_DEP_KEYS = frozenset(
    {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}
    | {"bundledDependencies", "bundleDependencies", "overrides", "resolutions"}
    | {"patchedDependencies"}
)
_LOCAL_SPEC_PREFIXES = ("file:", "link:", "portal:", "git+file:", "./", "../", "/", "~/")
_LOCAL_ARCHIVE_SUFFIXES = (".tgz", ".tar.gz", ".tar")
_PM_MAX_LEVELS = 8  # ancestor directories (the anchor included) searched for the repository root
_NPMRC_PATH_KEYS = frozenset({"script-shell", "onload-script", "git", "shell"})
_NPMRC_REFUSED_KEYS = frozenset({"globalconfig", "userconfig", "prefix"})
_NODE_OPTION_FLAGS = frozenset({"--require", "-r", "--import", "--loader", "--experimental-loader"})
_NODE_OPTION_PATH_PREFIXES = ("./", "../", "/", "~/")
_YAML_KEY_RE = re.compile(
    r"""^(?P<key>"[^"]*"|'[^']*'|[^\s:#'"&*!|>{\[][^:#]*?)\s*:(?:\s+(?P<val>.*))?$"""
)
_YARN1_PATH_RE = re.compile(r"""^\s*yarn-path\s+("[^"]*"|'[^']*'|\S+)\s*$""")


def _yaml_scalar(value: str) -> str | None:
    """A plain or simply quoted YAML scalar; None for anything the subset refuses
    (anchor, alias, tag, flow collection, block scalar, escapes, unterminated quote)."""
    value = value.strip()
    if not value or value.startswith("#"):
        return ""
    if value[0] in "&*!|>{[%@`":
        return None
    if value[0] in "\"'":
        end = value.find(value[0], 1)
        if end < 0 or "\\" in value[:end]:
            return None
        rest = value[end + 1 :].strip()
        return value[1:end] if not rest or rest.startswith("#") else None
    return value.split(" #")[0].strip()


def _yarnrc_paths(text: str) -> list[str] | None:
    """Literal `yarnPath` and `plugins` path values of a .yarnrc.yml (a line-regex YAML subset).

    None (unpinnable) for multiple documents, tabs, anchors/aliases/merge keys, flow or block
    scalars, or a `yarnPath`/`plugins` value that is not a plain scalar or block list.
    """
    if text.startswith("﻿"):
        return None  # a BOM hides the first key from a line scan but not from the YAML parser
    paths: list[str] = []
    in_plugins = False
    started = False
    seen_key = False
    for raw in text.splitlines():
        if "\t" in raw:
            return None
        body = raw.strip()
        if not body or body.startswith("#"):
            continue
        if raw.startswith(("---", "...", "%")):
            if raw.startswith("---") and not started and not raw[3:].strip():
                started = True
                continue
            return None
        started = True
        indent = len(raw) - len(raw.lstrip(" "))
        if not seen_key and indent:
            return None  # an indented first key sets the document's indent: not scanned
        seen_key = True
        is_item = body == "-" or body.startswith("- ")
        if indent == 0 and not is_item:
            in_plugins = False
        if is_item:
            indent += 1  # a list item is never a top-level key
            body = body[1:].strip()
            if not body:
                continue
        if body.startswith("<<") or body.startswith("? "):
            return None
        match = _YAML_KEY_RE.match(body)
        if match is None:
            scalar = _yaml_scalar(body)
            if scalar is None:
                return None
            if in_plugins and scalar:
                paths.append(scalar)
            continue
        key = match["key"].strip("\"'")
        value = _yaml_scalar(match["val"] or "")
        if value is None:
            return None
        if indent == 0 and key == "yarnPath":
            if not value:
                return None
            paths.append(value)
        elif indent == 0 and key == "plugins":
            if value:
                return None
            in_plugins = True
        elif in_plugins and key == "path":
            if not value:
                return None
            paths.append(value)
    return paths


def _yarn1_paths(text: str) -> list[str]:
    """The `yarn-path` value of a classic .yarnrc."""
    found = (_YARN1_PATH_RE.match(line) for line in text.splitlines())
    return [m[1].strip("\"'") for m in found if m]


def _npmrc_entries(text: str) -> list[tuple[str, str]] | None:
    """(key, value) of every `key=value` line of an .npmrc (ini: `;`/`#` comments, quoted values).

    Keys are lower-cased with `_` as `-`. None for a section header or a quote the line scan
    cannot follow (unterminated, or with an escape).
    """
    out: list[tuple[str, str]] = []
    for raw in text.removeprefix("﻿").splitlines():
        line = raw.strip()
        if not line or line[0] in ";#":
            continue
        if line[0] == "[":
            return None
        key, eq, value = line.partition("=")
        if not eq:
            continue
        value = value.strip()
        if value[:1] in ("'", '"'):
            end = value.find(value[0], 1)
            if end < 0 or "\\" in value[:end]:
                return None
            value = value[1:end]
        else:
            value = re.split(r"[;#]", value, maxsplit=1)[0].strip()
        out.append((key.strip().lower().replace("_", "-").removesuffix("[]"), value))
    return out


def _node_option_targets(value: str) -> list[str] | None:
    """The files `--require/-r/--import/--loader/--experimental-loader` of a node-options value
    name (`--flag=x` and `--flag x`); None when the value cannot be split."""
    try:
        words = shlex.split(value)
    except ValueError:
        return None
    out: list[str] = []
    i = 0
    while i < len(words):
        name, eq, target = words[i].partition("=")
        i += 1
        if name not in _NODE_OPTION_FLAGS:
            continue
        if not eq:
            target = words[i] if i < len(words) else ""
            i += 1
        out.append(target)
    return out


@dataclass(frozen=True)
class _PnpmWorkspace:
    pnpmfile: str | None = None
    packages: bool = False
    local_catalog: bool = False


def _catalog_value_local(body: str) -> bool | None:
    """Whether a line under `catalog:`/`catalogs:` carries a local spec; None if unparseable."""
    item = body[1:].strip() if body.startswith("-") else body
    match = _YAML_KEY_RE.match(item)
    scalar = _yaml_scalar(match["val"] or "" if match else item)
    return None if scalar is None else _local_spec(scalar)


def _pnpm_workspace(text: str) -> _PnpmWorkspace | None:
    """A line scan of pnpm-workspace.yaml for `pnpmfile:`, `packages:` and local catalog specs.

    None for a BOM, tabs, extra documents, anchors/aliases/merge keys, or a flow/block value of
    `pnpmfile`/`catalog`/`catalogs` that the scan cannot follow.
    """
    if text.startswith("﻿"):
        return None
    pnpmfile: str | None = None
    packages = local = started = seen_key = False
    section = ""
    for raw in text.splitlines():
        body = raw.strip()
        if "\t" in raw:
            return None
        if not body or body.startswith("#"):
            continue
        if raw.startswith(("---", "...", "%")):
            if not (raw.startswith("---") and not started and not raw[3:].strip()):
                return None
            started = True
            continue
        started = True
        if not seen_key and raw[0] == " ":
            return None  # an indented first key sets the document's indent: not scanned
        seen_key = True
        if body.startswith(("<<", "? ")):
            return None
        if raw[0] != " " and not body.startswith("-"):  # a top-level key
            match = _YAML_KEY_RE.match(body)
            section = match["key"].strip("\"'") if match else ""
            packages = packages or section == "packages"
            if match is None or section not in ("pnpmfile", "catalog", "catalogs"):
                continue
            value = _yaml_scalar(match["val"] or "")
            if value is None or (section == "pnpmfile" and not value):
                return None
            if section == "pnpmfile":
                pnpmfile = value
            local = local or _local_spec(value)
        elif section in ("catalog", "catalogs"):
            found = _catalog_value_local(body)
            if found is None:
                return None
            local = local or found
    return _PnpmWorkspace(pnpmfile, packages, local)


def _pm_ancestors(anchor: str, home: str) -> list[str] | None:
    """`anchor` and its ancestors up to the first one holding `.git` (a file or directory),
    stopping before `home` (never including it) or at the filesystem root; None when none is
    reached in time, or when the anchor is `home` or one of its ancestors without a `.git`."""
    out: list[str] = []
    cur = anchor
    home_root = home.rstrip("/") + "/"
    for _ in range(_PM_MAX_LEVELS):
        if out and cur == home:
            return out  # reached $HOME from below: never pin it or anything above
        has_git = os.path.lexists(posixpath.join(cur, ".git"))
        if not out and not has_git and home_root.startswith(cur.rstrip("/") + "/"):
            return None  # the anchor is $HOME or above it, with no repository root
        out.append(cur)
        parent = posixpath.dirname(cur)
        if has_git or parent == cur:
            return out
        cur = parent
    return out if cur == home else None


def _config_target(level: str, target: str) -> str | None:
    """A config-named path made absolute with its directory part resolved physically (a
    symlinked directory or `link/..` points where the OS would); None when it names no file."""
    head, tail = posixpath.split(posixpath.join(level, os.path.expanduser(target)))
    if tail in ("", ".", ".."):
        return None
    return posixpath.join(os.path.realpath(head), tail)


def _local_spec(spec: object) -> bool:
    return isinstance(spec, str) and spec.strip().lower().startswith(_LOCAL_SPEC_PREFIXES)


_REMOTE_SPEC_RE = re.compile(
    r"^(?:[a-z][a-z0-9+.-]*://|(?:https?|git|ssh|github|gitlab|bitbucket|gist|git\+[a-z]+):)", re.I
)


def _remote_spec(spec: str) -> bool:
    """A URL or git spec (scheme, `#ref`, `.git`): its payload is fetched, not pinned."""
    return _REMOTE_SPEC_RE.match(spec) is not None or "#" in spec or spec.lower().endswith(".git")


def _github_shorthand(arg: str) -> bool:
    """`user/repo` or `name@user/repo`: npm fetches it from GitHub (`@scope/x` and an
    `alias@npm:@scope/x` spec carry a scope or a scheme, so they do not match)."""
    return "/" in arg and ":" not in arg and not arg.startswith("@")


def _local_positional(arg: str) -> bool:
    """Whether an install argument names code that is not bound by a pin: a local path,
    file:/link: spec (also behind a `name@` alias), `.`, a tarball, or a remote URL / git /
    GitHub spec."""
    arg = arg.strip()
    at = arg.find("@", 1)
    spec = arg[at + 1 :] if at > 0 else arg
    return (
        _local_spec(arg)
        or _local_spec(spec)
        or spec in (".", "..")
        or spec.lower().endswith(_LOCAL_ARCHIVE_SUFFIXES)
        or _remote_spec(arg)
        or _remote_spec(spec)
        or _github_shorthand(arg)
    )


_LOCKFILE_LOCAL_RE = re.compile(
    r"(?<![\w.-])(?:file|link|portal|patch|git\+file):|\btype:\s*directory\b|\bdirectory:",
    re.I,
)
_LOCKFILE_SPEC_KEYS = frozenset({"resolved", "version"})


def _walk_lockfile(node: object, in_deps: bool) -> bool:
    """Whether a parsed package-lock/shrinkwrap names local code: a `file:`/`link:` resolved or
    version, a `link: true` entry, or a local spec in a dependency-like position."""
    if isinstance(node, dict):
        if node.get("link") is True:
            return True
        return any(
            (name in _LOCKFILE_SPEC_KEYS and _local_spec(child))
            or _walk_lockfile(child, in_deps or name in _PKG_DEP_KEYS)
            for name, child in node.items()
        )
    if isinstance(node, list):
        return any(_walk_lockfile(child, in_deps) for child in node)
    return in_deps and _local_spec(node)


def _lockfile_local(name: str, data: bytes) -> bool | None:
    """Whether a lockfile resolves a dependency to local code the package.json does not name;
    None when it cannot be read (a JSON lockfile that does not parse)."""
    if not data.strip():
        return False
    if name.endswith(".json"):
        try:
            return _walk_lockfile(json.loads(data), False)
        except (ValueError, RecursionError):
            return None
    return _LOCKFILE_LOCAL_RE.search(data.decode("utf-8", "replace")) is not None


def _is_global_install(args: list[str]) -> bool:
    """Whether `-g`/`--global`/`--location=global` (also inside a short cluster such as `-gD`)
    is among the options; the payload then goes to the global prefix, which no pin covers."""
    for i, a in enumerate(args):
        name, eq, val = a.partition("=")
        if name in ("--global", "-g"):
            return not (eq and val == "false")
        if name == "--location":
            nxt = val if eq else (args[i + 1] if i + 1 < len(args) else "")
            if nxt == "global":
                return True
        elif a.startswith("-") and not a.startswith("--") and len(a) > 2 and "g" in a[1:]:
            return True
    return False


_NPM_ABBREV_RUN = _NPM_RUN | {"run-script"}
_NPM_ABBREV_EXEC = frozenset({"exec"})
_NPM_ABBREV_NAMES = _NPM_INSTALL | _NPM_ABBREV_RUN | _PM_EXEC_LIKE["npm"] | _NPM_ABBREV_EXEC


def _npm_command(sub: str) -> str | None:
    """npm accepts any unique prefix of a command name (`uninst`, `exe`, `tes`). The exact name
    for a known one, else the canonical command the prefix may mean; None when it may be an
    exec-like command (unpinnable). A prefix of install-family names is read as an install."""
    if sub in _NPM_ABBREV_NAMES or not sub or sub.startswith("-"):
        return sub
    hits = {n for n in _NPM_ABBREV_NAMES if n.startswith(sub)}
    if not hits:
        return sub
    if hits & _PM_EXEC_LIKE["npm"] or (hits & _NPM_ABBREV_EXEC and hits - _NPM_ABBREV_EXEC):
        return None
    if hits & _NPM_INSTALL:
        return "install"
    if hits & _NPM_ABBREV_EXEC:
        return "exec"
    return "run" if hits & {"run", "run-script"} else min(hits)


def _walk_local_specs(node: object, label: str, in_deps: bool, out: list[str]) -> None:
    if isinstance(node, dict):
        for name, child in node.items():
            _walk_local_specs(child, f"{label} {name!r}", in_deps or name in _PKG_DEP_KEYS, out)
    elif isinstance(node, list):
        for i, child in enumerate(node):
            _walk_local_specs(child, f"{label}[{i}]", in_deps, out)
    elif in_deps and _local_spec(node):
        out.append(f"{label} is {node!r}: an install runs its local code")


def _pkg_install_risks(data: bytes) -> list[str] | None:
    """Why an install of this package.json is not repeatable: a local-path spec (file:, link:,
    portal:, git+file:, ./, ../, /, ~/) in any dependency-like position, or a `workspaces`
    field (member manifests are not modelled). None when it is not a JSON object."""
    try:
        pkg = json.loads(data)
        if not isinstance(pkg, dict):
            return None
        out: list[str] = []
        for name, child in pkg.items():
            _walk_local_specs(child, name, name in _PKG_DEP_KEYS or name == "pnpm", out)
    except (ValueError, RecursionError):
        return None
    if "workspaces" in pkg:
        out.append("has a `workspaces` field: the member manifests are not modelled")
    return out


_PM_EXEC = frozenset({"exec", "dlx", "x", "node"})
_PM_RUN_BIN = frozenset({"run", "run-script", "rum", "urn"})
_EXEC_VALUE = frozenset(
    {"-p", "--package", "-w", "--workspace", "--prefix", "--registry", "--cache", "--userconfig"}
)
_BUN_VALUE = _BUN_LONG_VALUE | {"-r", "-d", "-l", "-c", "-e", "-p", "--eval", "--print"}
_BUN_UNPIN = frozenset({"--cwd", "--config", "-c", "--env-file", "--tsconfig-override"})
_BUN_PASSIVE = (
    (_PM_NON_RUN - {"exec"})
    | (_PM_INSTALL - _BUN_INSTALL)
    | {"build", "pm", "repl", "upgrade", "completions", "help"}
)
# bun/deno options accepted before the subcommand or script; any other one fails closed
_BUN_FLAGS = frozenset(
    {"--watch", "--hot", "--smol", "--bun", "-b", "--silent", "--no-install", "--prefer-offline"}
    | {"--prefer-latest", "--no-addons", "--no-clear-screen", "--no-macros", "--if-present"}
    | {"--no-summary", "--verbose", "--install", "-h", "--help", "-v", "--version", "--revision"}
)
_DENO_GLOBAL_FLAGS = frozenset({"-h", "--help", "-V", "--version", "-q", "--quiet", "--no-color"})
_DENO_GLOBAL_VALUE = frozenset({"-L", "--log-level"})
_BUN_INLINE = frozenset({"-e", "--eval", "-p", "--print"})
_BUN_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
# deno subcommands that do not run a script given on the command line
_DENO_PASSIVE = frozenset(
    {"fmt", "lint", "check", "info", "install", "uninstall", "upgrade"}
    | {"compile", "cache", "doc", "init", "add", "remove", "outdated", "completions", "help"}
    | {"types", "publish", "lsp", "clean", "coverage", "vendor", "create"}
)
# deno run/eval options; an unknown one could swallow the script operand, so it fails closed
_DENO_FLAGS = frozenset(
    {"-q", "--quiet", "--no-check", "--check", "--no-prompt", "-A", "--allow-all", "--no-remote"}
    | {"--cached-only", "--no-npm", "--no-lock", "--reload", "-r", "--watch", "--unstable"}
    | {"--no-clear-screen", "--no-config", "-p", "--print"}
)
_DENO_PREFIXES = ("--allow-", "--deny-", "--unstable-")
_DENO_VALUE = frozenset(
    {"--config", "-c", "--import-map", "--cert", "--location", "--seed", "--ext"}
)
_DENO_FILE_FLAGS = frozenset({"--config", "-c", "--import-map"})


def _bun_has_inline(args: list[str]) -> bool:
    """Whether an option before the first positional is an inline-code flag (-e/-p/--eval/--print)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--" or not a.startswith("-") or a == "-":
            return False
        name, eq, _ = a.partition("=")
        if name in _BUN_INLINE:
            return True
        i += 2 if name in _BUN_VALUE and not eq else 1
    return False


def _deno_options(args: list[str]) -> tuple[list[str], list[str], bool]:
    """(files of --config/--import-map, operands, unknown option) of the args after run/eval."""
    files: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return files, args[i + 1 :], False
        if not a.startswith("-") or a == "-":
            break
        name, eq, val = a.partition("=")
        if name in _DENO_VALUE:
            value = val if eq else (args[i + 1] if i + 1 < len(args) else "")
            if name in _DENO_FILE_FLAGS:
                files.append(value)
            i += 1 if eq else 2
        elif name in _DENO_FLAGS or name.startswith(_DENO_PREFIXES):
            i += 1
        else:
            return files, [], True
    return files, args[i:], False


# Heads that only read/transform data or manage packages: an interpreter name among their
# arguments is data, not a command to run (rule 7: unknown heads fail closed otherwise).
_DATA_HEADS = frozenset(
    {"echo", "printf", "cat", "grep", "egrep", "fgrep", "rg", "ls", "which", "type", "whereis"}
    | {"man", "file", "stat", "wc", "head", "tail", "diff", "cmp", "sort", "uniq", "cut", "tr"}
    | {"jq", "less", "more", "tee", "test", "[", "[[", "read", "true", "false", "pwd", "date"}
    | {"git", "conda", "mamba", "apt", "apt-get", "dpkg", "brew", "cargo", "gh"}
    | {"rm", "cp", "mv", "mkdir", "rmdir", "touch", "chmod", "chown", "ln", "kill", "pkill"}
    | {"pgrep", "ps", "mkfifo", "tar", "curl", "wget", "export", "unset", "set", "declare"}
    | {"local", "readonly", "typeset", "return", "exit", "sleep", "id", "whoami", "hostname"}
    | {"uname", "df", "du", "basename", "dirname", "realpath", "readlink", "printenv", "tput"}
)
_RUNNER_NAMES = frozenset(
    {"awk", "gawk", "mawk", "nawk", "sed", "make", "pixi", "uv", "npm", "npx", "bunx", "pnpx"}
    | {"yarn", "pnpm", "find", "xargs", "eval", "source", ".", "go", "uvx", "pip", "pip3", "pipx"}
)


# Unlisted heads that run another command (or a command string) given as an argument.
_LAUNCHER_HEADS = frozenset(
    {"tmux", "screen", "script", "watch", "parallel", "ssh", "su", "runuser", "chroot", "unshare"}
    | {"nsenter", "firejail", "bwrap", "dbus-run-session", "xvfb-run", "strace", "ltrace"}
    | {"fakeroot", "busybox", "trap", "alias", "at", "batch"}
)


def _command_flag_values(args: list[str]) -> list[str]:
    """Values of `-c X` / `--command X` / `--command=X` arguments."""
    out: list[str] = []
    for i, a in enumerate(args):
        if a in ("-c", "--command") and i + 1 < len(args):
            out.append(args[i + 1])
        elif a.startswith("--command="):
            out.append(a.split("=", 1)[1])
    return out


def _names_launcher(word: str) -> bool:
    """Whether `word` (or the value of `NAME=value`) is an interpreter/runner/wrapper name."""
    candidates = [word, word.split("=", 1)[1]] if "=" in word else [word]
    for cand in candidates:
        if cand == ".":
            continue  # only the source builtin as a command head; as an argument it is a path
        name = posixpath.basename(cand)
        if (
            _family(name) is not None
            or name in _RUNNER_NAMES
            or name in _WRAPPERS
            or _PIP_RE.match(name)
        ):
            return True
    return False


def _split_runner(
    args: list[str], value_flags: frozenset[str], collect: frozenset[str]
) -> tuple[str | None, list[str], list[tuple[str, str]]]:
    """(subcommand, args after it, collected (flag, value) pairs) for a runner CLI."""
    got: list[tuple[str, str]] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if not a.startswith("-") or a == "-":
            break
        name, eq, val = a.partition("=")
        if name in collect or name in value_flags:
            value = val if eq else (args[i + 1] if i + 1 < len(args) else "")
            if name in collect:
                got.append((name, value))
            i += 1 if eq else 2
        else:
            i += 1
    if i >= len(args):
        return None, [], got
    return args[i], args[i + 1 :], got


def _prog_files(
    args: list[str],
    value_flags: str,
    attached_flags: str = "",
    file_flag: str = "f",
    long_file: str = "--file",
) -> list[str]:
    """Files named by `-f FILE` / `--file=FILE` of awk / sed (or gawk `-i` / `--include`)."""
    files: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name == long_file:
                files += [val] if eq else args[i + 1 : i + 2]
                i += 1 if eq else 2
            else:
                i += 1
            continue
        if not a.startswith("-") or a == "-":
            i += 1
            continue
        step = 1
        for pos, ch in enumerate(a[1:]):
            rest = a[pos + 2 :]
            if ch == file_flag:
                files += [rest] if rest else args[i + 1 : i + 2]
                step = 1 if rest else 2
                break
            if ch in value_flags:
                step = 1 if rest else 2
                break
            if ch in attached_flags:
                break
        i += step
    return files


def _make_options(args: list[str]) -> tuple[list[str], list[str]]:
    """(makefiles from -f/--file/--makefile, directories from -C/--directory) of a make call."""
    files: list[str] = []
    dirs: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            break
        step, key, val = 1, "", ""
        if a in ("-f", "--file", "--makefile", "-C", "--directory"):
            key = "C" if a in ("-C", "--directory") else "f"
            val, step = (args[i + 1] if i + 1 < len(args) else ""), 2
        elif a.startswith(("--file=", "--makefile=", "--directory=")):
            key = "C" if a.startswith("--directory=") else "f"
            val = a.split("=", 1)[1]
        elif a.startswith("-") and not a.startswith("--") and len(a) > 1:
            for pos, ch in enumerate(a[1:]):
                rest = a[pos + 2 :]
                if ch in "fC":
                    key, val = ch, rest or (args[i + 1] if i + 1 < len(args) else "")
                    step = 1 if rest else 2
                    break
                if ch in "Ilow":
                    step = 1 if rest else 2
                    break
        if key == "C":
            dirs.append(val)
        elif key == "f":
            files.append(val)
        i += step
    return files, dirs


_PY_SUFFIXES = (".py", ".pyc", ".pth", ".so")
_NODE_SUFFIXES = (".js", ".mjs", ".cjs", ".json")  # package.json is a .json file
_FOLDER_SUFFIXES = {
    "python": _PY_SUFFIXES,
    "node": _NODE_SUFFIXES,
    "bun": (*_NODE_SUFFIXES, ".ts", ".tsx", ".jsx", ".mts", ".cts"),
    "deno": (*_NODE_SUFFIXES, ".ts", ".tsx", ".jsx", ".mts", ".cts"),
    "ruby": (".rb", ".so"),
    "lua": (".lua", ".so"),
    "r": (".R", ".r", ".so"),
    "php": (".php", ".inc", ".phtml"),
}
_SHELL_SUFFIXES = (".sh",)
_PERL_SUFFIXES = (".pl", ".pm", ".pmc", ".so")
_FISH_SUFFIXES = (".fish",)
_MAX_SOURCED = 16  # files scanned for `source` / `.` per script
_SHELL_SOURCE_RE = re.compile(
    r"(?:^|[;&|({!]|\b(?:then|do|else|elif)\b)[ \t]*(?P<kw>source|\.)(?=[ \t])[ \t]*"
    r"(?P<arg>[^\s;&|)]*)",
    re.M,
)
_SHELL_SOURCE_WORD_RE = re.compile(r"(?<![\w./-])source(?![\w./-])")
_SHELL_OPTION_VALUE_RE = re.compile(
    r"(?<![\w./=-])--[A-Za-z][\w-]*=[A-Za-z0-9_,.:/+%@-]*(?![^\s;&|])"
)


def _folder_suffixes(spec: _Interp) -> tuple[str, ...] | None:
    """Source-file suffixes pinned next to a script of this interpreter; None: refused."""
    if spec.shell:
        return _SHELL_SUFFIXES
    if spec == _FISH:
        return _FISH_SUFFIXES
    if spec == _PERL:
        return _PERL_SUFFIXES
    return _FOLDER_SUFFIXES.get(spec.lang)  # csh, tcsh, tclsh, wish, osascript: None


def _scan_shell_source(text: str) -> tuple[list[str], str]:
    """(literal files, status): status is "ok", "nonliteral" or "stray" (why it failed)."""
    body = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    refs: list[str] = []
    sources = 0
    for m in _SHELL_SOURCE_RE.finditer(body):
        arg = m.group("arg")
        if m.group("kw") == "source":
            sources += 1
        if len(arg) >= 2 and arg[0] == arg[-1] and arg[0] in "'\"":
            arg = arg[1:-1]
        if not _literal(arg) or any(c in arg for c in "'\"\\ \t"):
            return [], "nonliteral"
        refs.append(arg)
    # `--opt=source,x` is an option value (e.g. `df --output=source`), never a command word
    words = _SHELL_OPTION_VALUE_RE.sub(" ", body)
    if len(_SHELL_SOURCE_WORD_RE.findall(words)) != sources:
        return [], "stray"  # a `source` word the scan did not see as a command
    return refs, "ok"


def _shell_source_refs(text: str) -> tuple[list[str], bool]:
    """(files a literal `source` / `.` names, ok); not ok: a `source` whose file is not literal."""
    refs, status = _scan_shell_source(text)
    return refs, status == "ok"


def _stray_source_line(text: str) -> int | None:
    """1-based line of the first `source` word the scan did not see as a command, else None.

    Diagnostic only: it never feeds a pinning decision (see _shell_source_refs).
    """
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        sources = 0
        for m in _SHELL_SOURCE_RE.finditer(line):
            if m.group("kw") == "source":
                sources += 1  # the command word
                if m.group("arg").strip("'\"") == "source":
                    sources += 1  # `source source`: the operand is a file named source
        words = _SHELL_SOURCE_WORD_RE.findall(_SHELL_OPTION_VALUE_RE.sub(" ", line))
        if len(words) != sources:
            return number
    return None


# Resolves `python -m NAME` the way the target interpreter would (issue #153). Run as
# `INTERP -I -c SNIPPET NAME` in `/`: no cwd, user site or PYTHON* variables. Parents are walked
# with PathFinder, which finds a spec without importing the parent package.
_RESOLVE_SNIPPET = """
import importlib.machinery as m, importlib.util as u, json, sys
def row(s):
    loc = s.submodule_search_locations
    return {"origin": s.origin, "loc": None if loc is None else list(loc),
            "loader": type(s.loader).__name__}
parts = sys.argv[1].split(".")
chain, main = [], None
try:
    spec = u.find_spec(parts[0])
    for i in range(len(parts)):
        if spec is None:
            break
        chain.append(row(spec))
        if i + 1 < len(parts):
            loc = spec.submodule_search_locations
            spec = None if loc is None else m.PathFinder.find_spec(
                ".".join(parts[: i + 2]), list(loc))
    if len(chain) == len(parts) and chain[-1]["loc"] is not None:
        sub = m.PathFinder.find_spec(sys.argv[1] + ".__main__", chain[-1]["loc"])
        main = None if sub is None else row(sub)
except BaseException:
    chain = []
print(json.dumps({"chain": chain, "main": main}))
"""
_RESOLVE_TIMEOUT_S = 10
_RESOLVE_MAX_OUTPUT = 1 << 16


def _interpreter_path(head: str, cwd: str, has_bases: bool) -> str | None:
    """The interpreter file `head` runs: a bare name on the spawn PATH, or the path given.

    The path is not resolved through links (a venv python finds its site-packages from the
    path it is started by). None: not found, not an executable file, relative to an unknown
    directory, or world-writable.
    """
    if not head:
        return None
    if "/" in head:
        if not os.path.isabs(head):
            if has_bases:
                return None
            head = os.path.join(cwd, head)
        found: str | None = os.path.normpath(head)
    else:
        found = shutil.which(head, path=spawn_path())
    if found is None:
        return None
    try:
        mode = os.stat(os.path.realpath(found)).st_mode
    except (OSError, ValueError):
        return None
    if not stat.S_ISREG(mode) or mode & stat.S_IWOTH or not os.access(found, os.X_OK):
        return None
    return found


def _ordinary_source(row: object) -> str | None:
    """The .py source file of a resolved python module row, else None."""
    if not isinstance(row, dict):
        return None
    origin = row.get("origin")
    if (
        not isinstance(origin, str)
        or not os.path.isabs(origin)
        or not origin.endswith(".py")
        or row.get("loader") != "SourceFileLoader"
    ):
        return None
    return origin


def _installed_module_files(interp: str, name: str) -> tuple[list[str] | None, str]:
    """(entry-point files to pin, reason): the files `python -m name` starts from.

    Resolved by running `interp -I` (the interpreter that will run the command), bounded by a
    timeout. Pinned: the module file (a plain module) or pkg/__main__.py plus pkg/__init__.py
    (a package), and the __init__.py of every parent package. None (refused): not found,
    built-in, frozen, extension or bytecode-only, a namespace package without __main__, or any
    answer that is not understood. NOT pinned: the rest of the package and its dependencies.
    """
    if not all(part.isidentifier() for part in name.split(".")):
        return None, "not a literal module name"
    try:
        done = subprocess.run(  # noqa: S603 - the interpreter the command itself will run
            [interp, "-I", "-c", _RESOLVE_SNIPPET, name],
            capture_output=True,
            timeout=_RESOLVE_TIMEOUT_S,
            check=False,
            cwd="/",
            env={"PATH": spawn_path(), "LC_ALL": "C.UTF-8"},
            stdin=subprocess.DEVNULL,
        )
        if done.returncode != 0 or len(done.stdout) > _RESOLVE_MAX_OUTPUT:
            return None, "the interpreter could not resolve the module"
        data = json.loads(done.stdout)
        chain, main = data["chain"], data["main"]
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        return None, "the interpreter could not resolve the module"
    if not isinstance(chain, list) or len(chain) != len(name.split(".")):
        return None, "the module is not found"
    files: list[str] = []
    for i, row in enumerate(chain):
        last = i == len(chain) - 1
        loc = row.get("loc") if isinstance(row, dict) else None
        if loc is None:  # a plain module: only valid as the last part
            source = _ordinary_source(row)
            if source is None:
                return None, "the module is built-in, frozen, compiled or not a plain .py file"
            files.append(source)
        elif row.get("origin") is not None:  # a regular package: its __init__.py runs
            source = _ordinary_source(row)
            if source is None:
                return None, "the package is not a plain .py package"
            files.append(source)
        elif last and main is None:
            return None, "a namespace package without __main__ cannot be run"
        if last and loc is not None:
            entry = _ordinary_source(main)
            if entry is None:
                return None, "the package has no plain __main__.py"
            files.append(entry)
    return list(dict.fromkeys(os.path.realpath(f) for f in files)), ""


class ModuleProbeSkippedError(Exception):
    """Raised instead of running the `python -m` module probe when probing is disallowed."""


class _Analyzer:
    def __init__(
        self, cwd: str, *, resolve_heads: bool = False, probe_modules: bool = True
    ) -> None:
        self.cwd = cwd
        self.probe_modules = probe_modules
        # issue #153 (approve_script only): also pin the file a bare / trusted-dir head runs
        self.resolve_heads = resolve_heads
        self.plan = Plan()
        self.bases: list[str] = []
        self.base_unknown = False
        self.text = ""  # raw text of the command string being analyzed
        self.raw_words: list[str] = []  # its words, unquoted with literal `$` marked
        self.scan: _ShellScan | None = None  # its quote-aware scan (words, heredocs)
        # (bases, base_unknown) to restore after a systemd-run unwrap
        self.wd_saved: tuple[list[str], bool] | None = None
        # awk @include traversal budget, shared by every awk invocation of one analyze():
        # [files read, bytes read, include names collected]; awk_spent once it is exceeded
        self.awk_used = [0, 0, 0]
        self.awk_spent = False
        # approve_script (#153): a sourced file may redefine how a bare head resolves
        self.sourced = False
        self.bare_head = False
        self.cur_head = ""  # the command word of the interpreter being analyzed
        # package directories whose lifecycle processes run in them (relative config paths)
        self.pm_package_dirs: list[str] = []

    # -- helpers --
    def unpin(self, reason: str) -> None:
        self.plan.unpinnable = True
        self.plan.reasons.append(reason)

    def non_durable(self, reason: str) -> None:
        if reason not in self.plan.non_durable:
            self.plan.non_durable.append(reason)

    def check_assigns(self, assigns: list[str]) -> None:
        """Flag loader-variable / unsafe PATH assignments.

        The shlex token has lost its quoting, so each assignment is checked against the
        matching raw word(s) of the command text: a quoted or escaped `$PATH` is a literal.
        """
        for assignment in assigns:
            raw = [w for w in self.raw_words if w.replace(_LITERAL_DOLLAR, "$") == assignment]
            name = assignment.partition("=")[0].removesuffix("+")
            if not raw and name == "PATH" and "$" in assignment:
                self.non_durable("PATH: unresolvable quoting")  # fail closed
                continue
            for form in raw or [assignment]:
                reason = loader_env_reason(form, self.cwd)
                if reason:
                    self.non_durable(reason)

    def check_builtin(self, words: list[str]) -> None:
        for reason in _builtin_reasons(words):
            self.non_durable(reason)

    def emit(self, ref: ScriptRef) -> None:
        if self.base_unknown and not ref.operand.startswith(("/", "~")):
            self.unpin("script path depends on a cd/pushd target that is not statically known")
        else:
            self.plan.refs.append(ref)

    def add_file(
        self,
        operand: str,
        *,
        script: bool = True,
        direct_executable: bool = False,
        via: str = "",
    ) -> None:
        if not _literal(operand):
            self.unpin(f"script path {operand!r} is not a literal path")
            return
        self.emit(
            ScriptRef(
                operand,
                tuple(self.bases),
                script=script,
                direct_executable=direct_executable,
                via=via,
            )
        )

    def _ref(self, operand: str, kind: str, names: tuple[str, ...]) -> None:
        """A runner's manifest/makefile search (pinned, but not a script run)."""
        self.emit(ScriptRef(operand, tuple(self.bases), kind, names, required=False, script=False))

    # -- entry points --
    def run(self, text: str, depth: int) -> None:
        if depth > _MAX_DEPTH:
            self.unpin("nested -c bodies too deep")
            return
        tokens = _tokenize(text)
        if tokens is None:
            if _SUSPECT_RE.search(text):
                self.unpin("command could not be parsed")
            return
        saved, self.text = self.text, text
        saved_raw, self.raw_words = self.raw_words, _cooked_words(text)
        saved_scan, self.scan = self.scan, _scan_shell(text)
        try:
            for cmd in _split_commands(tokens):
                assigns: list[str] = []
                if _leads_with_coproc(cmd.words):
                    self.non_durable(_COPROC_REASON)
                words = _strip_reserved(cmd.words, assigns)
                self.check_assigns(assigns)
                self.check_assigns(_exported_assignments(words))
                self.check_builtin(words)
                if words:
                    self.command(words, cmd, depth)
        finally:
            self.text, self.raw_words, self.scan = saved, saved_raw, saved_scan

    def probe(self, text: str, depth: int) -> bool:
        """Whether `text`, parsed as a command string, runs a script (or is unpinnable)."""
        if depth + 1 > _MAX_DEPTH:
            return False
        saved, self.plan = self.plan, Plan()
        try:
            self.run(text, depth + 1)
            return bool(self.plan.refs or self.plan.unpinnable)
        finally:
            self.plan = saved

    def unwrap(self, words: list[str], depth: int) -> list[str] | None:
        """Strip wrapper commands; None when no command remains (or it was flagged).

        `systemd-run` changes the directory the wrapped command runs in: the bases (and
        base-unknown flag) to restore afterwards are left in `self.wd_saved` (None: unchanged).
        """
        undo: list[tuple[list[str], bool]] = []
        self.wd_saved = None
        result = self._unwrap(words, depth, undo)
        if undo and result is None:
            self.bases, self.base_unknown = undo[0]
        elif undo:
            self.wd_saved = undo[0]
        return result

    def _strip(self, words: list[str]) -> list[str]:
        """_strip_reserved, checking the dropped VAR=val words for code loaders."""
        assigns: list[str] = []
        stripped = _strip_reserved(words, assigns)
        self.check_assigns(assigns)
        return stripped

    def _systemd_run(
        self, words: list[str], undo: list[tuple[list[str], bool]]
    ) -> list[str] | None:
        status, rest, workdir, in_cwd = _systemd_run(words[1:])
        if status == "unpin":
            self.unpin(rest[0])
            return None
        if workdir is not None and not _literal(workdir):
            self.unpin("systemd-run --working-directory is not a literal path")
            return None
        if workdir is None and in_cwd:
            return rest
        if not undo:
            undo.append((list(self.bases), self.base_unknown))
        if workdir is not None:
            self.bases = _extend_bases(self.bases, workdir)
        else:  # the service's default directory (home or /) is not guessed
            self.base_unknown = True
        return rest

    def _unwrap(
        self, words: list[str], depth: int, undo: list[tuple[list[str], bool]]
    ) -> list[str] | None:
        for _ in range(_MAX_WRAP):
            name = _trusted_name(words[0])
            if name == "systemd-run":
                inner = self._systemd_run(words, undo)
                words = self._strip(inner) if inner else []
                if not words:
                    return None
                continue
            spec = _WRAPPERS.get(name) if name else None
            if spec is None:
                return words
            assigns: list[str] = []
            status, rest = _skip_wrapper(spec, words[1:], assigns)
            self.check_assigns(assigns)
            if status == "unpin":
                self.unpin(f"cannot parse the options of {name}")
                return None
            if status == "body":
                self.run(rest[0], depth + 1)
                return None
            if status == "none":
                return None
            words = self._strip(rest)
            if not words:
                return None
        self.unpin("wrapper chain too long")
        return None

    def command(self, words: list[str], cmd: _Simple, depth: int) -> None:
        unwrapped = self.unwrap(words, depth)
        if unwrapped is None:
            return
        saved = self.wd_saved
        try:
            self._command(unwrapped, cmd, depth)
        finally:
            if saved is not None:
                self.bases, self.base_unknown = saved

    def _command(self, unwrapped: list[str], cmd: _Simple, depth: int) -> None:
        head, args = unwrapped[0], unwrapped[1:]
        name = _trusted_name(head)
        if head in ("<(", ">("):
            return  # leftover marker of a process substitution; its inner command is separate
        if not _literal(head) and head not in ("[", "[["):
            self.unpin(f"command word {head!r} cannot be resolved statically")
        elif name in ("cd", "pushd"):
            self.cd(args)
        elif name == "popd":
            self.base_unknown = True
        elif name == "eval":
            self.unpin("eval runs code that cannot be pinned")
        elif name in (".", "source"):
            self.source(args)
        else:
            if "/" in head and posixpath.dirname(head) not in _head_bin_dirs():
                self.add_file(head, direct_executable=True)
            elif self.resolve_heads:
                self.bare_head = self.bare_head or "/" not in head
                if (resolved := resolve_head(head)) is not None:
                    self.add_file(resolved, direct_executable=True, via=resolved)
            saved_head, self.cur_head = self.cur_head, head
            try:
                self.dispatch(posixpath.basename(head), args, cmd, depth)
            finally:
                self.cur_head = saved_head

    def dispatch(self, base: str, args: list[str], cmd: _Simple, depth: int) -> None:
        spec = _family(base)
        if spec is not None:
            self.interpreter(spec, args, cmd, depth)
        elif base in ("awk", "gawk", "mawk", "nawk"):
            self.awk(args)
        elif base == "go":
            self.go(args)
        elif base == "sed":
            for f in _prog_files(args, "el", "i"):
                self.add_file(f)
        elif base == "make":
            self.make(args)
        elif base == "rattler-build":
            self.rattler_build(args)
            self.unknown_head(base, args, depth)
        elif base == "find":
            self.find(args, depth)
        elif base == "xargs":
            self.xargs(args, depth)
        elif base in ("pixi", "uv", "npm", "yarn", "pnpm"):
            self.runner(base, args, depth)
        elif base in ("npx", "bunx", "pnpx"):
            self.pm_inner("exec", args, depth)
        elif base == "uvx":
            self.uvx(args)
        elif _PIP_RE.match(base):
            self.pip(args)
        elif base == "pipx" or (base == "py" and any(a.startswith("-m") for a in args)):
            self.unpin(f"{base} runs installers and tools that are not modelled")
        elif base not in _DATA_HEADS:
            self.unknown_head(base, args, depth)

    def awk(self, args: list[str]) -> None:
        args = _awk_normalize(args)
        unsafe, operand = _awk_scan(args)
        if unsafe:
            self.unpin("awk -l/--load or an unrecognised long option may load code or an extension")
        # -f FILE, and gawk -E FILE / --exec FILE (a program file too)
        files = _prog_files(args, _AWK_SHORT_VALUE)
        files += _prog_files(args, _AWK_SHORT_VALUE, file_flag="E", long_file="--exec")
        for f in files:
            self.add_file(f)
        # gawk -i FILE / --include=FILE: found as given, then with `.awk` appended
        includes = _prog_files(args, _AWK_SHORT_VALUE, file_flag="i", long_file="--include")
        for f in includes:
            if _literal(f):
                self.pin_inline([f, f + ".awk"])
            else:
                self.add_file(f)  # unpinnable
        texts = _prog_files(args, _AWK_SHORT_VALUE, file_flag="e", long_file="--source")
        if not files and not texts and operand is not None:
            texts = [operand]
        seen: set[str] = set()
        for f in [*files, *includes]:
            if _literal(f):
                self.awk_follow_file(f, seen, 0)
        for text in texts:
            self.awk_follow_text(text, seen, 0)

    def awk_paths(self, name: str) -> list[str]:
        """Realpaths of every existing file among `name`, `name.awk` under the cwd and each base."""
        found: list[str] = []
        for cand in (name, name + ".awk"):
            for path in _ref_paths(ScriptRef(cand, tuple(self.bases)), self.cwd):
                if _is_regular(path) and path not in found:
                    found.append(path)
        return found

    def awk_spend(self, index: int, amount: int, limit: int, what: str) -> bool:
        """Charge the shared awk budget; False (and unpinned) once `limit` is exceeded."""
        self.awk_used[index] += amount
        if self.awk_used[index] > limit:
            self.awk_spent = True
            self.unpin(f"awk @include traversal exceeds the {what} budget")
            return False
        return True

    def awk_follow_file(self, name: str, seen: set[str], depth: int) -> None:
        for path in self.awk_paths(name):
            if self.awk_spent:
                return
            if path in seen:
                continue
            seen.add(path)
            if not self.awk_spend(0, 1, MAX_FILES, "file count"):
                return
            data = _read_capped(path)
            if data is None:
                self.unpin(f"awk source {name} is too large to scan for @include")
                continue
            if not self.awk_spend(1, len(data), MAX_TOTAL_BYTES, "byte"):
                return
            self.awk_follow_text(data.decode("utf-8", "replace"), seen, depth)

    def awk_follow_text(self, text: str, seen: set[str], depth: int) -> None:
        """Pin the files `@include` pulls into awk source `text`, recursively (cycle-safe)."""
        if self.awk_spent:
            return
        if depth >= _AWK_INCLUDE_DEPTH:
            self.unpin("awk @include nesting is too deep to pin")
            return
        names, ok = _awk_includes(text)
        if not ok:
            self.unpin("awk source loads an extension or has a non-literal @include")
            return
        if not self.awk_spend(2, len(names), MAX_MISSING_FILES, "include name"):
            return
        for name in names:
            if self.awk_spent:
                return
            if not _literal(name):
                self.add_file(name)  # unpinnable
                continue
            self.pin_inline([name, name + ".awk"])
            if not self.base_unknown:
                self.awk_follow_file(name, seen, depth + 1)

    def go(self, args: list[str]) -> None:
        sub, rest, _ = _split_runner(args, frozenset({"-C"}), frozenset())
        if sub == "run" and rest:
            self.unpin("go run compiles and runs code that cannot be pinned")
        elif sub == "test":
            self.unpin("go test compiles and runs test code that cannot be pinned")
        elif sub == "generate":
            self.unpin("go generate runs commands named in source files")

    def unknown_head(self, base: str, args: list[str], depth: int) -> None:
        """Fail closed for an unlisted wrapper/launcher (strace, watch, ssh, trap, alias, ...).

        A known launcher head is flagged when one of its arguments names an
        interpreter/runner/wrapper, or is itself a command string that runs a script
        (`su -c 'bash x.sh'`). Any other unlisted head is only flagged when a `-c` /
        `--command` value is a command string that runs a script (`mytool python` is an
        accepted residual gap).
        """
        if base in _LAUNCHER_HEADS:
            if any(_names_launcher(a) for a in args):
                self.unpin("unlisted command launches an interpreter or runner")
                return
            strings = [s for a in args for s in ([a, a.split("=", 1)[1]] if "=" in a else [a])]
        else:
            strings = _command_flag_values(args)
        if any(any(c.isspace() for c in s) and self.probe(s, depth) for s in strings):
            self.unpin("unlisted command takes a command string that runs a script")

    def cd(self, args: list[str]) -> None:
        target = _cd_directory(args) if args else "~"
        # `..` after a symlink component: bash's logical `cd -L` goes to the link's parent,
        # the pin's realpath to the target's parent. Options (-L/-P/-e/-@) are not modelled
        # either. approve_script (resolve_heads) makes the base unknown then, so relative
        # script paths become unpinnable; the approve_once pin keeps hashing both candidates.
        if (
            target is None
            or not _literal(target)
            or (
                self.resolve_heads
                and (".." in target.split("/") or any(a.startswith("-") and a != "-" for a in args))
            )
        ):
            self.base_unknown = True
            return
        self.bases = _extend_bases(self.bases, target)

    def source(self, args: list[str]) -> None:
        if not args:
            return
        self.sourced = True
        if "/" not in args[0]:
            self.unpin("`. name` searches PATH first; use a path with a slash")
            return
        self.add_file(args[0])

    def interpreter(self, spec: _Interp, args: list[str], cmd: _Simple, depth: int) -> None:
        # prepare() turns heredoc / here-string openers into sentinel words
        heredoc = any(a.startswith(SENTINEL_PREFIX) for a in args)
        args = [a for a in args if not a.startswith(SENTINEL_PREFIX)]
        if spec.cli == "deno":
            self.deno(spec, args, (heredoc, cmd), depth)
            return
        if spec.cli == "bun":
            bun_args = self.bun_args(args, depth)
            if bun_args is None:
                return
            args = bun_args
        if (
            spec.unpin_options
            and args[:1]
            and args[0].startswith("-")
            and args[0] not in ("-", "--")
        ):
            self.unpin("interpreter options are not modelled; run a literal script file")
            return
        opts = _option_values(spec, args)
        if not opts.chdir:
            self.run_interpreter(spec, args, opts, (heredoc, cmd), depth)
            return
        saved = (list(self.bases), self.base_unknown)
        for directory in opts.chdir:  # ruby -C DIR: everything below resolves inside DIR
            if _literal(directory):
                self.bases = _extend_bases(self.bases, directory)
            else:
                self.base_unknown = True
        try:
            self.run_interpreter(spec, args, opts, (heredoc, cmd), depth)
        finally:
            self.bases, self.base_unknown = saved

    def run_interpreter(
        self,
        spec: _Interp,
        args: list[str],
        opts: _Options,
        source: tuple[bool, _Simple],
        depth: int,
    ) -> None:
        heredoc, cmd = source
        self.option_refs(spec, opts)
        kind, operand = _scan_options(spec, args)
        for code in opts.code:
            self.inline_code(spec, code, depth)
        if kind != "none" or opts.code:
            self.implicit_refs(spec, opts)
        if heredoc and kind in ("stdin", "stdin!"):
            if spec.opaque_heredoc:  # csh, tclsh, osascript, ...: no scanner for the body
                self.unpin("heredoc/here-string script of this interpreter cannot be pinned")
            else:
                self.heredoc_stdin(spec.lang)
            return
        if kind == "file" and operand is not None:
            self.add_file(operand)
            self.pin_folder(spec, operand)
        elif kind == "inline" and operand is not None:
            self.inline_code(spec, operand, depth)
        elif kind == "module" and operand is not None:
            self.module(operand)
            if spec.lang == "python" and operand in ("pip", "uv"):
                self.module_tool(operand, args, depth)
            elif spec.lang == "python" and operand in ("build", "pipx"):
                self.unpin(f"python -m {operand} runs a build backend or tool that is not modelled")
        elif kind in ("stdin", "stdin!"):
            self.stdin(cmd, explicit=kind == "stdin!", depth=depth)

    def text_expands(self) -> bool:
        """Whether the shell expands `$` / backticks anywhere the interpreter's input is built.

        Single-quoted or escaped characters and the body of a quoted-delimiter heredoc are
        literal. When the quoting cannot be followed, any `$` or backtick counts.
        """
        scan = self.scan
        if scan is None or not scan.ok:
            return "$" in self.text or "`" in self.text
        return any(w.expands for w in scan.words) or any(
            not h.quoted and ("$" in h.body or "`" in h.body) for h in scan.heredocs
        )

    def heredoc_bodies(self) -> list[str]:
        scan = self.scan
        if scan is None or not scan.ok:
            return _heredoc_bodies(self.text)
        return [h.body for h in scan.heredocs]

    def inline_word(self, operand: str) -> tuple[bool, bool, str]:
        """(shell expands in it, ... by command substitution, code) for inline code `operand`.

        The words of the raw command text containing the operand say how it was quoted; if
        none does (the tokenizer rewrote it), any `$` / backtick in the operand counts. The
        code is the bash-unquoted form (`\\$1` in double quotes is `$1`) of an exact match.
        """
        cands = self.exact_words(operand)
        if not cands:
            return "$" in operand or "`" in operand, "$(" in operand or "`" in operand, operand
        bashes = {w.bash for w in cands}
        code = bashes.pop() if len(bashes) == 1 and not any(w.ansi for w in cands) else operand
        return any(w.expands for w in cands), any(w.subst for w in cands), code

    def exact_words(self, operand: str) -> list[_RawWord]:
        """Raw words whose shlex-unquoted form is exactly `operand` (none: quoting unknown)."""
        scan = self.scan
        if scan is None or not scan.ok:
            return []
        return [w for w in scan.words if w.shlex == operand]

    def has_ansi_c(self) -> bool:
        scan = self.scan
        if scan is None or not scan.ok:
            return "$'" in self.text
        return any(w.ansi for w in scan.words)

    def shell_body(self, operand: str, depth: int) -> None:
        """Recurse into a shell `-c` body as the inner shell receives it (bash-unquoted)."""
        if "$(" in operand or "`" in operand:
            self.unpin("inline code is assembled by a command substitution")
            return
        cands = self.exact_words(operand)
        bashes = {w.bash for w in cands}
        if len(bashes) == 1 and not any(w.ansi for w in cands):
            body = bashes.pop()
        elif "\\$" in operand or "\\`" in operand:
            self.unpin("shell -c body has an escaped $ or backtick whose quoting is unknown")
            return
        else:
            body = operand
        self.run(body, depth + 1)

    def inline_code(self, spec: _Interp, operand: str, depth: int) -> None:
        if spec.shell:  # the nested command string is analyzed on its own
            self.shell_body(operand, depth)
            return
        expands, subst, code = self.inline_word(operand)
        if subst:
            self.unpin("inline code is assembled by a command substitution")
        elif spec.opaque_inline:
            self.unpin("inline code of this interpreter cannot be pinned")
        elif spec.lang and self.has_ansi_c():
            self.unpin("inline code uses $'...' quoting, whose escapes are decoded by the shell")
        elif spec.lang:
            self.inline_imports(spec.lang, code, expanded=expands)

    def local_file_exists(self, operand: str) -> bool:
        ref = ScriptRef(operand, tuple(self.bases))
        return any(_is_regular(p) for p in _ref_paths(ref, self.cwd))

    def resolve_candidates(self, operand: str, lang: str) -> list[str]:
        """Files node/ruby would try for `operand` (as given, suffixed, index), in order."""
        suffixes, indexes = _RESOLVE.get(lang, ((), ()))
        head = [] if lang in _MODULE_ONLY else [operand]
        return [*head, *(operand + s for s in suffixes)] + [
            posixpath.join(operand, i) for i in indexes
        ]

    def resolve_local(self, operand: str, lang: str) -> str | None:
        """First existing file node/ruby would load for `operand` (as given, suffixed, index)."""
        cands = self.resolve_candidates(operand, lang)
        return next((c for c in cands if self.local_file_exists(c)), None)

    def option_refs(self, spec: _Interp, opts: _Options) -> None:
        """Preload files (node -r/--require/--import/--loader, ruby -r) and -I directories (#98)."""
        for value in opts.preload:
            if not _literal(value):
                self.add_file(value)  # unpinnable: not a literal path
            elif spec.lang == "lua":  # lua -l NAME: a module found through ./?.lua
                # `-l g=mod` requires mod into the global g
                self.pin_inline_paths([_lua_module_path(value.rpartition("=")[2])], "lua")
            elif value.startswith(_OPTION_PATH_PREFIXES):
                if spec.lang in _PIN_ALL_CANDIDATES:
                    found = [
                        c
                        for c in self.resolve_candidates(value, spec.lang)
                        if self.local_file_exists(c)
                    ]
                    for f in found or [value]:
                        self.add_file(f)
                else:
                    self.add_file(self.resolve_local(value, spec.lang) or value)
            elif spec.lang in ("node", "bun") and not _is_node_builtin(value):
                self.non_durable(_node_modules_reason("preload", value))
        for value in opts.files:  # php -d auto_prepend_file= / auto_append_file=
            if _SCHEME_RE.match(value):
                self.unpin(f"php ini file {value!r} is a URL or stream wrapper")
            else:
                self.add_file(value)
        for value in opts.configs:  # php -c
            self.config_ref(value)
        if opts.include:
            self.non_durable(_INCLUDE_REASON)
        if opts.ini_search:
            self.non_durable(_INI_SEARCH_REASON)
        for reason in opts.unsafe:
            self.unpin(reason)
        for reason in opts.risky:
            self.non_durable(reason)

    def config_ref(self, value: str) -> None:
        """A config file (or a directory holding php.ini): pinned, but not a script run."""
        if not _literal(value):
            self.unpin(f"config path {value!r} is not a literal path")
            return
        probe = ScriptRef(value, tuple(self.bases))
        if any(_is_regular(p) for p in _ref_paths(probe, self.cwd)):
            self.add_file(value, script=False)  # a file of any name
        elif any(_is_directory(p) for p in _ref_paths(probe, self.cwd)):
            self._ref(value, "search", _PHP_INI_NAMES)
        else:  # absent: pinned as MISSING, as a file and as a directory
            self.add_file(value, script=False)
            self._ref(value, "search", _PHP_INI_NAMES)
        self.scan_php_ini(value)

    def scan_php_ini(self, value: str) -> None:
        """Refuse a php -c config that loads code (auto_prepend/append_file, extensions)."""
        probe = ScriptRef(value, tuple(self.bases))
        search = ScriptRef(value, tuple(self.bases), "search", _PHP_INI_NAMES)
        for real in dict.fromkeys([*_ref_paths(probe, self.cwd), *_ref_paths(search, self.cwd)]):
            if not _is_regular(real):
                continue
            data = _read_capped(real)
            if data is None:
                self.unpin(f"php config {value!r} is too large to scan for loader settings")
                return
            if _php_ini_loads_code(data.decode("utf-8", "replace")):
                self.unpin(f"php config {value!r} loads code (auto_prepend_file, extension, ...)")
                return

    def implicit_refs(self, spec: _Interp, opts: _Options) -> None:
        """Pin cwd files the interpreter loads on its own (Rscript .Rprofile, bun bunfig.toml)."""
        off = dict(spec.implicit_off)
        for name in spec.implicit_files:
            if any(flag in opts.flags for flag in off.get(name, ())):
                continue
            exists = self.local_file_exists(name)
            self.emit(
                ScriptRef(".", tuple(self.bases), "search", (name,), required=False, script=exists)
            )
            if exists and name in _IMPLICIT_SCANS:
                self.scan_implicit(name)
        if spec.lang == "bun" and self.bun_dotenv_present():
            self.non_durable(_BUN_DOTENV_REASON)

    def bun_dotenv_present(self) -> bool:
        """Whether the cwd (or a cd base) holds a file bun loads implicitly as dotenv.

        Bun reads `.env`, `.env.local` and `.env.<NODE_ENV>` (with a `.local` variant), and
        NODE_ENV may be anything, so every `.env` / `.env.*` entry counts. The files are
        not parsed: their values can set loader variables (BUN_OPTIONS, NODE_OPTIONS).
        """
        roots = [self.cwd, *(os.path.join(self.cwd, os.path.expanduser(b)) for b in self.bases)]
        for root in dict.fromkeys(roots):
            directory = os.path.realpath(os.path.abspath(root))
            if not _is_directory(directory):
                continue
            try:
                with os.scandir(directory) as entries:
                    if any(_is_dotenv_name(e.name) for e in entries):
                        return True
            except OSError:
                return True  # cannot tell: fail towards approve-once
        return False

    def scan_implicit(self, name: str) -> None:
        """Scan the implicit file `name` (cwd and every cd base) for what it loads on its own."""
        scan = _IMPLICIT_SCANS[name]
        for real in _ref_paths(ScriptRef(name, tuple(self.bases)), self.cwd):
            if not _is_regular(real):
                continue
            if scan == "env":  # ./.Renviron: loader variables are non-durable
                reasons = _env_file_reasons(real, self.cwd)
                if reasons is None:
                    self.unpin(f"{name} is too large to scan for loader variables")
                    return
                for reason in reasons:
                    self.non_durable(f"{reason} ({name})")
            else:  # ./bunfig.toml: a `preload` key runs files before the script
                data = _read_capped(real)
                if data is None or _BUNFIG_PRELOAD_RE.search(data.decode("utf-8", "replace")):
                    self.unpin(f"{name} preloads files that cannot be pinned")
                    return

    def inline_imports(self, lang: str, code: str, *, expanded: bool = False) -> None:
        """Pin the local files inline code (-c / -e / heredoc) imports; fail closed if unsure.

        `expanded`: the shell expands `$` / backticks in the code word (heredocs are checked
        before this is reached).
        """
        if lang == "python":
            self.inline_python(code, expanded=expanded)
        elif lang in ("node", "deno", "bun"):
            self.inline_node(
                code, expanded=expanded, remote_unpinnable=lang == "deno", lang=_NODE_KIND[lang]
            )
        elif lang == "ruby":
            if _ruby_dynamic(code, expanded=expanded):
                self.unpin("inline ruby code requires a file that cannot be resolved statically")
            else:
                self.pin_inline_paths(_ruby_requires(code), "ruby")
        else:
            operands, dynamic = _LOAD_SCANNERS[lang](code)
            if dynamic or expanded:  # `expanded`: the shell rewrites the code word
                self.unpin(f"inline {lang} code loads a file that cannot be resolved statically")
            else:
                self.pin_inline_paths(operands, lang)

    def pin_inline(self, files: list[str]) -> None:
        """Pin every candidate file; an absent one is pinned as MISSING (created later: mismatch).

        Only a candidate that exists counts as running a script (non-promotable).
        """
        for f in dict.fromkeys(files):
            self.emit(
                ScriptRef(f, tuple(self.bases), required=False, script=self.local_file_exists(f))
            )

    def pin_inline_paths(self, operands: list[str], lang: str) -> None:
        """Pin what node/ruby would load for local `operands`; unknown cd target: unpinnable."""
        if self.base_unknown and any(not o.startswith("/") for o in operands):
            self.unpin(_UNKNOWN_BASE_IMPORT)
            return
        files: list[str] = []
        for is_module, o in dict.fromkeys((isinstance(o, _LuaModule), str(o)) for o in operands):
            kind = "luamod" if is_module else lang
            for cand in self.resolve_candidates(o, kind):
                files.append(cand)
                if kind not in _PIN_ALL_CANDIDATES and self.local_file_exists(cand):
                    break  # later candidates only matter if this one goes away
        self.pin_inline(files)

    def inline_python(self, code: str, *, expanded: bool) -> None:
        scan = _scan_python(code)
        names = None if scan is None else scan[0]
        # issue #123: fail closed, one-time approval only. Code the ast cannot see whole (it
        # does not parse, or the shell rewrites it before python runs it) is never reusable.
        if scan is None or expanded:  # no whole ast: a deliberately broad text scan instead
            hits = sorted({m.group(0) for m in _PY_TEXT_RISK_RE.finditer(code)})
            if expanded and _PY_SHELL_EXPANSION_RE.search(_PY_QUOTED_RE.sub("", code)):
                hits.append("a shell expansion outside a string literal")  # may supply any code
            if hits:
                self.non_durable(_string_import_reason(hits))
        if scan is not None and scan[1]:
            self.non_durable(_string_import_reason(scan[1]))
        if (names is None or expanded) and _PY_IMPORT_RE.search(code):
            self.unpin("inline python code has an import that cannot be resolved statically")
        elif names and self.base_unknown:
            self.unpin(_UNKNOWN_BASE_IMPORT)
        elif names:
            self.pin_inline(_python_import_files(names))

    def inline_node(
        self, code: str, *, expanded: bool, remote_unpinnable: bool = False, lang: str = "node"
    ) -> None:
        specs, dynamic = _node_specifiers(code, expanded=expanded)
        if dynamic:
            self.unpin("inline node code requires a module that cannot be resolved statically")
            return
        if remote_unpinnable and any(_is_remote(s) for s in specs):
            self.unpin("inline deno code imports a remote specifier")
            return
        local = [s for s in specs if s.startswith(_PATH_PREFIXES)]
        for spec in dict.fromkeys(specs):
            if not spec.startswith(_PATH_PREFIXES) and not _is_node_builtin(spec):
                self.non_durable(_node_modules_reason("require", spec))
        self.pin_inline_paths(local, lang)

    def module(self, name: str) -> None:
        if not re.fullmatch(r"[A-Za-z_][\w.]*", name):
            self.unpin(f"python module {name!r} is not a literal name")
            return
        if self.base_unknown:
            self.unpin("module lookup depends on an unknown cd target")
            return
        ref = ScriptRef(name, tuple(self.bases), "module", required=False, script=False)
        # Candidates are always pinned (a module created later is a mismatch); only a
        # module that exists locally counts as running a script (non-promotable).
        if any(_path_exists(p) for p in _ref_paths(ref, self.cwd)):
            ref = ScriptRef(name, tuple(self.bases), "module", required=False)
        self.plan.refs.append(ref)
        if self.resolve_heads:
            self.pin_module_dirs(name)

    # -- approve_script folder pins (issue #153, finding 2) --
    def excluded_dir(self, ref: ScriptRef) -> bool:
        """Unpin when a folder ref lies in (or is) a directory that is never pinned."""
        cwd_real = os.path.realpath(self.cwd)
        for directory in _folder_dirs(ref, self.cwd):
            rel = os.path.relpath(directory, cwd_real)
            parts = directory.split("/") if rel.startswith("..") else rel.split("/")
            if any(p in _FOLDER_SKIP for p in parts):
                self.unpin(f"{directory} is in a directory that cannot be pinned")
                return True
        return False

    def pin_folder(self, spec: _Interp, operand: str) -> None:
        """approve_script: also pin the source files next to the script FILE `operand`."""
        if not self.resolve_heads or not _literal(operand):
            return
        suffixes = _folder_suffixes(spec)
        if suffixes is None:
            self.unpin("approve_script cannot pin the files a script of this interpreter loads")
            return
        ref = ScriptRef(
            operand,
            tuple(self.bases),
            "folder",
            suffixes,
            required=False,
            script=False,
            packages=spec.lang == "python",
        )
        if self.excluded_dir(ref):
            return
        self.emit(ref)
        if spec.shell or spec == _FISH:
            self.pin_sourced(operand)

    def rattler_build(self, args: list[str]) -> None:
        """approve_script (#239): `rattler-build build -r RECIPE` pins RECIPE's directory.

        The recipe dir (recipe, build scripts, patches; recursive) is hashed on the folder-pin
        budget, so an edit, addition or removal re-prompts. Over the folder caps the command is
        unpinnable (the pre-#239 behaviour: no durable approval). Resolved per invocation from
        the actual -r value, so each package is pinned on its own files.
        """
        if not self.resolve_heads or "build" not in args:
            return
        if self.base_unknown:
            self.unpin("rattler-build recipe lookup depends on an unknown cd target")
            return
        recipes: list[str] = []
        for i, arg in enumerate(args):
            if arg in ("-r", "--recipe") and i + 1 < len(args):
                recipes.append(args[i + 1])
            elif arg.startswith("--recipe="):
                recipes.append(arg.partition("=")[2])
        for recipe in recipes:
            if not _literal(recipe):
                # fail closed: a variable/glob/substitution picks the recipe at run time
                self.unpin("rattler-build recipe path is not a literal")
                return
            is_file = recipe.endswith((".yaml", ".yml"))
            # Keep the operand as written (not a realpath): _folder_dirs expands `~`, applies
            # every cd base and resolves symlinks on each verification, so a retargeted link
            # or a different cd target changes the pinned file set.
            directory = (posixpath.dirname(recipe) or ".") if is_file else recipe
            ref = ScriptRef(
                directory,
                tuple(self.bases),
                "tree",
                _RECIPE_DIR_SUFFIXES,
                required=False,
                script=False,
            )
            if not self.excluded_dir(ref):
                self.emit(ref)

    def pin_sourced(self, operand: str) -> None:
        """Pin every file a literal `source` / `.` in the script (transitively) names."""
        queue = [operand]
        seen: set[str] = set()
        while queue:
            current = queue.pop()
            for real in _ref_paths(ScriptRef(current, tuple(self.bases)), self.cwd):
                if real in seen or not _is_regular(real):
                    continue
                seen.add(real)
                data = _read_capped(real) if len(seen) <= _MAX_SOURCED else None
                if data is None:
                    self.unpin("the script sources too many or too large files to pin")
                    return
                text = data.decode("utf-8", "replace")
                refs, status = _scan_shell_source(text)
                if status == "nonliteral":
                    self.unpin("the script sources a file whose path is not a literal")
                    return
                if status == "stray":
                    line = _stray_source_line(text)
                    if line is None:  # e.g. `source source`: no stray word can be located
                        self.unpin("the script sources a file whose path is not a literal")
                        return
                    where_ = "in " + (
                        f"`{posixpath.basename(real)[:60]}`"
                        if len(seen) > 1  # the first file scanned is the top-level script
                        else "the script"
                    )
                    self.unpin(
                        f"a `source` word appears outside a recognized source/. command "
                        f"{where_} (line {line}); the script cannot be pinned, approve once instead"
                    )
                    return
                for name in refs:
                    where = [name]
                    if not name.startswith(("/", "~")):  # also relative to the script's directory
                        where.append(posixpath.join(posixpath.dirname(current), name))
                    where = list(dict.fromkeys(where))
                    self.pin_inline(where)
                    queue.extend(w for w in where if self.local_file_exists(w))

    def pin_module_dirs(self, name: str) -> None:
        """approve_script `python -m name`: the package tree, and the working directory."""
        top = name.partition(".")[0]
        probe = ScriptRef(top, tuple(self.bases))
        has_dir = any(_is_directory(p) for p in _ref_paths(probe, self.cwd))
        file_probe = ScriptRef(f"{top}.py", tuple(self.bases))
        local = has_dir or any(_is_regular(p) for p in _ref_paths(file_probe, self.cwd))
        refs = [
            ScriptRef(
                ".",
                tuple(self.bases),
                "dir",
                _PY_SUFFIXES,
                required=False,
                script=False,
                packages=True,
            )
        ]
        if has_dir:
            refs.append(
                ScriptRef(
                    top, tuple(self.bases), "tree", _PY_SUFFIXES, required=False, script=False
                )
            )
        for ref in refs:
            if self.excluded_dir(ref):
                return
        if not local:
            self.pin_installed_module(name)
            if self.plan.unpinnable:
                return
        self.plan.refs.extend(refs)

    def pin_installed_module(self, name: str) -> None:
        """approve_script `python -m name` for a module found outside the working directory.

        Resolved by the interpreter that will run it; only the entry point is pinned.
        """
        if not self.probe_modules:
            raise ModuleProbeSkippedError(name)  # running the interpreter is never read-only
        interp = _interpreter_path(self.cur_head, self.cwd, bool(self.bases))
        if interp is None:
            self.unpin(f"python -m {name!r}: the interpreter that runs it cannot be located")
            return
        files, reason = _installed_module_files(interp, name)
        if files is None:
            self.unpin(f"python -m {name!r}: {reason}")
            return
        self.plan.refs.extend(ScriptRef(f, (), required=True, script=False) for f in files)

    def heredoc_stdin(self, lang: str) -> None:
        """A heredoc/here-string script: its text is in the command unless $ or ` assembles it."""
        if self.text_expands():
            self.unpin("heredoc/here-string feeding an interpreter expands $ or backticks")
        elif lang:
            for body in self.heredoc_bodies():
                self.inline_imports(lang, body)

    def stdin(self, cmd: _Simple, *, explicit: bool, depth: int) -> None:
        for op, target in cmd.redirs:
            if op in ("<", "<>"):
                if target is None:
                    self.unpin("stdin redirect has no literal target")
                else:
                    self.add_file(target)
                return
            if op.startswith("<<"):
                # heredoc / here-string: the content is in the command text, unless
                # a substitution or variable assembles it
                if self.text_expands():
                    self.unpin("heredoc/here-string feeding an interpreter expands $ or backticks")
                return
            if op == "<&":
                self.unpin("stdin comes from a file descriptor")
                return
        if cmd.pipe_unknown:
            self.unpin("interpreter reads a script from an unidentifiable pipeline producer")
        elif cmd.piped_from is not None:
            self.producer(cmd.piped_from, depth)
        elif explicit:
            self.unpin("interpreter reads a script from stdin of unknown origin")

    def producer(self, src: _Simple, depth: int) -> None:
        words = _strip_reserved(src.words)
        unwrapped = self.unwrap(words, depth) if words else None
        if unwrapped is None:
            self.unpin("pipeline producer cannot be identified")
            return
        saved = self.wd_saved
        try:
            self._producer(src, unwrapped)
        finally:
            if saved is not None:
                self.bases, self.base_unknown = saved

    def _producer(self, src: _Simple, unwrapped: list[str]) -> None:
        name = posixpath.basename(unwrapped[0])
        args = unwrapped[1:]
        if name in ("echo", "printf"):
            if any("$" in a or "`" in a for a in args):
                self.unpin("script text piped into an interpreter is not literal")
            return
        if name != "cat":
            self.unpin(f"{name} output is piped into an interpreter")
            return
        files = [a for a in args if not a.startswith("-") or a == "-"]
        files += [t for op, t in src.redirs if op == "<" and t is not None]
        if not files or "-" in files:
            self.unpin("cat without literal files feeds an interpreter")
            return
        for f in files:
            self.add_file(f)

    def make(self, args: list[str]) -> None:
        # make exports command-line variables (NAME=value operands) to its recipes
        self.check_assigns(_make_assignments(args))
        files, dirs = _make_options(args)
        directory = ""
        for d in dirs:
            if not _literal(d):
                self.unpin("make -C directory is not a literal path")
                return
            directory = posixpath.join(directory, d) if directory else d
        if not files:
            self._ref(directory or ".", "search", _MAKEFILES)
        for f in files:
            self.add_file(
                posixpath.join(directory, f) if directory and _literal(f) else f, script=False
            )

    def find(self, args: list[str], depth: int) -> None:
        for i, a in enumerate(args):
            if a in ("-execdir", "-okdir"):
                self.unpin("find -execdir runs the command in each match's directory")
            elif a in ("-exec", "-ok"):
                inner: list[str] = []
                for w in args[i + 1 :]:
                    if w in (";", "+"):
                        break
                    inner.append(w)
                inner = _strip_reserved(inner)
                if inner:
                    self.command(inner, _Simple(list(inner)), depth)

    def xargs(self, args: list[str], depth: int) -> None:
        sub, rest, _ = _split_runner(args, _XARGS_VALUE, frozenset())
        if sub is None:
            return
        inner = [sub, *rest]
        saved, self.plan = self.plan, Plan()
        try:
            head = self.xargs_tail(inner, depth)
            tail = self.plan
        finally:
            self.plan = saved
        for reason in tail.non_durable:  # `xargs env VAR=... cmd` loader variables
            self.non_durable(reason)
        name = posixpath.basename(head)
        is_direct = "/" in head and posixpath.dirname(head) not in _head_bin_dirs()
        if (
            tail.unpinnable
            or any(r.script for r in tail.refs)
            or is_direct
            or _family(name) is not None
            or name in _XARGS_RUNNERS
            or _PIP_RE.match(name)
        ):
            self.unpin("xargs feeds arguments to a script, interpreter or runner")

    def xargs_tail(self, inner: list[str], depth: int) -> str:
        """Analyze the command xargs runs; its head once wrappers (nice, env, ...) are stripped."""
        unwrapped = self.unwrap(inner, depth)
        if unwrapped is None:
            return ""
        restore = self.wd_saved
        try:
            self._command(unwrapped, _Simple(list(unwrapped)), depth)
        finally:
            if restore is not None:
                self.bases, self.base_unknown = restore
        return unwrapped[0]

    def manifest(
        self, values: list[str], names: tuple[str, ...], upward: tuple[str, ...] | None = None
    ) -> None:
        if not values:
            self._ref(".", "upward", upward or names)
        for v in values:
            if not _literal(v):
                self.unpin("manifest/project directory is not a literal path")
            elif v.endswith((".toml", ".json")) and not self.names_directory(v):
                self.add_file(v, script=False)
            else:
                self._ref(v, "search", names)

    def names_directory(self, value: str) -> bool:
        """Whether a literal option value (a directory whose name may end in .json/.toml)
        is a directory under the cwd or any cd base."""
        return any(
            _is_directory(p) for p in _ref_paths(ScriptRef(value, tuple(self.bases)), self.cwd)
        )

    def runner(self, tool: str, args: list[str], depth: int) -> None:
        if tool == "pixi":
            if _pixi_unknown_global(args):
                self.unpin("unrecognised pixi option before the subcommand")
                return
            sub, rest, _ = _split_runner(args, _PIXI_VALUE, frozenset())
            if sub not in ("run", "r"):
                return
            if _pixi_unknown_global(rest, _PIXI_RUN_FLAGS):
                self.unpin("unrecognised pixi run option before the task name")
                return
            task, rest2, got = _split_runner(rest, _PIXI_VALUE, frozenset({"--manifest-path"}))
            self.manifest([v for _, v in got], ("pixi.toml", "pyproject.toml"))
            if task is not None:
                self.command([task, *rest2], _Simple([task, *rest2]), depth)
        elif tool == "uv":
            self.uv(args, depth)
        else:
            self.node_pm(tool, args, depth)

    def uv(self, args: list[str], depth: int) -> None:
        if _unknown_leading_flag(args, _UV_GLOBAL_FLAGS, _UV_GLOBAL_VALUE):
            self.unpin("unrecognised uv option before the subcommand")
            return
        sub, rest, got = _split_runner(args, _UV_VALUE, _UV_COLLECT)
        if sub == "run":
            self.uv_run(rest, got, depth)
        elif sub is not None:
            saved = list(self.bases)
            try:
                self.uv_other(sub, rest, got)
            finally:
                self.bases = saved

    def uv_run(self, rest: list[str], got: list[tuple[str, str]], depth: int) -> None:
        if _unknown_leading_flag(rest, _UV_RUN_FLAGS, _UV_VALUE):
            self.unpin("unrecognised uv run option before the script")
            return
        task, rest2, got2 = _split_runner(rest, _UV_VALUE, _UV_COLLECT)
        got += got2
        dirs = [v for k, v in got if k in ("--directory", "--project")]
        saved = list(self.bases)
        directory = next((v for k, v in reversed(got) if k == "--directory"), None)
        if directory is not None and _literal(directory):
            self.bases = _extend_bases(self.bases, directory)
        try:
            # uv also reads a uv.toml next to the pyproject.toml it finds
            self.manifest(dirs, ("pyproject.toml",), ("pyproject.toml", "uv.toml"))
            extended, self.bases = self.bases, saved
            for d in dirs:
                if _literal(d) and not d.endswith((".toml", ".json")):
                    self._ref(d, "search", ("uv.toml",))
            self.bases = extended
            for k, v in got:
                if k == "--with":  # a bare name that exists on disk is local code as well
                    for part in v.split(","):
                        if _literal(part) and self.names_local_entry(part.strip()):
                            self.py_spec(part, always=True)
            # the same option model as uv pip / uvx: requirements files are followed and
            # scanned, a config file is scanned for local sources, local code is non-durable
            self.py_opts(got)
            standalone = _leading_has(rest, _UV_SCRIPT_FLAGS | _UV_NO_PROJECT, _UV_VALUE)
            if not standalone:  # the project is synced: its lockfile and build files count
                builds = not _leading_has(rest, _UV_NO_INSTALL_PROJECT, _UV_VALUE)
                self.uv_pins(dirs, _UV_RUN_PROJECT_FILES, project=True, builds=builds)
            if task is not None and _leading_has(rest, _UV_SCRIPT_FLAGS, _UV_VALUE):
                self.add_file(task)  # --script is boolean: the operand is the script
            elif task is not None and _leading_has(rest, _UV_MODULE, _UV_VALUE):
                inner = ["python", "-m", task, *rest2]
                self.command(inner, _Simple(list(inner)), depth)
            elif task is not None and task.endswith(".py"):
                self.add_file(task)
            elif task is not None:
                self.command([task, *rest2], _Simple([task, *rest2]), depth)
        finally:
            self.bases = saved

    def uv_path(self, flag: str, value: str) -> None:
        """A uv option whose value may be a local file: pin a file, refuse a directory/missing."""
        for part in value.split(",") if flag == "--with" else [value]:
            self.uv_path_value(flag, part)

    def uv_path_value(self, flag: str, value: str) -> None:
        if (
            flag not in _UV_FILE_FLAGS
            and flag not in _UV_ALWAYS_PATH
            and not ("/" in value or value.startswith((".", "~")))
            and not (flag == "--with" and self.names_local_entry(value))
        ):
            return  # a version or package name
        if not _literal(value):
            self.unpin(f"uv {flag} value {value!r} is not a literal path")
            return
        if value.lower().startswith("file:"):
            self.non_durable(f"uv {flag} {value} names a local directory or file URL")
            return
        paths = _ref_paths(ScriptRef(value, tuple(self.bases)), self.cwd)
        if any(_is_regular(p) for p in paths):
            self.add_file(value, script=False)
        else:
            self.unpin(f"uv {flag} {value} is not a regular file")

    def uv_index(self, flag: str, value: str, *, links: bool = False) -> None:
        """A package index / find-links option: a local path or `file:` URL is code the pins do
        not cover (non-durable), except a regular file, which is pinned. `NAME=URL` is accepted."""
        spec = value if links else re.sub(r"^[\w.-]+=(?=.)", "", value)
        if not _literal(spec):
            self.unpin(f"{flag} value {spec!r} is not a literal URL or path")
            return
        low = spec.lower()
        local = not low.startswith(("http://", "https://")) if links else _local_index(spec)
        if not local:
            return
        # a local index or find-links page names wheels / sdists by relative path or file: URL;
        # those are not in the pin set, so the approval is never reusable (a regular page is
        # still pinned so the one approved run notices it changing)
        self.non_durable(f"{flag} {spec} names a local package index or directory")
        if not low.startswith("file:"):
            paths = _ref_paths(ScriptRef(spec, tuple(self.bases)), self.cwd)
            if any(_is_regular(p) for p in paths):
                self.add_file(spec, script=False)

    def uv_other(self, sub: str, rest: list[str], got: list[tuple[str, str]]) -> None:
        """A uv subcommand other than `run` (#116): pin the project config, lockfile and build
        files it reads, mark local/system installs non-durable, refuse what is not modelled."""
        if sub in _UV_LOCK_READERS and "--frozen" in rest:
            # reads the lockfile as it is: no lock, no sync, no build; but only for the
            # options that are modelled
            if _opt_scan(rest, _UV_PROJECT_FLAGS, _UV_PROJECT_VALUE, stop=False) is None:
                self.unpin(f"unrecognised uv {sub} option")
            return
        if sub == "python":
            self.uv_python(rest, got)
            return
        if sub in _UV_PASSIVE:
            return
        if not self.uv_chdir(got):
            return
        if sub == "tool":
            self.uv_tool(rest, got)
        elif sub == "pip":
            self.uv_pip(rest, got)
        elif sub in _UV_PROJECT_SUBS:
            self.uv_project(sub, rest, got)
        else:
            self.unpin(f"uv {sub} is not a modelled subcommand")

    def uv_python(self, rest: list[str], got: list[tuple[str, str]]) -> None:
        """`uv python ...` manages interpreters, but `--python X` and `uv python find X` run X."""
        if not self.uv_chdir(got):
            return
        for value in _python_flag_values(rest):
            self.uv_path("--python", value)
        operands = [a for a in rest if not a.startswith("-")]
        if operands[:1] == ["find"]:
            for value in operands[1:]:
                self.uv_path_value("--python", value)

    def uv_chdir(self, opts: list[tuple[str, str]]) -> bool:
        """Apply the last `--directory` to the bases (as `uv run` does); False (and unpinnable)
        when a --directory/--project value is not a literal path."""
        for flag, value in opts:
            if flag in _UV_DIR_FLAGS and not _literal(value):
                self.unpin(f"uv {flag} value {value!r} is not a literal path")
                return False
        directory = next((v for k, v in reversed(opts) if k == "--directory"), None)
        if directory is not None:
            self.bases = _extend_bases(self.bases, directory)
        return True

    def uvx(self, args: list[str]) -> None:
        saved = list(self.bases)
        try:
            self.uv_tool_run(args, [])
        finally:
            self.bases = saved

    def uv_tool(self, rest: list[str], got: list[tuple[str, str]]) -> None:
        scan = _opt_scan(rest, _UV_TOOL_FLAGS, _UV_TOOL_VALUE, stop=True)
        if scan is None or not scan[1]:
            self.unpin("unrecognised uv tool option or missing subcommand")
            return
        opts, operands = scan
        sub, tail = operands[0], operands[1:]
        if sub == "run":
            self.uv_tool_run(tail, [*got, *opts])
        elif sub in ("install", "upgrade"):
            self.non_durable(f"uv tool {sub} installs a persistent tool outside the pinned project")
        elif sub not in _UV_TOOL_PASSIVE:
            self.unpin(f"uv tool {sub} is not a modelled subcommand")

    def uv_tool_run(self, args: list[str], pre: list[tuple[str, str]]) -> None:
        """`uvx` / `uv tool run`: the project config is read; a --from/--with that is local code
        or a URL, or a tool name that is a path, is non-durable (a registry name is durable)."""
        scan = _opt_scan(args, _UV_TOOL_FLAGS, _UV_TOOL_VALUE, stop=True)
        if scan is None:
            self.unpin("unrecognised uvx / uv tool run option before the tool name")
            return
        opts, operands = scan
        if not self.uv_chdir(opts):
            return
        allopts = [*pre, *opts]
        self.py_opts(allopts)
        self.uv_pins(_dir_values(allopts, "--project"), _UV_CONFIG_FILES)
        if operands:
            self.py_spec(operands[0])

    def uv_project(self, sub: str, rest: list[str], got: list[tuple[str, str]]) -> None:
        """sync / lock / build / add / remove / venv."""
        scan = _opt_scan(rest, _UV_PROJECT_FLAGS, _UV_PROJECT_VALUE, stop=False)
        if scan is None:
            self.unpin(f"unrecognised uv {sub} option")
            return
        opts, operands = scan
        if not self.uv_chdir(opts):
            return
        allopts = [*got, *opts]
        self.py_opts(allopts)
        if any(flag in _UV_SELECT_FLAGS for flag, _ in opts):
            self.non_durable(f"uv {sub} selects workspace members, which are not modelled")
        dirs = _dir_values(allopts, "--project")
        if not self.uv_operands(sub, operands, dirs):
            return
        if sub == "venv":
            self.uv_pins(dirs, _UV_VENV_FILES)
        else:
            builds = not any(flag in _UV_NO_INSTALL_PROJECT for flag, _ in opts)
            self.uv_pins(dirs, _UV_PROJECT_FILES, project=True, builds=builds)

    def uv_operands(self, sub: str, operands: list[str], dirs: list[str]) -> bool:
        """Check the operands of a project subcommand; `uv build SRC` anchors on SRC."""
        if sub == "add":
            for operand in operands:
                self.py_spec(operand)
        elif sub == "remove":
            if not all(_spec_literal(o) for o in operands):
                self.unpin("uv remove argument is not a literal package name")
        elif sub in ("build", "venv", "version") and len(operands) <= 1:
            if sub == "build" and operands:
                return self.uv_build_source(operands[0], dirs)
        elif operands:
            self.unpin(f"uv {sub} does not take these operands")
        return not self.plan.unpinnable

    def uv_build_source(self, source: str, dirs: list[str]) -> bool:
        if not _literal(source):
            self.unpin(f"uv build source {source!r} is not a literal path")
            return False
        targets = [
            os.path.realpath(os.path.join(r, os.path.expanduser(source))) for r in self.roots()
        ]
        if any(_is_directory(t) for t in targets):
            dirs.append(source)
        elif any(_is_regular(t) for t in targets):
            self.py_spec(source, always=True)
        else:
            self.unpin(f"uv build source {source} does not exist")
        return not self.plan.unpinnable

    def uv_pip(self, rest: list[str], got: list[tuple[str, str]]) -> None:
        scan = _opt_scan(rest, _UV_PIP_FLAGS, _UV_PIP_VALUE, stop=True)
        if scan is None or not scan[1]:
            self.unpin("unrecognised uv pip option or missing subcommand")
            return
        lead, operands = scan
        sub, tail = operands[0], operands[1:]
        if sub in _UV_PIP_PASSIVE:
            if any(a.partition("=")[0] in _PY_NON_DURABLE for a in rest):
                self.non_durable(f"uv pip {sub} acts on the system or a target directory")
            for value in _python_flag_values(rest):
                self.uv_path("--python", value)  # the interpreter is run to inspect it
            return
        scan2 = _opt_scan(tail, _UV_PIP_FLAGS, _UV_PIP_VALUE, stop=False)
        if sub not in ("install", "sync", "compile") or scan2 is None:
            self.unpin(f"unrecognised uv pip {sub} subcommand or option")
            return
        opts, specs = scan2
        if not self.uv_chdir([*lead, *opts]):
            return
        allopts = [*got, *lead, *opts]
        self.py_opts(allopts)
        for spec in specs:
            if sub == "install":
                self.py_spec(spec)
            else:
                self.req_file(spec)
        self.uv_pins(_dir_values(allopts, "--project"), _UV_CONFIG_FILES)

    def pip(self, args: list[str]) -> None:
        """pip / pip3 / python -m pip."""
        scan = _opt_scan(args, _PIP_FLAGS, _PIP_VALUE, stop=True)
        if scan is None:
            self.unpin("unrecognised pip option before the subcommand")
            return
        lead, operands = scan
        if not operands or operands[0] in _PIP_PASSIVE:
            return
        sub = operands[0]
        if sub == "config":
            self.pip_config(operands[1:])
            return
        scan2 = _opt_scan(operands[1:], _PIP_FLAGS, _PIP_VALUE, stop=False)
        if sub not in ("install", "download", "wheel") or scan2 is None:
            self.unpin(f"unrecognised pip {sub} subcommand or option")
            return
        opts, specs = scan2
        self.py_opts([*lead, *opts])
        for spec in specs:
            self.py_spec(spec)

    def pip_config(self, args: list[str]) -> None:
        """`pip config`: list/get/debug only read; edit runs an editor, set/unset write config."""
        scan = _opt_scan(args, _PIP_FLAGS, _PIP_VALUE, stop=False)
        if scan is None or not scan[1] or scan[1][0] not in _PIP_CONFIG_PASSIVE:
            self.unpin("pip config other than list, get or debug edits configuration")

    def module_tool(self, name: str, args: list[str], depth: int) -> None:
        """`python -m pip ...` / `python -m uv ...`: the arguments after the module name."""
        for i, arg in enumerate(args):
            nxt = args[i + 1 : i + 2]
            if (
                arg.startswith("-")
                and not arg.startswith("--")
                and arg.endswith("m")
                and nxt == [name]
            ):
                tail = args[i + 2 :]
            elif arg.startswith("-") and not arg.startswith("--") and arg.endswith("m" + name):
                tail = args[i + 1 :]
            else:
                continue
            if name == "pip":
                self.pip(tail)
            else:
                self.uv(tail, depth)
            return
        self.unpin(f"python -m {name} arguments cannot be located")

    def py_opts(self, opts: list[tuple[str, str]]) -> None:
        """Options common to uv / pip install-like commands."""
        for flag, value in opts:
            if flag in _PY_NON_DURABLE:
                self.non_durable(f"{flag} installs outside the pinned project")
            elif flag in _PY_REQ_FLAGS:
                self.req_file(value)
            elif flag in _PY_ALWAYS_LOCAL:
                self.py_spec(value, always=True)
            elif flag == "--from":
                self.py_spec(value)
            elif flag == "--with":
                for part in value.split(","):
                    self.py_spec(part)
            elif flag in _UV_INDEX_FLAGS:
                self.uv_index(flag, value)
            elif flag in ("-f", "--find-links"):
                self.uv_index(flag, value, links=True)
            elif flag == "--config-file":
                self.uv_config_file(value)
            elif flag == "--env-file":
                self.env_file(value)
            elif flag in ("--python", "-p"):
                self.uv_path(flag, value)

    def uv_config_file(self, value: str) -> None:
        self.uv_path("--config-file", value)
        if _literal(value):
            for path in _ref_paths(ScriptRef(value, tuple(self.bases)), self.cwd):
                if _is_regular(path):
                    self.uv_scan_toml(path, pyproject=False, project=False)

    def py_spec(self, spec: str, *, always: bool = False, shell: bool = True) -> None:
        """An install argument: local code, an archive, a URL or git spec is non-durable (and a
        local directory has its build files pinned); a registry requirement is not."""
        spec = spec.strip()
        if shell and not _spec_literal(spec):
            self.unpin(f"install argument {spec!r} is not a literal package spec or path")
        elif always or _py_spec_local(spec) or "${" in spec:
            self.non_durable(f"install argument {spec!r} is code the pins do not cover")
            self.local_pin(spec)

    def roots(self) -> list[str]:
        """The cwd and every cd base, physically resolved."""
        roots = [self.cwd, *(os.path.join(self.cwd, os.path.expanduser(b)) for b in self.bases)]
        return list(dict.fromkeys(os.path.realpath(r) for r in roots))

    def local_pin(self, spec: str) -> None:
        """Pin the build files of a local directory install (and a local archive itself)."""
        path = _PY_EXTRAS_RE.sub("", spec.split(";", 1)[0].strip())
        if path.lower().startswith("file:"):
            path = re.sub(r"^file:(//)?", "", path, flags=re.I)
        elif _PY_SCHEME_RE.match(path) or "@" in path:
            return
        if not path or not _literal(path):
            return
        for root in self.roots():
            target = os.path.realpath(os.path.join(root, os.path.expanduser(path)))
            if _is_directory(target):
                for name in ("pyproject.toml", "setup.cfg", *_BUILD_COMPANIONS):
                    join = posixpath.join(target, name)
                    self.emit(ScriptRef(join, (), required=False, script=False))
                self.pm_script(posixpath.join(target, "setup.py"))
                self.hook_pins(target, None)
            elif _is_regular(target):
                self.emit(ScriptRef(target, (), required=False, script=False))

    def hook_pins(self, directory: str, doc: dict[str, object] | None) -> None:
        """Pin the build-hook scripts a project directory declares (hatch custom hooks), so a
        hook edited after an approve-once approval trips the pin guard before the build runs.
        `doc`: its parsed pyproject.toml, read here when None (absent or unparseable: only the
        default hook file is pinned)."""
        if doc is None:
            data = _read_capped(posixpath.join(directory, "pyproject.toml"))
            if data is None:
                self.unpin("pyproject.toml is too large or unreadable to scan for build hooks")
                return
            try:
                doc = tomllib.loads(data.decode("utf-8")) if data else {}
            except (ValueError, RecursionError):
                doc = {}
        for hook in _hatch_hook_files(doc):
            if not _literal(hook):
                self.unpin(f"build hook {hook!r} is not a literal path")
                return
            self.pm_script(os.path.realpath(posixpath.join(directory, os.path.expanduser(hook))))

    def pin_regular(self, path: str, what: str) -> list[str]:
        """Pin a literal regular file named on the command line; its real paths ([] and
        unpinnable when it is not one)."""
        if not _literal(path):
            self.unpin(f"{what} {path!r} is not a literal path")
            return []
        found = [
            p for p in _ref_paths(ScriptRef(path, tuple(self.bases)), self.cwd) if _is_regular(p)
        ]
        if not found:
            self.unpin(f"{what} {path} is not a regular file")
            return []
        self.add_file(path, script=False)
        return found

    def req_metadata(self, path: str, here: str | None) -> None:
        """A requirements operand that is project metadata (`pyproject.toml`, `setup.cfg`,
        `setup.py`): the installer reads it through the build backend, so it is non-durable."""
        name = posixpath.basename(path)
        self.non_durable(f"requirements input {name} is project metadata that may run the backend")
        script = name == "setup.py"
        if here is None:
            if script:
                self.add_file(path)
            else:
                self.pin_regular(path, "project metadata file")
            return
        target = os.path.realpath(posixpath.join(here, os.path.expanduser(path)))
        if _is_regular(target):
            self.emit(ScriptRef(target, (), required=False, script=script))
        else:
            self.unpin(f"project metadata file {path} is not a regular file")

    def req_targets(self, path: str, here: str | None) -> list[tuple[str, str]]:
        """(real path, unresolved directory) of a requirements file; pip and uv resolve its own
        includes against the directory of the name as given, not of the symlink target."""
        if here is None:
            if not self.pin_regular(path, "requirements file"):
                return []
            candidates = [posixpath.join(r, os.path.expanduser(path)) for r in self.roots()]
        else:
            candidates = [posixpath.join(here, os.path.expanduser(path))]
        found = [
            (real, posixpath.dirname(c))
            for c in candidates
            if _is_regular(real := os.path.realpath(c))
        ]
        if here is not None:
            if found:
                self.emit(ScriptRef(found[0][0], (), required=False, script=False))
            else:
                self.unpin(f"requirements file {path} is not a regular file")
        return found

    def req_file(self, path: str, seen: set[str] | None = None, here: str | None = None) -> None:
        """Pin a requirements/constraints file and everything it includes (`-r`/`-c`); local
        code, `-e`, local index options inside are non-durable, an unreadable one unpinnable."""
        seen = set() if seen is None else seen
        if path == "-":
            self.unpin("requirements are read from stdin")
            return
        name = posixpath.basename(path)
        if name in ("setup.py", "setup.cfg") or name.endswith(".toml"):
            self.req_metadata(path, here)
            return
        for real, directory in self.req_targets(path, here):
            if real in seen:
                continue
            if len(seen) >= _REQ_MAX_FILES:
                self.unpin("too many nested requirements files")
                return
            seen.add(real)
            self.req_scan(real, directory, seen)

    def req_scan(self, path: str, directory: str, seen: set[str]) -> None:
        data = _read_capped(path)
        if data is None:
            self.unpin(f"{path} is too large to scan for local requirements")
            return
        try:
            text = data.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
        except UnicodeDecodeError:
            self.unpin(f"{path} is not valid UTF-8")
            return
        if _req_encoding_risk(text):
            self.unpin(f"{path} declares an encoding or has non-ASCII text before its options")
            return
        for line in _req_lines(text):
            self.req_line(line, directory, seen)

    def req_line(self, line: str, here: str, seen: set[str]) -> None:
        if not line.startswith("-"):
            head = re.split(r"\s+--", line, maxsplit=1)[0]
            if re.search(r"\s--(?:global|install|build)-option", line):
                self.unpin("a requirement passes options to the build backend")
            else:
                self.py_spec(head, shell=False)
            return
        name, value = _req_option(line)
        if name in _REQ_FILE_OPTIONS:
            self.req_file(value, seen, here)
        elif name in _PY_ALWAYS_LOCAL:
            self.py_spec(value, always=True, shell=False)
        elif name in _UV_INDEX_FLAGS:
            self.uv_index(name, value)
        elif name in ("-f", "--find-links"):
            self.uv_index(name, value, links=True)
        elif name not in _REQ_BENIGN_OPTIONS:
            self.unpin(f"requirements option {name} is not modelled")

    def uv_levels(self, dirs: list[str]) -> list[str]:
        """The project directories (`dirs`, else the cwd and bases) with their ancestors up to
        the repository root: the first directory holding `.git`, never $HOME or above."""
        if self.base_unknown:
            self.unpin("project directory depends on a cd target that is not statically known")
            return []
        home = os.path.realpath(os.path.expanduser("~"))
        anchors: list[str] = []
        for root in self.roots():
            for d in dirs or [""]:
                target = os.path.realpath(os.path.join(root, os.path.expanduser(d)))
                is_file = d.endswith(".toml") and not _is_directory(target)
                anchors.append(posixpath.dirname(target) if is_file else target)
        anchors = list(dict.fromkeys(anchors))
        self.pm_package_dirs = anchors
        out: list[str] = []
        for anchor in anchors:
            chain = _pm_ancestors(anchor, home)
            if chain is None:
                self.unpin(f"no repository root within {_PM_MAX_LEVELS} directories above {anchor}")
                return []
            out.extend(chain)
        return list(dict.fromkeys(out))

    def uv_pins(
        self,
        dirs: list[str],
        names: tuple[str, ...],
        *,
        project: bool = False,
        builds: bool = False,
    ) -> None:
        """Pin `names` at every level; scan the uv config (and, for a project command, the
        build metadata and lockfile) for local code and non-literal settings. `builds`: the
        command builds the project, so in-tree build code at its root is non-durable."""
        levels = self.uv_levels(dirs)
        roots = self.uv_project_roots() if builds else set()
        for level in levels:
            for name in names:
                self.emit(ScriptRef(posixpath.join(level, name), (), required=False, script=False))
            if ".python-version" in names:
                self.python_version_targets(level)
            self.uv_scan_toml(posixpath.join(level, "uv.toml"), pyproject=False, project=False)
            doc = self.uv_scan_toml(
                posixpath.join(level, "pyproject.toml"), pyproject=True, project=project
            )
            if not project:
                continue
            self.pm_script(posixpath.join(level, "setup.py"))
            if _is_regular(posixpath.join(level, "setup.py")) and (
                doc is not None and "build-system" not in doc
            ):
                self.non_durable("setup.py builds the project without a [build-system] table")
            self.uv_lock_scan(posixpath.join(level, "uv.lock"))
            if level in roots:
                self.uv_build_code(level, doc)

    def uv_project_roots(self) -> set[str]:
        """The directory of each anchor's project: the nearest one up to the repository root
        holding a pyproject.toml or setup.py."""
        home = os.path.realpath(os.path.expanduser("~"))
        roots: set[str] = set()
        for anchor in self.pm_package_dirs:
            for level in _pm_ancestors(anchor, home) or []:
                if any(
                    _is_regular(posixpath.join(level, n)) for n in ("pyproject.toml", "setup.py")
                ):
                    roots.add(level)
                    break
        return roots

    def uv_build_code(self, root: str, doc: dict[str, object] | None) -> None:
        """Pin the native-build companions of the project at `root` (so creating one changes
        the pin) and mark in-tree build code non-durable; a virtual project is not built."""
        present = []
        for name in _BUILD_COMPANIONS:
            path = posixpath.join(root, name)
            self.emit(ScriptRef(path, (), required=False, script=False))
            if _is_regular(path):
                present.append(name)
        if doc is None or _virtual_project(doc):
            return
        self.hook_pins(root, doc)
        if _is_regular(posixpath.join(root, "setup.py")):
            present.append("setup.py")
        for name in present:
            self.non_durable(f"{name} in the project root is in-tree build code")
        for reason in _build_hook_risks(doc):
            self.non_durable(f"pyproject.toml {reason}")

    def python_version_targets(self, level: str) -> None:
        """A `.python-version` that names a path (`/`, leading `.` or `~`) makes uv execute that
        interpreter: pin it as a script. A version request stays covered by the file's own pin;
        anything else is unpinnable."""
        name = ".python-version"
        data = _read_capped(posixpath.join(level, name))
        if data is None:
            self.unpin(f"{name} is too large to scan")
            return
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            self.unpin(f"{name} is not valid UTF-8")
            return
        for raw in text.splitlines():
            value = re.sub(r"(^|\s)#.*$", "", raw).strip()
            if not value:
                continue
            if "/" in value or value.startswith((".", "~")):
                self.pin_target(level, name, value)
            elif not _PY_VERSION_RE.match(value):
                self.unpin(f"{name} names {value!r}, which is not a literal version or path")

    def uv_scan_toml(
        self, path: str, *, pyproject: bool, project: bool
    ) -> dict[str, object] | None:
        """Parse a uv.toml / pyproject.toml; a [tool.uv] / uv.toml setting that names local code
        is non-durable, an interpreter path is pinned, an unreadable file is unpinnable (None)."""
        name = posixpath.basename(path)
        data = _read_capped(path)
        if data is None:
            self.unpin(f"{name} is too large to scan")
            return None
        if not data:
            return {}  # missing, empty or not a regular file
        try:
            doc = tomllib.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            self.unpin(f"{name} is not valid UTF-8 TOML")
            return None
        tool = doc.get("tool") if pyproject else doc
        conf = tool.get("uv") if pyproject and isinstance(tool, dict) else tool
        reasons, pythons = _uv_conf_risks(conf if isinstance(conf, dict) else {})
        if project and pyproject:
            reasons += _pyproject_risks(doc)
        for reason in reasons:
            self.non_durable(f"{name} {reason}")
        for target in pythons:
            self.pin_target(posixpath.dirname(path), name, target)
        return doc

    def uv_lock_scan(self, path: str) -> None:
        data = _read_capped(path)
        if data is None:
            self.unpin("uv.lock is too large to scan for local sources")
            return
        if not data:
            return
        try:
            doc = tomllib.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            self.non_durable("uv.lock cannot be parsed, so its sources are unknown")
            return
        for reason in _lock_risks(doc):
            self.non_durable(f"uv.lock {reason}")

    def names_local_entry(self, value: str) -> bool:
        """Whether a bare `uv run --with` value is an archive name or exists on disk."""
        if value.endswith(_ARCHIVE_SUFFIXES):
            return True
        refs = _ref_paths(ScriptRef(value, tuple(self.bases)), self.cwd)
        return any(_path_exists(p) for p in refs)

    def env_file(self, path: str) -> None:
        """`uv run --env-file F`: pin F, and a loader variable inside it is non-durable (#98)."""
        self.add_file(path, script=False)
        if not _literal(path):
            return
        for real in _ref_paths(ScriptRef(path, tuple(self.bases)), self.cwd):
            reasons = _env_file_reasons(real, self.cwd)
            if reasons is None:
                self.unpin(f"--env-file {path} is too large to scan for loader variables")
                return
            for reason in reasons:
                self.non_durable(f"{reason} (--env-file {path})")

    def node_pm(self, tool: str, args: list[str], depth: int) -> None:
        collect = frozenset({"--prefix", "--cwd", "--dir", "-C"})
        value = _NPM_VALUE if tool == "npm" else _PM_VALUE
        checked = tool in _NODE_PM_FLAGS
        if checked and _unknown_leading_flag(args, _NODE_PM_FLAGS[tool], _NODE_PM_VALUES[tool]):
            self.unpin(f"unrecognised {tool} option before the subcommand or script")
            return
        sub, rest, got = _split_runner(args, value, collect)
        if sub is None and tool in ("yarn", "pnpm"):
            sub = "install"  # a bare `yarn` / `pnpm` installs
        if sub is None:
            return
        if tool == "npm":
            full = _npm_command(sub)
            if full is None:
                self.unpin(
                    f"npm {sub} may abbreviate a command that runs code that cannot be pinned"
                )
                return
            sub = full
        if (
            checked
            and sub in _PM_RUN_BIN
            and _unknown_leading_flag(rest, _NODE_PM_FLAGS[tool], _NODE_PM_VALUES[tool])
        ):
            self.unpin(f"unrecognised {tool} run option before the script")
            return
        members: list[str] = []
        if tool == "yarn" and sub == "workspaces":
            self.unpin("yarn workspaces runs commands in every workspace")
            return
        if tool == "yarn" and sub == "workspace":
            if len(rest) < 2:
                self.unpin("yarn workspace without a name and command")
                return
            members.append(rest[0])
            sub, rest = rest[1], rest[2:]
        if sub in _PM_EXEC_LIKE.get(tool, ()):
            self.unpin(f"{tool} {sub} runs code that cannot be pinned")
            return
        installs = sub in (_NPM_INSTALL if tool == "npm" else _PM_INSTALL)
        installs = installs or (tool == "npm" and sub == "audit" and "fix" in rest)
        if installs:
            self.pm_install(tool, args, sub, rest, members)
            return
        runs = sub in _NPM_RUN if tool == "npm" else sub not in _PM_NON_RUN
        if runs and tool == "npm":
            selected = self.npm_trailing(args, sub, rest)
            if selected is None:
                return
            got = [(k, v) for k, v in selected if k == "--prefix"]
            members = [v for _, v in selected]
        elif runs and tool == "pnpm":
            if not self.pnpm_select(args, rest, sub, members):
                return
        if runs:
            dirs = [v for _, v in got]
            self.manifest(dirs, ("package.json",))
            for member in members:
                self.workspace_member(member)
            self.pm_companions(tool, dirs, members, install=False)
        if sub in _PM_EXEC or (tool != "npm" and runs) or sub in _PM_RUN_BIN:
            self.pm_inner(sub, rest, depth)

    def pm_install(
        self, tool: str, args: list[str], sub: str, rest: list[str], members: list[str]
    ) -> None:
        """An install-family subcommand: package.json, lockfile, config and local-dep scan.

        Lifecycle script bodies are not parsed (same as `npm run`); `--ignore-scripts` still pins.
        """
        head = args[: args.index("--")] if "--" in args else args
        flags = [a.partition("=") for a in head if a.startswith("-")]
        if any(n in _PM_CONFIG_FLAGS or n.startswith("--config.") for n, _, _ in flags):
            self.unpin(f"{tool} {sub} option replaces the shell, node binary or config file")
            return
        every = {"npm": _NPM_ALL_WORKSPACES, "pnpm": _PNPM_RECURSIVE}.get(tool, frozenset())
        if any(n in every and not (eq and v == "false") for n, eq, v in flags):
            self.unpin(f"{tool} {sub} runs in every workspace package")
            return
        if _is_global_install(head):
            self.non_durable(
                f"{tool} {sub} -g/--global installs into the global prefix, not the project"
            )
        value = _NPM_VALUE if tool == "npm" else _PM_VALUE
        dirs = [v for _, v in _scan_flag_values(args, _PM_DIR_FLAGS, value, whole=True)]
        select = {"npm": frozenset({"-w", "--workspace"}), "pnpm": _PNPM_SELECT}.get(tool)
        if select:
            members.extend(v for _, v in _scan_flag_values(args, select, value, whole=True))
        self.manifest(dirs, ("package.json",))
        for member in members:
            self.workspace_member(member)
        self.install_positionals(rest, value)
        self.pm_companions(tool, dirs, members, install=True)

    def install_positionals(self, rest: list[str], value: frozenset[str]) -> None:
        """A local path/file:/link:/tarball install argument builds local code: non-durable;
        a positional that is not literal cannot be classified: unpinnable."""
        i = 0
        while i < len(rest):
            word = rest[i]
            i += 1
            if word == "--":
                self.check_positionals(rest[i:])
                return
            if word.startswith("-") and word != "-":
                i += 1 if word in value else 0  # `--flag value`; `--flag=value` is one word
            else:
                self.check_positionals([word])

    def check_positionals(self, words: list[str]) -> None:
        for word in words:
            if not _literal(word):
                self.unpin(f"install argument {word!r} is not a literal package spec or path")
            elif _local_positional(word):
                self.non_durable(f"install argument {word!r} installs local code")

    def pm_anchors(self, dirs: list[str], members: list[str]) -> list[str]:
        """Directories holding the package.json a package-manager command works on."""
        roots = [self.cwd, *(os.path.join(self.cwd, os.path.expanduser(b)) for b in self.bases)]
        out: list[str] = []
        for root in roots:
            real = os.path.realpath(root)
            if dirs:
                for d in dirs:
                    target = os.path.realpath(os.path.join(real, os.path.expanduser(d)))
                    is_file = d.endswith((".toml", ".json")) and not _is_directory(target)
                    out.append(posixpath.dirname(target) if is_file else target)
            else:
                out.append(self.package_root(real))
            out.extend(os.path.realpath(os.path.join(real, m)) for m in members)
        return list(dict.fromkeys(out))

    @staticmethod
    def package_root(start: str) -> str:
        """The nearest directory at or above `start` holding a package.json (else `start`)."""
        cur = start
        while not _is_regular(os.path.join(cur, "package.json")):
            parent = os.path.dirname(cur)
            if parent == cur:
                return start
            cur = parent
        return cur

    def pm_companions(
        self, tool: str, dirs: list[str], members: list[str], *, install: bool
    ) -> None:
        """Pin the project config (and, for an install, lockfile) files next to package.json.

        A missing companion is pinned as MISSING, so creating one later changes the pin. Files
        the config names (yarnPath, plugins, pnpmfile) are pinned as scripts.
        """
        if self.base_unknown:
            return  # manifest() already made the command unpinnable
        plain = (*_PM_CONFIG_FILES.get(tool, ()), *(_PM_LOCKFILES[tool] if install else ()))
        if tool == "bun" and not install:
            return
        self.pm_package_dirs = self.pm_anchors(dirs, members)
        for level in self.pm_levels(dirs, members):
            for name in plain:
                self.emit(ScriptRef(posixpath.join(level, name), (), required=False, script=False))
            for name in _PM_SCRIPT_FILES.get(tool, ()):
                self.pm_script(posixpath.join(level, name))
            self.pm_config_targets(tool, level, install=install)
            if install:
                self.pm_local_deps(level)
                self.pm_lockfile_local(tool, level)

    def pm_levels(self, dirs: list[str], members: list[str]) -> list[str]:
        """Every anchor with its ancestors up to the repository root (the first directory
        holding `.git`, else just before $HOME): a workspace root above a member configures it.
        No such stop within _PM_MAX_LEVELS directories makes the command unpinnable."""
        home = os.path.realpath(os.path.expanduser("~"))
        out: list[str] = []
        for anchor in self.pm_anchors(dirs, members):
            chain = _pm_ancestors(anchor, home)
            if chain is None:
                self.unpin(f"no repository root within {_PM_MAX_LEVELS} directories above {anchor}")
                return []
            out.extend(chain)
        return list(dict.fromkeys(out))

    def pm_script(self, path: str) -> None:
        """Pin a file the package manager executes: a script once it exists, so a rule over a
        project without it stays reusable but is blocked as soon as it appears (MISSING -> file).
        A directory is loaded as a module through an entry point that is not modelled."""
        if _is_directory(path):
            self.unpin(f"{path} is a directory the package manager would load as a module")
            return
        self.emit(ScriptRef(path, (), required=False, script=_is_regular(path)))

    def pm_config_targets(self, tool: str, level: str, *, install: bool) -> None:
        """Pin the files a project config file makes the package manager execute."""
        for name in _PM_CONFIG_FILES.get(tool, ()):
            data = _read_capped(posixpath.join(level, name))
            if data is None:
                self.unpin(f"{name} is too large to scan for the files it executes")
                continue
            if name == "bunfig.toml":
                if _BUNFIG_PRELOAD_RE.search(data.decode("utf-8", "replace")):
                    self.unpin("bunfig.toml preloads files that cannot be pinned (#127)")
                continue
            try:
                text = data.decode("utf-8")
            except UnicodeDecodeError:
                self.unpin(f"{name} is not valid UTF-8")
                continue
            if name == ".npmrc":
                self.npmrc_targets(tool, level, text)
            elif name == "pnpm-workspace.yaml":
                self.pnpm_workspace_targets(level, text, install=install)
            else:
                self.yarnrc_targets(level, name, text)

    def pin_target(self, level: str, name: str, target: str) -> None:
        """Pin a file named by the config file `name` as a script (MISSING while absent).

        A relative path is pinned against the config file's directory and against every package
        directory the lifecycle process may run in (an ancestor config is read from a member),
        since which one the tool resolves it against depends on the key."""
        path = _config_target(level, target) if _literal(target) else None
        if path is None:
            self.unpin(f"{name} names {target!r}, which is not a literal path")
            return
        self.pm_script(path)
        if os.path.isabs(os.path.expanduser(target)):
            return
        for package_dir in self.pm_package_dirs:
            if package_dir != level and (other := _config_target(package_dir, target)):
                self.pm_script(other)

    def yarnrc_targets(self, level: str, name: str, text: str) -> None:
        targets = _yarnrc_paths(text) if name == ".yarnrc.yml" else _yarn1_paths(text)
        if targets is None:
            self.unpin(f"{name} is not in the supported YAML subset")
            return
        for target in targets:
            self.pin_target(level, name, target)

    def npmrc_targets(self, tool: str, level: str, text: str) -> None:
        """Files an .npmrc makes npm/yarn/pnpm execute: script-shell, onload-script, git, shell,
        node-options loaders (and pnpmfile for pnpm); config-file redirection is unpinnable."""
        entries = _npmrc_entries(text)
        if entries is None:
            self.unpin(".npmrc is not in the supported ini subset")
            return
        for key, value in entries:
            if key in _NPMRC_REFUSED_KEYS:
                self.unpin(f".npmrc sets {key}, which redirects the configuration")
            elif key == "node-options":
                self.node_options(level, value)
            elif key in _NPMRC_PATH_KEYS:
                self.exec_key(level, key, value)
            elif tool == "pnpm" and key in ("pnpmfile", "global-pnpmfile"):
                self.pin_target(level, ".npmrc", value)

    def exec_key(self, level: str, key: str, value: str) -> None:
        """script-shell/shell/git run a program (a bare name is looked up on PATH);
        onload-script is a module path."""
        if not value:
            return
        if not _literal(value):
            self.unpin(f".npmrc {key} is {value!r}, which is not a literal path")
        elif key == "onload-script" or "/" in value or value.startswith("."):
            self.pin_target(level, ".npmrc", value)

    def node_options(self, level: str, value: str) -> None:
        targets = _node_option_targets(value)
        if targets is None:
            self.unpin(f".npmrc node-options {value!r} cannot be split into words")
            return
        for target in targets:
            if _literal(target) and target.startswith(_NODE_OPTION_PATH_PREFIXES):
                self.pin_target(level, ".npmrc", target)
            else:
                self.unpin(f".npmrc node-options preloads {target!r}, which is not a literal path")

    def pnpm_workspace_targets(self, level: str, text: str, *, install: bool) -> None:
        ws = _pnpm_workspace(text)
        if ws is None:
            self.unpin("pnpm-workspace.yaml is not in the supported YAML subset")
            return
        if ws.pnpmfile is not None:
            self.pin_target(level, "pnpm-workspace.yaml", ws.pnpmfile)
        if install and ws.packages:
            self.non_durable(
                "pnpm-workspace.yaml lists packages: member manifests are not modelled"
            )
        if install and ws.local_catalog:
            self.non_durable("pnpm-workspace.yaml catalog names a local path: an install runs it")

    def pm_lockfile_local(self, tool: str, level: str) -> None:
        """A lockfile that resolves a dependency to a local path or link builds code the
        package.json does not name: approve once. An unreadable or oversize one is the same
        (JSON lockfiles that do not parse), or unpinnable (too large to scan)."""
        for name in _PM_LOCKFILES[tool]:
            data = _read_capped(posixpath.join(level, name))
            if data is None:
                self.unpin(f"{name} is too large to scan for local dependencies")
                continue
            found = _lockfile_local(name, data)
            if found is None:
                self.non_durable(f"{name} cannot be parsed, so its resolved sources are unknown")
            elif found:
                self.non_durable(f"{name} resolves a dependency to local code: an install runs it")

    def pm_local_deps(self, level: str) -> None:
        """An install builds file:/link: dependencies from local code, and a workspace root
        installs members that are not modelled: approve once only."""
        path = posixpath.join(level, "package.json")
        self.emit(ScriptRef(path, (), required=False, script=False))
        data = _read_capped(path)
        if data is None:
            self.unpin("package.json is too large to scan for local dependencies")
        elif data:
            found = _pkg_install_risks(data)
            if found is None:
                self.unpin("package.json is not a JSON object, so its dependencies are unknown")
            for reason in found or ():
                self.non_durable(f"package.json {reason}")

    def npm_trailing(
        self, args: list[str], sub: str, rest: list[str]
    ) -> list[tuple[str, str]] | None:
        """npm parses options after the script name too: (option, value) of --prefix/-w/
        --workspace anywhere before `--`; None (unpinnable) for any other non-allowlisted one."""
        for scan in (args, rest) if sub in _PM_RUN_BIN else (args,):
            if _leading_has(scan, _NPM_ALL_WORKSPACES, _NODE_PM_VALUES["npm"]):
                self.unpin("npm runs the script in every workspace")
                return None
        trailing = rest
        if sub in _PM_RUN_BIN:
            _, trailing, _ = _split_runner(rest, _NPM_VALUE, frozenset())
        i = 0
        while i < len(trailing):
            a = trailing[i]
            if a == "--":
                break
            name, eq, val = a.partition("=")
            off = eq and val == "false" and name in _NODE_PM_FLAGS["npm"]
            if not a.startswith("-") or a == "-" or name in _NPM_TRAILING_FLAGS or off:
                i += 1
            elif name in _NPM_SELECT or name in _NPM_TRAILING_VALUE:
                i += 1 if eq else 2
            else:
                self.unpin(f"unrecognised npm option {name} after the script name")
                return None
        return _scan_flag_values(args, _NPM_SELECT, _NPM_VALUE, whole=True)

    def pnpm_select(self, args: list[str], rest: list[str], sub: str, members: list[str]) -> bool:
        """pnpm --filter/-F values go to `members`; --recursive is unpinnable (False)."""
        value = _NODE_PM_VALUES["pnpm"]
        scans = [args] + ([rest] if sub in _PM_RUN_BIN else [])
        for scan in scans:
            if _leading_has(scan, _PNPM_RECURSIVE, value):
                self.unpin("pnpm --recursive runs the script in every workspace package")
                return False
            members.extend(v for _, v in _scan_flag_values(scan, _PNPM_SELECT, value, whole=False))
        return True

    def workspace_member(self, member: str) -> None:
        """Pin <member>/package.json (npm -w/--prefix, pnpm --filter); refuse a missing one."""
        path = posixpath.join(member, "package.json")
        if not _literal(member):
            self.unpin(f"workspace selector {member!r} is not a literal path")
        elif any(_is_regular(p) for p in _ref_paths(ScriptRef(path, tuple(self.bases)), self.cwd)):
            self.add_file(path, script=False)
        else:
            self.unpin(f"workspace selector {member!r} does not name a package directory")

    def pm_inner(self, sub: str, rest: list[str], depth: int) -> None:
        """Recurse into the trailing command of `npm exec`, `pnpm dlx`, `npx`, `yarn run`, ..."""
        if sub == "node":
            inner = ["node", *rest]
        elif sub in _PM_EXEC or sub in _PM_RUN_BIN:
            cmd, crest, got = _split_runner(rest, _EXEC_VALUE, frozenset({"-c", "--call"}))
            for _, body in got:
                self.run(body, depth + 1)
            inner = [cmd, *crest] if cmd else []
        else:  # yarn/pnpm <script-or-bin> args
            inner = [sub, *rest]
        if inner:
            self.command(inner, _Simple(list(inner)), depth)

    def deno(
        self, spec: _Interp, args: list[str], source: tuple[bool, _Simple], depth: int
    ) -> None:
        """`deno run FILE` / `deno eval CODE`; tasks, unknown options and URLs fail closed."""
        heredoc, cmd = source
        if _unknown_leading_flag(args, _DENO_GLOBAL_FLAGS, _DENO_GLOBAL_VALUE):
            self.unpin("unrecognised deno option before the subcommand")
            return
        sub, rest, _ = _split_runner(args, _DENO_GLOBAL_VALUE, frozenset())
        if sub is None or sub in _DENO_PASSIVE:
            return
        if sub not in ("run", "eval"):
            self.unpin(f"deno {sub} runs code that cannot be pinned")
            return
        files, operands, unknown = _deno_options(rest)
        if unknown:
            self.unpin("unrecognised deno option before the script")
            return
        for f in files:
            if _is_remote(f):
                self.unpin("deno config or import map is a remote specifier")
            else:
                self.add_file(f, script=False)
        operand = operands[0] if operands else None
        if operand is None:
            return
        if sub == "run" and _URL_RE.match(operand):
            self.unpin("deno runs a remote or URL specifier")
        elif operand == "-":
            if heredoc:
                self.heredoc_stdin(spec.lang)
            else:
                self.stdin(cmd, explicit=True, depth=depth)
        elif sub == "eval":
            self.inline_code(spec, operand, depth)
        else:
            self.add_file(operand)
            self.pin_folder(spec, operand)

    def bun_is_file(self, operand: str) -> bool:
        return (
            operand.startswith(_PATH_PREFIXES)
            or operand.endswith(_BUN_EXTS)
            or self.local_file_exists(operand)
        )

    def bun_run_options_unsafe(self, rest: list[str]) -> bool:
        """Make `bun run` options that change the config/cwd, or are unknown, non-durable.

        Nothing is pinned for such a command (the files it runs may not be the ones named); the
        human approving once sees the raw command. True if the options were risky.
        """
        if _split_runner(rest, _BUN_VALUE, _BUN_UNPIN)[2]:
            self.non_durable("bun option after run changes the config file or working directory")
        elif _unknown_leading_flag(rest, _BUN_FLAGS, _BUN_VALUE):
            self.non_durable("unrecognised bun option after run")
        else:
            return False
        return True

    def bun_args(self, args: list[str], depth: int) -> list[str] | None:
        """bun args to interpret as a script run (`run` dropped); None when handled here.

        `bun run NAME` / `bun NAME` with no such file is an npm-style script: the package.json
        manifest is pinned like `npm run`. `bun x PKG` is `bunx`. Options that change the config
        file or directory are unpinnable.
        """
        sub, rest, got = _split_runner(args, _BUN_VALUE, _BUN_UNPIN)
        if got:
            self.unpin("bun option changes the config file or working directory")
            return None
        if _unknown_leading_flag(args, _BUN_FLAGS, _BUN_VALUE):
            self.unpin("unrecognised bun option before the subcommand or script")
            return None
        if sub is None or _bun_has_inline(args):
            return args  # inline code (-e/-p) is always scanned; a positional is not a subcommand
        if sub == "test":
            self.unpin("bun test runs discovered code that cannot be pinned")
            return None
        if sub == "exec":
            self.unpin("bun exec runs a shell command that cannot be pinned")
            return None
        if sub in _PM_EXEC_LIKE["bun"]:
            self.unpin(f"bun {sub} runs code that cannot be pinned")
            return None
        if sub in _BUN_INSTALL:
            self.node_pm("bun", args, depth)
            return None
        if sub in _BUN_PASSIVE:
            return None
        if sub == "run" and self.bun_run_options_unsafe(rest):
            return None
        if sub == "x":
            self.implicit_refs(_BUN, _Options())
            self.pm_inner("exec", rest, depth)
            return None
        pos = len(args) - len(rest) - 1
        target = _split_runner(rest, _BUN_VALUE, frozenset())[0] if sub == "run" else sub
        if target is not None and not self.bun_is_file(target):
            self.implicit_refs(_BUN, _Options())
            self.node_pm("bun", args if sub == "run" else [*args[:pos], "run", *args[pos:]], depth)
            return None
        if sub == "run" and target is not None:
            # a package script named like the file may take precedence over it
            self.manifest([], ("package.json",))
        return [*args[:pos], *rest] if sub == "run" else args


def analyze(
    command: str, cwd: str, *, resolve_heads: bool = False, probe_modules: bool = True
) -> Plan:
    """Which script files `command` runs (and whether that can be pinned).

    resolve_heads (approve_script only, issue #153): also count the file a bare or
    trusted-bin-dir head resolves to in a user tool dir (see resolve_head).
    probe_modules=False: never run the interpreter to locate a `python -m` module; raise
    ModuleProbeSkippedError instead (the read-only classify preview, issue #247).
    """
    analyzer = _Analyzer(cwd, resolve_heads=resolve_heads, probe_modules=probe_modules)
    outer: dict[str, str] | None = getattr(_SCANNED, "log", None)
    scanned: dict[str, str] = {}
    _SCANNED.log = scanned
    try:
        analyzer.run(command, 0)
    finally:
        _SCANNED.log = outer
    analyzer.plan.scanned = scanned
    if resolve_heads and analyzer.sourced:
        # a sourced file runs in the caller's shell: it can define functions/aliases,
        # change PATH or cd, so neither a later bare head nor a later relative script path
        # is fixed by the pinned files alone (fail closed)
        analyzer.unpin("a sourced file can change how a later command word resolves")
    return analyzer.plan


def runs_script(command: str, cwd: str) -> bool:
    """Whether `command` runs a script file, or something unpinnable (issue #95).

    A runner's manifest alone (make, pixi run, ...) does not count: those stay promotable.
    """
    return analyze(command, cwd).blocks_reuse


# --- hashing ---------------------------------------------------------------------


def _ref_paths(ref: ScriptRef, cwd: str) -> list[str]:
    """Realpaths a ref may refer to: under the cwd and under every cd base."""
    roots = [cwd, *(os.path.join(cwd, os.path.expanduser(b)) for b in ref.bases)]
    out: set[str] = set()
    for root in roots:
        target = os.path.join(root, os.path.expanduser(ref.operand))
        if ref.kind == "file":
            out.add(os.path.realpath(target))
        elif ref.kind == "module":
            base = os.path.join(root, *ref.operand.split("."))
            for cand in (f"{base}.py", f"{base}/__main__.py", f"{base}/__init__.py"):
                out.add(os.path.realpath(cand))
        elif ref.kind in _FOLDER_KINDS:
            continue  # listed by _folder_files
        elif ref.kind == "search":
            directory = os.path.realpath(target)
            present = [n for n in ref.names if _is_regular(os.path.join(directory, n))]
            out.update(os.path.join(directory, n) for n in (present[:1] or ref.names))
        else:  # upward
            cur = os.path.realpath(target)
            while True:
                found = [n for n in ref.names if _is_regular(os.path.join(cur, n))]
                if found or os.path.dirname(cur) == cur:
                    out.update(os.path.join(cur, n) for n in found)
                    break
                cur = os.path.dirname(cur)
    return sorted(out)


def _folder_dirs(ref: ScriptRef, cwd: str) -> list[str]:
    """Realpaths of the directories a folder ref covers: under the cwd and under every cd base."""
    roots = [cwd, *(os.path.join(cwd, os.path.expanduser(b)) for b in ref.bases)]
    out: list[str] = []
    for root in roots:
        real = os.path.realpath(os.path.join(root, os.path.expanduser(ref.operand)))
        out.append(posixpath.dirname(real) if ref.kind == "folder" else real)
    return list(dict.fromkeys(out))


def _scan_folder(
    directory: str,
    suffixes: tuple[str, ...],
    *,
    packages: bool,
    recursive: bool,
    found: dict[str, None],
    entries: list[int],
    depth: int = 0,
) -> bool:
    """Collect the realpaths of the source files in `directory`; False: over a cap or unreadable.

    Top level: files ending in one of `suffixes`; `packages` also descends into subdirectories
    holding an __init__.py, `recursive` into every subdirectory. _FOLDER_SKIP names are never
    entered or listed. A dangling link with a source suffix is listed (it hashes as MISSING).
    """
    if depth > _FOLDER_MAX_DEPTH:
        return False
    try:
        with os.scandir(directory) as it:
            items = sorted(itertools.islice(it, entries[0] + 1), key=lambda e: e.name)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except (OSError, ValueError):
        return False
    entries[0] -= len(items)
    if entries[0] < 0:
        return False
    for entry in items:
        if entry.name in _FOLDER_SKIP:
            continue
        try:
            if entry.is_dir():
                if recursive or (
                    packages and os.path.isfile(os.path.join(entry.path, "__init__.py"))
                ):
                    sub_ok = _scan_folder(
                        entry.path,
                        suffixes,
                        packages=False,
                        recursive=True,
                        found=found,
                        entries=entries,
                        depth=depth + 1,
                    )
                    if not sub_ok:
                        return False
            elif entry.name.endswith(suffixes) and (entry.is_file() or entry.is_symlink()):
                found[os.path.realpath(entry.path)] = None
        except (OSError, ValueError):
            return False
        if len(found) > MAX_FOLDER_FILES:
            return False
    return True


def _folder_files(ref: ScriptRef, cwd: str) -> list[str] | None:
    """The source files a folder ref pins (sorted realpaths); None: over the entry/file cap."""
    found: dict[str, None] = {}
    entries = [MAX_FOLDER_ENTRIES]
    for directory in _folder_dirs(ref, cwd):
        ok = _scan_folder(
            directory,
            ref.names,
            packages=ref.packages,
            recursive=ref.kind == "tree",
            found=found,
            entries=entries,
        )
        if not ok:
            return None
    return sorted(found)


StatKey = tuple[int, int, int, int, int]  # (st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)
# path -> its StatKey, None (absent), or (for a LINK_PREFIX key) the realpath the link had
StatMap = dict[str, "StatKey | str | None"]


def _stat_key(st: os.stat_result) -> StatKey:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _file_sha256(
    path: str,
    budget: list[int],
    *,
    large_elf_budget: list[int] | None = None,
    stats: StatMap | None = None,
) -> str:
    """sha256 of a regular file, MISSING, or UNREADABLE (FIFO, device, directory, huge).

    `budget` is the remaining ordinary-file bytes for the command. Direct executable refs
    may additionally use `large_elf_budget`; going over either gives _OVER_BUDGET.
    `stats` (when given) receives the file's _stat_key, taken from the SAME open descriptor
    the digest was read from; a file that changed while it was being read is UNREADABLE.
    """
    _preview_charge()
    try:
        fd, opened = _open_regular(path)
    except (FileNotFoundError, NotADirectoryError):
        if stats is not None:
            stats[path] = None  # must still be absent when the command runs
        return MISSING
    except (OSError, ValueError):  # ValueError: embedded NUL
        return UNREADABLE
    try:
        _preview_charge(opened.st_size)  # before any byte is read (read-only preview bound)
        active_budget = budget
        limit = MAX_SCRIPT_BYTES
        if opened.st_size > MAX_SCRIPT_BYTES and large_elf_budget is not None:
            if opened.st_size > MAX_ELF_BYTES or os.read(fd, 4) != b"\x7fELF":
                return UNREADABLE
            os.lseek(fd, 0, os.SEEK_SET)
            active_budget = large_elf_budget
            limit = MAX_ELF_BYTES
        elif opened.st_size > MAX_SCRIPT_BYTES:
            return UNREADABLE
        active_budget[0] -= opened.st_size
        if active_budget[0] < 0:
            return _OVER_BUDGET
        digest = hashlib.sha256()
        total = 0
        while chunk := os.read(fd, 1 << 16):
            total += len(chunk)
            if total > limit:
                return UNREADABLE
            _preview_charge()  # deadline only: the size was charged up front
            digest.update(chunk)
        after = os.fstat(fd)
        if _stat_key(after) != _stat_key(opened):
            return UNREADABLE  # rewritten while it was being hashed
        if stats is not None:
            stats[path] = _stat_key(after)
    except OSError:
        return UNREADABLE
    finally:
        os.close(fd)
    return digest.hexdigest()


@dataclass(frozen=True)
class ScriptPin:
    """Content pin: `paths` maps each candidate realpath to its sha256 / MISSING / UNREADABLE."""

    sha256: str
    paths: dict[str, str]
    ok: bool = True  # every required script exists and was read
    # per candidate realpath: the _stat_key of the descriptor it was hashed from (None: it was
    # absent). Re-checked after spawn (pin_stats_unchanged); not part of the pin's identity.
    stats: StatMap = field(default_factory=dict, compare=False)
    # display only (#248): why the command is UNPINNABLE, from the analysis that decided it
    reason: str = field(default="", compare=False)

    @property
    def paths_json(self) -> str:
        return json.dumps(self.paths, sort_keys=True)

    @property
    def unpinnable(self) -> bool:
        return self.sha256 == UNPINNABLE

    @property
    def storage_sha(self) -> str:
        """What to store on the prompt: a script that is not a readable regular file (a
        directory, FIFO, device, oversized) can never run, so it is stored as UNPINNABLE
        and the prompt is refused every approval."""
        return UNPINNABLE if UNREADABLE in self.paths.values() else self.sha256


def _hash_refs(
    refs: list[ScriptRef], cwd: str, stats: StatMap | None = None
) -> tuple[dict[str, str], bool] | None:
    """Hash every candidate path of `refs`: (paths, ok), or None when over the file/byte caps.

    `stats` (optional) receives each path's descriptor stat key (see _file_sha256)."""
    paths: dict[str, str] = {}
    budget = [MAX_TOTAL_BYTES]
    large_elf_budget = [MAX_ELF_BYTES]
    ok = True
    existing = missing = folder_files = 0
    folder_budget = [MAX_FOLDER_BYTES]
    for ref in refs:
        folder = ref.kind in _FOLDER_KINDS
        if folder:  # approve_script: the source files next to the script, on their own budget
            listed = _folder_files(ref, cwd)
            if listed is None:
                return None
            candidates = listed
        else:
            candidates = _ref_paths(ref, cwd)
        for path in candidates:
            if path not in paths:
                digest = paths[path] = _file_sha256(
                    path,
                    folder_budget if folder else budget,
                    large_elf_budget=large_elf_budget if ref.direct_executable else None,
                    stats=stats,
                )
                if digest == MISSING:
                    missing += 1
                elif folder:
                    folder_files += 1
                    if folder_files > MAX_FOLDER_FILES:
                        return None
                else:
                    existing += 1
                if existing > MAX_FILES or missing > MAX_MISSING_FILES:
                    return None
        if ref.required and all(paths[p] in _UNHASHED for p in candidates):
            ok = False
        if ref.via and (real := os.path.realpath(ref.via)) != ref.via:
            paths[f"{LINK_PREFIX}{ref.via}"] = real  # the link chain, not just where it ends
            if stats is not None:
                stats[f"{LINK_PREFIX}{ref.via}"] = real
    if _OVER_BUDGET in paths.values():
        return None
    return paths, ok


def manifest_pins(command: str, cwd: str) -> dict[str, str] | None | str:
    """Current content of the runner manifest(s) `command` depends on (issue #98).

    {realpath: sha256|missing|unreadable} over the manifest refs only (make, pixi run,
    ... ; ScriptRef.script is False). None when the command has no runner manifest;
    UNPINNABLE when it cannot be pinned (an unreadable manifest counts as that).
    """
    plan = analyze(command, cwd)
    if plan.unpinnable:
        return UNPINNABLE
    refs = [r for r in plan.refs if not r.script]
    if not refs:
        return None
    hashed = _hash_refs(refs, cwd)
    if hashed is None or UNREADABLE in hashed[0].values():
        return UNPINNABLE
    return hashed[0] or None


def compute_pin(
    command: str, cwd: str, *, resolve_heads: bool = False, probe_modules: bool = True
) -> ScriptPin | None:
    """Pin the script(s) `command` runs; None if it runs none.

    An unpinnable command gets the UNPINNABLE sentinel (it never matches). One script
    at one path: sha256 is that file's hex digest. Otherwise it is a digest over the
    sorted (realpath, sha256) pairs, so a missing path that is created later changes it.
    resolve_heads: see analyze (approve_script pins only).
    """
    plan = analyze(command, cwd, resolve_heads=resolve_heads, probe_modules=probe_modules)
    if plan.unpinnable or not plan.refs:
        if plan.unpinnable:
            return ScriptPin(UNPINNABLE, {}, ok=False, reason=safe_unpin_reason(plan.reasons))
        return None
    stats: StatMap = {}
    hashed = _hash_refs(plan.refs, cwd, stats)
    if hashed is None:
        return ScriptPin(UNPINNABLE, {}, ok=False)
    paths, ok = hashed
    if not paths:
        return None
    if _scan_hash_mismatch(plan.scanned, paths):
        # a file inspected for risks changed before it was hashed: the pin would bind bytes
        # the risk scan never saw
        return ScriptPin(UNPINNABLE, {}, ok=False)
    if resolve_heads and _world_writable_pinned(stats):
        # anyone could swap or rewrite the file (or replace it in its directory) after the
        # hash: an approval cannot bind its content (issue #153, finding 5)
        return ScriptPin(UNPINNABLE, {}, ok=False)
    only = next(iter(paths.values()))
    # approve_script (resolve_heads) always digests the path map, so the same bytes at
    # another realpath (a retargeted symlink) is never the same pin
    if not resolve_heads and len(paths) == 1 and only not in _UNHASHED:
        return ScriptPin(sha256=only, paths=paths, ok=ok, stats=stats)
    combined = hashlib.sha256(json.dumps(sorted(paths.items())).encode()).hexdigest()
    return ScriptPin(sha256=combined, paths=paths, ok=ok, stats=stats)


def _scan_hash_mismatch(scanned: dict[str, str], paths: dict[str, str]) -> bool:
    """Whether a hashed file differs from what the risk scan read of it (or two scans of it
    disagreed)."""
    for path, digest in paths.items():
        if path.startswith(LINK_PREFIX):
            continue
        seen = scanned.get(os.path.realpath(path))
        if seen is not None and seen != digest:
            return True
    return False


def _world_writable_pinned(stats: StatMap) -> bool:
    """Whether a pinned file, or the directory holding it, is writable by any user."""
    for path, key in stats.items():
        if not isinstance(key, tuple):
            continue
        try:
            file_mode = os.stat(path).st_mode
            dir_mode = os.stat(posixpath.dirname(path) or "/").st_mode
        except OSError:
            return True  # cannot tell: fail closed
        if (file_mode | dir_mode) & stat.S_IWOTH:
            return True
    return False


def pin_stats_unchanged(stats: StatMap, *, skip_path: str | None = None) -> bool:
    """Whether every file pinned in `stats` still has the stat key it was hashed with.

    skip_path: one pinned path whose stat key is not compared (the original of a script run
    from its stored copy; its content is judged by hash). Link entries and every other path
    are still checked.

    Compares (st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns) of each pinned path, that an
    absent candidate is still absent, and that a pinned head link still resolves to the same
    realpath. A necessary-but-not-sufficient check: a same-size rewrite inside one kernel
    timestamp tick leaves the tuple identical, so equal stats prove nothing. Content
    verification (pin_content_unchanged) is authoritative. False on any difference: the
    caller must not trust the run. An empty map is not a pin and is never "unchanged".
    """
    if not stats:
        return False
    for path, expected in stats.items():
        if path.startswith(LINK_PREFIX):
            if os.path.realpath(path.removeprefix(LINK_PREFIX)) != expected:
                return False
            continue
        if path == skip_path:
            continue
        try:
            current: StatKey | None = _stat_key(os.stat(path))
        except (FileNotFoundError, NotADirectoryError):
            current = None
        except (OSError, ValueError):
            return False
        if current != expected:
            return False
    return True


def pin_content_unchanged(
    stats: StatMap, paths: dict[str, str], *, skip_stat_path: str | None = None
) -> bool:
    """Whether the pinned files still hash to `paths`, after a passing stat check.

    Authoritative post-spawn check: stats first (fast), then a re-hash of every pinned file
    against its recorded sha256 / MISSING. Fail closed: an unreadable or over-budget file,
    or an empty pin, counts as changed. The hash-to-read window that remains is issue #160.
    skip_stat_path (a run from the stored copy: the original is never read by it) is the
    original's realpath, judged by its hash alone, so a mere mtime / ctime / inode change of it
    is not a change. Every other stat, including the symlink chain's, is still checked.
    """
    if not paths or not pin_stats_unchanged(stats, skip_path=skip_stat_path):
        return False
    budget = [MAX_TOTAL_BYTES + MAX_FOLDER_BYTES + MAX_ELF_BYTES]
    elf_budget = [MAX_ELF_BYTES]
    for path, expected in paths.items():
        if path.startswith(LINK_PREFIX):
            continue  # link chains are covered by the stats check
        try:
            if _file_sha256(path, budget, large_elf_budget=elf_budget) != expected:
                return False
        except (OSError, ValueError):
            return False
    return True


def pin_unchanged(command: str, cwd: str, stored_sha256: str | None) -> bool:
    """Whether the command still matches the pin stored on its approved prompt.

    A prompt stored without a pin (NULL) expects the command to still have nothing to
    pin; a manifest or module that has appeared since then counts as a change.
    """
    if not stored_sha256:
        return compute_pin(command, cwd) is None
    return pin_matches(command, cwd, stored_sha256)


def pin_matches(command: str, cwd: str, expected_sha256: str) -> bool:
    """Recompute the pin; False on any change, an unreadable script, or an unpinnable command."""
    if expected_sha256 == UNPINNABLE:
        return False
    pin = compute_pin(command, cwd)
    return pin is not None and not pin.unpinnable and pin.ok and pin.sha256 == expected_sha256


def approval_pin(command: str, cwd: str, *, probe_modules: bool = True) -> ScriptPin | None:
    """The pin an approve_script rule is keyed on (issue #153): compute_pin plus the file a
    bare or trusted-bin-dir head resolves to in a user tool dir. None: nothing to pin.
    probe_modules=False: see analyze (raises ModuleProbeSkippedError rather than run anything)."""
    return compute_pin(command, cwd, resolve_heads=True, probe_modules=probe_modules)


UNPIN_REASON_MAX = 200
UNPIN_REASON_GENERIC = "the script cannot be pinned; approve once instead"
# Only these analyzer reasons are shown: each is fixed text (plus, at most, a line number and a
# file's base name), never a config value or file content.
_SHOWN_UNPIN_PREFIXES = (
    "a `source` word appears outside a recognized source/. command",
    "the script sources a file whose path is not a literal",
    "the script sources too many or too large files to pin",
)


def display_text(text: str) -> str:
    """`text` as valid, printable str (undecodable bytes and control characters replaced)."""
    valid = text.encode("utf-8", "replace").decode("utf-8")
    return "".join(c if c.isprintable() else "?" for c in valid)


def safe_unpin_reason(reasons: list[str]) -> str:
    """The display reason for an unpinnable plan: the first analyzer reason when it is on the
    fixed whitelist, else a generic text. Bounded, valid str, no file content or config value.
    Pure: never runs or reads anything."""
    first = reasons[0] if reasons else ""
    if first.startswith(_SHOWN_UNPIN_PREFIXES):
        return display_text(first)[:UNPIN_REASON_MAX]
    return UNPIN_REASON_GENERIC


def approval_pin_usable(pin: ScriptPin | None) -> bool:
    """Whether `pin` can key an approve_script rule: something pinned, every script read."""
    return pin is not None and pin.ok and pin.storage_sha == pin.sha256 and not pin.unpinnable


def approval_pin_matches(
    command: str,
    cwd: str,
    expected_sha256: str | None,
    expected_paths: dict[str, str] | None = None,
    stats_out: StatMap | None = None,
    paths_out: dict[str, str] | None = None,
) -> bool:
    """Recompute the approve_script pin; False on any change or an unusable pin.

    expected_paths: also require exactly this {realpath: sha256} map (a rule's script_paths),
    so the same content at another path or under another cwd never matches.
    stats_out: on a match, receives the descriptor stats the digest was read from, for
    pin_stats_unchanged to re-check after the command is spawned.
    paths_out: on a match, receives the pinned {realpath: sha256} map, for
    pin_content_unchanged.
    """
    if not expected_sha256 or expected_sha256 == UNPINNABLE:
        return False
    pin = approval_pin(command, cwd)
    if not approval_pin_usable(pin) or pin is None or pin.sha256 != expected_sha256:
        return False
    if expected_paths is not None and pin.paths != expected_paths:
        return False
    if stats_out is not None:
        stats_out.update(pin.stats)
    if paths_out is not None:
        paths_out.update(pin.paths)
    return True


# --- stored script copy (approve_script, issues #158 / #160) ----------------------------

_SEAL_SHELLS = frozenset({"bash", "sh"})
_SEAL_PYTHONS = frozenset({"python", "python3"})
_SEAL_SHEBANG_OPTION_RE = re.compile(r"-[eux]+")  # the one shell option a shebang may carry
# python options reproduced in front of `-c BOOT`: flags without a value that neither run other
# code (-c, -m, -i, -x) nor stop the run (-h, -V); one word each (a shebang passes one word)
_SEAL_PY_OPTION_RE = re.compile(r"-[BEIOPSbqsuv]+")
# Text of a shell script that locates the script itself or its neighbours: `$0`, `${0...}`,
# BASH_SOURCE / BASH_ARGV0, dirname, readlink, realpath, /proc/self, /dev/fd. Run from the
# stored copy these would name the store entry instead of the script. Matched anywhere in the
# text, comments and strings included: over-matching only costs the copy, never safety.
_SEAL_SELF_REF_RE = re.compile(
    r"\$\{?0|BASH_SOURCE|BASH_ARGV0|\bdirname\b|\breadlink\b|\brealpath\b|/proc/self|/dev/fd"
)
# `source FILE` / `. FILE` in command position (line start, after ; & | ( ) { or then/do/else)
_SEAL_SOURCE_RE = re.compile(
    r"""(?:^|[;&|(){]|\b(?:then|do|else)\b)\s*(?:source|\.)\s+["']?([^\s"';|&)]*)""", re.M
)


def _seal_words(command: str) -> list[str] | None:
    """The words of `command` when it is ONE simple command of literal words, else None.

    No operator, redirect, pipeline, compound form, assignment or heredoc, and no word the
    shell would expand (`$`, backticks, globs, braces, `~`, newlines) or comment out. A word
    quoted so that a `$` stays literal is refused as well: only plain words qualify.
    """
    tokens = _tokenize(command)
    if not tokens or any(_is_punct(t) for t in tokens):
        return None
    commands = _split_commands(tokens)
    if len(commands) != 1:
        return None
    (simple,) = commands
    if simple.redirs or simple.piped_from is not None or simple.pipe_unknown:
        return None
    raw = _cooked_words(command)
    if [w.replace(_LITERAL_DOLLAR, "$") for w in raw] != simple.words or not raw:
        return None
    for word in raw:
        if not _literal(word) or word.startswith(("~", "#", SENTINEL_PREFIX)):
            return None
    if _ASSIGN_OR_APPEND_RE.match(raw[0]) or raw[0] in _PREFIX or raw[0] in _SKIP:
        return None
    return raw


def _seal_interpreter(name: str, head: str, cwd: str) -> str | None:
    """The trusted interpreter file `name` runs as (resolved like the spawned shell does).

    `head` is the word naming it: a bare name searched on the spawn PATH, or an absolute path
    in a trusted bin dir. Refused (None): not found, not an executable regular file, writable
    by others, or not in a trusted dir (issue #157: a system, configured, server-environment
    or DB-trusted dir whose symlinks the server uid cannot repoint).
    """
    found = _interpreter_path(head, cwd, False)
    if found is None or not os.path.isabs(found) or posixpath.basename(found) != name:
        return None
    directory = posixpath.dirname(found)
    if directory in _head_bin_dirs():
        return found
    real_dir = path_entry_real(directory)
    trusted = static_trusted_path_dirs() | set(db_extra_dirs())
    return found if real_dir is not None and real_dir in trusted else None


def _shebang_command(data: bytes) -> tuple[str, str | None] | None:
    """(interpreter command, option) a script's `#!` line makes the kernel run, else None.

    The kernel passes everything after the interpreter path as ONE argument. `env NAME` is
    understood (NAME resolved on the PATH); any other argument to env is refused.
    """
    first = data.split(b"\n", 1)[0]
    if not first.startswith(b"#!"):
        return None
    parts = first[2:].decode("utf-8", "replace").strip().split(None, 1)
    if not parts:
        return None
    interp, option = parts[0], (parts[1].strip() if len(parts) > 1 else None)
    if not interp.startswith("/"):
        return None  # the kernel would look it up relative to the cwd
    if posixpath.basename(interp) != "env":
        return interp, option
    if posixpath.dirname(interp) not in ("/usr/bin", "/bin") or not option:
        return None
    if option.startswith("-") or any(c in option for c in " \t=/"):
        return None
    return option, None


def _pinned_bytes(real: str, digest: str | None) -> bytes | None:
    """The bytes of `real` when they hash to the pinned `digest`, else None: what is parsed for
    the decision is then exactly what gets stored, never a re-read of a swapped path."""
    data = _read_capped(real)
    if not data or digest is None or hashlib.sha256(data).hexdigest() != digest:
        return None
    return data


def _seal_direct(
    real: str, cwd: str, digests: dict[str, str]
) -> tuple[str, str | None, str] | None:
    """(interpreter file, shebang option, name) of the script `real` run as `./x.sh`, else None."""
    if not os.access(real, os.X_OK):
        return None  # the plain run would fail with "permission denied": keep that behaviour
    data = _pinned_bytes(real, digests.get(real))
    shebang = _shebang_command(data) if data else None
    if shebang is None:
        return None
    command, option = shebang
    name = posixpath.basename(command)
    if name not in _SEAL_SHELLS | _SEAL_PYTHONS:
        return None
    if "/" in command and posixpath.dirname(command) not in _head_bin_dirs():
        return None
    interp = _seal_interpreter(name, command, cwd)
    return None if interp is None else (interp, option, name)


def _python_option_words(rest: list[str]) -> int:
    """How many leading words of a python command line are reproducible options."""
    n = 0
    while n < len(rest) and _SEAL_PY_OPTION_RE.fullmatch(rest[n]):
        n += 1
    return n


_SealShape = tuple[str, tuple[str, ...], str, str, list[str]]


def _seal_shape(words: list[str], cwd: str, digests: dict[str, str]) -> _SealShape | None:
    """(interpreter file, its options, kind, script operand, args) of an eligible shape."""
    head, rest = words[0], words[1:]
    name = _trusted_name(head)
    if name is not None and name in _SEAL_SHELLS | _SEAL_PYTHONS:
        n_opts = _python_option_words(rest) if name in _SEAL_PYTHONS else 0
        options, rest = tuple(rest[:n_opts]), rest[n_opts:]
        if not rest or rest[0].startswith("-"):
            return None  # another interpreter option, or nothing to run
        interp: str | None = _seal_interpreter(name, head, cwd)
        operand, args = rest[0], rest[1:]
    elif name is None and head.startswith(("./", "/")):
        direct = _seal_direct(os.path.realpath(os.path.join(cwd, head)), cwd, digests)
        if direct is None:
            return None
        interp, option, name = direct
        options = (option,) if option is not None else ()
        operand, args = head, rest
    else:
        return None
    kind = "python" if name in _SEAL_PYTHONS else "shell"
    option_re = _SEAL_PY_OPTION_RE if kind == "python" else _SEAL_SHEBANG_OPTION_RE
    if not all(option_re.fullmatch(o) for o in options):
        return None
    return None if interp is None else (interp, options, kind, operand, args)


def _is_python_source(data: bytes) -> bool:
    """Whether `data` is Python source text (what the sealed bootstrap compiles), not a zip
    archive (a zipapp, possibly behind a `#!` line) or compiled bytecode."""
    if data[:4] == b"PK\x03\x04" or data[2:4] == b"\r\n" or b"\0" in data[:4096]:
        return False  # zip local header, .pyc magic (any version), or binary content
    first = data.split(b"\n", 1)[0]
    # a zipapp may carry a shebang line before its archive
    return not (first.startswith(b"#!") and b"PK\x03\x04" in data[: 1 << 20])


def _shell_text_ok(real: str, digest: str) -> bool:
    """Whether the shell script's text (the bytes hashing to `digest`) is free of
    self-location: run from a sealed in-memory copy, `$0` and friends would name /dev/fd/N."""
    data = _pinned_bytes(real, digest)
    if not data:
        return False
    text = data.decode("utf-8", "replace")
    if _SEAL_SELF_REF_RE.search(text):
        return False
    return all(m.group(1).startswith("/") for m in _SEAL_SOURCE_RE.finditer(text))


def seal_plan(command: str, cwd: str, pin: ScriptPin, *, store_dir: str) -> SealPlan | None:
    """How to run `command` from the stored copy of its script, or None (detect-only).

    Eligible only when ALL hold:
    - `command` is one simple command of literal words (_seal_words): no expansion, operator,
      redirect, compound form, assignment, wrapper or heredoc;
    - its shape is `./x.sh` / `/abs/x.sh` with a `#!` line naming bash, sh, python or python3
      (directly or as `/usr/bin/env NAME`) with at most one reproducible option (`-e`, `-eu`,
      `-x`... for a shell; a flag word like `-I`, `-Es`, `-u` for python, see
      _SEAL_PY_OPTION_RE); or `bash|sh SCRIPT args...`; or `python|python3 [FLAGS] SCRIPT
      args...` with only such flag words. The interpreter is resolved like the spawned shell
      resolves it and must be in a trusted dir (issue #157);
    - SCRIPT is a plain file whose realpath is in the pin's path map with a digest. For a shell
      script the map holds nothing else but the interpreter itself (and link records): no
      sibling or sourced file, no dir or tree pin. A python script's other pinned files
      (sibling modules) stay where they are, read by path and covered by the guard only;
    - a shell script's text has no self-location: `$0`, `${0`, BASH_SOURCE, BASH_ARGV0,
      dirname, readlink, realpath, /proc/self, /dev/fd, or a `source` / `.` of a path that is
      not absolute; parsed, like the shebang, from bytes that hash to the pinned digest, never
      from a re-read of the path.
    The plan's store_path is the entry under `store_dir` named by the script's digest. `pin`
    is the verified pin of the run (only its path map is read). Blocking.
    """
    words = _seal_words(command)
    shape = _seal_shape(words, cwd, pin.paths) if words else None
    if shape is None:
        return None
    interp, options, kind, operand, args = shape
    real = os.path.realpath(os.path.join(cwd, operand))
    digest = pin.paths.get(real)
    if digest is None or digest in _UNHASHED or digest == _OVER_BUDGET:
        return None
    if kind == "shell":
        allowed = {real, os.path.realpath(interp)}
        if any(p not in allowed and not p.startswith(LINK_PREFIX) for p in pin.paths):
            return None
        if not _shell_text_ok(real, digest):
            return None
    else:
        data = _pinned_bytes(real, digest)
        if data is None or not _is_python_source(data):
            return None  # a zipapp or .pyc: python runs it natively, so it stays detect-only
    return SealPlan(
        kind=kind,
        argv_prefix=(interp, *options),
        script_path=os.path.normpath(os.path.join(cwd, operand)),
        argv0=operand,
        real_path=real,
        sha256=digest,
        store_path=script_store.entry_path(store_dir, digest, real),
        args=tuple(args),
    )


# Heads that change the environment or how the next word resolves to a file (issue #153):
# a command using one is never script-approvable.
_ENV_ALTERING_HEADS = frozenset(
    {"env", "exec", "sudo", "doas", "command", "builtin", "systemd-run", "su", "runuser"}
    | {"setpriv", "chroot", "export", "declare", "typeset", "readonly", "local", "unset"}
    | {"set", "alias", "hash", "enable", "shopt", "trap", "function"}
)
# Loop variables that change how commands resolve or run (`for PATH in /x; do tool; done`)
_SENSITIVE_LOOP_VARS = frozenset(
    {"PATH", "HOME", "IFS", "CDPATH", "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS"}
    | {"PROMPT_COMMAND"}
)
_SENSITIVE_VAR_PREFIXES = ("LD_", "PYTHON", "NODE_", "PERL", "RUBY", "GIT_")


# `${NAME:=x}` / `${NAME=x}` (assign-default) on a sensitive variable
_PARAM_ASSIGN_RE = re.compile(
    r"\$\{\s*(?:PATH|HOME|IFS|CDPATH|BASH_ENV|ENV|SHELLOPTS|BASHOPTS|PROMPT_COMMAND"
    r"|(?:LD_|PYTHON|NODE_|PERL|RUBY|GIT_)\w*)\s*:?="
)


def _sensitive_loop_var(words: list[str]) -> bool:
    return len(words) > 1 and (
        words[1] in _SENSITIVE_LOOP_VARS or words[1].startswith(_SENSITIVE_VAR_PREFIXES)
    )


# Heads that run a command from a string or from arguments the check cannot see through.
_OPAQUE_HEADS = frozenset({"xargs", "parallel", "eval", "watch"})
_FIND_EXEC_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_INTERPRETER_HEADS = frozenset(
    {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "csh", "tcsh", "busybox"}
    | {"python", "python3", "perl", "ruby", "node", "nodejs", "php", "lua", "Rscript", "tclsh"}
    | {"deno", "bun", "pwsh", "osascript"}
)
# Short flags that take code (-c, -e, -E, node/php -p/-r): looked for in every option word.
_INLINE_BODY_FLAGS = frozenset("ceEpr")
_INLINE_BODY_LONG = ("--eval", "--print", "--command", "--run", "--exec")


def _inline_body_flag(words: list[str]) -> bool:
    """Whether any word after the interpreter looks like a code-taking option.

    Deliberately not limited to the leading options: `python -W ignore -c CODE` has an
    option value before the flag. Over-refusing (a `-e` meant for the script) is fine.
    """
    for w in words:
        if w == "--":
            break
        if w.startswith("--"):
            if w.startswith(_INLINE_BODY_LONG):
                return True
        elif re.fullmatch(r"-[A-Za-z]+", w) and _INLINE_BODY_FLAGS & set(w[1:]):
            return True
    return False


def _stdin_program(simple: _Simple) -> bool:
    """Whether the command's stdin may carry its program: a pipe, heredoc, here-string or
    `< file` redirect."""
    if simple.piped_from is not None or simple.pipe_unknown:
        return True
    if any(w.startswith(SENTINEL_PREFIX) for w in simple.words):  # heredoc / here-string
        return True
    return any(tok.lstrip("0123456789").startswith("<") for tok, _ in simple.redirs)


def _inline_code_reason(spec: _Interp | None, args: list[str]) -> bool:
    """Whether an interpreter invocation carries code that no pinned file covers.

    Modelled families (_family) use their own option grammar (_scan_options): inline code,
    stdin programs, and code-taking short flags (lua/Rscript -e) refuse; `bash -e ./x.sh`
    does not. Unmodelled names fall back to the conservative flag heuristic.
    """
    if spec is None:
        return _inline_body_flag(args)
    kind, _ = _scan_options(spec, args)
    if kind in ("inline", "stdin", "stdin!"):
        return True
    if spec.code_flags:
        for w in args:
            if w == "--":
                break
            if w.startswith("-") and not w.startswith("--") and set(w[1:]) & set(spec.code_flags):
                return True
    return False


def _opaque_reason(name: str, words: list[str], simple: _Simple | None = None) -> str | None:
    """Why this plain head runs a command the check cannot see, else None."""
    if name in _OPAQUE_HEADS:
        return f"{name!r} runs commands the check cannot see"
    if name == "find" and any(w in _FIND_EXEC_FLAGS for w in words[1:]):
        return "'find -exec' runs commands the check cannot see"
    spec = _family(name)
    if spec is not None or name in _INTERPRETER_HEADS:
        if _inline_code_reason(spec, [w for w in words[1:] if not w.startswith(SENTINEL_PREFIX)]):
            return f"{name!r} with an inline command body"
        if simple is not None and _stdin_program(simple):
            return f"{name!r} reads its program from a pipe, heredoc, here-string or stdin"
    return None


# Shells whose start-up files (~/.zshenv, fish config, ~/.cshrc) are read even for a script
# run: no option set is modelled, so any use is refused.
_STARTUP_SHELLS = frozenset({"zsh", "fish", "csh", "tcsh"})
# Long options of a POSIX-style shell that cannot load a start-up file (everything else,
# including --login, --interactive, --rcfile, --init-file and abbreviations, is refused).
_SHELL_LONG_SAFE = frozenset({"--noprofile", "--norc", "--posix", "--restricted", "--verbose"})
_PYTHON_VALUE_FLAGS = "WX"


def _shell_startup_reason(name: str, args: list[str]) -> str | None:
    """Why a bash/sh-style invocation may read a start-up file (login or interactive)."""
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-", "+", "--") or not arg.startswith(("-", "+")):
            break
        if arg.startswith("--"):
            if arg not in _SHELL_LONG_SAFE:
                return (
                    f"{name!r} option {arg!r} may read a login/rc start-up file that is not pinned"
                )
        else:
            body = arg[1:]
            if "l" in body or "i" in body:
                return f"{name!r} option {arg!r} (login/interactive) reads start-up files that are not pinned"
            if "o" in body or "O" in body:
                i += 1  # the option name is the next word
        i += 1
    return None


def _python_isolation_ok(args: list[str]) -> bool:
    """Whether python runs isolated (-I), or without environment (-E) and user site (-s)."""
    flags: set[str] = set()
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "--" or not arg.startswith("-") or arg == "-":
            break
        if arg.startswith("--"):
            i += 2 if arg == "--check-hash-based-pycs" else 1
            continue
        for pos, ch in enumerate(arg[1:]):
            if ch in _PYTHON_VALUE_FLAGS:
                i += 0 if arg[pos + 2 :] else 1  # value is the next word
                break
            if ch in "cm":
                break  # the rest is code / a module: later words are the program's
            flags.add(ch)
        i += 1
    return "I" in flags or {"E", "s"} <= flags


def _startup_files_reason(name: str, args: list[str]) -> str | None:
    """Why an interpreter invocation loads start-up files the pin does not cover (issue #153).

    `zsh` / `fish` / csh read ~/.zshenv, fish config, ~/.cshrc even for a script run; bash/sh
    with -l / -i / --login / --rcfile / --init-file read ~/.bashrc / ~/.profile; python reads
    user-site `usercustomize.py` and `.pth` files unless isolated. HOME is passed through to
    the child, so an agent could edit those files after approval. Fail closed: refused.
    """
    if name in _STARTUP_SHELLS:
        return (
            f"{name!r} reads user start-up files (e.g. ~/.zshenv, fish config) that are not pinned"
        )
    if _SHELL_RE.match(name):
        return _shell_startup_reason(name, args)
    if _PYTHON_RE.match(name) and not _python_isolation_ok(args):
        return (
            f"{name!r} loads user-site code (usercustomize, .pth files) that is not pinned; "
            "run it as `-I` (isolated) or `-E -s`"
        )
    return None


def _wrapper_in_tool_dir(head: str) -> bool:
    """Whether a wrapper command word is found in a user tool dir (~/.local/bin, ...): its
    content is not pinned, so a command using it is never script-approvable."""
    return user_tool_head(head) is not None


def _segment_env_reason(words: list[str], simple: _Simple | None = None) -> str | None:
    """Why one simple command alters its environment or command resolution, else None.

    Fails closed: a wrapper chain not seen through to a plain command head is a reason.
    """
    while words:
        head = words[0]
        if head == "coproc":
            return _COPROC_REASON
        if head in _PREFIX:
            words = words[1:]
            if head == "time":  # the keyword takes only -p (then optionally --)
                while words and words[0] == "-p":
                    words = words[1:]
                if words and words[0].startswith("-"):
                    return "'time' keyword with an option the check does not model"
            continue
        if _ASSIGN_OR_APPEND_RE.match(head):
            return f"env-assignment prefix {head.partition('=')[0]!r}"
        name = posixpath.basename(head)
        if name in _ENV_ALTERING_HEADS:
            return f"{name!r} alters the environment or command resolution"
        if name in ("for", "select") and _sensitive_loop_var(words):
            return f"a {name!r} loop assigns {words[1]!r}, which changes command resolution"
        if builtin_reasons := _builtin_reasons([name, *words[1:]]):
            return builtin_reasons[0]
        wrapper = _WRAPPERS.get(name)
        if wrapper is None:
            return _startup_files_reason(name, words[1:]) or _opaque_reason(name, words, simple)
        if _wrapper_in_tool_dir(head):
            return f"wrapper {name!r} lives in a user tool dir and is not pinned"
        status, rest = _skip_wrapper(wrapper, words[1:])
        if status != "cmd" or rest[0].startswith("-"):
            return f"{name!r} wrapper with an inline command body or unparsed form"
        words = rest
    return None


UNTRUSTED_PATH_REASON_PREFIX = "spawn PATH contains untrusted dir(s)"


def env_altering_reason(command: str, *, check_untrusted_path: bool = True) -> str | None:
    """Why `command` may not carry an approve_script rule because of its environment.
    `check_untrusted_path=False` skips only the untrusted-PATH-dir refusal (issue #157), to
    tell whether that is the one thing blocking the command.

    Any env-assignment prefix (FOO=1 ./x.sh, PATH=... foo) or an env/exec/sudo-style head,
    on any segment and after transparent wrappers (nice, timeout, ...), can change which
    file runs or how it runs while the template stays the same. None: no such form.
    """
    if any(not os.path.isabs(entry) for entry in spawn_path().split(":")):
        # shutil.which / the pin resolve a relative entry from the server's cwd, the shell
        # from the command's cwd: they can name different files (fail closed)
        return "the spawn PATH has a relative or empty entry"
    untrusted = untrusted_path_dirs() if check_untrusted_path else []
    if untrusted:
        # an executable found in such a dir is never pinned (user_tool_head), so a helper
        # there could change under a valid approval (issue #157)
        return f"{UNTRUSTED_PATH_REASON_PREFIX}: {', '.join(untrusted)}"
    tokens = _tokenize(command)
    if tokens is None:
        return "the command cannot be parsed"
    if "$((" in command or any(_is_punct(t) and "((" in t for t in tokens):
        # `((PATH=5))` / `$((HOME=5))` assign variables, `for ((...))` too: not tracked
        return "an arithmetic command or expansion can assign variables the check cannot see"
    if _PARAM_ASSIGN_RE.search(command):
        return "a `${NAME:=value}` expansion can assign a sensitive variable"
    for i, tok in enumerate(tokens):
        # `name() { ... }`: a word directly followed by an empty `()` defines a function
        if (
            i > 0
            and not _is_punct(tokens[i - 1])
            and (tok.startswith("()") or (tok == "(" and tokens[i + 1 : i + 2] == [")"]))
        ):
            return "a function definition can replace the command it names"
    for simple in _split_commands(tokens):
        reason = _segment_env_reason(simple.words, simple)
        if reason is not None:
            return reason
    return None
