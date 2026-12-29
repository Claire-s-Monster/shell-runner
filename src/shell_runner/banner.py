"""Core of the shell-runner approval banner (view model and approve client).

Standard library only and no GUI: ``shell_runner.banner_ui`` draws it. Unlike the
read-only tray and notifier, the banner can act on a prompt; this module holds the
only approve call. It must not import ``shell_runner.normalizer`` (that pulls in
pydantic/persistence, unavailable to the system python3 the systemd unit runs);
the placeholder copy below is compared with the normalizer's list by a test.
"""

from __future__ import annotations

import errno
import hashlib
import http.client
import json
import os
import re
import socket
import stat
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any

from shell_runner import decide_path, peer_auth
from shell_runner.notifier import Snapshot, clean

MAX_ROWS = 3  # rows on the banner; the view model (Task 4) fills exactly this many slots
MAX_TIER = 4  # highest command tier shown as T<n>; anything outside 0..MAX_TIER renders T?

# Copy of shell_runner.normalizer.PATH_PLACEHOLDERS; tests/unit/test_banner.py
# asserts equality so the two cannot drift.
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
PLACEHOLDER_NOTE = (
    "Template contains a path placeholder: a reusable rule would apply to any matching "
    "path, not just this command. Use Once."
)
NO_TEMPLATE_NOTE = "No template to promote. Use Once."
SCOPE_WARNING_NOTE = "server flagged this template's scope"


def reuse_block_reason(
    scope_warning: object, template: object, server_reason: object = None
) -> str | None:
    """Why Templ./Glob. must be disabled for this prompt, or None when they may be offered.

    The parameters are typed `object` because they come from untyped /pending JSON.
    The server's reuse_block_reason is authoritative when present; otherwise (older
    servers) the scope_warning and the banner's own copy of the placeholder list apply.
    """
    if isinstance(server_reason, str) and server_reason.strip():
        return server_reason.strip()
    if isinstance(scope_warning, str) and scope_warning:
        return scope_warning.strip() or SCOPE_WARNING_NOTE
    if not isinstance(template, str) or not template.strip():
        return NO_TEMPLATE_NOTE
    if any(placeholder in template for placeholder in PATH_PLACEHOLDERS):
        return PLACEHOLDER_NOTE
    return None


@dataclass(frozen=True)
class BannerRow:
    """One prompt as the banner shows it. `id` is the /pending row id (the approve `prompt_id`)."""

    id: str
    command: str
    tier: str
    template: str
    scope_warning: str | None
    can_reuse: bool
    reuse_block_reason: str | None
    source: str = ""  # "<cwd basename> · <agent_id>"; the server exposes no session id
    source_full: str = ""  # the same label before the LABEL_LIMIT cut (hover text)
    # (agent_id, cwd) as sent, kept so a row can be labelled by session name lazily
    label_args: tuple[object, object] = field(default=(None, None), compare=False, repr=False)
    # issue #153: the prompt has a usable script pin, so "Approve script" is offered
    script_pinned: bool = False
    # why "Approve script" is withheld for an unpinnable script (server-supplied, cleaned)
    script_unpinnable_reason: str | None = None
    # issue #157: spawn PATH dirs outside the trusted set; approve_script is unavailable until
    # they are trusted ("Trust PATH dir")
    untrusted_path_dirs: list[str] = field(default_factory=list)
    # issue #192: the prompt's pinned {realpath: sha256} script map (viewer tabs), how it differs
    # from the nearest approve_script rule (None when it does not), and the command as shown
    # in the row (long /tmp paths shortened; `command` itself stays complete)
    script_pins: dict[str, str] = field(default_factory=dict, compare=False)
    script_change: dict[str, Any] | None = field(default=None, compare=False)
    script_pins_omitted: int = field(default=0, compare=False)  # pins the server left out
    # #231: {link path: target} symlink constraints of the pin, and its combined folder digest
    script_links: dict[str, str] = field(default_factory=dict, compare=False)
    script_pin_sha256: str = field(default="", compare=False)
    display_command: str = ""
    # issue #219 phase 2: the server says "Routine" may be offered for this prompt
    routine_eligible: bool = False


LABEL_LIMIT = 44  # longest session label before the ellipsis
LABEL_SEPARATOR = " · "
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


NAME_TTL_S = 30.0  # how long a resolved (or missing) session name is cached
_SESSION_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
NAME_CACHE_MAX = 256  # entries kept in _name_cache; the oldest are dropped first
MAX_JSON_BYTES = 64 * 1024  # larger session/title files are ignored
_name_cache: dict[tuple[str, str], tuple[float, str | None]] = {}
# home -> (built at, session id -> name) from the live registry, rebuilt at most once per TTL
_sessions_index: dict[str, tuple[float, dict[str, str]]] = {}


MAX_SESSION_FILES = 64  # session files read per index rebuild
MAX_PROJECT_DIRS = 512  # project directories looked at for one title sidecar


def _read_json(path: Path) -> Any:
    """Parse a small regular file; symlinks, FIFOs and other special files are ignored."""
    fd = -1
    try:
        # O_NONBLOCK: opening a FIFO must never wait for a writer; O_NOFOLLOW: no symlinks.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as handle:
            fd = -1  # the file object owns the descriptor now
            raw = handle.read(MAX_JSON_BYTES + 1)
        if len(raw) > MAX_JSON_BYTES:
            return None
        return json.loads(raw)
    except (OSError, ValueError, RecursionError):  # unreadable, malformed, too deep: ignore
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _non_empty(value: object) -> str | None:
    if isinstance(value, str):
        text = clean(value).strip()
        return text or None
    return None


def _build_sessions_index(home: Path) -> dict[str, str]:
    """session id -> name from sessions/*.json; at most MAX_SESSION_FILES files are read.

    When several files name the same session, the most recently modified one wins
    (file name breaks a tie), so a stale record never hides the current name.
    """
    names: list[tuple[float, str]] = []
    try:
        with os.scandir(home / "sessions") as entries:
            for entry in entries:
                if entry.name.endswith(".json"):
                    names.append((_mtime(entry.path), entry.name))
                    if len(names) >= MAX_SESSION_FILES:
                        break
    except OSError:
        return {}
    index: dict[str, str] = {}
    for _stamp, file_name in sorted(names, reverse=True):  # newest first: first seen wins
        data = _read_json(home / "sessions" / file_name)
        if not isinstance(data, dict):
            continue
        session_id, name = data.get("sessionId"), _non_empty(data.get("name"))
        if isinstance(session_id, str) and name:
            index.setdefault(session_id, name)
    return index


def _mtime(path: str | Path) -> float:
    try:
        return os.stat(path, follow_symlinks=False).st_mtime
    except OSError:
        return 0.0


def _lookup_session_name(agent_id: str, home: Path, now: float) -> str | None:
    """Registry name first, then the title sidecar; `agent_id` is a strict lowercase UUID."""
    key = str(home)
    built = _sessions_index.get(key)
    if built is None or now - built[0] >= NAME_TTL_S:
        built = (now, _build_sessions_index(home))
        _sessions_index[key] = built
    name = built[1].get(agent_id)
    if name:
        return name
    newest: tuple[float, str] | None = None  # the most recently written sidecar wins
    try:  # index miss: one targeted lookup for this uuid in each project directory
        with os.scandir(home / "projects") as entries:
            for count, entry in enumerate(entries):
                if count >= MAX_PROJECT_DIRS:
                    break
                path = Path(entry.path) / agent_id / "custom-title.json"
                data = _read_json(path)
                title = _non_empty(data.get("customTitle")) if isinstance(data, dict) else None
                if title:
                    candidate = (_mtime(path), title)
                    if newest is None or candidate[0] > newest[0]:
                        newest = candidate
    except OSError:
        pass
    return newest[1] if newest else None


def _remember(key: tuple[str, str], now: float, name: str | None) -> None:
    for old in [k for k, (stamp, _n) in _name_cache.items() if now - stamp >= NAME_TTL_S]:
        del _name_cache[old]
    _name_cache.pop(key, None)  # re-insert so insertion order is age order
    _name_cache[key] = (now, name)
    while len(_name_cache) > NAME_CACHE_MAX:
        del _name_cache[next(iter(_name_cache))]


def resolve_session_name(
    agent_id: object,
    claude_home: Path | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> str | None:
    """The user's name for the session `agent_id`, or None; never raises.

    Only a canonical lowercase UUID is looked up (so no other value reaches a path).
    Results, including None, are cached per agent for NAME_TTL_S seconds.
    """
    if not isinstance(agent_id, str) or not _SESSION_UUID.fullmatch(agent_id):
        return None
    try:
        home = claude_home if claude_home is not None else Path.home() / ".claude"
        key = (str(home), agent_id)
        now = clock()
        cached = _name_cache.get(key)
        if cached is not None and now - cached[0] < NAME_TTL_S:
            return cached[1]
        name = _lookup_session_name(agent_id, home, now)
        _remember(key, now, name)
    except Exception:  # best-effort cosmetics: nothing here may crash the GTK loop
        return None
    return name


def session_label(agent_id: object, cwd: object, limit: int = LABEL_LIMIT) -> str:
    """Plain-text row label from the prompt's cwd and agent_id; missing parts are left out.

    A UUID agent_id with a known session name is labelled by that name alone. Otherwise
    the cwd shows as its last path component, a UUID-shaped agent_id as its first 8
    characters. The whole label is cleaned and cut to `limit` (LABEL_LIMIT) characters;
    the hover text uses a larger limit.
    """
    return _compose_label(resolve_session_name(agent_id), agent_id, cwd, limit)


def _compose_label(name: str | None, agent_id: object, cwd: object, limit: int) -> str:
    if name:
        return clean(name, limit)
    parts: list[str] = []
    if isinstance(cwd, str):
        text = clean(cwd).strip()
        name = text.rstrip("/").rsplit("/", 1)[-1]
        parts.append(name or text[:1])  # "/" has no name; show the root itself
    if isinstance(agent_id, str):
        text = clean(agent_id).strip()
        parts.append(text[:8] if _UUID.fullmatch(text) else text)
    return clean(LABEL_SEPARATOR.join(p for p in parts if p), limit)


def _created_key(value: object) -> tuple[int, float]:
    """Sort key: parsed instants first (oldest first); None/unparseable values last."""
    if not isinstance(value, str):
        return (1, 0.0)
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return (0, parsed.timestamp())
    except (ValueError, OverflowError):
        return (1, 0.0)


def named_row(row: BannerRow) -> BannerRow:
    """`row` relabelled with its session name (one lookup); unchanged when it has none."""
    agent_id, cwd = row.label_args
    name = resolve_session_name(agent_id)
    if not name:
        return row
    return replace(
        row,
        source=_compose_label(name, agent_id, cwd, LABEL_LIMIT),
        source_full=_compose_label(name, agent_id, cwd, DETAIL_LIMIT),
    )


MAX_TRUST_DIRS = 16  # untrusted PATH dirs read from one row


def _untrusted_dirs(raw: object) -> list[str]:
    """The row's untrusted PATH dirs: absolute, free of control characters, capped. They are
    sent back verbatim, so an entry that cleaning would change is dropped, not edited."""
    if not isinstance(raw, list):
        return []
    dirs = [d for d in raw if isinstance(d, str) and d.startswith("/") and clean(d) == d]
    return list(dict.fromkeys(dirs))[:MAX_TRUST_DIRS]


NOTE_MAX_CHARS = 36  # natural width cap of a row's note; the full text is in its tooltip
MAX_PINS = 64  # script pins carried per row (one viewer tab each); the server sends fewer
# a path token starts after whitespace, a quote, '=', ':' or a redirection operator ('<', '>')
_TMP_PATH = re.compile(r"(?<![^\s'\"=:<>])(/(?:var/)?tmp)/([^\s'\"=:<>]+)")


def _shorten_tmp_match(match: re.Match[str]) -> str:
    parts = [p for p in match.group(2).split("/") if p]
    if len(parts) <= 2:
        return match.group(0)
    return f"{match.group(1)}/…/{parts[-2]}/{parts[-1]}"


def shorten_tmp_paths(text: str) -> str:
    """`text` with long /tmp and /var/tmp paths cut to "/tmp/…/<parent>/<file>".

    Only a token that starts with /tmp/ or /var/tmp/ and has more than two components
    below it is shortened; the token ends at whitespace, a quote, '=' or ':'. Display only.
    """
    return _TMP_PATH.sub(_shorten_tmp_match, text)


def _script_pins(raw: object) -> dict[str, str]:
    """The row's {absolute path: sha256} map, capped; malformed entries are dropped."""
    if not isinstance(raw, dict):
        return {}
    pins = {
        k: v
        for k, v in raw.items()
        if isinstance(k, str) and k.startswith("/") and isinstance(v, str)
    }
    return dict(list(pins.items())[:MAX_PINS])


def _script_links(raw: object) -> dict[str, str]:
    """The row's {link path: target} map, capped; malformed entries are dropped."""
    if not isinstance(raw, dict):
        return {}
    links = {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}
    return dict(list(links.items())[:MAX_PINS])


def _pin_digest(raw: object) -> str:
    return clean(raw) if isinstance(raw, str) else ""


def _unpin_reason(raw: object) -> str | None:
    return (clean(raw)[:200] or None) if isinstance(raw, str) else None


def _omitted_count(raw: object) -> int:
    return raw if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0 else 0


def _script_change(raw: object) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    approval_id = raw.get("approval_id")
    if not isinstance(approval_id, int) or isinstance(approval_id, bool):
        return None
    when = raw.get("approved_at")
    change: dict[str, Any] = {
        "approval_id": approval_id,
        "approved_at": clean(when) if isinstance(when, str) else None,
    }
    for key in ("changed", "added", "removed"):
        items = raw.get(key)
        change[key] = (
            [clean(p) for p in items if isinstance(p, str)] if isinstance(items, list) else []
        )
    for key in ("old_sha256", "new_sha256"):
        shas = raw.get(key)
        change[key] = (
            {
                clean(p): clean(s)
                for p, s in shas.items()
                if isinstance(p, str) and isinstance(s, str)
            }
            if isinstance(shas, dict)
            else {}
        )
    if (omitted := _omitted_count(raw.get("omitted"))) > 0:
        change["omitted"] = omitted  # paths the server cut from the lists above
    return change if any(change[k] for k in ("changed", "added", "removed")) else None


def _basename(path: str) -> str:
    return path.rstrip("/").rsplit("/", 1)[-1] or path


def _short_script_note(approval_id: object, names: list[str], total: int) -> str:
    """Whole basenames that fit NOTE_MAX_CHARS, then " +N" for the rest (never an ellipsis)."""
    prefix = f"script changed since #{approval_id}: "
    text, shown = prefix, 0
    for name in names:
        rest = total - shown - 1
        candidate = f"{text}{', ' if shown else ''}{name}{f' +{rest}' if rest else ''}"
        if len(candidate) > NOTE_MAX_CHARS:
            break
        text, shown = f"{text}{', ' if shown else ''}{name}", shown + 1
    if shown:
        return f"{text} +{total - shown}" if total > shown else text
    fallback = f"script changed since #{approval_id} ({total} files)"
    return fallback if len(fallback) <= NOTE_MAX_CHARS else f"script changed ({total} files)"


def _name_and_rest(paths: list[str]) -> str:
    """The first basename, then " +K" for the other K paths."""
    return f"{_basename(paths[0])} +{len(paths) - 1}" if len(paths) > 1 else _basename(paths[0])


def _different_script_note(
    approval_id: object,
    added: list[str],
    removed: list[str],
    limit: int | None = NOTE_MAX_CHARS,
    omitted: int = 0,
) -> str:
    """Note for a prompt whose script PATHS differ from the approval's (no same-path content
    change): "different script than #N: b.sh (approved: a.sh)". The most detailed form that
    fits `limit` (None: no limit, the tooltip's form) wins; a name is never cut. `omitted`
    paths the server cut from the lists still count in the "(N files)" forms."""
    head = f"different script than #{approval_id}"
    total = len(added) + len(removed) + omitted
    candidates: list[str] = []
    if not omitted:  # the name forms would understate a truncated list
        if added and removed:
            candidates.append(
                f"{head}: {_name_and_rest(added)} (approved: {_name_and_rest(removed)})"
            )
        elif removed:
            candidates.append(f"{head} (approved: {_name_and_rest(removed)})")
        if added:
            candidates.append(f"{head}: {_name_and_rest(added)}")
    candidates += [f"{head} ({total} files)", f"different script ({total} files)"]
    return next((c for c in candidates if limit is None or len(c) <= limit), candidates[-1])


def describe_script_change(change: Mapping[str, Any]) -> tuple[str, str]:
    """(short note, tooltip) for a row's script change against its nearest approval.

    A same-path sha256 difference reads "script changed since #19: run.sh +2" (changed and
    added scripts by basename); otherwise only other paths are involved and it reads
    "different script than #19: b.sh" (the tooltip adds the unabridged "... (approved:
    a.sh)" line). Never longer than NOTE_MAX_CHARS and never cutting a name; the tooltip
    lists full paths.
    """
    changed, added, removed = (list(change.get(k) or []) for k in ("changed", "added", "removed"))
    approval_id = change.get("approval_id")
    omitted = _omitted_count(change.get("omitted"))
    extra: list[str] = []
    if changed:
        names = [_basename(p) for p in changed + added]
        short = _short_script_note(approval_id, names, len(names) + len(removed) + omitted)
        head = f"Script differs from approval #{approval_id}"
    else:
        short = _different_script_note(approval_id, added, removed, omitted=omitted)
        head = f"Different script than approval #{approval_id}"
        extra = [_different_script_note(approval_id, added, removed, None, omitted)]
    if change.get("approved_at"):
        head += f" (approved {change['approved_at']})"
    old_sha, new_sha = change.get("old_sha256") or {}, change.get("new_sha256") or {}
    lines = [head, *extra]
    for title, paths in (("changed", changed), ("added", added), ("removed", removed)):
        if paths:
            lines.append(f"{title}:")
            for p in paths:
                lines.append(f"  {p}")
                old, new = old_sha.get(p), new_sha.get(p)
                if old or new:
                    lines.append(f"    sha256 {old or '-'} -> {new or '-'}")
    if omitted:  # the listing above is truncated: say so
        lines.append(f"+{omitted} more changed/added/removed path(s) not listed")
    return short, "\n".join(lines)


MAX_PIN_LINES = 10  # per-file pin lines shown before "+K more"
PIN_SHA_CHARS = 12
FOLDER_PIN_NOTE = (
    "re-prompts when the script, its same-type sibling files or the files it loads are "
    "edited, added or removed (other files in the folder are not pinned)"
)
ABSENT_PIN = "missing"  # script_pin.MISSING: the pinned path must stay absent


def pin_digest_text(sha: str, chars: int | None = None) -> str:
    """ "sha256 <digest>" for a real digest, "pinned absent" for a path pinned as absent."""
    return (
        "pinned absent" if sha == ABSENT_PIN else f"sha256 {sha if chars is None else sha[:chars]}"
    )


def script_pin_lines(
    pins: Mapping[str, str], omitted: int = 0, links: Mapping[str, str] | None = None
) -> tuple[list[str], list[str]]:
    """(display lines, hover lines) for a script approval's pinned files.

    One "<realpath>  sha256 <short12>" line per file (a path pinned as absent reads "pinned
    absent"), at most MAX_PIN_LINES, then "+K more" (K also counts `omitted` pins the server
    left out). Pinned symlinks are never digests: they follow as "<link> -> <target>" lines
    (capped likewise) and do not count toward the file cap. The hover lines carry the full
    digests. A script approval pins the script, its same-type siblings and the files it loads.
    """
    items = [
        (clean(path), clean(sha)) for path, sha in pins.items() if not path.startswith("symlink:")
    ]
    shown = items[:MAX_PIN_LINES]
    lines = [f"{path}  {pin_digest_text(sha, PIN_SHA_CHARS)}" for path, sha in shown]
    hover = [f"{path}  {pin_digest_text(sha)}" for path, sha in shown]
    more = len(items) - len(shown) + omitted
    if more > 0:
        lines.append(f"+{more} more")
        hover.append(f"+{more} more")
    link_items = [(clean(p), clean(t)) for p, t in (links or {}).items()]
    for path, target in link_items[:MAX_PIN_LINES]:
        lines.append(f"link {path} -> {target}")
        hover.append(f"link {path} -> {target}")
    if len(link_items) > MAX_PIN_LINES:
        lines.append(f"+{len(link_items) - MAX_PIN_LINES} more links")
        hover.append(f"+{len(link_items) - MAX_PIN_LINES} more links")
    return lines, hover


VIEWER_MAX_BYTES = 512 * 1024
_VIEWER_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC


def _read_capped_fd(fd: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= VIEWER_MAX_BYTES:
        chunk = os.read(fd, VIEWER_MAX_BYTES + 1 - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_no_symlinks(path: str) -> int:
    """Open absolute `path` read-only, refusing a symlink at ANY component.

    Walks the path one component at a time from "/" with directory file descriptors and
    O_NOFOLLOW, so a parent directory replaced by a symlink fails (ELOOP) instead of being
    followed. Raises OSError; the caller owns the returned fd.
    """
    if not path.startswith("/"):
        raise OSError(errno.EINVAL, "not an absolute path")
    parts = [p for p in path.split("/") if p and p != "."]
    if not parts or ".." in parts:
        raise OSError(errno.EINVAL, "not a plain file path")
    current = os.open("/", _DIR_FLAGS)
    try:
        for name in parts[:-1]:
            nxt = os.open(name, _DIR_FLAGS, dir_fd=current)
            os.close(current)
            current = nxt
        return os.open(parts[-1], _VIEWER_FLAGS, dir_fd=current)
    finally:
        os.close(current)


def read_for_viewer(path: str, pinned_sha: str | None) -> tuple[str, str, str]:
    """(text, sha256 hex, status) of the file at `path` for the read-only viewer.

    Opened without following a symlink and without blocking, and read only when it is a
    regular file, at most VIEWER_MAX_BYTES. Never raises: a problem is the status, with
    empty text and sha. The sha is over the bytes read; a truncated read cannot be
    compared to the pin and says so.
    """
    try:
        fd = _open_no_symlinks(path)
    except OSError as exc:
        return "", "", f"cannot open: {exc.strerror or exc}"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "", "", "not a regular file, not shown"
        data = _read_capped_fd(fd)
    except OSError as exc:
        return "", "", f"cannot read: {exc.strerror or exc}"
    finally:
        os.close(fd)
    truncated = len(data) > VIEWER_MAX_BYTES
    data = data[:VIEWER_MAX_BYTES]
    sha = hashlib.sha256(data).hexdigest()
    if truncated:
        status = f"sha256 {sha} of the first {VIEWER_MAX_BYTES // 1024} KiB only · not comparable"
    elif pinned_sha and sha == pinned_sha:
        status = f"sha256 {sha} · matches the prompt's pin"
    else:
        status = f"sha256 {sha} · CHANGED since the prompt was raised"
    if b"\x00" in data:
        return "binary file, not shown", sha, status
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        # a cap cutting a multi-byte character is not binary data
        if not (
            truncated and exc.start >= len(data) - 3 and exc.reason == "unexpected end of data"
        ):
            return "binary file, not shown", sha, status
        text = data[: exc.start].decode("utf-8")
    if any(ch < " " and ch not in "\n\r\t\f\v\b\x1b" for ch in text):
        return "binary file, not shown", sha, status
    if truncated:
        text += f"\n\n[truncated: only the first {VIEWER_MAX_BYTES // 1024} KiB is shown]"
    return text, sha, status


def _row(raw: Mapping[str, Any], resolve: bool = True) -> BannerRow | None:
    prompt_id = raw.get("id")
    if not isinstance(prompt_id, str) or not prompt_id:
        return None
    tier = raw.get("command_tier")
    tier_ok = isinstance(tier, int) and not isinstance(tier, bool) and 0 <= tier <= MAX_TIER
    tier_text = f"T{tier}" if tier_ok else "T?"
    command = raw.get("raw_cmd")
    template = raw.get("normalized_template")
    warning = raw.get("scope_warning")
    reason = reuse_block_reason(warning, template, raw.get("reuse_block_reason"))
    if raw.get("reuse_blocked") is True and reason is None:
        reason = SCOPE_WARNING_NOTE
    stripped_warning = warning.strip() if isinstance(warning, str) else ""
    agent_id, cwd = raw.get("agent_id"), raw.get("cwd")
    command_text = clean(command) if isinstance(command, str) else ""
    row = BannerRow(
        id=prompt_id,
        command=command_text,
        tier=tier_text,
        template=clean(template) if isinstance(template, str) else "",
        scope_warning=stripped_warning or None,
        can_reuse=reason is None,
        reuse_block_reason=clean(reason) if reason else None,
        source=_compose_label(None, agent_id, cwd, LABEL_LIMIT),
        source_full=_compose_label(None, agent_id, cwd, DETAIL_LIMIT),
        label_args=(agent_id, cwd),
        script_pinned=raw.get("script_pinned") is True and raw.get("detach") is not True,
        script_unpinnable_reason=_unpin_reason(raw.get("script_unpinnable_reason")),
        untrusted_path_dirs=_untrusted_dirs(raw.get("untrusted_path_dirs")),
        script_pins=_script_pins(raw.get("script_pins")),
        script_change=_script_change(raw.get("script_change")),
        script_pins_omitted=_omitted_count(raw.get("script_pins_omitted")),
        script_links=_script_links(raw.get("script_links")),
        script_pin_sha256=_pin_digest(raw.get("script_pin_sha256")),
        display_command=shorten_tmp_paths(command_text),
        routine_eligible=raw.get("routine_eligible") is True and raw.get("detach") is not True,
    )
    return named_row(row) if resolve else row


def ordered_rows(prompts: Iterable[Mapping[str, Any]], resolve: bool = True) -> list[BannerRow]:
    """Rows sorted oldest `created_at` first (stable); rows without a usable id are dropped.

    With `resolve=False` rows carry the plain label and no session name is looked up
    (`named_row` adds it later, for the rows that are actually shown).
    """
    keyed: list[tuple[tuple[int, float], BannerRow]] = []
    seen: set[str] = set()
    for raw in prompts:
        row = _row(raw, resolve)
        if row is None or row.id in seen:
            continue
        seen.add(row.id)
        keyed.append((_created_key(raw.get("created_at")), row))
    keyed.sort(key=lambda pair: pair[0])
    return [row for _key, row in keyed]


UNREACHABLE_TEXT = "shell-runner unreachable — retrying"
UNREACHABLE_NOTE = "shell-runner unreachable"


@dataclass(frozen=True)
class BannerView:
    """What the banner shows: exactly MAX_ROWS slots (None = blank), the overflow, the state."""

    slots: tuple[BannerRow | None, ...]
    more: int
    unreachable: bool
    # Ids of decided rows still lingering in their slot to show their outcome note.
    ghosts: frozenset[str] = frozenset()

    @property
    def visible(self) -> bool:
        return any(slot is not None for slot in self.slots)

    @property
    def more_label(self) -> str | None:
        if self.unreachable:
            return UNREACHABLE_TEXT
        return f"+{self.more} more" if self.more > 0 else None


NOTE_SECONDS = 5.0  # how long a decided row lingers in its slot showing its outcome note
DROPPED_MAX = 16  # rows remembered after a poll dropped them, for a late approve response


class SlotTracker:
    """Turns Snapshots into BannerViews; a row keeps its slot while it stays pending.

    `settle(prompt_id)` marks a decided row as a "ghost": while another visible row is
    still pending it keeps its slot (and its last-known data) for NOTE_SECONDS, even
    after /pending no longer lists it, so its outcome note can be read. Ghost slots
    count as occupied: new prompts take other free slots or go to "+N more". As soon
    as every occupied slot is a ghost, all of them expire at once (queued rows fill
    the freed slots), unless one was settled with `lingers=True` (DOWNGRADED: its
    warning note must be seen), which keeps the whole set for NOTE_SECONDS.

    `settle` is ONLY for outcomes that remove the prompt: those in SETTLING_OUTCOMES
    (APPLIED, DOWNGRADED and GONE). Callers must NOT settle on REFUSED or ERROR: the row must stay actionable so the user can retry. Settling an id with
    no slot, an id that is already a ghost (its deadline is not extended), or an id
    that is already hidden is a no-op.

    `clock` is injectable for tests and MUST be monotonic (the default,
    `time.monotonic`, is): a clock that steps backwards would extend ghosts.
    """

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._ids: list[str | None] = [None] * MAX_ROWS
        self._shown: dict[str, BannerRow] = {}  # rows of the last view, by id
        self._ghosts: dict[str, tuple[BannerRow, float]] = {}  # id -> (last row, deadline)
        # Ids of expired ghosts: hidden until an ok snapshot no longer lists them, so a
        # stale poll that still carries the just-decided prompt cannot bring it back.
        self._hidden: set[str] = set()
        # Ghosts (DOWNGRADED) that keep the full NOTE_SECONDS linger even when decided alone.
        self._lingering: set[str] = set()
        # Rows a poll took out of the view, newest last: an approve response can arrive
        # after the poll that dropped the prompt and must still leave its outcome note.
        self._dropped: dict[str, BannerRow] = {}

    def settle(self, prompt_id: str, *, lingers: bool = False) -> None:
        if prompt_id in self._ghosts or prompt_id in self._hidden:
            return
        row = self._shown.get(prompt_id)
        if row is None:
            row = self._dropped.pop(prompt_id, None)
            if row is None:
                return
            if prompt_id not in self._ids:  # give the dropped row a free slot back, if any
                if None not in self._ids:
                    return
                self._ids[self._ids.index(None)] = prompt_id
        self._ghosts[prompt_id] = (row, self._clock() + NOTE_SECONDS)
        if lingers:
            self._lingering.add(prompt_id)

    def _expire_all_decided(self) -> bool:
        """Hide every ghost at once when no pending row is visible (and none must linger)."""
        occupied = [i for i in self._ids if i is not None]
        if not occupied or any(i not in self._ghosts for i in occupied):
            return False
        if any(i in self._lingering for i in occupied):
            return False
        self._hidden |= set(occupied)
        for i in occupied:
            del self._ghosts[i]
        self._ids = [None] * MAX_ROWS
        return True

    def update(self, snapshot: Snapshot) -> BannerView:
        now = self._clock()
        self._hidden |= {k for k, v in self._ghosts.items() if v[1] <= now}
        self._ghosts = {k: v for k, v in self._ghosts.items() if v[1] > now}
        self._lingering &= self._ghosts.keys()
        listed = ordered_rows(snapshot.prompts, resolve=False)
        if snapshot.status == "ok":  # only a reachable poll proves the server dropped the id
            self._hidden &= {row.id for row in listed}
        while True:
            listed_hidden = sum(1 for row in listed if row.id in self._hidden)
            rows = [row for row in listed if row.id not in self._hidden]
            by_id = {row.id: row for row in rows}
            ids = [i if i in by_id or i in self._ghosts else None for i in self._ids]
            queue = [row for row in rows if row.id not in ids]
            for index, slot_id in enumerate(ids):
                if slot_id is None and queue:
                    ids[index] = queue.pop(0).id
            self._ids = ids
            if not self._expire_all_decided():
                break
        ids = self._ids
        for slot_id in ids:  # session names only for the rows that fill the slots
            if slot_id is not None and slot_id in by_id:
                by_id[slot_id] = named_row(by_id[slot_id])
        slots = tuple(self._row_for(slot_id, by_id) for slot_id in ids)
        shown = {row.id: row for row in slots if row is not None}
        for gone_id, gone_row in self._shown.items():
            if gone_id not in shown and gone_id not in self._hidden:
                self._dropped[gone_id] = gone_row
        for shown_id in shown:
            self._dropped.pop(shown_id, None)
        while len(self._dropped) > DROPPED_MAX:
            del self._dropped[next(iter(self._dropped))]
        self._shown = shown
        absent = sum(
            1 for i in ids if i is not None and i not in by_id
        )  # ghosts gone from /pending
        total = snapshot.total if snapshot.total is not None else len(listed)
        eff_total = max(len(rows), total - listed_hidden)  # hidden ids are not queued
        return BannerView(
            slots=slots,
            more=max(0, eff_total - (MAX_ROWS - absent)),
            unreachable=snapshot.status == "unreachable",
            ghosts=frozenset(i for i in ids if i is not None and i in self._ghosts),
        )

    def _row_for(self, slot_id: str | None, by_id: dict[str, BannerRow]) -> BannerRow | None:
        if slot_id is None:
            return None
        return by_id[slot_id] if slot_id in by_id else self._ghosts[slot_id][0]


APPROVE_ONCE = "approve_once"
APPROVE_TEMPLATE = "approve_template"
APPROVE_GLOBAL = "approve_template_global"
APPROVE_SCRIPT = "approve_script"  # issue #153: only for prompts with a script pin
DENY = "deny"
# issue #219 phase 2: "Should be routine": the server looks for an auto-running form of the
# command and tells the waiting agent to use it, else approves the prompt once (no rule)
ROUTINE = "routine"
ROUTINE_REFUSED_PREFIX = "routine refused:"  # the 409 detail of an ineligible prompt
# issue #157: not a decision on the prompt: trusts its untrusted PATH dirs (POST /extra_path_dirs)
TRUST_PATH = "trust_path_dirs"
TEMPLATE_DECISIONS = frozenset({APPROVE_TEMPLATE, APPROVE_GLOBAL})
REASONS = {
    APPROVE_ONCE: "banner:once",
    APPROVE_TEMPLATE: "banner:template",
    APPROVE_GLOBAL: "banner:global",
    APPROVE_SCRIPT: "banner:script",
    ROUTINE: "banner:routine",
    DENY: "banner:deny",
}
TRUST_REASON = "banner:trust-path-dir"
TRUST_PATH_NOTE = "approve_script unavailable: untrusted PATH dir(s)"
TRUST_DONE_NOTE = "PATH dir(s) trusted"
PROMOTE_TIER = 2
# Decisions go to the human-only decision socket (#183); the server derives the approver
# ("banner") from this process's systemd unit, so the body carries no approver id.
APPROVE_PATH = "/approve_pending"
EXTRA_PATH_DIRS_PATH = "/extra_path_dirs"
SEND_TIMEOUT_S = 5.0
MAX_BODY_BYTES = 1_048_576
READ_CHUNK_BYTES = 8192

# send(path, json_body, timeout) -> (http_status, response_body); may raise OSError/ValueError.
Send = Callable[[str, bytes, float], tuple[int, bytes]]
Clock = Callable[[], float]


def build_trust_request(prompt_id: str, path: str) -> dict[str, Any]:
    """The POST /extra_path_dirs body that trusts one PATH dir for a pending prompt."""
    return {
        "path": path,
        "reason": TRUST_REASON,
        "prompt_id": prompt_id,
    }


def trust_dialog_lines(row: BannerRow) -> list[str]:
    """The confirm dialog text for trusting a row's untrusted PATH dirs."""
    return [
        f"Command: {row.command}",
        "Trust these PATH dir(s), one request each:",
        *(f"  {d}" for d in row.untrusted_path_dirs),
        "Executables found in a trusted dir are auto-pinned for approve_script: a later "
        "change to one is detected, but anything already there is vouched for. Only trust "
        "dirs that nobody else can write to. Only a human can revoke it (README: "
        "Human-only decisions).",
    ]


def build_request(prompt_id: str, decision: str) -> dict[str, Any]:
    body: dict[str, Any] = {
        "prompt_id": prompt_id,
        "decision": decision,
        "reason": REASONS[decision],
    }
    if decision in TEMPLATE_DECISIONS:
        body["promote_to_tier"] = PROMOTE_TIER
    return body


def _read_capped(response: Any, deadline: float, clock: Clock) -> bytes:
    """Read the body in chunks; fail past MAX_BODY_BYTES or once `deadline` has passed."""
    chunks: list[bytes] = []
    total = 0
    while total <= MAX_BODY_BYTES:
        chunk = response.read1(min(READ_CHUNK_BYTES, MAX_BODY_BYTES + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if clock() >= deadline:
            raise OSError("timed out")
    if total > MAX_BODY_BYTES:
        raise ValueError("response too large")
    return b"".join(chunks)


def _remaining(deadline: float, clock: Clock) -> float:
    left = deadline - clock()
    if left <= 0:
        raise OSError("timed out")
    return left


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 over the AF_UNIX decision socket (#183). No proxy, no DNS, no TCP."""

    def __init__(self, socket_path: str, timeout: float) -> None:
        super().__init__(decide_path.DECIDE_HOST, timeout=timeout)
        self.socket_path = socket_path
        # The call's absolute deadline on `clock`; post_json_uds replaces both with its own.
        # Lazy connect must not restart the budget from a stale relative timeout.
        self.clock: Clock = time.monotonic
        self.deadline = self.clock() + timeout

    def _left(self) -> float:
        left = self.deadline - self.clock()
        if left <= 0:
            raise OSError("timed out")
        return left

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self._left())
            sock.connect(self.socket_path)
            # never send a decision to an impostor; the check shares this call's deadline
            peer_auth.verify_server_peer(sock, timeout=self._left())
            sock.settimeout(self._left())  # what remains bounds the send and the reads
        except BaseException:
            sock.close()
            raise
        self.sock = sock


# connect(socket_path, timeout) -> an http.client.HTTPConnection-like object.
Connect = Callable[[str, float], Any]


def post_json_uds(
    socket_path: str,
    path: str,
    body: bytes,
    timeout: float,
    *,
    connect: Connect = UnixHTTPConnection,
    clock: Clock = time.monotonic,
) -> tuple[int, bytes]:
    """POST a JSON body to `path` over the unix socket; return (status, body) for any HTTP
    status, 4xx/5xx included.

    `timeout` bounds the call only approximately: the deadline is checked between reads,
    and each socket operation (connect, send, a read) can itself block for up to the
    remaining time, so the worst case is a small multiple of SEND_TIMEOUT_S. Raises
    ValueError for a path not starting with "/" or a body over MAX_BODY_BYTES, and OSError
    for everything else that goes wrong: connection errors, timeouts and
    http.client.HTTPException (mapped to OSError, the cause kept).
    """
    if not path.startswith("/") or any(c in path for c in "\r\n "):
        raise ValueError("bad request path")
    if len(body) > MAX_BODY_BYTES:
        raise ValueError("request too large")
    deadline = clock() + timeout
    conn = connect(socket_path, _remaining(deadline, clock))
    if isinstance(conn, UnixHTTPConnection):
        conn.clock, conn.deadline = clock, deadline
    try:
        # request() connects lazily; connect() checks the absolute deadline before each
        # blocking step and raises past it, so nothing is sent after the deadline.
        conn.request("POST", path, body=body, headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        try:
            return response.status, _read_capped(response, deadline, clock)
        finally:
            response.close()
    except http.client.HTTPException as exc:
        raise OSError(f"HTTP protocol error: {exc!r}") from exc
    finally:
        conn.close()


def uds_sender(socket_path: str) -> Send:
    """A Send bound to the decision socket at `socket_path`."""

    def send(path: str, body: bytes, timeout: float) -> tuple[int, bytes]:
        return post_json_uds(socket_path, path, body, timeout)

    return send


DETAIL_LIMIT = 200


def log(message: str) -> None:
    """Journal line with the banner prefix; non-printable characters are escaped."""
    safe = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in message)
    print(f"shell-runner-banner: {safe}", file=sys.stderr)


class Outcome(Enum):
    APPLIED = "applied"
    DOWNGRADED = "downgraded"
    GONE = "gone"
    REFUSED = "refused"
    ERROR = "error"


# The outcomes after which the prompt is no longer pending: the UI settles the row only
# on these. REFUSED and ERROR leave it actionable so the user can retry.
SETTLING_OUTCOMES = frozenset({Outcome.APPLIED, Outcome.DOWNGRADED, Outcome.GONE})


@dataclass(frozen=True)
class ApproveResult:
    """`detail` is the server's text (REFUSED/ERROR) or the scope warning (DOWNGRADED)."""

    outcome: Outcome
    detail: str | None = None


def _text(value: object) -> str | None:
    return clean(value, DETAIL_LIMIT) if isinstance(value, str) and value else None


def _decode(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        return None


def _classify_ok(decision: str, data: Any) -> ApproveResult:
    if not isinstance(data, dict) or not isinstance(data.get("applied"), bool):
        return ApproveResult(Outcome.ERROR)
    if not data["applied"]:
        return ApproveResult(Outcome.GONE)  # e.g. deny on an unknown or closed prompt
    if decision not in TEMPLATE_DECISIONS:
        return ApproveResult(Outcome.APPLIED)
    promoted = data.get("template_promoted")
    if promoted is True:
        return ApproveResult(Outcome.APPLIED)
    if promoted is False:
        return ApproveResult(Outcome.DOWNGRADED, _text(data.get("scope_warning")))
    return ApproveResult(Outcome.ERROR)


def classify(decision: str, status: int, raw: bytes) -> ApproveResult:
    data = _decode(raw)
    detail = _text(data.get("detail")) if isinstance(data, dict) else None
    if status == 409 and decision == ROUTINE and (detail or "").startswith(ROUTINE_REFUSED_PREFIX):
        return ApproveResult(Outcome.REFUSED, detail)  # the prompt is still pending: retryable
    if status in (404, 409):
        return ApproveResult(Outcome.GONE, detail)
    if status == 403:
        return ApproveResult(Outcome.REFUSED, detail)
    if status != 200:
        return ApproveResult(Outcome.ERROR, detail)
    return _classify_ok(decision, data)


NO_SOCKET_DETAIL = "decision socket disabled"


def _default_send() -> Send | None:
    """The sender for the configured decision socket, or None when it is off/invalid."""
    try:
        path = decide_path.socket_path()
    except ValueError:
        return None
    return None if path is None else uds_sender(str(path))


def approve(
    path: str,
    prompt_id: str,
    decision: str,
    send: Send | None = None,
    timeout: float = SEND_TIMEOUT_S,
) -> ApproveResult:
    """Send one decision for `prompt_id`; never raises on transport problems, never retries.

    `path` is the request path (APPROVE_PATH); `send` defaults to the configured decision
    socket (#183). UI callers on a worker thread should wrap approve() in a catch-all.
    """
    if decision not in REASONS:
        raise ValueError(f"unknown decision: {decision!r}")
    send = send or _default_send()
    if send is None:
        return ApproveResult(Outcome.ERROR, NO_SOCKET_DETAIL)
    body = json.dumps(build_request(prompt_id, decision)).encode()
    try:
        status, raw = send(path, body, timeout)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        log(f"approve request failed: {type(exc).__name__}: {exc}")
        return ApproveResult(Outcome.ERROR, _transport_detail(exc))
    result = classify(decision, status, raw)
    if result.outcome is Outcome.ERROR:
        log(f"unexpected approve response: HTTP {status}")  # never the body (may hold a token)
    return result


def classify_trust(status: int, raw: bytes) -> ApproveResult:
    """The result of one POST /extra_path_dirs: 200 APPLIED; 400/403 REFUSED (the server's
    reason is the detail); 404 GONE (the prompt vanished); anything else ERROR."""
    data = _decode(raw)
    detail = _text(data.get("detail")) if isinstance(data, dict) else None
    if status == 200:
        return ApproveResult(Outcome.APPLIED)
    if status in (400, 403):
        return ApproveResult(Outcome.REFUSED, detail)
    if status == 404:
        return ApproveResult(Outcome.GONE, detail)
    return ApproveResult(Outcome.ERROR, detail)


def trust_dirs(
    path: str,
    prompt_id: str,
    dirs: Iterable[str],
    send: Send | None = None,
    timeout: float = SEND_TIMEOUT_S,
) -> ApproveResult:
    """Trust each PATH dir for `prompt_id`, one request per dir; stops at the first failure.

    `path` is the request path (EXTRA_PATH_DIRS_PATH); `send` defaults to the configured
    decision socket (#183). Never raises on transport problems. APPLIED only when every
    request succeeded.
    """
    send = send or _default_send()
    if send is None:
        return ApproveResult(Outcome.ERROR, NO_SOCKET_DETAIL)
    result = ApproveResult(Outcome.ERROR)
    for directory in dirs:
        body = json.dumps(build_trust_request(prompt_id, directory)).encode()
        try:
            status, raw = send(path, body, timeout)
        except (OSError, ValueError, http.client.HTTPException) as exc:
            log(f"trust request failed: {type(exc).__name__}: {exc}")
            return ApproveResult(Outcome.ERROR, _transport_detail(exc))
        result = classify_trust(status, raw)
        if result.outcome is not Outcome.APPLIED:
            return result
    return result


def _transport_detail(exc: Exception) -> str:
    """Short fixed text for a failed request; never the exception's own message."""
    if isinstance(exc, TimeoutError) or (isinstance(exc, OSError) and str(exc) == "timed out"):
        return "timed out"
    if isinstance(exc, ValueError):
        return "bad response"
    return "unreachable"


NOTE_LIMIT = 80  # longest row note; keeps it on one narrow banner row
# The server prefixes the reason with the decision name: approve_template or ..._global.
DOWNGRADE_PREFIX = re.compile(
    r"approve_template(?:_global)? downgraded to a one-shot approval:", re.IGNORECASE
)


def _cap(text: str) -> str:
    return text if len(text) <= NOTE_LIMIT else text[: NOTE_LIMIT - 1] + "…"


def _downgrade_note(detail: str | None) -> str:
    reason = (detail or "").strip()
    prefix = DOWNGRADE_PREFIX.match(reason)
    if prefix:
        reason = reason[prefix.end() :].strip()
    return f"approved once: {reason}" if reason else "approved once, template not saved"


def trust_note(result: ApproveResult) -> str:
    """The short row text for a finished trust call."""
    return TRUST_DONE_NOTE if result.outcome is Outcome.APPLIED else result_note(result)


def result_note(result: ApproveResult) -> str:
    """The short row text (at most NOTE_LIMIT characters) for a finished approve call."""
    outcome = result.outcome
    if outcome is Outcome.APPLIED:
        return "✓"
    if outcome is Outcome.GONE:
        return "gone"
    if outcome is Outcome.DOWNGRADED:
        return _cap(_downgrade_note(result.detail))
    if outcome is Outcome.REFUSED:
        return _cap(result.detail or "refused")
    return _cap(result.detail or "error")
