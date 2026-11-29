"""Core of the shell-runner approval banner (view model and approve client).

Standard library only and no GUI: ``shell_runner.banner_ui`` draws it. Unlike the
read-only tray and notifier, the banner can act on a prompt; this module holds the
only approve call. It must not import ``shell_runner.normalizer`` (that pulls in
pydantic/persistence, unavailable to the system python3 the systemd unit runs);
the placeholder copy below is compared with the normalizer's list by a test.
"""

from __future__ import annotations

import http.client
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from typing import Any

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
    "<var_path>",
)
PLACEHOLDER_NOTE = (
    "Template contains a path placeholder: a reusable rule would apply to any matching "
    "path, not just this command. Use Once."
)
NO_TEMPLATE_NOTE = "No template to promote. Use Once."
SCOPE_WARNING_NOTE = "server flagged this template's scope"


def reuse_block_reason(scope_warning: object, template: object) -> str | None:
    """Why Templ./Glob. must be disabled for this prompt, or None when they may be offered.

    Both parameters are typed `object` because they come from untyped /pending JSON.
    The server's scope_warning is authoritative; as defense in depth the banner also
    checks the normalized template against its own copy of the placeholder list.
    """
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


LABEL_LIMIT = 28  # longest session label before the ellipsis
LABEL_SEPARATOR = " · "
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def session_label(agent_id: object, cwd: object, limit: int = LABEL_LIMIT) -> str:
    """Plain-text row label from the prompt's cwd and agent_id; missing parts are left out.

    The cwd shows as its last path component, a UUID-shaped agent_id as its first 8
    characters. The whole label is cleaned and cut to `limit` (LABEL_LIMIT) characters;
    the hover text uses a larger limit.
    """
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


def _row(raw: Mapping[str, Any]) -> BannerRow | None:
    prompt_id = raw.get("id")
    if not isinstance(prompt_id, str) or not prompt_id:
        return None
    tier = raw.get("command_tier")
    tier_ok = isinstance(tier, int) and not isinstance(tier, bool) and 0 <= tier <= MAX_TIER
    tier_text = f"T{tier}" if tier_ok else "T?"
    command = raw.get("raw_cmd")
    template = raw.get("normalized_template")
    warning = raw.get("scope_warning")
    reason = reuse_block_reason(warning, template)
    stripped_warning = warning.strip() if isinstance(warning, str) else ""
    return BannerRow(
        id=prompt_id,
        command=clean(command) if isinstance(command, str) else "",
        tier=tier_text,
        template=clean(template) if isinstance(template, str) else "",
        scope_warning=stripped_warning or None,
        can_reuse=reason is None,
        reuse_block_reason=clean(reason) if reason else None,
        source=session_label(raw.get("agent_id"), raw.get("cwd")),
        source_full=session_label(raw.get("agent_id"), raw.get("cwd"), DETAIL_LIMIT),
    )


def ordered_rows(prompts: Iterable[Mapping[str, Any]]) -> list[BannerRow]:
    """Rows sorted oldest `created_at` first (stable); rows without a usable id are dropped."""
    keyed: list[tuple[tuple[int, float], BannerRow]] = []
    seen: set[str] = set()
    for raw in prompts:
        row = _row(raw)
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


NOTE_SECONDS = 10.0  # how long a decided row lingers in its slot showing its outcome note


class SlotTracker:
    """Turns Snapshots into BannerViews; a row keeps its slot while it stays pending.

    `settle(prompt_id)` marks a decided row as a "ghost": for NOTE_SECONDS it keeps its
    slot (and its last-known data) even after /pending no longer lists it, so its
    outcome note can be read. Ghost slots count as occupied: new prompts take other
    free slots or go to "+N more".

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

    def settle(self, prompt_id: str) -> None:
        row = self._shown.get(prompt_id)
        if row is not None and prompt_id not in self._ghosts:
            self._ghosts[prompt_id] = (row, self._clock() + NOTE_SECONDS)

    def update(self, snapshot: Snapshot) -> BannerView:
        now = self._clock()
        self._hidden |= {k for k, v in self._ghosts.items() if v[1] <= now}
        self._ghosts = {k: v for k, v in self._ghosts.items() if v[1] > now}
        listed = ordered_rows(snapshot.prompts)
        if snapshot.status == "ok":  # only a reachable poll proves the server dropped the id
            self._hidden &= {row.id for row in listed}
        listed_hidden = sum(1 for row in listed if row.id in self._hidden)
        rows = [row for row in listed if row.id not in self._hidden]
        by_id = {row.id: row for row in rows}
        ids = [i if i in by_id or i in self._ghosts else None for i in self._ids]
        queue = [row for row in rows if row.id not in ids]
        for index, slot_id in enumerate(ids):
            if slot_id is None and queue:
                ids[index] = queue.pop(0).id
        self._ids = ids
        slots = tuple(self._row_for(slot_id, by_id) for slot_id in ids)
        self._shown = {row.id: row for row in slots if row is not None}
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
DENY = "deny"
TEMPLATE_DECISIONS = frozenset({APPROVE_TEMPLATE, APPROVE_GLOBAL})
REASONS = {
    APPROVE_ONCE: "banner:once",
    APPROVE_TEMPLATE: "banner:template",
    APPROVE_GLOBAL: "banner:global",
    DENY: "banner:deny",
}
APPROVER = "primary"  # self-asserted, issue #29
PROMOTE_TIER = 2
APPROVE_PATH = "/approve_pending"
SEND_TIMEOUT_S = 5.0
MAX_BODY_BYTES = 1_048_576
READ_CHUNK_BYTES = 8192

# send(url, json_body, timeout) -> (http_status, response_body); may raise OSError/ValueError.
Send = Callable[[str, bytes, float], tuple[int, bytes]]
Clock = Callable[[], float]
# urlopen-shaped: opener(request, timeout=...) -> response (a context manager).
Opener = Callable[..., Any]
# Approvals never go through an environment or system proxy (ProxyHandler({}) disables it).
_PROXY_FREE_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def approve_url(pending_url: str) -> str:
    """Scheme + host + port of the /pending URL (credentials dropped) plus the approve path.

    Raises ValueError unless the scheme is http or https and a host is present.
    `urlsplit` lowercases the scheme.
    """
    parts = urllib.parse.urlsplit(pending_url)
    if parts.scheme not in ("http", "https"):
        raise ValueError("unsupported URL scheme (only http and https are allowed)")
    if not parts.hostname:
        raise ValueError("URL has no host")
    host = parts.netloc.rpartition("@")[2]
    return f"{parts.scheme}://{host}{APPROVE_PATH}"


def build_request(prompt_id: str, decision: str) -> dict[str, Any]:
    body: dict[str, Any] = {
        "prompt_id": prompt_id,
        "decision": decision,
        "approver_agent_id": APPROVER,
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


def post_json(
    url: str,
    body: bytes,
    timeout: float,
    *,
    opener: Opener = _PROXY_FREE_OPENER.open,
    clock: Clock = time.monotonic,
) -> tuple[int, bytes]:
    """POST a JSON body; return (status, body) for any HTTP status, 4xx/5xx included.

    `timeout` bounds the call only approximately: the deadline is checked between
    reads, and each socket operation (connect, send, a read) can itself block for up
    to the remaining time, so the worst case is a small multiple of SEND_TIMEOUT_S.
    Raises ValueError for a non-http(s) URL or a body over MAX_BODY_BYTES,
    and OSError for everything else that goes wrong: connection errors, timeouts and
    http.client.HTTPException (mapped to OSError, the cause kept).
    """
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("unsupported URL scheme (only http and https are allowed)")
    request = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    deadline = clock() + timeout
    try:
        try:
            # B310 and the Semgrep dynamic-urllib rule are suppressed below: the
            # scheme was restricted to http/https above, so file:// etc. is rejected.
            # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
            with opener(request, timeout=_remaining(deadline, clock)) as response:  # nosec B310
                return response.status, _read_capped(response, deadline, clock)
        except urllib.error.HTTPError as exc:  # 4xx/5xx; the JSON body carries the detail
            try:
                return exc.code, _read_capped(exc, deadline, clock)
            finally:
                exc.close()
    except http.client.HTTPException as exc:
        raise OSError(f"HTTP protocol error: {exc!r}") from exc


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
    if status in (404, 409):
        return ApproveResult(Outcome.GONE, detail)
    if status == 403:
        return ApproveResult(Outcome.REFUSED, detail)
    if status != 200:
        return ApproveResult(Outcome.ERROR, detail)
    return _classify_ok(decision, data)


def approve(
    url: str,
    prompt_id: str,
    decision: str,
    send: Send = post_json,
    timeout: float = SEND_TIMEOUT_S,
) -> ApproveResult:
    """Send one decision for `prompt_id`; never raises on transport problems, never retries.

    UI callers on a worker thread should wrap approve() in a catch-all.
    """
    if decision not in REASONS:
        raise ValueError(f"unknown decision: {decision!r}")
    body = json.dumps(build_request(prompt_id, decision)).encode()
    try:
        status, raw = send(url, body, timeout)
    except (OSError, ValueError, http.client.HTTPException) as exc:
        log(f"approve request failed: {type(exc).__name__}: {exc}")
        return ApproveResult(Outcome.ERROR, _transport_detail(exc))
    result = classify(decision, status, raw)
    if result.outcome is Outcome.ERROR:
        log(f"unexpected approve response: HTTP {status}")  # never the body (may hold a token)
    return result


def _transport_detail(exc: Exception) -> str:
    """Short fixed text for a failed request; never the exception's own message."""
    if isinstance(exc, TimeoutError) or (isinstance(exc, OSError) and str(exc) == "timed out"):
        return "timed out"
    if isinstance(exc, ValueError):
        return "bad response"
    return "unreachable"


NOTE_LIMIT = 80  # longest row note; keeps it on one narrow banner row
DOWNGRADE_PREFIX = "approve_template downgraded to a one-shot approval:"


def _cap(text: str) -> str:
    return text if len(text) <= NOTE_LIMIT else text[: NOTE_LIMIT - 1] + "…"


def _downgrade_note(detail: str | None) -> str:
    reason = (detail or "").strip()
    if reason.lower().startswith(DOWNGRADE_PREFIX):
        reason = reason[len(DOWNGRADE_PREFIX) :].strip()
    return f"approved once: {reason}" if reason else "approved once, template not saved"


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
