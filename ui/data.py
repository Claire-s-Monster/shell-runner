"""Data-fetch helpers for the shell-runner admin UI.

Pure functions with no Streamlit imports so they can be unit-tested without
spinning up Streamlit.

Schema notes (from src/shell_runner/persistence.py):
  shell_calls:      id, ts, agent_id, cwd, raw_cmd, normalized_template,
                    command_tier, final_tier, decision, matched_rule_pattern,
                    matched_rule_category, exit_code, output_bytes_stdout,
                    output_bytes_stderr, duration_ms, decision_path_json,
                    normalizer_warnings_json
  pending_prompts:  id, created_at, expires_at, agent_id, cwd, raw_cmd,
                    normalized_template, command_tier, matched_rule_category,
                    decision_path_json, approve_token, approve_decision,
                    approved_at, consumed_at
  (No 'status' column — pending = approve_decision IS NULL AND consumed_at IS NULL
   AND expires_at > now)

Approve endpoint: POST /approve_pending on the human-only decision unix socket (#183)
  Body: {"prompt_id": str, "decision": str, "reason": str | None}
  The server derives the approver ("ui") from the caller's systemd unit; decisions get
  a 403 unless the UI runs as shell-runner-ui.service.
Revoke endpoints (decision socket, same rule): POST /deny_bans/revoke,
  /script_approvals/revoke, /extra_path_dirs/revoke
List endpoints (TCP): POST /deny_bans, POST /script_approvals, GET /extra_path_dirs
Health endpoint:  GET /health (TCP)
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx

DEFAULT_DB_PATH = Path(
    os.environ.get(
        "SHELL_RUNNER_DB",
        str(Path.home() / ".local" / "share" / "shell-runner" / "telemetry.sqlite3"),
    )
)
DEFAULT_API_URL = os.environ.get("SHELL_RUNNER_API_URL", "http://127.0.0.1:4111")
DECIDE_SOCKET_ENV = "SHELL_RUNNER_DECIDE_SOCKET"


def get_health(api_url: str = DEFAULT_API_URL, timeout: float = 2.0) -> dict[str, Any]:
    """Fetch /health. Returns the JSON body, or {'status': 'unreachable', 'error': ...} on failure."""
    try:
        r = httpx.get(f"{api_url}/health", timeout=timeout)
        r.raise_for_status()
        return r.json()
    except Exception as exc:  # noqa: BLE001
        return {"status": "unreachable", "error": str(exc)}


def get_recent_calls(db_path: Path = DEFAULT_DB_PATH, limit: int = 50) -> list[dict[str, Any]]:
    """Return the most recent N calls from shell_calls, ordered DESC by ts."""
    if not db_path.exists():
        return []
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM shell_calls ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def get_pending_prompts(db_path: Path = DEFAULT_DB_PATH) -> list[dict[str, Any]]:
    """Return non-expired, unapproved, unconsumed pending prompts.

    'Pending' means: approve_decision IS NULL AND consumed_at IS NULL
    AND expires_at > current UTC ISO timestamp.
    """
    if not db_path.exists():
        return []
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT * FROM pending_prompts
            WHERE approve_decision IS NULL
              AND consumed_at IS NULL
              AND expires_at > strftime('%Y-%m-%dT%H:%M:%S', 'now')
            ORDER BY created_at DESC
            """
        ).fetchall()
    return [dict(r) for r in rows]


# Copy of shell_runner.normalizer.PATH_PLACEHOLDERS (the UI does not import the server
# package); tests/unit/test_ui_data.py asserts equality so the two cannot drift.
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
_UNPINNABLE = "UNPINNABLE"  # shell_runner.script_pin.UNPINNABLE


def reuse_block_reason(prompt: Mapping[str, Any]) -> str | None:
    """Why Approve template / global must be hidden for this prompt row, else None.
    The server refuses them too (409); this only avoids offering a doomed button."""
    template = prompt.get("normalized_template") or ""
    present = [p for p in PATH_PLACEHOLDERS if p in template]
    if not present:
        return None
    return (
        f"template contains path placeholder {', '.join(present)}: a reusable approval would "
        "match any such path, not just this command"
    )


def script_pinned(prompt: Mapping[str, Any]) -> bool:
    """True when the prompt has a usable approve_script pin (mirrors the server's rule)."""
    return not prompt.get("detach") and prompt.get("script_approval_sha256") not in (
        None,
        _UNPINNABLE,
    )


def script_unpinnable_note(prompt: Mapping[str, Any]) -> str | None:
    """Caption for a prompt whose script cannot be pinned (Approve script withheld), else None.

    The reason is stored with the prompt when it is created (script_unpinnable_reason); an
    older row carries only the UNPINNABLE marker, so its caption is generic.
    """
    reason = prompt.get("script_unpinnable_reason")
    if prompt.get("detach") or not (
        prompt.get("script_approval_sha256") == _UNPINNABLE or (isinstance(reason, str) and reason)
    ):
        return None
    if script_pinned(prompt):
        return None
    if isinstance(reason, str) and reason:
        return f"Approve script unavailable: {reason[:200]}"
    return "Approve script unavailable: the script cannot be pinned; approve once instead"


MAX_PIN_LINES = 10  # per-file pin lines shown before "+K more"
FOLDER_PIN_NOTE = (
    "re-prompts when the script, its same-type sibling files or the files it loads are "
    "edited, added or removed (other files in the folder are not pinned)"
)
_LINK_PREFIX = "symlink:"  # shell_runner.script_pin.LINK_PREFIX
_ABSENT = "missing"  # shell_runner.script_pin.MISSING: the path is pinned as absent
_MD_PUNCT = re.compile(r"([!-+:-@\[-`{-~])")  # ASCII punctuation but , - . /


def literal(text: object) -> str:
    """`text` as inert Markdown for st.caption / help=: control characters and lone surrogates
    become visible escapes and every Markdown-significant character is backslash-escaped, so a
    filename cannot render an image, link or emphasis in the approver's page (#231)."""
    plain = str(text).encode("utf-8", "backslashreplace").decode("utf-8")
    plain = "".join(
        c if c.isprintable() else (f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}")
        for c in plain
    )
    return _MD_PUNCT.sub(r"\\\1", plain)


def _digest_text(sha: str, chars: int | None = None) -> str:
    return "pinned absent" if sha == _ABSENT else f"sha256 {sha if chars is None else sha[:chars]}"


def script_pin_lines(
    pins: Mapping[str, str] | str | None,
    omitted: int = 0,
    links: Mapping[str, str] | None = None,
) -> tuple[list[str], list[str]]:
    """(display lines, hover lines) for a script approval's pinned files.

    `pins` is a {realpath: sha256} map or its JSON text (a pending_prompts script_approval_paths
    or script_paths column). One "<realpath>  sha256 <short12>" line per file ("pinned absent"
    for a path pinned as absent), at most MAX_PIN_LINES, then "+K more" (K also counts
    `omitted`); the hover lines carry the full digests. `symlink:` entries (a link's target, not
    a digest) are shown as "link <path> -> <target>" lines, from `links` and from `pins`, and
    never count toward the file cap. Every line is Markdown-escaped (see literal).
    """
    if isinstance(pins, str):
        try:
            pins = json.loads(pins)
        except ValueError:
            pins = None
    if not isinstance(pins, dict):
        return [], []
    items = [(str(p), str(s)) for p, s in pins.items() if not str(p).startswith(_LINK_PREFIX)]
    link_items = [(str(p), str(t)) for p, t in (links or {}).items()]
    link_items += [
        (str(p).removeprefix(_LINK_PREFIX), str(t))
        for p, t in pins.items()
        if str(p).startswith(_LINK_PREFIX)
    ]
    shown = items[:MAX_PIN_LINES]
    lines = [f"{literal(path)}  {literal(_digest_text(sha, 12))}" for path, sha in shown]
    hover = [f"{literal(path)}  {literal(_digest_text(sha))}" for path, sha in shown]
    more = len(items) - len(shown) + max(0, omitted)
    if more > 0:
        lines.append(f"+{more} more")
        hover.append(f"+{more} more")
    for path, target in link_items[:MAX_PIN_LINES]:
        text = f"link {literal(path)} -\\> {literal(target)}"
        lines.append(text)
        hover.append(text)
    if len(link_items) > MAX_PIN_LINES:
        lines.append(f"+{len(link_items) - MAX_PIN_LINES} more links")
        hover.append(f"+{len(link_items) - MAX_PIN_LINES} more links")
    return lines, hover


def routine_eligible(
    prompt: Mapping[str, Any], api_url: str = DEFAULT_API_URL, timeout: float = 2.0
) -> bool:
    """True when the server offers "Should be routine" for this prompt (issue #219 phase 2).

    The gate is server-side (T0/banned, agent-gate, protected or write targets, env-altering,
    detached and flagged commands are excluded), so this asks POST /pending for the prompt's
    `routine_eligible`. Any failure is False: the button is only offered on a positive answer.
    """
    try:
        r = httpx.post(f"{api_url}/pending", json={"prompt_id": prompt.get("id")}, timeout=timeout)
        r.raise_for_status()
        rows = r.json().get("prompts") or []
        return bool(rows) and rows[0].get("routine_eligible") is True
    except Exception:  # noqa: BLE001
        return False


def routine_eligible_ids(api_url: str = DEFAULT_API_URL, timeout: float = 5.0) -> set[str]:
    """Ids of the pending prompts the server offers "Should be routine" for, in ONE request.

    POST /pending without a prompt_id lists every outstanding prompt with its
    `routine_eligible` flag. Any failure is the empty set (no button without a positive answer).
    """
    try:
        r = httpx.post(f"{api_url}/pending", json={}, timeout=timeout)
        r.raise_for_status()
        rows = r.json().get("prompts") or []
        return {str(p["id"]) for p in rows if p.get("routine_eligible") is True and "id" in p}
    except Exception:  # noqa: BLE001
        return set()


def _decide_socket(environ: Mapping[str, str] | None = None) -> Path | None:
    """The human-only decision socket (#183); mirrors shell_runner.decide_path.socket_path
    (a drift test compares them). None when SHELL_RUNNER_DECIDE_SOCKET=off."""
    env = os.environ if environ is None else environ
    raw = env.get(DECIDE_SOCKET_ENV, "").strip()
    if raw == "off":
        return None
    if raw:
        if not os.path.isabs(raw):
            raise ValueError(f"{DECIDE_SOCKET_ENV} must be an absolute path or 'off', got {raw!r}")
        return Path(raw)
    runtime = env.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    if not os.path.isabs(runtime):
        raise ValueError(f"XDG_RUNTIME_DIR must be an absolute path, got {runtime!r}")
    return Path(runtime) / "shell-runner" / "decide.sock"


def _decide_client(timeout: float) -> httpx.Client:
    """An httpx client speaking HTTP over the decision unix socket."""
    path = _decide_socket()
    if path is None:
        raise RuntimeError(f"decision socket disabled ({DECIDE_SOCKET_ENV}=off)")
    return httpx.Client(
        transport=httpx.HTTPTransport(uds=str(path)),
        base_url="http://decide",
        timeout=timeout,
        trust_env=False,
    )


def decision_error_detail(exc: Exception) -> str:
    """The server's `detail` for a failed decision (e.g. the human-only 403), else str(exc)."""
    if isinstance(exc, httpx.HTTPStatusError):
        try:
            detail = exc.response.json().get("detail")
        except (ValueError, AttributeError):
            detail = None
        if isinstance(detail, str) and detail:
            return f"HTTP {exc.response.status_code}: {detail}"
    return str(exc)


def approve_prompt(
    prompt_id: str,
    decision: str,
    reason: str = "",
    promote_to_tier: int | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """POST /approve_pending over the human-only decision socket (#183).

    decision is one of: approve_once, approve_template, approve_template_global, deny.
    promote_to_tier is forwarded to the server when provided (T1 or T2); applies only
    to template decisions. Server defaults to T2 when omitted.

    No approver id is sent: the server derives it ("ui") from this process's systemd
    unit. Unless the UI runs as shell-runner-ui.service the decision gets a 403
    "human-only: peer is not a decision surface ...".
    Returns the JSON response. Raises on HTTP error.
    """
    body: dict[str, Any] = {
        "prompt_id": prompt_id,
        "decision": decision,
        "reason": reason if reason else None,
    }
    if promote_to_tier is not None:
        body["promote_to_tier"] = promote_to_tier
    with _decide_client(timeout) as client:
        r = client.post("/approve_pending", json=body)
        r.raise_for_status()
        return r.json()


def list_deny_bans(
    api_url: str = DEFAULT_API_URL, limit: int | None = None, timeout: float = 5.0
) -> list[dict[str, Any]]:
    """POST /deny_bans over TCP: permanent deny bans, newest first."""
    r = httpx.post(f"{api_url}/deny_bans", json={"limit": limit}, timeout=timeout)
    r.raise_for_status()
    return r.json()["bans"]


def list_script_approvals(
    api_url: str = DEFAULT_API_URL, include_revoked: bool = False, timeout: float = 5.0
) -> list[dict[str, Any]]:
    """POST /script_approvals over TCP: approve_script rules."""
    r = httpx.post(
        f"{api_url}/script_approvals", json={"include_revoked": include_revoked}, timeout=timeout
    )
    r.raise_for_status()
    return r.json()["approvals"]


def list_extra_path_dirs(
    api_url: str = DEFAULT_API_URL, include_revoked: bool = False, timeout: float = 5.0
) -> list[dict[str, Any]]:
    """GET /extra_path_dirs over TCP: trusted PATH dirs."""
    r = httpx.get(
        f"{api_url}/extra_path_dirs",
        params={"include_revoked": "true" if include_revoked else "false"},
        timeout=timeout,
    )
    r.raise_for_status()
    return r.json()["dirs"]


def revoke_deny_ban(
    command_key: str, prompt_id: str | None = None, timeout: float = 5.0
) -> dict[str, Any]:
    """POST /deny_bans/revoke over the decision socket. No approver id is sent.

    prompt_id (from the listed ban) makes the revoke a no-op 404 if a newer denial has
    since replaced that ban.
    """
    body: dict[str, Any] = {"command_key": command_key}
    if prompt_id:
        body["prompt_id"] = prompt_id
    with _decide_client(timeout) as client:
        r = client.post("/deny_bans/revoke", json=body)
        r.raise_for_status()
        return r.json()


def revoke_script_approval(
    approval_id: int, reason: str = "", timeout: float = 5.0
) -> dict[str, Any]:
    """POST /script_approvals/revoke over the decision socket. No approver id is sent."""
    with _decide_client(timeout) as client:
        r = client.post(
            "/script_approvals/revoke", json={"id": approval_id, "reason": reason or None}
        )
        r.raise_for_status()
        return r.json()


def revoke_extra_path_dir(dir_id: int, reason: str = "", timeout: float = 5.0) -> dict[str, Any]:
    """POST /extra_path_dirs/revoke over the decision socket. No approver id is sent."""
    with _decide_client(timeout) as client:
        r = client.post("/extra_path_dirs/revoke", json={"id": dir_id, "reason": reason or None})
        r.raise_for_status()
        return r.json()


def parse_decision_path(decision_path_json: str | None) -> list[str]:
    """Decode the stored decision_path JSON list; return [] on any problem."""
    if not decision_path_json:
        return []
    try:
        value = json.loads(decision_path_json)
    except (ValueError, TypeError):
        return []
    if not isinstance(value, list):
        return []
    return [str(step) for step in value]


def _jaccard(a: set[str], b: set[str]) -> float:
    union = a | b
    return (len(a & b) / len(union)) if union else 0.0


def get_similar_approvals(
    template: str,
    agent_id: str,
    db_path: Path = DEFAULT_DB_PATH,
    *,
    limit: int = 3,
    min_similarity: float = 0.5,
) -> list[dict[str, Any]]:
    """Read-only mirror of Persistence.find_similar_approved_templates.

    Returns dicts: {template, approved_tier, example_raw_cmd, similarity}.
    example_raw_cmd is RAW (unredacted) — callers must redact before display.
    """
    if not db_path.exists():
        return []
    tokens = template.split()
    if not tokens:
        return []
    verb, qset = tokens[0], set(tokens)
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT template, approved_tier, approved_at,
                   CASE WHEN agent_id IS NULL THEN 0 ELSE 1 END AS scoped
            FROM template_approvals
            WHERE (agent_id IS NULL OR agent_id = ?) AND template != ?
            ORDER BY approved_at DESC
            """,
            (agent_id, template),
        ).fetchall()
        best: dict[str, tuple[int, str, int]] = {}
        for r in rows:
            t, tier, at, scoped = r["template"], r["approved_tier"], r["approved_at"], r["scoped"]
            if t not in best or tier < best[t][0]:
                best[t] = (tier, at, scoped)
        ranked = []
        for t, (tier, at, _) in best.items():
            ct = t.split()
            if not ct or ct[0] != verb:
                continue
            sim = _jaccard(qset, set(ct))
            if sim >= min_similarity:
                ranked.append((sim, at, t, tier))
        ranked.sort(key=lambda x: x[1], reverse=True)
        ranked.sort(key=lambda x: -x[0])
        out: list[dict[str, Any]] = []
        for sim, _at, t, tier in ranked[:limit]:
            call = conn.execute(
                "SELECT raw_cmd FROM shell_calls WHERE normalized_template = ? "
                "AND decision = 'executed' ORDER BY ts DESC LIMIT 1",
                (t,),
            ).fetchone()
            out.append(
                {
                    "template": t,
                    "approved_tier": tier,
                    "example_raw_cmd": call["raw_cmd"] if call else None,
                    "similarity": round(sim, 3),
                }
            )
    return out
