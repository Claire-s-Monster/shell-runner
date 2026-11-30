# Desktop approval banner — design

> Amended 2026-11-27 during plan review: ghost slots (a decided row lingers for 10 s showing its note while another row is still pending; see Data flow and the "+N more" formula). Amended 2026-11-30: once every visible row is decided, all ghosts expire immediately (except when one is a DOWNGRADED warning).

**Date:** 2026-11-27
**Status:** approved in brainstorm, pending spec review

## Context

The #138 tray (`tray.py`) and notifier (`notifier.py`) give awareness of pending T3/T4 prompts but are read-only by design. The #138 spec (`docs/superpowers/specs/2026-11-25-approval-tray-design.md`) ruled out approving from the panel and popups. This spec partly reverses that for a NEW, separate surface: #138 solved awareness; this solves response, meaning acting on a prompt without leaving the desktop. `tray.py` and `notifier.py` stay read-only, enforced by a guard test over the desktop GUI modules (`notifier.py`, `tray.py`, `banner_ui.py`; see Testing).

This also relaxes the #138 spec's "tray is the only `gi` consumer" (2026-11-25 spec): `banner_ui.py` becomes a second `gi` consumer, with the same in-function import rule as `tray.py`.

## Goals / non-goals

- **Goal:** an always-visible strip at the top edge of the X11 desktop listing pending prompts with Once / Deny / Templ. / Glob. actions.
- **Non-goals:** reason input, tier picker, `approve_verb`, approving from the tray or notifier, Wayland support, new dependencies or pixi lock changes.

## Environment

X11 session (`Type=x11`, `DISPLAY=:0` in the systemd user env). GTK 3 via system `python3-gi` (apt), not pixi. `gi` imports stay inside functions as in `tray.py`.

Runtime note: banner.py must not import `shell_runner.normalizer` at runtime (it pulls in pydantic/persistence, unavailable to the system python3 the unit uses); the placeholder copy is checked against `normalizer.PATH_PLACEHOLDERS` only in the pixi test env.

## Architecture

Separate process with its own systemd user unit (crash-isolated from the tray).

### `src/shell_runner/banner.py` (stdlib only, no GUI)

- **View model:** `Snapshot` → banner state. `Notifier.on_update` delivers a `Snapshot`: `prompts` (read-only mappings of `PendingPromptDetail` rows, sorted by `expires_at`), `status`, `total`, `total_t4`. banner.py re-sorts rows by `created_at` ascending (parsed with `datetime.fromisoformat`; rows whose `created_at` is None or unparseable sort last), so the 3 shown rows are oldest first. /pending returns the newest 100 rows (ORDER BY created_at DESC LIMIT 100); when total > 100 the 3 rows are the oldest of those 100, not the oldest overall. Accepted. It reads `row["id"]`, `row["created_at"]`, `row["raw_cmd"]`, `row["command_tier"]`, `row["normalized_template"]`, `row["scope_warning"]` and `snapshot.total` and does no other parsing. Up to 3 rows, keyed by `row["id"]` (the /pending row field; sent as `prompt_id` in the approve request). "+N more" where N = `max(0, max(len(rows), total) - (3 - ghosts_absent))`, `ghosts_absent` being the number of ghost rows (see Data flow) whose id is no longer in /pending; with no ghosts this is `max(len(rows), total) - 3` (`total` from `/pending`, #140/#143); if `snapshot.total` is None (unreachable snapshot or older server), use `len(rows)` instead. Per row: `raw_cmd` (shown as the command), `command_tier` (shown as the tier), allowed actions, confirm text (`normalized_template`, target T2, `scope_warning`, "applies in every project" for Glob.).
- **Action gating:** reusable grants (Templ./Glob.) are disabled → Once only when `scope_warning` is set. The server's `describe_template_scope` sets `scope_warning` for every path placeholder (`PATH_PLACEHOLDERS`, 9 entries, including `<cwd_path>` and `<home_path>`). As defense in depth, banner.py also checks `normalized_template` against its own copy of the placeholder list; a unit test asserts that copy equals `normalizer.PATH_PLACEHOLDERS` so it cannot drift. Tooltip explains why. Rationale: normalized absolute paths make `approve_template` a blanket rule (approval normalization trap).
- **Approve client** (urllib, like `notifier.http_fetch`, 5 s timeout): `approve(prompt_id, decision)` → `POST /approve_pending` with:
  - `decision` in `approve_once | approve_template | approve_template_global | deny`
  - `approver_agent_id="primary"` (self-asserted, issue #29)
  - `promote_to_tier=2` for template decisions
  - `reason` fixed to `banner:once` / `banner:template` / `banner:global` / `banner:deny`
  - Approve URL: derived from the `--url` flag (full `/pending` URL, default `http://127.0.0.1:4111/pending`) by taking its scheme+host+port and appending `/approve_pending`.
  - urllib raises `HTTPError` for 4xx/5xx; the client reads the JSON error body from the `HTTPError` to get the 403 detail text (and to classify 404/409).
- **Outcomes:**
  - `APPLIED`: 200 with `applied=true`; for `approve_template` / `approve_template_global`, also `template_promoted=true`.
  - `DOWNGRADED`: 200 with `applied=true`, decision `approve_template` or `approve_template_global`, and `template_promoted=false`; the row shows the response's top-level `scope_warning` as the note.
  - `GONE`: 404, 409, or 200 with `applied=false` (deny on an unknown/closed prompt returns 200 `applied=false`).
  - `REFUSED`: 403; show the server's detail text (causes include missing/invalid approver and unpinnable script).
  - `ERROR`: anything else — timeout, connection error, 400, 422, any other 4xx/5xx, malformed JSON, or a 200 whose `applied` is not a bool. The row shows the response's JSON `detail` text in red when present (e.g. the 400 from the promotion-tier check); otherwise a generic "error".
  - Never auto-retries.
- Of the desktop GUI modules (`notifier.py`, `tray.py`, `banner.py`, `banner_ui.py`), `banner.py` is the only one allowed to contain `approve_pending` or `/approve`; `banner_ui.py` calls approve through banner.py's client. Server-side modules (`server.py`, `mcp_wrapper.py`, `persistence.py`, `catalog.py`) legitimately contain `approve_pending` and are outside the guard.

### `src/shell_runner/banner_ui.py` (GTK 3 + X11)

- `main()`: `Notifier(fetch=http_fetch(url), on_update=...)` on the existing `run_loop` thread (3 s interval, backoff to 60 s). Updates are marshalled to GTK with `GLib.idle_add`. Approve calls run off the GTK thread.
- **CLI:** own argparse parser (prog `shell-runner-banner`) with `--url` (default `notifier.DEFAULT_PENDING_URL`), `--ui-url` (default `notifier.DEFAULT_UI_URL`) and `--interval` (default the notifier's 3 s); it does not reuse `notifier.parse_args`, which is tray-specific.
- **Window:** type hint `DOCK`, top edge, half the monitor width and centred (the strut spans only the banner), window and strut sized to the occupied rows: one row minimum, growing to three as prompts arrive and shrinking as they go (the strut follows the allocated height, so maximized windows reflow when the row count changes). The unreachable state never changes the row count. "+N more" sits at the right end of the third slot's line and is shown only when N > 0; that slot stays visible whenever N > 0. Strut reserved via `_NET_WM_STRUT_PARTIAL` set through `ctypes` on libX11 (no python-xlib).
  - Risk: unverified that this works on the target WM. Plan Task 1 is a throwaway spike to confirm before building on it.
- "+N more" opens the Streamlit Pending_Prompts page (same URL the tray's Open item uses, default `:8511/Pending_Prompts`). The tray has no remote-control channel, so the banner cannot open the tray menu.

### `scripts/shell-runner-banner.service.example`

Modelled on `scripts/shell-runner-notify.service.example`. `ExecStart` is `python3 -m shell_runner.banner_ui`. No pixi tasks or entry points.

## Data flow and interaction

- Poll → view model → render.
- Rows keep their slot (keyed by `row["id"]`) while pending; new prompts fill free slots, oldest `created_at` first (banner.py re-sorts; `Snapshot.prompts` arrives sorted by `expires_at`). Buttons never shift under the cursor.
- **Once / Deny:** one click; row buttons disable and show "…".
  - After a non-error outcome the row lingers as a **ghost** for `NOTE_SECONDS` (10 s) showing its note, with its buttons disabled, even after the prompt has left /pending, as long as another visible row is still pending. Ghosts occupy their slot (new prompts take other free slots or go to "+N more"); when the 10 s end the slot frees. As soon as every occupied slot is a ghost (no pending row visible), all ghosts expire at once: with no overflow the banner hides immediately, otherwise the queued prompts fill the freed slots. Exception: if any of those ghosts is a `DOWNGRADED` warning, the set keeps the full 10 s linger, and the immediate expiry applies afterwards. Once a ghost has expired its id stays hidden until an ok snapshot no longer lists it, so a stale poll cannot bring the row back.
  - `APPLIED`: ✓ (ghost).
  - `GONE`: "gone" (ghost).
  - `REFUSED` / `ERROR`: reason in red, buttons re-enabled.
- **Templ. / Glob.:** opens a small dialog transient for the banner showing the full command, `normalized_template`, "→ T2", for Templ. the prompt's agent, and for Glob. "applies in every project and to every agent" (a global template is not scoped to the prompt's agent). Buttons: Confirm / Cancel.
  - If the prompt resolves elsewhere while the dialog is open, the next poll closes it with "resolved elsewhere".
  - `DOWNGRADED`: row shows "approved once (template not saved: <note>)" for the 10 s ghost linger (never cut short when it is the last visible row, so the warning is seen).
- **Session label:** each row starts with a plain-text label `<cwd basename> · <agent_id>` built from the prompt's `cwd` and `agent_id` (a UUID-shaped agent_id shows its first 8 characters; a missing part is left out; the whole label is cut to 28 characters, with the longer text, up to 200 characters, as hover text). A UUID-shaped agent_id whose session name resolves (from the Claude session registry or title sidecar; the newest file wins) is shown as that name alone, and the label above is the fallback. The server exposes no session id, so this is the closest identification of where a prompt came from.
- **Long commands:** cut off at row width; hover pans the text; tooltip shows the full command; the dialog always shows it in full.
- **Empty queue:** the banner hides completely and releases the strut once no live rows remain and every visible row is decided (a `DOWNGRADED` ghost lingers its 10 s first); it reappears on the first prompt.
- **Server unreachable:** if the banner is showing rows, keep the last-known rows greyed out with all action buttons disabled and replace "+N more" with "shell-runner unreachable — retrying"; strut unchanged. If the banner was hidden (no rows), it stays hidden; the tray already reports unreachability. Buttons re-enable on the next good poll. If a Templ./Glob. confirm dialog is open when a poll comes back unreachable, its Confirm button is disabled with the note "shell-runner unreachable"; Cancel still works; Confirm re-enables on the next good poll.

## Error handling

Covered per outcome above. Unexpected responses are logged to the journal (stderr). `banner.py` and `banner_ui.py` log with a `shell-runner-banner` prefix so journal lines are distinguishable from the tray's shared `shell-runner-notify` prefix. No automatic retry of approve calls. Notifier-internal log lines (e.g. bad `expires_at`) keep the shell-runner-notify prefix even inside the banner process; accepted.

## Testing

- **Unit (`banner.py`):**
  - slot stability across polls (keyed by `row["id"]`)
  - +N arithmetic from `total`; `total` None falls back to `len(rows)`
  - oldest-first ordering (`created_at` re-sort of `Snapshot.prompts`, parsed with `datetime.fromisoformat`; None or unparseable `created_at` sorts last)
  - action gating: `scope_warning` disables Templ./Glob.; normalized-template placeholder check; placeholder copy equals `normalizer.PATH_PLACEHOLDERS`
  - approve URL derived from `--url` (scheme+host+port + `/approve_pending`)
  - every client outcome with fake HTTP:
    - APPLIED: 200 `applied=true` (once/deny); 200 `applied=true` with `template_promoted=true` (template decisions)
    - DOWNGRADED: 200 `applied=true`, template decision, `template_promoted=false`; top-level `scope_warning` shown as note
    - GONE: 404, 409, 200 `applied=false`
    - REFUSED: 403 with the server's detail text
    - ERROR: timeout, 400, 422, malformed body
- **Guard:** a new guard test in a new test file scans `src/shell_runner/notifier.py`, `tray.py` and `banner_ui.py`; fail if any contains `approve_pending` or `/approve`. Only `banner.py` may call `/approve_pending`. It extends, not replaces, the existing per-module checks in `tests/unit/test_tray.py` and `tests/unit/test_notifier.py`. AST check: `banner.py` imports no `gi`; `banner_ui.py` gets the "gi imports only inside functions" check like `tests/unit/test_tray.py:576-586`.
- **Unit file test** mirroring `tests/unit/test_tray_service_unit.py`.
- **Manual desktop checklist** (like #141): dock placement at top, strut honoured, maximized windows reflow, hide when empty, confirm dialog, downgrade note.

## Open risks

- `ctypes` strut on the target WM (spike).
- Two pollers (tray + banner) on localhost `/pending` every 3 s: accepted as cheap.
