# Desktop approval banner — design

**Date:** 2026-11-27
**Status:** approved in brainstorm, pending spec review

## Context

The #138 tray (`tray.py`) and notifier (`notifier.py`) give awareness of pending T3/T4 prompts but are read-only by design. The #138 spec (`docs/superpowers/specs/2026-11-25-approval-tray-design.md`) ruled out approving from the panel and popups. This spec partly reverses that for a NEW, separate surface: #138 solved awareness; this solves response, meaning acting on a prompt without leaving the desktop. `tray.py` and `notifier.py` stay read-only, now enforced repo-wide by a guard test.

## Goals / non-goals

- **Goal:** an always-visible strip at the top edge of the X11 desktop listing pending prompts with Once / Deny / Templ. / Glob. actions.
- **Non-goals:** reason input, tier picker, `approve_verb`, approving from the tray or notifier, Wayland support, new dependencies or pixi lock changes.

## Environment

X11 session (`Type=x11`, `DISPLAY=:0` in the systemd user env). GTK 3 via system `python3-gi` (apt), not pixi. `gi` imports stay inside functions as in `tray.py`.

## Architecture

Separate process with its own systemd user unit (crash-isolated from the tray).

### `src/shell_runner/banner.py` (stdlib only, no GUI)

- **View model:** `PendingPage` → banner state. Up to 3 rows, oldest first, keyed by `prompt_id`. "+N more" where N = `max(len(rows), total) - 3` (`total` from `/pending`, #140/#143). Per row: command, tier, allowed actions, confirm text (`normalized_template`, target T2, `scope_warning`, "applies in every project" for Glob.).
- **Action gating:** reusable grants (Templ./Glob.) are disabled → Once only when EITHER `scope_warning` is set OR `normalized_template` contains a path placeholder (`<cwd_path>`, `<home_path>`). Tooltip explains why. Rationale: normalized absolute paths make `approve_template` a blanket rule (approval normalization trap).
- **Approve client** (urllib, like `notifier.http_fetch`, 5 s timeout): `approve(prompt_id, decision)` → `POST /approve_pending` with:
  - `decision` in `approve_once | approve_template | approve_template_global | deny`
  - `approver_agent_id="primary"` (self-asserted, issue #29)
  - `promote_to_tier=2` for template decisions
  - `reason` fixed to `banner:once` / `banner:template` / `banner:global` / `banner:deny`
- **Outcomes:**
  - `APPLIED`
  - `DOWNGRADED`: applied, but the reusable grant was downgraded to once; carries a top-level `scope_warning` note
  - `GONE` (404/409)
  - `REFUSED` (403)
  - `ERROR` (timeout, 400, 422, malformed body)
  - Never auto-retries.
- The only module in `src/shell_runner/` allowed to contain `approve_pending` or `/approve`.

### `src/shell_runner/banner_ui.py` (GTK 3 + X11)

- `main()`: `Notifier(fetch=http_fetch(url), on_update=...)` on the existing `run_loop` thread (3 s interval, backoff to 60 s). Updates are marshalled to GTK with `GLib.idle_add`. Approve calls run off the GTK thread.
- **Window:** type hint `DOCK`, top edge, full width, height fixed for 3 rows. Strut reserved via `_NET_WM_STRUT_PARTIAL` set through `ctypes` on libX11 (no python-xlib).
  - Risk: unverified that this works on the target WM. Plan Task 1 is a throwaway spike to confirm before building on it.
- "+N more" opens the Streamlit Pending_Prompts page (same URL the tray's Open item uses, default `:8511/Pending_Prompts`). The tray has no remote-control channel, so the banner cannot open the tray menu.

### `scripts/shell-runner-banner.service.example`

Modelled on `scripts/shell-runner-notify.service.example`. `ExecStart` is `python3 -m shell_runner.banner_ui`. No pixi tasks or entry points.

## Data flow and interaction

- Poll → view model → render.
- Rows keep their slot while pending; new prompts fill free slots in age order. Buttons never shift under the cursor.
- **Once / Deny:** one click; row buttons disable and show "…".
  - `APPLIED`: brief ✓, row leaves on next poll.
  - `GONE`: "gone", row removed.
  - `REFUSED` / `ERROR`: reason in red, buttons re-enabled.
- **Templ. / Glob.:** opens a small dialog transient for the banner showing the full command, `normalized_template`, "→ T2", and for Glob. "applies in every project". Buttons: Confirm / Cancel.
  - If the prompt resolves elsewhere while the dialog is open, the next poll closes it with "resolved elsewhere".
  - `DOWNGRADED`: row shows "approved once (template not saved: <note>)" for a few seconds.
- **Long commands:** cut off at row width; hover pans the text; tooltip shows the full command; the dialog always shows it in full.
- **Empty queue:** banner hides completely and releases the strut; it reappears on the first prompt.
- **Server unreachable:** single row "shell-runner unreachable — retrying"; strut kept so layout does not jump.

## Error handling

Covered per outcome above. Unexpected responses are logged to the journal (stderr). No automatic retry of approve calls.

## Testing

- **Unit (`banner.py`):**
  - slot stability across polls
  - +N arithmetic from `total`
  - oldest-first ordering
  - action gating (`scope_warning`, path placeholders)
  - every client outcome (200 applied, 200 downgraded, 403, 404, 409, 400/422, timeout) with fake HTTP
- **Guard:** scan `src/shell_runner/*.py`; fail if any module other than `banner.py` contains `approve_pending` or `/approve`.
- **Unit file test** mirroring `tests/unit/test_tray_service_unit.py`.
- **Manual desktop checklist** (like #141): dock placement at top, strut honoured, maximized windows reflow, hide when empty, confirm dialog, downgrade note.

## Open risks

- `ctypes` strut on the target WM (spike).
- Two pollers (tray + banner) on localhost `/pending` every 3 s: accepted as cheap.
