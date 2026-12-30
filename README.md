# shell-runner

Sandboxed shell execution MCP server with telemetry and adaptive allowlist learning.

## Overview

`shell-runner` is an HTTP MCP server that provides sandboxed shell execution with:
- Command normalization for consistent telemetry
- Adaptive allowlist learning from execution patterns
- Command classification against known-safe patterns

## Development

This project uses [pixi](https://pixi.sh) for environment management.

```bash
# Install environment
pixi install

# Run tests
pixi run test

# Run all quality checks
pixi run check-all
```

## Available Tasks

| Task | Description |
|------|-------------|
| `test` | Run tests (excludes live and debug) |
| `test-unit` | Run unit tests only |
| `pixi run -e dev pytest tests/integration/test_unit_systemd_smoke.py -v -m systemd` | Real-systemd smoke test for detached jobs (marker `systemd`, off by default) |
| `test-cov` | Run tests with coverage report |
| `lint` | Run ruff linter with auto-fix |
| `format` | Run black formatter |
| `type-check` | Run mypy type checker |
| `quality` | Run lint + type-check |
| `check-all` | Run test + quality |
| `build` | Build distribution package |
| `http-server` | Start the HTTP MCP server |
| `ui` | Launch the Streamlit approval/admin UI (pixi env `ui`) |

## Admin / Approval UI

`shell-runner` ships a Streamlit-based admin UI (`ui/app.py`) for reviewing
telemetry and acting on pending T3/T4 approval prompts. It lives in the `ui`
pixi environment.

```bash
# Launch the UI (binds 127.0.0.1:8511)
pixi run -e ui ui
```

Pages:
- **Dashboard** — recent shell calls read directly from the telemetry DB.
- **Pending Prompts** — non-expired, unapproved prompts; approve
  (`approve_once` / `approve_template` / `approve_template_global`) or deny.
- **Revoke (page 3)** — lists deny bans, script approvals and trusted PATH dirs; its
  Revoke buttons use the decision socket, so it needs `shell-runner-ui.service`. The
  normal way to run the UI is `systemctl --user enable --now shell-runner-ui`.

### Rule refinement (Pending Prompts page)

Each pending prompt shows **why** it needs approval and lets you propose a
classifier-rule improvement as a GitHub issue — nothing is applied live.

- **Why this needs approval** — the classifier's decision path and matched rule
  category (from stored telemetry; no external calls).
- **Similar past approvals** — previously-approved templates that resemble this
  command (verb-anchored similarity). Example commands are shown redacted.
- **🔍 Propose rule enhancement** — runs a strictly **read-only** Claude session
  in the repo (Read/Grep/Glob only; it cannot edit files, run shell, or call any
  MCP write tool, and the repo's `.mcp.json` is not loaded). It explains why the
  command missed the auto-execute rules and returns a proposed catalog rule or an
  existing-lever recommendation. You review the **redacted** command and proposal,
  then **File GitHub issue** files it under the `rule-enhancement` label for local
  review and a follow-up PR to `src/shell_runner/catalog.py`.

Secrets in the command are redacted before anything is sent to Claude or written
into an issue.

**Configuration (environment variables):**

| Var | Default | Purpose |
| --- | --- | --- |
| `SHELL_RUNNER_CLAUDE_BIN` | `claude` | Claude CLI used for analysis |
| `SHELL_RUNNER_ANALYSIS_TIMEOUT_S` | `180` | Analysis subprocess timeout (seconds) |
| `SHELL_RUNNER_GH_REPO` | `Claire-s-Monster/shell-runner` | Repo issues are filed against |
| `SHELL_RUNNER_GH_TOKEN` | falls back to `GITHUB_TOKEN` | Token with `issues:write`; if unset, filing is disabled |
| `SHELL_RUNNER_REPO_DIR` | UI repo root | Directory the read-only Claude session runs in |

Decisions from this UI POST `/approve_pending` over the human-only decision
socket (see [Human-only decisions](#human-only-decisions-183)); they carry no
approver id. The server accepts them only while the UI runs as
`shell-runner-ui.service`. Install it from `scripts/shell-runner-ui.service.example`
(`pixi install -e ui`, copy to `~/.config/systemd/user/shell-runner-ui.service`,
`systemctl --user daemon-reload`, `systemctl --user enable --now shell-runner-ui`).
A UI started from a terminal (`pixi run ui`) still gets a 403
`human-only: peer is not a decision surface ...` on every decision, which the page
shows. The UI reads the telemetry DB read-only and reads health from
`$SHELL_RUNNER_API_URL` (default `http://127.0.0.1:4111`).

## Desktop approval tray

`shell-runner-tray` shows a silent icon in the Cinnamon panel with the number of pending T3/T4 approval prompts, so you do not have to keep the UI page open. No popups and no sounds. It is read-only (it polls `POST /pending` and never approves; the menu only opens the Pending Prompts page) and is separate from the server.

| State | Icon | Label | Tooltip |
|---|---|---|---|
| Starting (before the first poll; menu holds only Open) | `security-high-symbolic` | empty | `shell-runner: starting…` |
| 0 pending | `security-high-symbolic` | empty | `shell-runner: no pending prompts` |
| N pending | `dialog-warning-symbolic` | `N` (`99+` above 99) | `shell-runner: N pending`, plus ` (k × T4)` when k > 0 |
| Unreachable | `network-offline-symbolic` | `?` | `shell-runner unreachable — retrying (back-off up to 60s)` |

Left or right click opens the menu: up to `--max-items` rows such as `T4 · agent-1 · curl -sI https://example.com · 4m left` (the command is cut at 50 characters and your home directory is shown as `~`), a `… and N more` row when there are more, then `Open Pending Prompts`. Clicking a row or Open runs `xdg-open` on the Pending Prompts page; there are no approve or deny actions in the panel. The time left refreshes on every poll. While the server is unreachable the menu keeps the last known rows that are still live under a `Server unreachable — showing last known` header (just `Server unreachable` when none is still live).

It runs with the system Python 3 (not the project environment) and needs two Debian packages:

```bash
sudo apt install python3-gi gir1.2-xapp-1.0
PYTHONPATH=src /usr/bin/python3 -m shell_runner.tray      # defaults: poll every 3s, 10 menu rows
PYTHONPATH=src /usr/bin/python3 -m shell_runner.tray --interval 5 --max-items 5 \
  --url http://127.0.0.1:4111/pending --ui-url http://127.0.0.1:8511/Pending_Prompts
```

`--interval` must be between 0.1 and 3600 seconds, `--max-items` at least 1, and `--url` / `--ui-url` must be http or https URLs with a host.

Exit codes: `2` = `python3-gi` or the XApp typelib is missing, or a bad flag (systemd does not restart it); `3` = no display (restarted); `1` = the poll worker crashed (restarted); `0` = stopped by SIGTERM/SIGINT.

To run it as a systemd user service, copy `scripts/shell-runner-notify.service.example` to `~/.config/systemd/user/shell-runner-notify.service`. Installation steps, the `graphical-session.target` check and the fallback for sessions that never activate that target are in the file. The unit name is unchanged, so an existing notifier install upgrades in place.

- `POST /pending` is unauthenticated, so keep the server bound to `127.0.0.1` (guarded by `tests/unit/test_service_bind.py`).

### Banner screen-edge glow (#176)

While at least one prompt is pending, the approval banner (`python3 -m shell_runner.banner_ui`) also draws a bright amber (`#FFA000`) glow along all four edges of every monitor, pulsing once a second, so a waiting prompt is hard to miss. The strips are click-through (empty input shape), never take focus and reserve no screen space; they are 20px wide with a compositor (opaque at the edge, fading inward) and a solid 12px line (60% of the width) without one. Tune it with `--glow-width PX` (1..200, default 20), `--glow-color #RRGGBB` (overrides the env var) and `--glow-pulse-hz HZ` (0..10, default 1; 0 = steady); bad values are rejected at startup. The glow hides when nothing is pending (or the server is unreachable) and follows monitor changes. Disable it with `--no-glow` or `SHELL_RUNNER_BANNER_GLOW=0`; set the colour with `SHELL_RUNNER_BANNER_GLOW_COLOR=#RRGGBB` (bad values fall back to amber). The click-through input shape needs pycairo with GObject support (`sudo apt install python3-gi-cairo`); without it the banner runs without the glow and logs why.

## Approval precedence & agent_cap

When a command is classified, `_apply_template_approval` (server.py) may
override the catalog-derived tier using persisted approvals, in this order:

1. **DENY (T0) always wins.** A hard-denied command can never be promoted by
   any approval, exact-template or verb-level. This is a security invariant.
2. **Exact-template promotion** (`approve_template` / `approve_template_global`)
   — keyed on the full normalized command template. Checked first.
3. **Verb + cwd-prefix promotion** (`approve_verb`) — keyed on just the
   command's verb and a cwd subtree, checked only when the exact-template
   lookup misses. This collapses command-variant re-escalation: once a verb
   (e.g. `git`, `pytest`) is approved for a directory subtree, later
   invocations with different arguments no longer re-prompt just because
   their exact normalized template differs from the one originally approved.
4. **Catalog rule** — the base tier from `catalog.py` applies when neither
   promotion hits.

**Inline code is never promotable.** Commands that run inline code (`bash -c`,
`python3 -c` and their option-cluster variants, `source <file>`) always need a
fresh approval, including inside compound commands and wrappers such as
`nohup bash -lc ...`. `approve_template`, `approve_template_global` and
`approve_verb` on such a prompt degrade to a one-shot approval (the response
carries a `scope_warning` saying so), and any template or verb row already
stored for these shapes is ignored.

**Templates with a leaked masking placeholder are never promotable** (issue #117).
If the normalized template still contains a raw `__TKSENTINEL_<n>` (a masked
`$VAR`/`$(..)` inside a larger word), `approve_template`/`approve_template_global`/
`approve_verb` degrade to a one-shot approval, persistence refuses to store such a
template (or any reusable rule for such a prompt), and no stored template or verb+cwd
row is ever matched for it.

Whichever tier results (promoted or catalog), the agent's `agent_cap` is
re-applied via the PERMISSIVENESS cap-min formula (`_cap_permissiveness`).
This means an `AUTO_CAPPED`-capped agent can still only receive
`APPROVE_ONCE` for a command whose promoted tier (e.g. `AUTO_LOG`) exceeds
its cap — promotion raises the *command's* tier, but the agent's own trust
ceiling is never bypassed.

Who may decide is covered in the next section: only a human, through the desktop
banner or the web UI. A self-asserted `approver_agent_id` no longer counts.

## Human-only decisions (#183)

Agents raise prompts and wait; a human decides. Every prompt decision
(`approve_once`, `approve_template`, `approve_template_global`, `approve_verb`,
`approve_script`, `deny`) and every revoke or trust change is accepted **only** on a
unix socket, from a peer the kernel vouches for:

- **Routes.** `POST /approve_pending`, `/deny_bans/revoke`, `/script_approvals/revoke`,
  `/extra_path_dirs` and `/extra_path_dirs/revoke` are served on the decision socket.
  On TCP `127.0.0.1:4111` (and so to any HTTP client an agent can run) they answer
  `403 human-only: decide in the desktop banner or web UI ...` before reading or
  writing anything. The socket serves nothing else (404).
- **Socket.** `$SHELL_RUNNER_DECIDE_SOCKET`, default
  `$XDG_RUNTIME_DIR/shell-runner/decide.sock` (`off` disables it: then nobody can
  decide). The server starts it from its lifespan as a second uvicorn listener in the
  same process; the dir must be owned by the server's uid with mode `0700`, the socket
  is `0600`, a stale socket is replaced and a live one (another server) is never
  stolen. The units set `RuntimeDirectory=shell-runner` (`0700`).
- **Peer check, per connection and request.** SO_PEERCRED uid must equal the server's
  uid; `/proc/<pid>/cgroup` (cgroup v2) must place the peer exactly in an allowlisted
  unit of that uid's user manager; a SO_PEERPIDFD pin (Linux >= 6.5, kept open for the
  whole connection and re-checked after each MainPID lookup) makes sure the pid was not
  recycled; and the peer must be that unit's **MainPID**
  (`systemctl --user show -p MainPID`), so a process that moved itself into the unit's
  cgroup, or a child of the banner (such as a browser opened by `xdg-open`), is
  refused. Allowlist: `SHELL_RUNNER_DECIDE_UNITS` (`unit[=approver],...`), default
  `shell-runner-banner.service=banner,shell-runner-ui.service=ui`.
- **Recorded approver.** The unit's approver id (`banner` or `ui`) goes into
  `approver_agent_id` / `approved_by` / `denied_by` / `added_by` / `revoked_by`; the
  body's `approver_agent_id` is ignored. These ids are reserved: an agent cannot
  execute under them, and a prompt raised under a reserved id is never decided.
- **MCP.** `shell_approve_pending`, `shell_revoke_script_approval` and
  `shell_revoke_extra_path_dir` stay listed (cached tool lists keep working) and always
  return `{"error": "human-only: ...", "human_only": true}`. `shell_wait`,
  `approval_wait_s` and the `approve_token` execution flow are unchanged.
- **Classifier T0 (defense in depth, category `human-only`).** Clients touching the
  decision socket, mutating `systemctl` / `systemd-run` or unit-file writes for
  `shell-runner-banner` / `shell-runner-ui`, writes to `cgroup.procs`, POST-like writes
  to `127.0.0.1` / `localhost:4111` with curl, wget, httpie/xh and similar (read-only
  GETs stay allowed, T3) and websocket clients aimed at the UI port `8511`.

**Revoking.** The primary path is the UI's Revoke page (page 3), which lifts deny bans,
script approvals and trusted PATH dirs. The banner still has no revoke screen. As a
fallback, to revoke by hand run from your own terminal (not through an agent). It works
only while `shell-runner-ui.service` is stopped or not installed (systemd refuses a
transient unit whose name is taken):

```bash
systemd-run --user --unit=shell-runner-ui.service --wait --pipe \
  curl -s --unix-socket "$XDG_RUNTIME_DIR/shell-runner/decide.sock" \
  -H 'Content-Type: application/json' -X POST http://decide/deny_bans/revoke \
  -d '{"command": "the exact banned command"}'
```

The transient unit's main process is `curl`, so it passes the peer check and is recorded
as `ui`. Other bodies: `/script_approvals/revoke` `{"id": N}`, `/extra_path_dirs/revoke`
`{"id": N}`. Agents get T0 for this command.

**Trust boundary / residual risk.** "Same user" is the limit of what this protects. The
agents and the server run as one uid. #183 stops an agent from deciding through the normal
channels: the MCP tools, the TCP routes, and `shell_execute` commands aimed at the decision
socket, the units or port 4111. It does **not** defend against a same-uid process that edits
the checkout, the registry or the SQLite DB directly. Three such paths are known and
**accepted, not fixed**; real isolation needs a separate system user and a root-owned
install, which is out of scope:

1. **Banner and daemon load agent-editable code** (`scripts/shell-runner-banner.service.example`,
   `scripts/shell-runner.service`). Both run from the `development/` checkout (via
   `PYTHONPATH`). An edit takes effect at the next restart of the banner or the daemon and
   then runs inside the authenticated MainPID or the server itself.
2. **`mcp_restart` runs preflight commands from the mutable registry** (`src/shell_runner/restart.py`).
   The registry is re-read from the checkout on each call, and its preflight commands run
   without going through the classifier. Editing the registry, or the files it names, changes
   what a restart executes.
3. **The decision SQLite DB is writable by any same-uid process** (`src/shell_runner/server.py`
   opens it as the agents' own uid). A process that writes the store can change approvals,
   bans or trusted PATH dirs without using a decision route.

Other residual or deferred points:

- Browser automation or synthetic input (`xdotool` clicks on the banner, scripted
  Streamlit sessions) acts as the human; only the websocket-client forms are T0.
- The T0 rules are pattern matches (defense in depth), not an isolation boundary: quoting,
  scripted HTTP clients (Python `requests`/`urllib`), runtime file writes to
  `cgroup.procs`, and other D-Bus clients can evade them. The enforcing layers are the
  peer check (TCP gets 403 whatever the client; a process moved into a unit's cgroup is not
  its MainPID) and the unit allowlist.
- The banner checks the socket's server before sending a decision, within the call's own
  time budget (nothing is sent after it). The listener is pinned by its pidfd and must be
  the `shell-runner.service` MainPID (`SHELL_RUNNER_SERVER_UNIT` overrides the unit) or,
  only when that MainPID is a wrapper that is not itself the server (`pixi run`), the
  `uvicorn shell_runner.server:app` process that is its direct child. When uvicorn is the
  MainPID, its children (agent jobs) are not accepted. This stops a listener an agent job
  started, not a same-uid process that can act as the daemon itself (see 1 above).
- The socket path lock (`<socket>.lock`) serializes startup, inode capture and cleanup
  among cooperating shell-runner instances. A same-uid process that ignores the lock and
  swaps the path is the accepted same-user boundary.
- **Prompt capability (`wait_secret`).** `agent_id` is self-asserted (#29), and `/pending`
  shows the prompt id and executor id. So `shell_wait(prompt_id)` and the `approve_token`
  run also require the `wait_secret` that only the `shell_execute` call that *created* the
  prompt gets back (`prompt.wait_secret`; a re-attached call gets none; only its sha256 is
  stored). The token-less re-issue of the identical command after `approve_once` must carry
  it too (`wait_secret` on `shell_execute`). Another agent that knows the prompt id,
  agent_id, command and cwd can neither read nor spend the token or the grant; a missing or
  wrong secret is refused like an unknown token and leaves the grant unspent. The flow: the
  creating call keeps `prompt.wait_secret` and passes it on every re-issue that should run
  the approved command.
- Troubleshooting (#193): after a deploy that changes tool schemas, reconnect shell-runner
  in older sessions (`/mcp` -> shell-runner -> Reconnect); a stale tool list has no
  `wait_secret` parameter, so the re-issue is refused with a hint naming the missing secret.
- Pre-#183 reusable rules (`approve_template`, `approve_verb`, `approve_script`) recorded a
  self-asserted approver and stay in force; review them in the audit (`shell_audit
  mode=decisions`) and revoke what you do not recognise. Unspent one-run approvals
  (`approve_once`, `approve_script`: token and token-less) from before the upgrade are
  expired once per database (rows kept as history, marker table `legacy_grants_expired`),
  including databases at `user_version` 0.
- Older servers sharing the same database still accept self-asserted decisions on TCP.
  Drain or upgrade every instance before relying on human-only decisions.
- The web UI now has a unit (`shell-runner-ui.service`). A streamlit started from a
  terminal cannot decide: it is not an allowlisted MainPID.
- Without SO_PEERPIDFD (Linux < 6.5) the peer cannot be pinned and every decision is
  refused.
- The banner and the UI both run code from the `development/` checkout, which agents
  can edit (see 1 above). Running them from a read-only install is still deferred.
- An agent that can control systemd user units outside shell-runner (e.g. a raw shell
  that bypasses the classifier) can run its own process as one of the decision units
  while that unit is stopped, or add a drop-in to it. Through shell-runner these
  commands are T3/T4-gated and the unit-directory, environment and D-Bus forms are T0.
- Without the sandbox drop-in the server's children can write cgroupfs; a migrated
  process is still refused by the MainPID check.

## Waiting for approval inside `shell_execute` (`approval_wait_s`, #119)

A T3/T4 command returns `decision=prompt_required`. Agents without `shell_wait`
can instead pass `approval_wait_s` to `shell_execute`:

- `None`/`0` (default): return at once, as before.
- Otherwise the call waits up to `max(0, min(approval_wait_s, 15, 18 - elapsed))`
  seconds for the decision. 18s (`APPROVAL_WAIT_DEADLINE_S`) is the ~20s MCP
  transport cutoff (#46) minus a 2s margin; 0 means a single check. If 8 waits
  are already running (shared with `shell_wait`), it checks once and returns.
- The command never runs inside the waiting call, and the wait never returns an
  `approve_token`. The agent re-issues the identical call (same command, cwd,
  agent_id, detach and approval_wait_s), and the classifier (template/verb rule)
  or the token-less one-shot approval runs it.

**Re-attach (always on).** An identical call re-uses the open prompt instead of
creating a new one (`prompt.reattached=true`, same id, expiry unchanged). It must
match on agent_id, command, cwd, detach, script pin (`script_sha256` and
`script_paths`, NULL-safe), template, tier, matched rule category and the full
decision path. Decided (approved or denied), consumed or expired prompts are
never re-used. The audit row of a re-attached call carries a `reattached` tag in
`decision_path`.

| `prompt.state` | `decision` | what to do |
|---|---|---|
| `approved` | `prompt_required` | re-issue the identical call once to run it |
| `denied` | `denied` | stop: the command is banned unless the user has lifted the ban |
| `expired` | `prompt_required` | re-issue the identical call (no approve_token) for a fresh prompt (also reported for a prompt swept by cleanup) |
| `consumed` | `prompt_required` | an earlier identical call used the approval; re-issue to request a new one |
| `waiting` | `prompt_required` | re-issue the identical call to keep waiting (re-attaches); if `slots_busy` is true no wait happened, so wait `retry_after_s` seconds first |

A ban overrides every state. After a replacement prompt (a spent approval), the
reply says to drop the old `approve_token`.

**Agents wait for the banner decision (#176).** A human reviews each prompt in the
desktop banner, so the tool description and every `prompt_required`/`waiting`
`next_steps` tell agents to pass `approval_wait_s=15` and keep re-issuing the
identical call until the state is `approved` (then re-issue once to run),
`denied` or `expired` — silently (no asking the user in chat to confirm or
announce the approval) and without giving up early. Only a human decides (#183).

`approve_once` (and every `detach=true` approval, since template/verb approvals
are downgraded for detached runs) is single-use: one re-call runs, the next
prompts again. `approve_template`, `approve_template_global` and `approve_verb`
keep later identical calls running.

## What auto-executes (no prompt)

Beyond the per-tier seed rules in `catalog.py`, the categories below run without a
prompt. In every case a credential path (the `monitor.is_credential_path`
list: `~/.ssh`, `~/.aws`, `~/.gnupg`, `.netrc`, `~/.claude/.credentials.json`,
`.env*`, `*.pem`, `*.key`, ...) is classified `<cred_path>` and never matches
an auto-execute rule, so it keeps prompting for every verb, metadata ones
included.

1. **Read-only inspection** (AUTO_LOG): `ls`, `stat`, `du`, `df`, `file`, `which`/`type`,
   `ps`, `pgrep`, `wc`, `head`, `tail`, `grep`, `diff`/`cmp` (not `-r`), `rg`
   (cwd/tmp only), on any non-credential path, with `2>&1` and the usual safe
   pipe filters. `/etc`, `/proc`, `/sys`, `/dev`, and paths built from `$VAR`
   still prompt.
2. **Leading `cd`** (the tier of the rest): `cd DIR && REST` and
   `cd DIR || exit [n]; REST` (or `|| return`) classify REST as if the cwd were DIR, when DIR exists
   and resolves inside the configured cwd roots (and is not a credential store).
   Plain `cd DIR; REST` is never folded (a failed cd would run REST in the original
   cwd). Chains (`cd a && cd b && X`) fold each hop up to the first non-folding one. The template, and so approvals,
   are REST's; `decision_path` records `cd folded: <dir>`. Execution is unchanged.
3. **Scratch-directory file management** (AUTO_CAPPED): `mkdir`, `touch`, `rm`
   (incl. `-rf`), `cp`, `mv`, `ln -s` and `tar` create/extract when every write
   target really resolves (realpath, so `/tmp/../x` and symlinks do not count)
   to a strict descendant of `/tmp`. Not scratch: `/tmp` itself, hidden or
   service entries (`/tmp/.X11-unix`, `systemd-private-*`, `tmux-*`, `ssh-*`,
   `shell-runner*`), and the bare `/tmp/claude-<uid>` session root (its children
   are). `$TMPDIR` is not a scratch root: it is not forwarded to the executed
   command, where it would expand to an empty string. `cp`/`tar`/`ln` sources may
   be anywhere except credential paths; `mv` sources stay cwd/tmp (it deletes them).
4. **Syntax checks** (AUTO_LOG): `bash|sh|dash -n FILE...` and
   `python[3] -I|-P -m py_compile FILE...`, with no other flags, when every FILE
   resolves to the cwd or `/tmp` (incl. scratchpads). Home, `/etc`, credential
   paths, globs and `$VAR` operands still prompt, as do `zsh -n` and `ksh -n`
   (their startup-file handling under `-n` is unverified). `py_compile` writes `__pycache__/*.pyc` next to the source.
5. **`mkdir [-p]` in cwd** (AUTO_CAPPED, `fs-write`): bare names (`mkdir -p build/out`)
   count like `./build/out`. Every target must resolve (realpath) inside the cwd,
   or be `/tmp` scratch per item 3, and must not match a protected-path rule. `..`
   escapes, symlinks out of the cwd, `$VAR` targets and protected paths prompt.

   `mkdir` stays AUTO_CAPPED only under a project cwd: with the cwd at `$HOME` itself, a
   system/credential path or a protected path it prompts.
6. **`rattler-build build --render-only`** (AUTO_CAPPED, `rattler-build-render-only`):
   only with a strict flag whitelist (`--recipe`, `-m`/`--variant-config`, `--variant`,
   platform and channel flags, `--with-solve`, verbosity). Output-dir, config-file,
   sandbox, test and other flags, and any other subcommand, still prompt.
7. **`codex-available`** (AUTO_CAPPED, `codex-gate`, [#250](https://github.com/Claire-s-Monster/shell-runner/issues/250)):
   exactly `--for review`, `--for implement` and `--mark-failed "<reason>"` with ONE quoted
   reason matching `^(auth|quota|rate):[A-Za-z0-9 _.,:/=+-]{1,200}$`. Matched by the trusted
   basename (so `/home/<user>/.local/bin/codex-available` and bare `codex-available` share
   it; the `~/.local/bin/...` form and untrusted dirs still prompt); not sha-pinned. An
   unquoted reason, extra arguments, pipes and redirects still prompt.

**Git-directory write guard** ([#84](https://github.com/Claire-s-Monster/shell-runner/issues/84)).
Planting `core.fsmonitor`, `core.pager`, `diff.external`, a `filter.*.smudge`,
`core.hooksPath`, `include.path` or a hook under `.git/` makes the next
auto-executed `git status` run attacker code, so none of the rules above apply
to such a write. Built in (no rules file needed): a command with ANY write
target (`>`, `>>`, `&>`, `2>f`, `>|`, `tee`, `cp`, `mv`, `install`, `ln`,
`touch`, `mkdir`, `rm`, `truncate`, `sed -i`, `dd of=`, `chmod`/`chown`, `git
checkout|restore|rm|mv|apply` paths, `tar -C`) inside a git directory is T3 at
least, immune to template/verb/global approvals (`path_guard:git_dir_write`),
and flagged (`protected_path_match` glob `builtin:.git`, found by
`shell_audit(flagged_only=true)`). It is never a DENY. A git directory is any path
with a `.git` component, the target of a `.git` file's `gitdir:` line and
that directory's `commondir` (found by walking up from the cwd; git is not
run), or any directory with the structural signature `HEAD` + `objects/` +
`refs/` (bare repos, separate git dirs; checked on the cwd's and the target's
ancestors). Targets are checked both normalized and symlink-resolved. `git
log|show|diff ... --output=F` (or `--output F`, or a unique prefix such as
`--outp`) counts as a write to `F`. Reads (`cat .git/config`, `git status`) are
unchanged. Not covered: `.gitattributes` (outside `.git`), inline interpreter
code, and `git config` itself.

**One preprocessing for every detector** (`shellprep.py`). The normalizer and the guards
(`write_targets`) read the same text: backslash-newline is joined as bash does (no space; literal
inside single quotes), comments end at the newline, `$'..'` is decoded (so `sys\x74em` reads
`system`), heredoc/here-string openers outside quotes become a sentinel and their bodies are
dropped, and a newline outside quotes is a command separator (`a\nb` is two commands; a
newline inside quotes stays data for multi-line sed/awk scripts). There is no whitespace-split
fallback: a command that cannot be tokenized, or whose command count differs between the two
views, is a guarded T3 (`path_guard:unparseable`). Also guarded T3: `git` run where the repo
dir has no `.git` component but sits inside a `HEAD`+`objects/`+`refs/` directory
(`git_in_bare_repo`), `git --exec-path|--super-prefix|--list-cmds|-p|--paginate`, and every
awk `-W` option.

**awk, sed and git argument guard** ([#85](https://github.com/Claire-s-Monster/shell-runner/issues/85),
`exec_guard.py`; raw words, because the normalizer collapses scripts to `<arg>`;
raw words, because the normalizer collapses scripts to `<arg>`). Approval-proofing
is scoped by risk: *guarded* findings can only be run with a one-shot approval
(`approve_template`/`approve_verb` degrade to once); *ordinary* T3 findings are
approvable like any other T3 command.
- *awk* (`awk|gawk|mawk|nawk`), guarded: T4 if the program calls `system`; otherwise
  T3 if it contains `|`, `>`, `@`, `getline`, `close` or `fflush`, or the command has
  `-f`/`-i`/`-l`/`-E` or `--file/--include/--load/--exec` (or a prefix of them).
  Everything else (`awk '{print $1}' f`, `-F:`, `-v`) keeps its tier.
- *sed*: the script (`-e`/`--expression` fragments joined by newlines, as GNU does,
  else the first non-option word) must parse in the safe grammar, else guarded T3.
  Items are separated by `;`/newline: `[addr[,addr]][!]cmd`, addr = `N`, `$`, `/re/[I]`;
  cmd = `s<d>..<d>..<d>[gpIi0-9]*`, `y<d>..<d>..<d>`, one of `p d q Q n N g G h H x l z F =`
  (`q Q l` take an optional number), `a`/`i`/`c` text (`a text`, `a\text`, `a\`+newline+text;
  text ends at a newline or the end of the script, any other backslash is ambiguous),
  `b|t|T [label]`, `{ ... }` blocks of these, plus `:label` and `#` comments. `w W r R e`
  never parse (also inside blocks or after `;`), nor the `w`/`e` s-flag, `-f/--file`, `-s`,
  `-z`, unknown options; an unclosed block or ambiguous text is guarded T3. Applies to `sed -i` too.
- *git*, guarded: T3 if any argument is `--upload-pack`, `--receive-pack`, `--exec`,
  `--output`, `--ext-diff`, `--textconv`, `--config-env`, `--git-dir`,
  `--work-tree`, `--namespace` (or any prefix of 3+ chars, e.g. `--upload-p`),
  `-c` (also attached before the subcommand; for `branch|tag` `-c` is a copy, see below),
  or `-u` for fetch/ls-remote.
- *git*, ordinary T3 (approvable, unless a hazard option above is also present): `remote`
  other than `remote`, `remote -v`, `remote show <n>`, `remote get-url <n>`; `branch|tag`
  with `-d -D -f -m -M -c -C -F -u` or `--delete --force --move --copy --set-upstream-to
  --unset-upstream --edit-description`; `stash` other than `list`/`show` (bare `git stash`,
  `push`, `pop`, `apply`, `drop`, `clear`, `save`).

Still needs a one-shot approval every time (guarded): `awk '$1 > 5' f`, any awk
`>`/`|`/`getline`/`close`/`fflush`/`system`/`-f`; `sed` with `w`/`r`/`e` (or the `w`/`e` flag),
`-f`/`-s`/`-z`, or an unparseable script; `git log -c`, `git -c k=v ...`, `git --git-dir=D ...`,
`git --work-tree=D ...`, `git --output`, `--upload-pack`, `--ext-diff`, `--textconv`;
unresolvable write targets; every git-dir write. Newly ordinary T3 (previously T2; approvable):
`git remote add|set-url|rename|remove|prune|update`, `git branch|tag -d|-D|-m|-f|-u`, bare
`git stash`, `git stash push|pop|apply|drop|clear|save`. Plain `git branch NAME` /
`git tag NAME` (create) keep their tier.

**Unresolvable write targets are T3.** A write target containing `$`, a
backtick, `*`, `?`, `[` or `{` cannot be resolved statically, so the command is
at least T3 and approval-proof (and flagged when the target could name a `.git`
component, e.g. `.git/c*` or `$D` alone). This changes previously auto-executing
shapes such as `echo x > $TMPDIR/f`, `echo x >> $OUT`, `echo x > out-*.txt`,
``echo x > `pwd`/f``, `echo x > f{1,2}`, and the same targets for `tee`, `touch`,
`mkdir`, `cp`, `mv`, `ln`, `dd of=`, `truncate`, `sed -i`.

## Detached jobs: `shell_execute` with `detach=true`

**Semantics.** `detach=true` starts the command as a transient user systemd unit
named `sr-job-<id>.service` (`systemd-run --user`), outside the server's own
process tree. The job survives server restarts. `timeout_s` is ignored for
detached runs; instead the unit gets `RuntimeMaxSec` as a hard ceiling (and a
finite `MemoryMax`, with swap disabled). The job's environment is exactly the
usual allowlist, and cwd goes through the same cwd-root check as other runs.
Output goes to `stdout.log` / `stderr.log` in the job dir. Use `shell_status`,
`shell_wait` and `shell_kill` with the returned `job_id` as for background jobs.

**Defaults and env overrides.**

| Variable | Default | Meaning |
|----------|---------|---------|
| `SHELL_RUNNER_MAX_DETACHED` | `4` | Max detached jobs running at once |
| `SHELL_RUNNER_UNIT_MEMORY_MAX` | `8G` | `MemoryMax` per unit (finite values only, e.g. `512M`, `2G`) |
| `SHELL_RUNNER_UNIT_RUNTIME_MAX_S` | `14400` | `RuntimeMaxSec` per unit, seconds (positive integer) |

**Approval binding.** A detached run outlives the session, so it needs its own
approval. The approval prompt shows `detach=true`, and the approval token is bound
to it: the token is refused unless the retry also passes `detach=true`, and a token
issued for an attached run is refused for `detach=true`. Template and verb
approvals never cover `detach` (and a detach approval is never promoted to one);
every detached run is approved one-shot.

**Cap.** At `SHELL_RUNNER_MAX_DETACHED` running detached jobs, `shell_execute`
returns HTTP 429 and starts nothing. The check runs before the approval is
consumed, so a refusal does not burn the token; retry once a job has finished.

**Statuses.** `running`, `completed` (exit 0), `failed` (non-zero exit or killed
by a signal), `timed_out` (hit `RuntimeMaxSec`), `killed` (`shell_kill`) and
`unit_missing` (the unit vanished without recording a result). `shell_kill` marks
the job `killed` before stopping the unit, so a late result cannot overwrite it.

**Reconcile.** The unit writes a `result` file when it stops. `shell_status` and
`shell_wait` refresh a running row from it lazily; the server also reconciles all
running detached rows against systemd at startup and every minute. An active unit
is left running, a gone unit takes its outcome from the result file, else
`unit_missing`. If systemd cannot be queried nothing is changed and the next tick
retries. Units are independent of the server, so a restart is never blocked by
running units and does not stop them.

**Residual risk.** The `result` file is opened without following symlinks and is
only read if it is a regular file (a FIFO, device, directory or symlink counts as
unparseable and the job is marked `failed`). A job that escapes its unit's cgroup
(for example by starting its own `systemd-run --user` child) can still rewrite its
result file after the unit stops, so the status of a detached job is advisory.

**Requirements.** The server needs a reachable systemd user manager:
`XDG_RUNTIME_DIR` (and the user bus) must be set in the server's environment, and
for jobs to run with no login session, enable lingering
(`loginctl enable-linger <user>`).

**Smoke test.** The default suite never touches real systemd. To verify against a
real user manager (special characters, env allowlist, exit status, `RuntimeMaxSec`
timeout, unit collection), run:

```bash
pixi run -e dev pytest tests/integration/test_unit_systemd_smoke.py -v -m systemd
```

It is selected by the `systemd` pytest marker, deselected by default, and skips
itself if no user manager is reachable.

## Job cgroups (#270)

Jobs no longer share the server's cgroup, so job memory pressure cannot throttle the
server's event loop. Layout:

```
user@1000.service
├── app.slice/shell-runner.service      server only (MemoryLow/High/Max in override.conf)
└── sr.slice                            CPUWeight=50
    ├── sr-jobs.slice                   MemoryHigh=3G, MemoryMax=4G
    │   └── run-*.scope                 one per inline/background job
    └── sr-detached.slice               MemoryMax=12G
        └── sr-job-<id>.service         detach=true units (own 8G MemoryMax)
```

Inline and background jobs are spawned as `systemd-run --user --scope --quiet --collect
--slice=sr-jobs.slice -- <argv>`. The scope is registered and the command is exec'd in place
(same PID), so pipes, pgid and the server's sandbox are unchanged. Classification, audit and
telemetry still see the original command; only the spawned argv is wrapped. Detached units get
`--slice=sr-detached.slice`.

Environment variables:

| Variable | Default | Meaning |
|----------|---------|---------|
| `SHELL_RUNNER_JOB_SCOPE` | `1` | `0` disables the scope wrapper |
| `SHELL_RUNNER_JOB_SLICE` | `sr-jobs.slice` | slice for inline/background scopes |
| `SHELL_RUNNER_DETACHED_SLICE` | `sr-detached.slice` | slice for detached units |

Invalid slice names fall back to the default with a warning.

Fallback mode: if scopes are wanted but `systemd-run` or the user bus is missing, the mode is
`fallback`: one warning is logged and jobs run unwrapped in the server cgroup. At first use a
bounded (5 s) probe scope (`/bin/true`) must succeed. At runtime the mode changes only when
`systemd-run` vanishes (retried once unwrapped, since nothing ran) or a scope fails to register
and a trusted probe (at most once per 60 s) fails too; job output never decides the mode. `shell_health` reports `job_scope: {mode: on|fallback|off, job_slice,
detached_slice}`.

Deploy: `scripts/install-systemd.sh` installs the service, its drop-ins and the three slice
templates (`sr.slice`, `sr-jobs.slice`, `sr-detached.slice`) and reloads the user daemon; then
`systemctl --user restart shell-runner`.

Lifecycle and safety: each scope is named `sr-run-<id>.scope` (description `shell-runner job
<id>`, never the command) and is bound to the server (`BindsTo=`/`After=` its service, found from
`/proc/self/cgroup` or `SHELL_RUNNER_SERVER_UNIT`; omitted with a warning when neither yields a
user-manager `.service`), so stopping the server stops its jobs; jobs left `running` by a previous
server are marked `killed` at startup. Inside the scope a gate waits for the server's go-ahead,
sent only after the scope is registered and the approval guards re-passed. On timeout or kill the
whole scope is SIGKILLed, and the final pipe drain is bounded (5 s). `systemd-run` and
`systemctl` are taken only from root-owned, non-writable `/usr/bin` or `/bin`. The scope sets
`INVOCATION_ID`, which the gate removes again.

Limits: no `IOWeight` (the `io` controller is not delegated to the user manager); host-wide
memory protection needs a root drop-in on `user@1000.service`; `MemoryLow` on the server is
best effort; each scoped job adds about 150-200 ms of latency.

## Sandbox (ProtectSystem=strict)

Detached job units and the service itself run with `ProtectSystem=strict`: the
whole filesystem is read-only except `/dev`, `/proc`, `/sys` and the writable
paths `/tmp`, `/var/tmp` and the runtime dir (`$XDG_RUNTIME_DIR`, needed for the
systemd user bus). Missing paths are tolerated.

**`PrivateUsers=yes` is required.** systemd user managers silently skip
`ProtectSystem=` unless the unit also gets its own user and mount namespace, so
`ProtectSystem=strict` alone leaves `/usr` writable (#82). Side effects inside the
sandbox: other users' and root's uids and gids display as `nobody`/`nogroup`, and
setuid binaries such as `sudo` cannot gain privileges.

**`/home` is NOT sandboxed.** systemd 252 user units silently skip `ProtectHome=`
and `ReadOnlyPaths=` under `/home`, so a sandboxed process can still write there
(#82). Do not treat this as protection for your home directory.

- **Jobs:** the properties come from `src/shell_runner/sandbox_config.py`.
  `SHELL_RUNNER_SANDBOX=0` turns them off for job units only. Extra writable
  absolute paths: `SHELL_RUNNER_SANDBOX_RW_PATHS=/data/a:/data/b` (entries that are
  relative or contain whitespace, `%`, `$` or `\` are dropped with a warning).
- **Service:** the drop-in `scripts/shell-runner.service.d/sandbox.conf` (installed
  by `install-systemd.sh`). Edit its `ReadWritePaths=` to add paths, or remove the
  file to disable. `SHELL_RUNNER_SANDBOX` does not affect the service.
- **`shell_health` `sandbox` field:** `enforced` (this process sees a read-only `/`
  and `/usr`), `absent` (not enforced, e.g. drop-in not installed; a warning is
  logged at startup) or `disabled` (`SHELL_RUNNER_SANDBOX=0`). Checked once at
  startup; it does not change `status`.

## Script and manifest content pinning (#95)

Approvals match on the command text, so a script could be rewritten between approval
and execution. When a prompt is created for a command that runs a script file
(`bash x.sh`, `./x.sh`, `. ./x.sh`, `cat x.sh | python3`, `-c` bodies, wrappers like
`env`/`timeout`/`sudo`, `awk|sed -f`, `python -m localmod`, ...), the script's sha256
is stored on the prompt (`pending_prompts.script_sha256`, paths in `script_paths`). The
approved run re-hashes before executing; a change, a missing file or a newly created
file burns the approval and issues a fresh prompt. Such commands are never promotable:
`approve_template`, `approve_template_global` and `approve_verb` degrade to one-shot.
For a reusable approval bound to the script's content, see `approve_script` below.

- **Best effort, fails closed.** This is static analysis of the command text, not a
  sandbox. Anything it cannot resolve to a literal file (variables, globs, `~user`,
  command substitution, `eval`, `xargs`, an unknown stdin producer, unparseable wrapper
  chains, unknown launchers that name an interpreter such as `ssh host bash`) is
  *unpinnable*: `/approve_pending` refuses `approve_template`, `approve_template_global`,
  `approve_verb` and `approve_script` for it, but `approve_once` still runs it once,
  unbound (no content binding; issue #177). The refusal reads ("script or executable path can't be pinned; rerun with a literal script path or
  executable path"). Deny still works. Directly executed ELF files are pinned by their
  full content hash, including symlink targets, within a separate bounded size budget.
- **Unlisted heads.** Only known launcher heads (`tmux`, `screen`, `script`, `watch`,
  `parallel`, `ssh`, `su`, `runuser`, `chroot`, `unshare`, `nsenter`, `firejail`, `bwrap`,
  `strace`, `ltrace`, `fakeroot`, `busybox`, `trap`, `alias`, `at`, `batch`, ...) are
  unpinnable when an argument names an interpreter/runner. Any other unlisted head is
  unpinnable only when a `-c` / `--command` value is a command string that runs a
  script (`mytool -c 'bash x.sh'`). `mytool python` style commands are an accepted
  residual gap. A bare `.` argument (`ruff check .`) is a path, never the `source` builtin.
- **`systemd-run` is unwrapped**: the inner command is analysed and pinned. Script paths
  resolve under `--working-directory=DIR`, or the caller's cwd with `--scope` /
  `--same-dir`/`-d`. Otherwise a transient service starts in the manager's default
  directory (home or `/`), which is not guessed: relative script operands
  (`systemd-run --user bash x.sh`, `./x.sh`) are unpinnable, absolute ones stay pinned;
  `--working-directory` together with `--same-dir` is unpinnable. Also unpinnable: `-H/--host`,
  `-M/--machine`, any `--on-*` timer, `--timer/path/socket-property`, `-S/--shell`, no
  inner command, an unknown option, or a `-p/--property` outside a resource-limit
  allowlist (`MemoryMax`, `CPUQuota`, `TasksMax`, ...; `ExecStartPre=`, `BindPaths=`, ...
  are refused).
- **`pixi`**: an unrecognised option before the subcommand (`pixi -C dir run x`) is
  unpinnable rather than misparsed.
- **`uv`/`npm`/`yarn`/`pnpm`** now fail closed on unrecognised flags before the script name
  (global and after `run`), like pixi. Flags that change the shell, node binary or config file
  are refused: `--script-shell`, `--shell-mode`, `--node-options`, `--userconfig`,
  `--use-yarnrc`, `--config.*`.
  - **npm** also parses flags after the script name (`npm run build --script-shell=./x`,
    `npm test --userconfig=./rc`), so every flag between the script name and `--` is
    checked against a small allowlist of harmless ones (`--silent`, `--if-present`,
    `--loglevel`, ...); anything else is unpinnable. Arguments after `--` go to the
    script and are not inspected. yarn and pnpm pass trailing arguments to the script and
    are unchanged. `--X=false` is accepted when `--X` is allowlisted (`--audit=false`,
    `--fund=false`); `--no-progress` and `--no-update-notifier` are allowed.
  - **Whole-workspace selection.** npm `-ws`/`--workspaces`/`--include-workspace-root` before
    the script run it in every workspace and are unpinnable (`--workspaces=false` is fine).
    pnpm `-r`/`--recursive` and `yarn workspaces ...` (`foreach`, `run`) are unpinnable.
  - **Workspaces and prefix.** npm `-w`/`--workspace DIR` (anywhere before `--`), pnpm
    `--filter`/`-F DIR` and `yarn workspace DIR ...` pin `<cwd>/<DIR>/package.json` in
    addition to the upward `package.json`; a value that is not a directory with a
    `package.json` is unpinnable. Name-based selectors (`npm -w <name>` when the name is not
    a directory, `pnpm --filter <name>`, `yarn workspace <name>`) are therefore refused:
    workspace names are not resolved to directories. npm `--prefix DIR` pins the manifest
    by a search in DIR (instead of the upward search) and also requires `DIR/package.json`
    to exist.
  - **Install family (#116).** `npm install|i|ci|add|rebuild|pack|publish|version|update|up|
    upgrade|dedupe|link|import` (and the npm aliases), the same yarn/pnpm subcommands, a bare
    `yarn` / `pnpm`, and `bun install|add|...` run package.json lifecycle scripts and fetch
    what the lockfile names. They pin `package.json` and the lockfile (npm `package-lock.json`
    and `npm-shrinkwrap.json`, yarn `yarn.lock`, pnpm `pnpm-lock.yaml`, bun `bun.lock` and
    `bun.lockb`; a missing one is pinned as missing). `--ignore-scripts` still pins. The
    project directory is chosen like a run (`--prefix`/`--cwd`/`--dir`/`-C`, `-w`, `--filter`;
    non-literal values and whole-workspace flags are unpinnable). The family also covers
    `install-test|it|rb|remove|rm|uninstall|un|prune|fetch` (pnpm), npm `uninstall|un|rm|r|
    remove|unlink|prune` and `npm audit fix`, and yarn `remove`; pnpm `recursive|m|multi`
    are unpinnable. **Non-durable (approve once only)**, `npm run` is not affected:
    - a local spec in any dependency-like position of `package.json` (values under any key
      named `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies`,
      `bundledDependencies`, `overrides`, `resolutions`, `patchedDependencies`, or anywhere
      under a top-level `pnpm` object) starting `file:`, `link:`, `portal:`, `git+file:`,
      `./`, `../`, `/` or `~/` (`scripts`, `main`, ... are not scanned);
    - a local positional argument: a path, `.`, a tarball (`.tgz`, `.tar.gz`, `.tar`), or a
      `file:`/`link:`/`portal:` spec, also behind a `name@` alias (`npm i ../evil`,
      `pnpm add link:../e`, `yarn add name@file:../x`). A non-literal argument (`$X`) is
      unpinnable; registry names and versions (`lodash`, `@scope/x@^1`) stay durable;
    - a `workspaces` field in `package.json`, or a `packages:` list in `pnpm-workspace.yaml`:
      member manifests are not modelled, so a workspace-root install is approve-once;
    - a `catalog:`/`catalogs:` entry in `pnpm-workspace.yaml` with a local spec;
    - a lockfile that resolves to local code: a `file:`/`link:`/`portal:`/`patch:` source (or a
      `link: true` entry) in `package-lock.json`/`npm-shrinkwrap.json`, found by a JSON parse,
      or in `yarn.lock`/`pnpm-lock.yaml`/`bun.lock`/`bun.lockb`, found by a line regex; a JSON
      lockfile that does not parse is non-durable too, an oversize one is unpinnable;
    - a remote positional: any URL (`https:`, `git+ssh:`, ...), `#ref`, `.git` or GitHub
      `user/repo` spec (the payload is fetched, not pinned);
    - `-g`/`--global`/`--location=global`: the payload goes to the global prefix.

    npm accepts any unique prefix of a command name: a prefix of an install-family name
    (`uninst`, `inst`) is pinned as an install, one of `exec`/run names (`exe`, `tes`, `ru`)
    like that command, and one of an exec-like name (`ini`, `cre`, `expl`, `ex`) is unpinnable.

    An unparseable `package.json` is unpinnable. Lifecycle script bodies
    (`postinstall: node x.js`) are not parsed, as for `npm run`: only `package.json` is pinned.
  - **Exec-like subcommands** that run arbitrary code are unpinnable: `npm init|create|innit|
    explore|edit`, `yarn create`, `pnpm create`, `bun create`, `bun pm ...`.
  - **Project config companions.** Run and install commands also pin, in the directory
    holding `package.json` (and each selected member) **and every ancestor up to the
    repository root**: npm `.npmrc`; yarn `.yarnrc.yml`, `.yarnrc`, `.npmrc`; pnpm `.npmrc`,
    `pnpm-workspace.yaml`, `.pnpmfile.cjs`, `.pnpmfile.mjs`; bun (install) `bunfig.toml`
    (a `preload` key in it, at any level, makes the command unpinnable: #127);
    installs also pin each level's lockfile and `package.json`. Missing ones are pinned as
    missing. The walk goes up from each anchor to and including the first directory with a
    `.git` (file or directory), stops before `$HOME` (never pinning it or anything above) and
    at the filesystem root, and covers at most 8 levels; with no stop in that range, or with an
    anchor that is `$HOME` or above it and has no `.git`, the command is unpinnable. Files these
    configs name are pinned as scripts (never reusable by rules; a path is resolved with the
    directory part's `realpath`; a relative path is pinned against the config file's directory
    and against each package directory, since the lifecycle process runs there; a directory
    target is unpinnable):
    - `.yarnrc.yml` `yarnPath:` / `plugins:` paths, `yarn-path` in `.yarnrc`; a BOM or an
      indented first key makes `.yarnrc.yml` unpinnable;
    - every `.npmrc` (any tool; ini, `;`/`#` comments, quoted values): `script-shell`,
      `onload-script`, `git` and `shell` (path-like values; bare names are PATH lookups);
      `node-options` loaders (`--require`/`-r`/`--import`/`--loader`/`--experimental-loader`,
      `--flag=x` or `--flag x`: literal paths are pinned, bare module names and non-literal
      values are unpinnable); `pnpmfile=` / `global-pnpmfile=` for pnpm. `globalconfig`,
      `userconfig` and `prefix` are unpinnable, as is a non-literal exec value or an
      unparseable file (section headers, bad quotes);
    - `pnpm-workspace.yaml` top-level `pnpmfile:` (literal path pinned, otherwise unpinnable;
      a BOM or an indented first key makes it unpinnable, as for `.yarnrc.yml`).

    A non-literal value, an oversize file, or a config outside the supported subset (anchors,
    aliases, flow or block scalars, several documents) is unpinnable. Rules approved for
    npm/yarn/pnpm before this change lack the companions in their stored map and prompt once
    to be re-approved. Residual: user and global config (`~/.npmrc`, `~/.yarnrc.yml`),
    configuration above the repository root or `$HOME`, `catalog` entries and `packages` of a
    run (only installs are made non-durable), and lifecycle script bodies are not pinned.
  - **uv path-valued options.** `--python`/`-p` and `--with` whose value looks like a path
    (contains `/`, or starts with `.` or `~`) pin that file; a directory or missing path is
    unpinnable. `--find-links`/`-f` and `--with-editable` treat any value as a path.
    `--with` also does so for a value ending in `.whl`, `.tar.gz` or `.zip`, or naming an
    existing entry in the working directory. `--with-requirements`, `-c`/`--constraints`,
    `-b`/`--build-constraints`, `--overrides` and `--config-file` always name a file: it is
    pinned (unpinnable if missing). Versions and package names that do not exist on disk
    (`3.12`, `requests`) are unchanged. `uv run -m MOD` / `--module MOD` is treated as
    `python -m MOD` (the local module is pinned). `uv run` also pins a `uv.toml` that sits
    next to the `pyproject.toml` it finds, and the `uv.toml` of a `--directory`/`--project`
    directory. Also allowed: `--no-install-project`, `--no-install-workspace`,
    `--no-install-package PKG`, `--no-sources`, `--inexact`, `--verify-hashes`.
  - `uv --script`/`-s` is boolean: the next operand is the script (pinned); later options
    belong to the script. `--index`, `--default-index`, `--index-url`/`-i` and
    `--extra-index-url` (also `NAME=URL`) with a local path or `file:` URL make the command
    non-durable (a regular file is pinned instead); `--find-links file:...` likewise.
  - **uv and pip install/build family (#116).** Every other uv subcommand is handled:
    - `uv sync|lock|build|add|remove` pin `pyproject.toml`, `uv.toml`, `uv.lock`,
      `setup.cfg`, `.python-version` and `setup.py` (a script) at the project directory and
      every ancestor up to the repository root (the first `.git`, never `$HOME` or above;
      no such root within 8 levels is unpinnable). A missing file hashes as MISSING, so
      creating one changes the pin. `uv build SRC` anchors on `SRC`. `uv venv` pins the
      config and `.python-version`. `uvx` / `uv tool run` and `uv pip` pin the config files.
    - `uv tree|export|version` lock and sync like `uv lock` unless `--frozen`, so they take
      the same pins and rules (only `--frozen` is passive). `uv run` (unless `--no-project`
      or `--script`) also pins `uv.lock`, `setup.cfg`, `setup.py` and `.python-version`, and
      applies the `[tool.uv]` / `uv.lock` / dependency scans and the build-code rule below.
      A `.python-version` value containing `/` or starting with `.`/`~` is an interpreter
      path and is pinned as a script (MISSING while absent); a version request (`3.12`,
      `cpython-3.12.1-linux-x86_64-gnu`, `>=3.11`) stays covered by the file's own pin; any
      other text is unpinnable.
    - **In-tree build code (non-durable).** `uv sync|lock|build|add|remove|tree|export|version`
      and `uv run` (not `--no-install-project`, `--no-project`, `--script`, `--frozen` on the
      read-only commands) are non-durable when the project root (the nearest directory with a
      `pyproject.toml`/`setup.py`) has a `setup.py`, `build.rs`, `CMakeLists.txt` or
      `meson.build`, `[tool.hatch.build.hooks.*]`, `[tool.hatch.build.targets.*.hooks.*]`,
      `[tool.hatch.metadata.hooks.*]`, `[tool.setuptools]` `cmdclass`/`ext-modules`, a
      `[tool.setuptools.dynamic]` `attr`, `[tool.pdm.build]` `setup-script`/`run-setuptools`,
      `[tool.poetry]` `build`, `[tool.scikit-build]` or `[tool.maturin]`. `build.rs`,
      `CMakeLists.txt` and `meson.build` are pinned (MISSING while absent), so creating one
      changes the pin. Virtual projects (`[tool.uv] package = false`, or no `[build-system]`
      and no `package = true`) are exempt. Plain hatchling, setuptools, flit_core, uv_build,
      pdm-backend and poetry-core projects stay durable.
    - `uv pip install|sync|compile`, `pip`/`pip3`/`pip3.12`/`python -m pip
      install|download|wheel` pin `-r`/`-c`/`-b`/`--overrides` files and follow nested
      `-r`/`-c` lines (resolved against the directory of the referencing file as named, not
      its symlink target); a local directory argument or `-e DIR` pins `DIR/pyproject.toml`,
      `setup.cfg`, `setup.py`, `build.rs`, `CMakeLists.txt` and `meson.build`. A `-r`/`-c`
      operand named `pyproject.toml`/`*.toml`, `setup.cfg` or `setup.py`, at any nesting
      level, is project metadata: non-durable. Requirements parsing follows pip: a comment
      line is never continued by a trailing `\`; a UTF-8 BOM is stripped; a declared
      `coding:` comment in the first two lines, or non-ASCII text before the first option, is
      unpinnable. `pip config` is passive only for `list|get|debug` (edit/set/unset are
      unpinnable); `pipx`, `py -m ...` and `python -m build|pipx` are unpinnable. Passive
      `uv pip list|show|freeze|check|tree --python X` and `uv python find X` pin or refuse X.
    - **Non-durable (approve once)**: a local path, `.`, archive, `file:`/URL/git argument,
      `-e`/`--editable`, `--with`/`--from` of such code, `uv tool install|upgrade`,
      `--system`, `--target`, `--prefix`, `--root`, `--user`, `--break-system-packages`,
      `--all-packages`/`--package`; a requirements file naming local code, `-e`, or a local
      or `file:` index/find-links; `uv.toml` or `[tool.uv]` with a local index/find-links,
      `sources` with `path`/`git`/`url`/`workspace`, or `workspace.members`; `pyproject.toml`
      with `[build-system] backend-path`, local `requires`, or a direct-reference dependency;
      a `setup.py` project without a `[build-system]` table; a `uv.lock` with a path,
      directory, editable (other than `.`), git, URL or local-registry source, or one that
      does not parse; a dependency table at any depth (`*dependencies*`,
      `dependency-metadata`) naming local code or a URL; `[tool.uv.pip]` / `[pip]`
      `system = true`, `break-system-packages = true`, `target` or `prefix`. A
      `python = "./path"` setting is pinned as a script.
    - **Unpinnable**: an unknown flag or subcommand, a non-literal value, an unreadable,
      non-UTF-8, unparseable or oversize (8 MiB) `uv.toml`/`pyproject.toml`/requirements file.
    - Passive (nothing pinned): `uv python|cache|self|help|format|init`, `uv tree|export|
      version --frozen`, `uv pip list|show|freeze|check|tree|uninstall`, `pip list|show|
      freeze|check|uninstall|cache|debug|help|inspect`, `pip config list|get|debug`.
    - Residual: user/global config (`~/.config/uv/uv.toml`, `/etc/pip.conf`,
      `$VIRTUAL_ENV/pip.conf`) and the contents of a `backend-path` directory are not
      pinned. Rules approved for `uv sync` etc., and for `uv run` rules approved before this
      change, have no pins for the new files and prompt once more (the D5 one-time
      re-approval).
- **Not a boundary.** The security boundary is the approval itself plus the systemd
  sandbox (see above). Pinning narrows the approve/execute gap; it does not contain
  what an approved script does.
- **Residual TOCTOU.** The hash is taken just before dispatch and the shell opens the
  file afterwards; a swap in that window is not detected.
- **Runner rules are bound to the manifest they were approved for.** `make`, `pixi run`,
  `uv run`, `npm run|test` and `yarn`/`pnpm` run-style commands stay promotable, but a
  template/verb rule records the hashes of the makefile / manifest the approver saw
  (`manifest_pins`). The rule is honoured only while the current manifest(s) match;
  after an edit, or in another project, the command prompts again, and approving that
  prompt with `approve_template`/`approve_verb` adds the new hash to the rule (the
  earlier ones stay covered). Rules created before this change carry no hashes and need
  one re-approval. A runner that also runs a script (`uv run x.py`, `pixi run bash x.sh`)
  is non-promotable. Residual: the manifest is hashed at classification time, not at
  dispatch (same TOCTOU window as above).
- **Env-var code loaders are non-durable (#98).** A command that sets `BASH_ENV`, `ENV`,
  `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`, `NODE_OPTIONS`, `RUBYOPT`, `PERL5OPT`,
  `PERL5LIB`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `NODE_PATH`, `RUBYLIB`, `PYTHONUSERBASE`,
  `GEM_PATH` or `LD_AUDIT`, or (#116) a package-manager variable (any `UV_*`, `YARN_*`,
  `PNPM_*`, `PIP_*`, `COREPACK_*`, `PIXI_*`, `npm_config_*` (case-insensitive), or exactly
  `VIRTUAL_ENV`, `CONDA_PREFIX`, `XDG_CONFIG_HOME`; only `UV_NO_PROGRESS`,
  `PIP_DISABLE_PIP_VERSION_CHECK`, `PIP_NO_INPUT` and `npm_config_loglevel` are exempt),
  or a `PATH` with a `.`, empty, relative, non-`$PATH` expanding
  (a single-quoted or backslash-escaped `$PATH` is a literal and counts as unsafe),
  `/tmp`, `/var/tmp`, `/dev/shm` or working-directory component, via an inline prefix,
  `env`, an earlier `export` / `declare -x` in the same line (`declare`, `typeset`,
  `local` and `readonly` of these names count even without `-x`), or a `make` operand
  (`NAME=`, `+=`, `:=`, `::=`, `?=`, `!=`), is approvable with `approve_once` only.
  `set -a` / `set -o allexport`, and `read`, `printf -v` or `mapfile` / `readarray`
  writing one of these variables or `PATH`, are non-durable too. Such a command is never
  matched by an existing template/verb rule, always prompts (its tier is raised to at
  least `approve_once`, never lowered, `deny` untouched), and `approve_template`,
  `approve_template_global` and `approve_verb` degrade to one-shot (the response names
  the variable). The decision path carries a `non_durable:` note. It stays pinned
  (not unpinnable).
- **Preload files, include dirs, inline imports, `--env-file` (#98).** Detected: `node -r` /
  `--require` / `--import` / `--loader` / `--experimental-loader` and `ruby -r` with a path
  (`./x`, `../x`, `/x`) pin that file (also after `-e CODE` for node, ruby and perl; `ruby
  -C DIR` resolves paths inside DIR). A bare `node -r pkg` or `require('pkg')` (not a Node
  builtin) resolves through `node_modules` and is non-durable, as are `perl -I` / `-Mlib=`
  and `ruby -I` (like `PERL5LIB` / `RUBYLIB`). Inline code (`python -c`, `node -e`, `ruby
  -e` incl. `load`, python heredocs on stdin) pins the local files it imports; stdlib and
  site-packages imports add nothing. `uv run --env-file F` pins F and scans all of it (over
  8 MiB: unpinnable); a loader variable or unsafe `PATH` inside is non-durable.
  Fail closed (unpinnable): an unknown `cd`/`pushd` target or non-literal `ruby -C` before
  inline code that imports; unparseable or shell-expanded python code with an `import`
  (`$` / backticks count only where the shell expands them: not inside single quotes, after
  a backslash in double quotes, in double quotes when the `$` is not followed (after any
  backslash-newline continuations) by a name character, digit, `{`, `(`, `[` or one of
  `@ * # ? - $ !` -- any other `$`, such as a regex `$` anchor, is literal -- or in the body of a quoted-delimiter heredoc); inline code
  using `$'..'` quoting (escapes decoded by the shell); a node `require(`/`import(`
  argument that is not one plain literal; and any `xargs` whose command is a runner (make, pixi, uv, npm, yarn, pnpm), an interpreter or a
  wrapper (`nice`, `env`, `timeout`, ...) around one. `xargs env VAR=... cmd` is still
  checked for loader variables. Not detected: `importlib` / `__import__`, namespace
  packages, `.so` / `.pyc` modules, `package.json` `"main"` resolution. Also not covered
  (#116): here-strings, `echo ... | python`, perl/php `-e` code, and `python -c "$CODE"`
  without a literal `import`. Best-effort static analysis (`ast` for python, patterns for
  node/ruby).
- **More interpreters (#98).** Pinned like the ones above, including `/path/to/` heads:
  `pypy*`, versioned `perl5.x`/`ruby3.x`/`php8.x`/`lua5.x`, `gawk`/`mawk`/`nawk`, `csh`/`tcsh`
  (script file only; any `-c` body is unpinnable), `tclsh`/`wish`/`osascript` (file operand;
  any option is unpinnable), `lua`/`luajit` (`-e` literal `require`/`dofile`/`loadfile`,
  `-l mod`; a module is searched as `mod.lua` and `mod/init.lua`, never as the bare name),
  `Rscript` (`-e` literal `source`/`sys.source`; `./.Rprofile` unless `--vanilla`/
  `--no-init-file`, `./.Renviron` unless `--vanilla`/`--no-environ`), `php` (`-r` literal
  `require`/`include`, `-d auto_prepend_file=`/`auto_append_file=` with spaces/quotes
  normalised, `-c FILE` of any name or `-c DIR` pinning `php-cli.ini` before `php.ini`; a
  config that sets `auto_prepend_file`/`auto_append_file`/`extension`/`zend_extension` to a
  value is unpinnable), `gawk -i`/`--include` and `@include "file"` (followed recursively in
  `-f`/`-E`/`--exec` files and `-e`/`--source` text, cycle-safe, depth 16, whole files only;
  one traversal budget per command across all awk calls: 32 files, 64 MiB, 256 include names,
  over it the command is unpinnable), `bun` (file, `bun run FILE`, `-e`, `--preload`,
  `./bunfig.toml` on every path; `bun run NAME` and `bun run FILE` pin `package.json`; local
  imports and preloads pin every TypeScript/JavaScript/JSON candidate bun may resolve),
  `deno run FILE` /
  `deno eval` / `deno run -` heredocs (`--config`, `--import-map` pinned). Fail closed:
  `go run`, `go test`, `go generate`, test runners (`deno test`/`bench`, `bun test`), `bun exec`, a
  `preload` key in the pinned `bunfig.toml`, `deno task` and other deno subcommands that run
  code, remote deno specifiers, any flag before a deno/bun subcommand or script,
  `gawk -l`/`@load` and any gawk long
  option outside the exact known full spellings (abbreviations such as `--loa=` are
  refused; gawk/mawk `-W opt[=val]` is read as `--opt[=val]` and gets the same checks), `php -d extension=`/`zend_extension=`/`-z` and any php `--long` option other
  than `--version`/`--help`/`--info`/`--modules`/`--ini` (php keeps parsing options after
  `-r CODE` / `-f FILE`, so trailing ones are checked too), here-doc /
  here-string scripts for `csh`/`tcsh`/`tclsh`/`wish`/`osascript`, `xargs` or a launcher
  (`watch`, `ssh`, ...) around `go` or an awk, inline lua/R/php code containing shell
  expansion, and R `source` / php `include`/`require`/`auto_prepend_file` operands that are
  URLs or stream wrappers (`http:`, `phar:`, `data:`, `php:`, `file:`, ...), and inline code
  that loads a native library (lua `package.loadlib`, R `dyn.load`/`library.dynam`, php
  `dl`), a lua `require` name containing `=`, and search-path changes in inline code (lua
  `package.path`/`cpath`, php `set_include_path`/`ini_set include_path`, R `.libPaths`,
  `parse(file)`, `do.call(source)`). Non-durable (approve-once only, never reusable): any
  option after `bun run` that changes the config/working directory (`--cwd`, `--config`,
  `--env-file`, `--tsconfig-override`) or is unknown (nothing is pinned for such a command),
  any bun command run where a dotenv file exists in the working directory (`.env`,
  `.env.local`, `.env.<name>`, `.env.<name>.local`; bun loads them on its own, their values
  can set loader variables, and they are not parsed; with none present nothing changes),
  `luajit -j`/`-O`, `LUA_*`, `R_PROFILE*`, `R_ENVIRON*`,
  `R_LIBS*` (also when set in a pinned `./.Renviron`), `PHPRC`, `PHP_INI_SCAN_DIR`,
  `php -d include_path`, `AWKPATH`, `AWKLIBPATH`, `BUN_OPTIONS`, `PERL5DB`, `TCLLIBPATH`,
  `TCL_LIBRARY`, `TK_LIBRARY`. Not covered: `go vet -vettool`, `go tool`,
  `go build -toolexec` and `go test -exec` (the latter is refused as `go test`; the others
  keep their previous outcome), `npx`/`bunx <pkg>` package code, `$HOME` startup files (`~/.cshrc`,
  `~/.Rprofile`), and dynamic loading the literal scans cannot see; deep config modelling
  (`bunfig.toml`, `.Renviron`, php.ini contents beyond the checks above) is tracked in #127;
  for `bun install`/`bun add` a `preload` key in any `bunfig.toml` on the ancestor walk is
  unpinnable (literal preload targets are not pinned as scripts).
  Deno config discovery is not modelled (#128): an upward-discovered `deno.json`/`deno.jsonc`
  and the import map it names are not pinned (an import map can redirect a local import for
  `deno run`/`deno eval`), and `deno lint` with `lint.plugins` in the config runs plugin code
  that is not pinned; only an explicit `--config`/`--import-map` is.
- Per command at most 32 files / 64 MiB are hashed; only regular files are hashed
  (directories, FIFOs and devices are unreadable and refused at approval time).

## Persistent script approvals: `approve_script` (#153)

`approve_once` binds one run to the script's sha256 (except for an unpinnable prompt, whose
single run is unbound). `approve_script` makes that binding
reusable: the banner's Script action (`POST /approve_pending` with
`decision="approve_script"` on the decision socket) runs the prompt once (exactly
like `approve_once`, so the waiting agent proceeds) **and** stores a rule in
`script_approvals`. A later run auto-executes (as `AUTO_CAPPED`, tier 2) when both parts of
its key match:

- **Key:** the prompt's normalized template plus the content pin of the script file(s)
  the command runs: the `{realpath: sha256}` map, which must equal the stored
  `script_paths` **exactly** (the combined `pin_sha256`, the "folder pin digest", is kept
  for indexing and display). The rule is not "any `bash <path>`": the script, its
  same-type siblings in the folder (the suffixes depend on the interpreter) and the files it
  loads are pinned, and an edited, added or removed pinned file prompts again. Other files
  in the folder are not pinned. Every surface that shows a script approval (banner confirm
  dialog, UI pending and revoke pages, `shell_list_script_approvals`) lists one
  `<realpath>  sha256 <short12>` line per pinned file (full digest on hover; "pinned absent"
  for a path pinned as absent; at most 10 lines, then "+K more") next to the folder pin
  digest, and pinned symlinks separately as `link <path> -> <target>`. The pending page
  shows the pin snapshot taken with the prompt, which is exactly what Approve script binds.
  The same content at another path, or the same `./x.sh` run from another cwd (another
  realpath), never matches. Different arguments or flags give a different template and
  prompt again; changed script content or another script path prompts again
  (`approval_rule_outcome = script_changed` in `shell_audit`). The prompt's `why` says which:
  "not approved: content changed since approval #N (a.sh)" when a pinned path has other
  content, or "not approved: different script path (approved #N covers a.sh)" when only the
  paths differ (the generic "script changed since approval" text remains when the
  difference cannot be computed; it is only said when the template has rules).
  `shell_classify` previews this read-only (`script_approval`: `would_auto_run`,
  `script_changed` or `unknown`, plus `script_approval_id`). The preview is advisory:
  `would_auto_run` means a rule matches the current script, not that `/execute` will run it
  (an unspent one-shot grant for the same call is consumed first and needs its `wait_secret`;
  `detach`, a later cap or ban, or a pre-spawn re-check can still refuse). A denied, banned or
  bad-cwd command is never previewed. It reads at most 16 rules, 8 MiB and 2 s of work; past
  that it reports `unknown`. The banner note reads "script changed since #N: a.sh" or
  "different script than #N: b.sh". Approving the new content adds a second rule.
- **What is bound, and what is not.** Bound: the script path(s) (realpath) + their
  content (sha256) + the argument template. **Not bound:** values the template collapses
  (numbers, paths and similar arguments are replaced by placeholders, so `./x.sh 1` and
  `./x.sh 2` share a rule) and files the script itself sources or runs (see Known limits).
  For `rattler-build`, the value of `-m`/`--variant-config` becomes `<variant_cfg>` when it
  is a plain relative `.ci_support/<name>.yaml` (no `..`, no `$`), so every lane shares one
  rule. It is not a path placeholder: it can only name a file in `.ci_support/`, so the
  template stays reusable. Absolute or `..` paths keep their usual placeholders.
  Likewise the value of `-r`/`--recipe` becomes `<recipe_cfg>` when it is a plain relative
  `recipes/<name>/recipe.yaml|yml` or `recipe/recipe.yaml|yml` (single-segment name, no glob,
  `..`, `$` or symlink escape), so every package shares one template. **Trust note:** a
  Template approval containing `<recipe_cfg>` trusts full builds (the recipe's build script
  runs) of ANY recipe under `recipes/`. `--render-only` runs stay auto-approved. For
  per-recipe pinning use `approve_script`: for `rattler-build build -r <recipe>` it also pins
  the recipe directory (every regular file regardless of suffix, recursive; VCS and cache
  directories excluded), resolved per invocation from the actual `-r` value. An unchanged
  directory runs without a prompt; any changed, added or removed file prompts again
  ("different script"), and another package is not covered. A recipe directory over the
  folder-pin caps (200 files / 5 MiB) cannot be pinned, so no durable approval is recorded.
  Symlink rule (fail closed): `<recipe_cfg>` is only produced when the recipe directory and
  `recipe.yaml` are not symlinks that redirect elsewhere; `recipes/a/recipe.yaml` linking to
  `recipes/b/recipe.yaml`, or `recipes/a` linking to another dir, keeps the raw path. The
  recipe-dir pin does NOT cover local `source: path:` trees outside the recipe directory, or
  `-m <variant_cfg>` files under `.ci_support/` (accepted trust, same as #236).
  For `codex-available`, the token right after `--mark-failed` becomes `<codex_reason>` only
  when it is quoted and its whole value matches `^(auth|quota|rate):[A-Za-z0-9 _.,:/=+-]{1,200}$`;
  any other token stays `<arg>`. The T2 rule is keyed on the trusted basename (an absolute path
  in a trusted bin dir collapses to it; a `~/` form does not) and is not pinned to a sha (the
  catalog has no sha pinning).
- **Environment.** A command with any env-assignment prefix on any segment
  (`FOO=1 ./x.sh`, `PATH=/tmp/x:$PATH stale-artifacts.sh`, `PATH=...; tool`) or an
  `env`/`exec`/`command`/`sudo`-style head or builtin that changes the environment or
  command resolution (`export`, `hash`, `alias`, ...) can change which file runs while the
  template stays the same. The check fails closed: a wrapper chain that is not fully seen
  through to a plain command (`flock -c '...'`, `xargs`, `find -exec`, `parallel`, `eval`,
  `watch`, `bash -c`/any interpreter `-c`) is refused as well. Sourced env files are pinned
  only when sourced directly in the command. Such commands are never script-approvable
  (HTTP 400) and are never matched against existing rules.
- **Scope:** global, every agent (no agent id is stored), every cwd in which the command
  yields the same template and resolves to the same file(s).
- **Expiry:** none. A rule stays valid until the content changes or it is revoked.
- **Bare and user-tool-dir heads.** A command such as `stale-artifacts.sh` (a bare name,
  or a path inside a trusted bin dir) emits no script reference for `approve_once`. For
  `approve_script` only, the head is resolved the way the spawned shell resolves it (the
  executor's child `PATH`) and pinned if the file is in one of the configured user tool
  dirs (`SHELL_RUNNER_EXTRA_PATH`, default `~/.pixi/bin`, `~/.local/bin`, `~/.cargo/bin`,
  `/opt/conda/bin`; the last is a default only when it and its parents are root-owned and
  neither group- nor world-writable, otherwise it is skipped; setting the variable
  replaces this whole list, so include any you still want) and its realpath is a regular file outside `/usr`, `/bin`, `/sbin` and `/lib*`. System
  binaries (`ls`, `curl`, a `~/.local/bin` symlink to `/usr/bin/...`) and the server's own
  environment are never script-approvable. The `approve_once` pin and the classification
  are unchanged.
- **Trusted PATH dirs (issue #157).** Executables found in a PATH dir that is not trusted are
  never pinned, so `approve_script` is **refused** (reason `spawn PATH contains untrusted
  dir(s): ...`) whenever the child's PATH holds such a dir. Trusted: the system bin dirs, dirs
  whose whole chain up to `/` is root-owned and not group/world-writable (e.g. `/usr/games`),
  the configured `SHELL_RUNNER_EXTRA_PATH` dirs (even if missing), the server's own env bin
  (derived from the running interpreter: `dirname(realpath(sys.executable))` and
  `<sys.prefix>/bin`) and a revocable DB list (compared by realpath; an entry reached through a
  symlink the server uid could repoint is untrusted). Adding to the DB list is human-only
  (#183), deliberately not an MCP tool: `POST /extra_path_dirs` (`path`, `reason?`,
  `prompt_id?`) on the decision socket (the banner's "Trust PATH dir"); the dir must be absolute, existing, not under
  the prompt's cwd, and neither it nor any parent may be world-writable, group-writable (except
  by the owner's private group) or owned by anyone but root or the server user;
  `prompt_id` re-pins that pending prompt. `shell_list_extra_path_dirs` (`GET /extra_path_dirs`)
  lists; revoking is human-only, `POST /extra_path_dirs/revoke` on the decision socket
  (`shell_revoke_extra_path_dir` refuses; revoking bumps the rule epoch). The DB is read on every check, so another
  server on the same DB sees changes without a restart; a read failure treats the DB dirs as
  untrusted. `shell_get_pending` shows `untrusted_path_dirs`; the banner offers "Trust PATH
  dir" for such prompts. Executables in a trusted dir are pinned like the configured ones,
  whether found through PATH or named by absolute path (also under `xargs`). A stored dir is
  re-validated on every check with the add rules (plus: a POSIX ACL on the dir or a parent
  counts as writable by others); one that became unsafe is untrusted again (logged). A PATH
  entry is walked component by component, symlink targets included: any symlink in a dir the
  server uid can write, or a `..` in the entry, makes it untrusted. A symlink repointed after
  the check but before the spawn is a TOCTOU window that the stored script copy (below) does not cover (#158).
  *Trust boundary:* like every decision, trusting or revoking a dir is human-only and
  peer-authenticated (see [Human-only decisions](#human-only-decisions-183)); an HTTP caller
  on TCP gets a 403 whatever identity it claims.
  *Rolling deploys:* servers between #154 and #157 do not implement the PATH rule. Upgrade or
  drain every instance sharing the DB before relying on #157.
- **Refused, never downgraded** (HTTP 400, nothing recorded): a command with nothing to pin,
  an unpinnable or unreadable script (the #95 guard answers 403), `detach=true`,
  path-guarded (redirect outside the cwd, broad search), non-durable (#98 env loaders) or
  sentinel (#117) commands, a command the current catalog denies, and a script whose
  content changed between the prompt and the decision ("script changed").
- **What it never lifts:** deny (T0, user `[[deny]]` rules, protected paths), path-guarded
  commands, detached runs and the agent cap (an agent capped below `AUTO_CAPPED` still
  gets a prompt). The rule is looked up only after those checks; the template is queried
  first and the command is hashed only when a rule exists for it. The pin is re-checked
  right before dispatch, as for `approve_once`; a change in between means no run and a
  prompt. The run is recorded in `shell_calls` with `approval_rule_kind = script` and the
  rule id.
- **List and revoke:** `shell_list_script_approvals` (HTTP `POST /script_approvals`,
  `include_revoked` optional) returns `id`, `template`, `paths`, `pins` (`{realpath: full sha256}` per
  pinned file, capped, `pins_omitted` counts the rest), a short `sha256` (the folder pin
  digest over all of them), `created_at`, `approved_by`, `source_prompt_id`, `revoked_at`. Like `POST /pending`,
  the list endpoint is **unauthenticated** (keep the server bound to `127.0.0.1`).
  Revoking is human-only: `POST /script_approvals/revoke` (`id`, `reason?`) on the decision
  socket (`shell_revoke_script_approval` refuses; see the interim revoke path in
  [Human-only decisions](#human-only-decisions-183)); the revocation is recorded in `rule_revocations` (`rule_kind = script`,
  `cause = revoked`) and shows in `shell_audit mode=revocations`. **Denying or
  re-deciding the source prompt** (any later decision on it) **revokes its rule**; a
  re-approval of the same key replaces the older row (`cause = replaced`). Revoked rows
  are kept, with `revoked_at` set.
- **Stored script copy (#158, #160).** Between the hash and the run an agent with the server's
  uid could swap the file, and no file mode or `/dev/fd` trick prevents that. For the simple
  shapes the server therefore never lets the interpreter open the original. *The store:*
  `approve_script` copies the verified bytes into `script-store/` next to the database
  (`$SHELL_RUNNER_DB`'s directory, already writable under the systemd sandbox), a `0700`
  directory. An entry is named by the sha256 the rule pins plus the original's extension
  (`<sha256>.py`), written atomically (temporary file, fsync, re-hash, `chmod 0400`, rename,
  directory fsync) from bytes checked against the pin, never from a re-read after hashing. If
  the copy cannot be written the approval is refused (HTTP 400). *Every run* of such a rule
  reads the entry once into a `memfd` sealed against write, grow, shrink and further sealing,
  re-hashes the sealed bytes against the pin and executes that immutable in-memory copy, passed
  to the child as an inherited fd (`decision_path` gets `SEALED`). A rewrite of the entry after
  that check cannot change what the main process runs. Where `memfd_create` or sealing is not
  available the run is refused like any other store failure. A missing entry (a rule
  approved before the store existed, a wiped store) is re-created from the original only if
  the original still hashes to the pin; otherwise it is a pin trip (below). An entry that does
  not hash to its name was tampered with: the run is refused (exit -4, logged as an error)
  and the rule is kept; delete the entry to have it re-created from a matching original. A
  transient I/O error on the store refuses the run the same way. *Eligible:* one simple command
  of literal words (no expansion, operator, redirect, compound form, assignment or wrapper)
  that is `./x.sh` / `/abs/x.sh` with a `#!` line naming bash, sh, python or python3 (directly
  or via `/usr/bin/env NAME`; at most one option word: `-e`-style for a shell, flags from
  `-BEIOPSbqsuv` for python), `bash|sh x.sh args...`, or `python|python3 [FLAGS] x.py
  args...` with only such flag words; the interpreter resolves to a trusted dir (#157). A
  shell script must be the only file in its pin (no sibling or sourced file) and have no
  self-location (`$0`, `BASH_SOURCE`, `dirname`, `readlink`, `realpath`, `/proc/self`,
  `/dev/fd`, a `source`/`.` of a non-absolute path). *Shell* scripts run as `interpreter
  [OPTION] /dev/fd/N args...`, so `$0` is `/dev/fd/N`. *Python* scripts run as `python [FLAGS]
  -c BOOT`: the bootstrap reads the code from the inherited fd, compiles it with the entry's
  path as file name and executes it in a fresh `__main__` module (`__file__` = the store
  entry; `__spec__`, `__loader__` and `__cached__` None, as `runpy` sets them).
  `multiprocessing` spawn / forkserver children (`ProcessPoolExecutor`, joblib, ...) therefore
  re-run the store entry, never the original; `sys.argv[0]` is the original path (argparse
  `prog` is unchanged), and `sys.path[0]` is the original's directory (none with `-I`/`-P`),
  so sibling imports keep working. Sibling modules
  are *not* in the store: they are read from disk, covered by the pin guard only
  (detect-only). *Garbage collection:* entries no unrevoked script rule pins are deleted when a
  rule is revoked (by `POST /script_approvals/revoke`, a deny or re-decision, or the pin guard)
  and at server start; rules with the same digest share one entry. *Everything else* stays
  detect-only as before (pre-spawn, post-spawn and exit re-checks); nothing loses
  approvability. *Auto-revoke:* the original is still hashed on every run: when the pin guard
  finds a pinned file changed (any run, from the store or not, inline, background or
  diverted), or a missing entry cannot be re-created because the original no longer matches,
  the run fails with exit -4 and the matched rule is revoked (`cause = revoked`, approver
  `shell-runner:pin-guard`, reason `pin_guard_tripped`; `decision_path` gets
  `PIN_CHANGED_RULE_REVOKED`), so an edited script needs a new approval. *Residuals:* commands
  run as the server's uid, so they can write the store. The main process is safe (it runs the
  sealed in-memory copy), but Python spawn / forkserver children re-read the store entry from
  disk, so a same-uid command could swap the entry in that window: tamper-evident (re-hashed
  before each run), not tamper-proof. A follow-up issue tracks making the store read-only to
  spawned commands. Files the script reads from disk (siblings, anything it
  opens or sources) are detect-only at best, and a same-uid `ptrace` of the interpreter can
  still alter what runs.
- **Banner:** the "Script" action (after a confirmation dialog that states what is and
  is not bound) appears only on prompts with a usable script pin (`script_pinned` in
  `shell_get_pending`).
- **Known limits.** Only the files the command names are bound: files a script itself
  sources, `exec`s or runs are **not** pinned, so an unchanged script that calls a changed
  helper still auto-executes. The approver identity is self-reported
  ([#29](https://github.com/Claire-s-Monster/shell-runner/issues/29)). The residual
  TOCTOU window of #95 applies.
- **Migration.** Older databases gain the `script_approvals` table and the
  `pending_prompts.script_approval_sha256` column at startup. Since SQLite cannot alter a
  CHECK constraint, an older `rule_revocations` table is rebuilt once with the new rule
  kind and causes (rows, ids and the AUTOINCREMENT sequence are kept, so ids are never
  reused).
- **Rollback is unsafe** once the new rows exist. After deploying this version, do not
  roll back to an older server once any `rule_revocations` row has `rule_kind = 'script'`
  or `cause = 'revoked'`: the older server's schema and code do not know these values
  (its CHECK constraints reject them and its audit queries misreport them), and it
  ignores `script_approvals` entirely.

## Audit trail: approver columns, retention, `shell_audit`

**Approver columns.** Every approve *and* deny decision stores the approver on
the `pending_prompts` row (`approver_agent_id`), and on the `template_approvals` /
`verb_approvals` row it creates or replaces (`approved_by`). Older databases gain
these nullable columns automatically at startup. Since #183 the approver is the
kernel-authenticated decision surface (`banner` or `ui`, see
[Human-only decisions](#human-only-decisions-183)); rows written before that hold
the self-asserted id of the time
([#29](https://github.com/Claire-s-Monster/shell-runner/issues/29)).

**Retention.** `SHELL_RUNNER_RETENTION_DAYS` (integer, default `14`) sets how
long passive `observed_externally` rows in `shell_calls` are kept (these are
the only rows it prunes, and by far the bulk of the table); `0` or a
negative value keeps everything forever. The legacy `SHELL_CALLS_RETENTION_S`
(seconds) is still honoured when the new variable is unset. The effective value
is logged at startup. It must be at least `SHELL_RUNNER_JOB_RETENTION_S`
(default 7 days). Audit rows (`executed`, `denied`, `prompt_required`,
`running`) are never pruned, regardless of this setting, and neither are
`observed_externally` rows with `flagged = 1` (protected-path writes, which are
trial evidence). Decided prompts
(those carrying an approver) are also kept forever, independent of this
window, because the audit rows they explain are never pruned; undecided
prompts are still removed on expiry.

**Write labels.** Output redirects (`>`, `>>`, `2>`, `&>`, `&>>`) and `tee` targets
are recorded in `shell_calls.decision_path` as `fs-write: redirect <target>` /
`fs-write: tee <target>`. `/dev/null` and fd duplications (`2>&1`, `>&2`) are not
writes and get no label. The label does not change the tier or
`matched_rule_category`; a write to a protected path additionally sets
`protected_path_match` and `flagged = 1`.

**`shell_audit`** (MCP tool; HTTP `POST /audit`) is a read-only query over
`shell_calls`. Claude Code caches `tools/list`, so start a new session to see
the tool after the server is updated.

| Parameter | Meaning |
|-----------|---------|
| `agent_id` / `agent_id_prefix` | exact match / case-sensitive prefix |
| `since` / `until` | ISO-8601 or relative (`30m`, `24h`, `7d`, `2w`) |
| `decision` | exact match, e.g. `executed`, `denied`, `prompt_required`; ignored with a note in `revocations` mode |
| `flagged_only` | only flagged calls; needs a `flagged` column, otherwise ignored with a note in `notes`; ignored with a note in `revocations` mode |
| `approval_rule_kind` / `approval_rule_outcome` | exact match on the rule columns below (`template`, `template_global`, `verb`, `script`; `honoured`, `manifest_not_approved`, `script_changed`); `rows` and `summary` modes |
| `mode` | `rows` (default), `summary`, `revocations`, `decisions`, `routine_candidates` or `placeholder_rules` |
| `prompt_id` | `revocations` and `decisions` modes; ignored with a note in other modes |
| `rule_kind` / `cause` | `revocations` mode only; `rule_kind` is `template`, `template_global`, `verb` or `script`; `cause` is `deny`, `approve_once`, `approve_template`, `approve_template_global`, `approve_verb`, `approve_script`, `replaced` or `revoked` (rows migrated from a pre-release table without a cause column carry `unknown`); ignored with a note in other modes |
| `approver_agent_id` / `effective_decision` | `decisions` mode only (exact match); `effective_decision` is one of the six decisions (`deny`, `approve_once`, `approve_template`, `approve_template_global`, `approve_verb`, `approve_script`); ignored with a note in other modes |
| `limit` | default 100, capped at 1000 (rows, agents in summary mode, or revocations) |

`rows` returns `ts, agent_id, cwd, raw_cmd, command_tier, final_tier, decision,
matched_rule_category, matched_rule_pattern, exit_code` plus `approver_agent_id`
and `approve_decision` from the decided prompt with the same
agent_id + raw_cmd + cwd whose lifetime covers the call (null if none).
`rows` also returns `approval_rule_kind`, `approval_rule_id`, `approval_rule_text`
and `approval_rule_outcome`: the reusable template/verb rule that promoted the call
(`honoured`), or that matched but was blocked because the runner manifest changed
(`manifest_not_approved`, on the `prompt_required` row). The text is a snapshot (verb
rules: `verb @ cwd_prefix`) because rule ids change when a rule is replaced; all four
are null for calls no reusable rule touched.
`summary` returns per `agent_id`: `total_calls`, `by_decision`, `denied_count`,
`prompt_count`, `first_ts`, `last_ts`, plus top-level `revocations` and
`decisions` counts for the `since`/`until` window.

**Decision audit.** `mode=decisions` exposes the append-only `prompt_decisions`
history, newest first (`decided_at` desc, then `id` desc): `id`, `prompt_id`,
`decided_at`, `approver_agent_id`, `reason`, `requested_decision`,
`effective_decision`, `previous_decision`, `prompt_state` (`live`, `consumed`,
`expired` or `missing`), `prompt_updated`, `revoked_rules`. It filters on
`since` / `until`, `prompt_id`, `approver_agent_id` and `effective_decision`;
every other filter is ignored with a note. A deny on a closed prompt shows up here
even though the prompt row is untouched. Re-decisions refused with HTTP 409 are
not recorded.

**Placeholder-rule audit.** `mode=placeholder_rules` (issue #221, read-only) lists the
active template and verb rules that still contain a path placeholder, so they match any
path in that category; rules stored before #220 still auto-approve. Rows (most hits first):
`kind`, `rule_id`, `template`, `agent_id`, `approved_at`, `approved_by`, `tokens`, `hits`
(`honoured` calls only), `last_used`, plus `verb` / `cwd_prefix` for verb rules, which are
judged by the template of the prompt they were approved from (an unlinked or purged prompt
is not identifiable). `totals` gives rows per kind and the placeholder count against all
active rules. Only `agent_id`, `agent_id_prefix` and `limit` apply.
`mode=routine_candidates` (issue #219) aggregates the "Should be routine" decisions per template.

**Revocation audit.** When a deny (or any later re-decision) removes the
template/verb rules a prompt created, one `rule_revocations` row is written per
removed rule in the same transaction, so a failed audit insert leaves the rules
in place. A newer approval that displaces a rule with the same template/verb key
is recorded too, with `cause=replaced`. `mode=revocations` returns rows newest
first by commit order: `ts`, `prompt_id`, `cause`, `rule_prompt_id` (the prompt
that originally created the rule; differs from `prompt_id` for `replaced`),
`approver_agent_id`, `rule_kind`, `rule_id`, `rule_text`, `rule_agent_id`,
`cwd_prefix`, `reason` (the `reason` given with the decision). There,
`agent_id` / `agent_id_prefix` match the approver or the rule's agent. These
rows are never purged by retention.

**Re-deciding a prompt.** A prompt that is consumed or expired is closed:
a non-deny decision on it returns HTTP 409 and changes nothing (an expired
`approve_once` is not revived). A deny on a closed prompt still revokes its
rules but leaves the prompt row as it was (`applied` is true only if the row
was updated or rules were revoked; a deny of an unknown id is `applied=false`).
Re-deciding a live prompt away from `approve_once` drops that approval's TTL
extension. A reusable approval downgraded to one-shot is stored as
`approve_once`. When `approve_template`, `approve_template_global` or
`approve_verb` is downgraded (detach, path-guarded, or non-promotable command),
the prompt likewise gets the `approve_once` expiry (`APPROVE_ONCE_DURABLE_TTL_S`,
1h) and, like any `approve_once`, the identical command can be re-submitted
without the token until it is consumed or expires. The requested decision is
kept in `prompt_decisions.requested_decision`. Every applied decision appends a row to the `prompt_decisions`
table (requested vs effective decision, previous decision, prompt state,
whether the row was updated, rules revoked); it is never purged by retention
and not yet exposed through `shell_audit`.

## Rules files

User-configurable deny rules and protected-path rules, loaded from TOML files.
Intended for agent trials (for example "agents must not edit the acceptance
specs"): an **accident guardrail** and a **measurement tool**, not enforcement.

Files live under the config dir (`$SHELL_RUNNER_CONFIG_DIR`, else
`${XDG_CONFIG_HOME:-~/.config}/shell-runner`):

- `rules.toml` — global rules, applied to every command.
- `projects/*.toml` — project rules; each declares `roots = ["/abs/path", ...]`
  and applies when `realpath(cwd)` is equal to or under one of the roots.
  All matching project files are merged with the global file.

Schema (both levels):

```toml
[[deny]]            # Python regex, searched against the raw command
pattern = 'pixi\s+run\s+acceptance-record'
reason  = "acceptance records are frozen"

[[protected]]
glob   = "tests/acceptance/**"   # ** spans directories; * and ? do not cross /
mode   = "deny"                  # "deny" (default) | "flag"
reason = "acceptance specs are frozen"
```

In a project file, relative globs resolve against the matching root. In the
global file, globs must be absolute or start with `~` (a relative glob there is
a config error). The global file may also set `default_agent_cap = "<TIER>"`
(`DENY`, `AUTO_LOG`, `AUTO_CAPPED`, `APPROVE_ONCE`, `ALWAYS_APPROVE`), which
replaces the built-in `AUTO_CAPPED` cap for agent ids not in the known-agent
registry; when absent, behaviour is unchanged.

Example, `projects/myrepo.toml`:

```toml
roots = ["/home/me/src/myrepo"]

[[protected]]
glob   = "tests/acceptance/**"
reason = "acceptance specs are frozen during the trial"

[[protected]]
glob   = "tests/acceptance.sha256"
reason = "acceptance hash is frozen during the trial"

[[deny]]
pattern = 'pixi\s+run\s+acceptance-record'
reason  = "re-recording acceptance output is not allowed"
```

Behaviour:

- A `[[deny]]` match behaves like a T0 deny (`matched_rule_category =
  "config_deny"`, the reason is returned in stderr). Built-in T0 rules win first.
- Best-effort **write targets** are extracted per command and resolved against
  the cwd (`~` expanded, `..` normalised, the path need not exist): output
  redirects, `tee`, `sed -i`, `cp`/`mv`/`install`/`ln` destinations (and `-t`),
  `rm`/`rmdir`/`truncate`/`touch`/`chmod`/`chown`/`shred`/`unlink`, `dd of=`,
  `git apply`/`checkout`/`restore`/`rm`/`mv`, and protected-path string literals
  inside `python`/`perl`/`ruby`/`node`/`sh -c|-e` one-liners. `mv` sources count
  as writes.
- A write match with `mode = "deny"` denies the command
  (`matched_rule_category = "protected_path"`). With `mode = "flag"` the command
  is classified normally and only flagged.
- Any other argument matching a protected glob is a **touch** (read or write
  unknown). Touches are recorded but never deny.
- Audit: `shell_calls.protected_path_match` holds a JSON list of
  `{path, glob, mode, kind: "write"|"touch", source_file}` and
  `shell_calls.flagged` is `1` when the command wrote to a protected path
  (flag-mode write, or deny-mode write that was denied). Both are populated for
  every recorded call, including denied ones. Older databases are migrated on
  startup.
- Parsed rules are cached; they are reloaded whenever a file's mtime or the set
  of files changes (no restart or SIGHUP needed).

**Fail closed.** If any rules file fails to parse or validate (bad TOML, bad
regex, unknown mode or tier name, unknown key, relative glob in the global file,
missing or relative `roots`), every command is denied with
`matched_rule_category = "rules_config_error"` and a stderr reason naming the
file and the error. A missing file or directory simply means no rules.

**Limitations.** Shell parsing is best-effort: `eval`, variables, scripts,
interpreters and here-docs can evade it (for example `python script.py` where
the script edits a protected file). Directory changes are tracked conservatively:
relative paths are checked against the cwd and every directory introduced by an
earlier `cd`/`pushd` in the same command, and against `git -C DIR`, so this may
over-match; `tar -C DIR` counts as a write target. `cd -`, bare `cd`, and
variable or subshell-computed directories are not tracked. The rules cover only commands that go
through shell-runner, so plain Bash or the Edit/Write tools bypass them. The
rules files live under the same OS user as the agents, so an agent that can
write them can change them: this is an accident guardrail and a measurement aid,
not a security boundary.

## Agent gate

The agent gate (`src/shell_runner/agent_gate.py`) adds T0 refusals that no template,
verb or script approval can lower (`path_guarded`, non-promotable). It is applied
right after the catalog, on every repo:

- **`agent_gate_write`**: any command that writes under the gate dir, whether or not
  `policy.toml` exists. Write targets (redirects, `tee`, `cp`/`mv`/`install`/`ln`,
  `sed -i`, `dd of=`, `rm`, `tar -x`/`unzip` destinations, ...) are resolved with
  normpath and realpath against the cwd and any `cd`/`git -C` bases, with `~`/`$HOME`
  expanded. A dynamic target that could land there is denied, as is any mention of
  the gate dir (absolute or `~/.config/agent-gate` form) in a command whose verb is
  not a known read-only verb (`cat`, `ls`, `head`, `grep`, `stat`, `sha256sum`, ...):
  this covers editors, `python -c`, `rsync`, ... . Removing or replacing an ancestor
  of the gate dir (`rm -rf ~/.config`, `tar x` in `~`) is denied too. Reads are unaffected.
- **`agent_gate_push`**: a push to `refs/heads/main` or `refs/heads/development`:
  refspec destinations (`main`, `HEAD:main`, `x:refs/heads/main`, `+main`, `:main`),
  `--all`/`--mirror`, `--delete main`, with or without force flags; a bare `git push` /
  `git push <remote>` when the current branch (read in-process from HEAD, following
  a worktree's `.git` file) is main or development or cannot be determined. Git
  global options (`-C`, `--git-dir`, `--work-tree`, `-c`, ...), `GIT_DIR=` prefixes,
  chains, subshells and `sh -c` are followed. `gh api` with a non-GET method (`-X`, or
  `-f`/`-F`/`--input`, which imply POST) and `curl`/`wget`/`http` writes to
  `.../git/refs/heads/(main|development)` are denied the same way. Feature-branch
  pushes keep their tier.
  - For a bare push the git config is read in-process (server env, no git subprocess):
    the repo's `config` (the common dir for a worktree), `config.worktree` when
    `extensions.worktreeConfig` is on, `~/.gitconfig` and
    `${XDG_CONFIG_HOME:-~/.config}/git/config` (or `$GIT_CONFIG_GLOBAL`). It is denied
    under `push.default = matching`, a `remote.<name>.push` refspec whose destination is
    main/development or a wildcard, `remote.<name>.mirror = true`, or
    `branch.<cur>.merge = refs/heads/main|development` with `push.default` upstream,
    tracking, simple or unset. A config with `include`/`includeIf`, or one that cannot
    be parsed, denies a bare push. Explicit feature refspecs are not affected.
  - A git subcommand that is not a builtin is looked up as `alias.<name>` (following
    alias chains, includes and `-c alias.x=...`): a shell alias (`!...`) or an alias
    that mentions push is denied, as is an unknown subcommand when the config cannot be
    read or the repo is not known.
  - `gh api graphql` (and curl/wget/http to `.../graphql`) with `updateRef`,
    `updateRefs`, `deleteRef`, `createRef` or `mergePullRequest` in the query, a field
    or an `--input`/`@file` body is denied; an unreadable body (`--input -`) is too.
  - `gh repo sync` is denied unless `--branch` names a feature branch (no `--branch`
    syncs the default branch, taken to be main).
- **`agent_gate_config_error`**: `policy.toml` is invalid, so every push is refused;
  the reason names the file and the error.
- **`agent_gate_protected_commit`**: a git command that writes history or the index, in
  a repo that has a `mode = "deny"` `[[protected]]` entry. Verbs, in every form
  (including `--continue`/`--abort`/`--skip`, `reset --soft`, `checkout -- f`,
  `restore --staged`): `commit`, `merge`, `rebase`, `cherry-pick`, `am`, `apply`,
  `reset`, `checkout`, `switch`, `restore`, `update-ref`, `symbolic-ref`, `revert`,
  `pull`, `commit-tree`, `read-tree`, `update-index`, `fast-import`, plus `stash pop` /
  `stash apply` and `worktree add`. `status`, `log`, `diff`, `show`, `fetch`,
  `ls-remote`, `merge-tree`, `write-tree`, `hash-object`, `stash list/push/show` and
  `worktree list` are not affected; push keeps the rule above.
  - Scope is coarse: the verb is refused whenever the repo's slug equals the `repo` of
    any deny entry, whatever the `paths` (flag entries, `[gated]` and `detected.toml`
    do not count). A `[[protected]]` deny entry therefore blocks every shell commit in
    that repo; the reason ends with `use mcp-git git_merge/git_rebase (reviewed-tip
    exemption)`.
  - The slugs are read in-process from git config (repo, worktree-common and global; no
    subprocess, no network, no local refs): every remote's `url` and `pushurl` is parsed
    with the same GitHub URL forms as mcp-git (https with userinfo or port, ssh://,
    scp-like; case-insensitive) and the slugs are pooled; non-GitHub urls are skipped.
    The verb is refused when any pooled slug is a deny repo. The repo is found like for a push (cwd, `cd`, `-C`,
    `--git-dir`/`GIT_DIR`, and `--work-tree`/`GIT_WORK_TREE`, which adds the repo that
    holds the work tree).
  - UNKNOWN repo, refused while any deny rule exists: cwd not in a repo; a dynamic
    `-C`/`--git-dir`/`--work-tree`/`cd` target; a bare repo; any `url.<base>.insteadOf`
    or `pushInsteadOf` (not expanded: stricter than mcp-git); any `include`/`includeIf`;
    no remote url that parses as a GitHub URL (no remotes, or only non-GitHub ones); a
    config that cannot be parsed; `-c url.*`/`-c remote.*`/`-c include*`,
    `--config-env` or `GIT_CONFIG_*` on the command.
  - Aliases are followed as for push (`alias.ci = commit`, `-c alias.x=commit`, chains
    up to 8): an alias that resolves to a protected verb is that verb. Alias situations
    that cannot be read are refused as before.
  - An invalid `policy.toml` refuses these verbs in every repo; a missing, empty or
    flag-only policy allows them. Unparseable text or a heredoc that contains a git
    invocation with one of these verbs is refused when a deny rule exists or the policy
    is invalid.
- **`agent_gate_gated_merge`**: every merge route into any base branch when the target
  repo is gated (`[gated].repos` plus `detected.toml`, lowercased; no ruleset lookup).
  The reason ends with `; the owner merges gated repos by hand`.
  - `gh pr merge` with every flag (`--auto`, `--admin`, ...). The repo is `-R`/`--repo`, a
    PR URL, or `GH_REPO` (command prefix, `export`, or the request env); otherwise the
    cwd repo (found in-process, slugs pooled as for protected commits, any match refuses).
  - `gh api` / `curl` / `wget` / HTTPie calls to `repos/{o}/{r}/pulls/{n}/merge` or
    `repos/{o}/{r}/merges`, with **any** method (an implicit GET included, like mcp-git),
    also as a full `https://api.github.com/...` URL.
  - GraphQL `mergePullRequest`, `enablePullRequestAutoMerge`, `enqueuePullRequest`,
    `mergeBranch`: the pull request is a node id, so the repo is unknown and the call is
    refused whenever the gated set is non-empty. `gh api graphql` with `--input`, `@file`
    or stdin counts as a merge with an unknown repo. (`mergePullRequest` keeps its PR1
    all-repo `agent_gate_push` deny, which wins when it applies.)
  - Unknown repo (refused while the gated set is non-empty): a dynamic `-R`/URL,
    `{owner}/{repo}` placeholders or `$VARS` in a route, a repo whose slugs cannot be
    resolved, a cwd outside any repo. An empty gated set allows every merge; an invalid
    `policy.toml` or a `detected.toml` that never loaded refuses them all.
  - Unparseable text, a heredoc, `sh -c`/`eval` bodies or interpreter `-c` code that names a
    merge route refuse while the gated set is non-empty. Non-gated repos merge as before.
- **`agent_gate_gated_approve`** (non-promotable T0): a PR approval in a gated repo (same
  repo resolution and unknown-repo rule as merges): `gh pr review --approve`/`-a`, REST
  `POST repos/{o}/{r}/pulls/{n}/reviews` and `.../reviews/{id}/events` with `event=APPROVE`
  (`-f`/`-F`/`--field`/`--raw-field`, JSON `-d`, case-insensitive; `gh api`/`curl`/`wget`/
  HTTPie), GraphQL `addPullRequestReview`/`submitPullRequestReview` with `APPROVE`. Fails
  closed when the event cannot be read (`--input FILE|-`, `-d @-`, `$VARS`, `$(..)`). COMMENT /
  REQUEST_CHANGES, GET reads and non-gated repos are unchanged. Limits as for merges:
  scripts and programs are not analysed (inline `-c` code and heredocs naming a
  review route refuse unless the event is a literal COMMENT / REQUEST_CHANGES); gh aliases
  and extensions are handled by `agent_gate_gh_alias` below. The reason ends with `; the
  owner approves gated repos by hand`.
- **`agent_gate_gh_alias`** (non-promotable T0): gh aliases and extensions cannot hide a
  gated merge or approval (`gh alias set ap 'pr review --approve'; gh ap 5`). **Fail
  closed: the gate never reads the gh config and never expands an alias.**
  - On every repo, gated or not: `gh alias set` (`--shell`/`-s` included), `gh alias import`
    (`-` / stdin included) and `gh alias delete`, also inside `sh -c`, inline `-c` code,
    heredocs and text a shell reads from stdin; and writes to a gh `config.yml`
    (`>> ~/.config/gh/config.yml`, `cp`, `tee`, `sed -i`, `$GH_CONFIG_DIR/config.yml`; the
    path is normalised and `gh` must be a whole directory name, so `scratchgh/config.yml` is
    not one). `gh alias list` stays allowed. `gh` must be the word that runs: `echo gh alias
    set`, `grep 'gh alias set' f`, a commit message naming it or a literal that a non-shell
    interpreter only prints (`python -c 'print("gh alias set")'`) are not refused (unless
    the printed text is piped into a shell). `env -S` text is split as GNU env splits it
    (`\_` separators, quotes, `\c`, comments), only for an `env` in command position. The
    reason ends with `; the owner manages gh aliases by hand`.
  - The rules below apply only when the call's **target** is gated: the repos named by
    `-R` / `--repo`, a PR URL, `GH_REPO` (prefix, `export`, request env) and the repo of the
    working directory, pooled. A target that cannot be determined (no repo, a dynamic value,
    a `cd` elsewhere, text recovered from a heredoc / stdin / inline code when the command
    changes directory, `ssh` / container arguments) counts as gated while the gated set is
    non-empty. A plain repo with no `-R` / `GH_REPO` naming a gated repo is unaffected.
  - In a gated target (or while the gate state is untrusted): `gh <word>`, where
    `<word>` is the first non-option word after the gh global options (`-R`, `--repo`,
    `--hostname` take the next word unless the value is attached: `-Ro/r`, `--repo=o/r`), is
    left alone when it is a gh root command (a fixed list in `agent_gate.py`, the gh v2.108
    root commands: `alias`, `api`, `pr`, `issue`, `skills`, `licenses`, ... `copilot`,
    `agent-task`). Any other word (an alias, `co` included, an **installed gh extension**, a
    typo) is unknown and therefore treated as a gated operation: refused, whatever the
    target repo and whatever the gh config says. So are a `--` before the command word, any
    other option before it (Cobra takes the word after an unknown `--flag` as its value, so
    `gh --template pr ap 5` runs `ap`; only `-h`, `--help` and `--version` are known), and an
    incomplete command line (`gh -R` with no value, an unterminated quote naming gh).
  - Dynamic dispatch in a gated target, whether or not the command line names `gh`: a
    command name taken from a variable or a substitution (`$G ap 5`, `$(which gh) ap 5`,
    `` `which gh` ``, `"${GH:-gh}"`, `$EDITOR f`), `eval` of text with an expansion, and
    `sh -c` / `bash -c` / a shell script read from stdin whose text has one (a fail-closed
    false positive accepted in gated targets only). Variables with a value known from the
    command line or the request env are substituted first (`G=gh; $G pr view 5` is
    `gh pr view 5`). Bash ANSI-C (`$'\x67h'`) and locale (`$"gh"`) quotes are decoded.
  - Feeders in a gated target: `gh` after `xargs`, `parallel`, `rush`, `find -exec` or
    `fd -x` (its arguments come from input), and a feeder whose command is not statically
    resolvable: `parallel` / `rush` with no command (they run their input), a command with
    `{}` or an expansion, a shell / `eval` running `{}` or an expansion, a launcher (`env`,
    `nice`, `timeout` ...) with no command of its own, a nested feeder (`xargs xargs`), or an
    unknown option, with no `gh` marker needed; a static shell / launcher child only while
    the line names `gh`. `find -execdir` / `-okdir` run in an UNKNOWN directory (`gh pr view`
    after them is refused too, a fail-closed false positive).
  - The word that runs is decided first: assignments, shell keywords and launchers (`env`,
    `sudo`, `xargs`, `timeout`, `nice`, `exec`, `command`, ...) are skipped. Verbs that never
    execute their arguments are exempt: `echo`, `printf`, `which`, `type`, `man`, `whatis`,
    `apropos`, `command -v`, the read-only verbs (`cat`, `grep`, ...) and package-manager
    `install` / `add` / `search` / `info` / `show` / `remove`. Any other verb (`pixi run`,
    `uv run`, `npx`, `find -exec`, `ssh`, ...) may run each of its `gh` words, so each is
    judged, and the quoted code in its arguments is judged too.
  - Text is read by one linear walk (no regex rescans): every simple command, in the whole
    command line and inside heredocs, here-strings, text a shell reads from stdin
    (`sh <<EOF`, `echo ... | bash -s`, `. /dev/stdin`) and inline code, is judged on its own;
    quoted code inside it is walked again (bounded depth). A heredoc that names
    `gh <unknown word>` in a gated target is refused even when it only feeds `cat` (fail
    closed). Stdin script operands are normalised (`/dev//stdin`, `/proc/self/fd//0`). A gh
    call recovered from text gets the full merge / approve / API policy for every occurrence
    beyond the parsed calls with the same argv and target (more than 64 fail closed).
  - Not-gated setups and plain targets: only the alias / config writes above are refused.
  - A verb that only names `gh` (`echo gh x`, `pixi add gh x`, `which`, `man`, package
    managers) is not resolved.
- **`agent_gate_gated_ref`**: `gh api` / `curl` / `wget` / HTTPie writes (any method but
  GET/HEAD) to `repos/{o}/{r}/git/refs` (create, update or delete any branch or tag, feature
  branches included), to `repos/{o}/{r}/branches/*/protection` and to `rulesets` (repo or org),
  and GraphQL `createRef`/`updateRef`/`updateRefs`/`deleteRef`, when the repo is gated or
  unknown (as above). The reason ends with the `protected by ~/.config/agent-gate/policy.toml`
  hint. The PR1 main/development rule stays as `agent_gate_push` and wins when both apply.
- **`agent_gate_protected_write`**: a shell write into a `[[protected]]` `mode = "deny"`
  path, or into the `.git` dir, of a deny repo (`mode = "flag"` is ignored). Every write
  target of the write-target analysis (redirects, `tee`, `cp`/`mv`/`install`/`ln`, `rm`,
  `sed -i`, `dd of=`, `truncate`, `chmod`, `patch FILE`, `sponge`, `curl -o`, `wget -O`,
  `unzip -d`, ...) is resolved lexically and by realpath (symlinks, `cd`, `~`, known
  variables); the repo is found from the deepest existing ancestor (the file may not exist
  yet; a worktree or submodule `.git` file is followed) and its slugs are resolved as for
  protected commits. Globs follow mcp-git (`src/shell_runner/policy_globs.py`): anchored at
  the repo root, case-sensitive, `*`/`?` do not cross `/`, `**/` and a mid `/**/` match zero
  or more directories, a trailing `/**` matches everything, and a glob that matches a
  directory covers everything beneath it. Writing any file in `<root>/.git` (or the resolved
  git dir) of a deny repo is refused. A write target in a repo whose slug is unknown is refused
  while a deny rule exists; targets outside any repo are never refused. A non-read-only verb
  (not `cat`/`ls`/`grep`/..., and not `git`, which has its own rules) with a literal word that
  resolves into a deny repo and matches a deny glob refuses too: this covers `python -c`,
  editors, `rsync`. `rm`/`mv`/`cp`/`unzip`/`tar` onto a directory refuse when a glob covers
  what is beneath it. A directory that lies ABOVE a protected glob is refused when it is
  destroyed or overwritten as a whole (`rm -r`, `mv` source or destination, `chmod`/`chown -R`,
  `cp -r`/`-a`, `rsync --delete`, `tar -x`/`unzip` destinations, `find ... -delete` or
  `-exec rm`): `rm -rf .github` over `.github/workflows/*.yml`, `rm -r src` over
  `src/oracle/**`, and the repo root itself (`.`). The repo lookup is cached per work-tree root within one command. The
  reason ends with `; protected by ~/.config/agent-gate/policy.toml, break-glass is the owner
  editing it by hand`. An invalid policy does not add write refusals.

**Location.** The gate dir is `$MCP_GIT_AGENT_GATE_DIR` from the server process's own
environment (a request's `env` is ignored), else `~/.config/agent-gate`. It holds
`policy.toml` (schema v1):

```toml
version = 1                        # required

[gated]                            # optional
repos         = ["owner/repo"]
ruleset_names = ["agent-gate"]

[[protected]]
repo  = "owner/repo"
mode  = "deny"                     # "deny" | "flag"
paths = ["src/**"]                 # non-empty; repo-relative, no absolute paths, no ".."
```

and `detected.toml` (`[repos."owner/repo"] detected_at = "<str>"`). This version only
loads and validates `[gated]`, `[[protected]]` and the detected repos, which the
categories above enforce (`ruleset_names` is not used yet). Both files are re-read when their (mtime, size, inode)
signature changes. `detected.toml` is add-only: a missing, empty or unparseable file,
or one that drops a known repo, keeps the last good set (empty on a cold start).

**Fail closed.** A missing `policy.toml` means no rules. Any other problem (TOML error,
wrong type, unknown key, a version other than 1, mode other than `deny`/`flag`)
makes the policy invalid and refuses pushes. Any error inside the gate itself denies
the command (`agent_gate_config_error`).

**Known gaps.** Like the rules files, this is best-effort shell parsing, not a sandbox:

- Scripts and programs: `./deploy.sh`, `make release`, `pixi run x`, a Python program
  that runs `git push` (only `-c` one-liners that mention git and push are caught), and
  writes to the gate dir from code that builds the path at run time.
- Other GitHub writers: `gh workflow run` of a workflow that pushes, and other `gh`
  subcommands that change branches.
- Repos gated only by a GitHub ruleset that mcp-git has not recorded in `detected.toml`
  yet are not known to the gate (no ruleset lookup).
- Approvals: a review route held in an unknown variable or `$(...)` path is not failed
  closed (same as the merge gate).
- Approvals: a `--input`/`-d @file` body overwritten earlier in the same command line is read
  at classify time (same as ref writes).
- Approvals: library calls (PyGithub, octokit) and scripts are not analysed.
- Approvals: a body file over 1 MiB counts as unreadable (refused), and a body file replaced
  between classify and run is not re-checked.
- gh aliases and extensions: a gh binary under another name (a renamed copy, a symlink, a
  wrapper script, a name assembled at run time with no literal `gh` in the command line)
  cannot be recognised statically and is not. In a gated target any `gh <word>` that is not a
  gh root command is refused, so gh aliases and extensions cannot be used there at all (by
  design); a heredoc that names `gh <word>` is refused as well. In a plain target they run:
  an alias body (a `!` shell alias in particular) can itself `cd` into or name a gated repo,
  which the gate does not see (aliases are never resolved; creating one is refused).
  A literal an inline interpreter prints is data only when it cannot interpolate (a plain
  single-quoted literal, or one with no `{ $ @` or backtick); any other stays judged.
- Approvals: GraphQL review mutations cannot resolve the repo, so with any gated repo they are
  denied for every repo when the event is APPROVE or undeterminable, or the text says `approve`.
- Scripts, `make` or `pixi` tasks that write to protected paths or merge: only the command
  line is analysed. Dynamic targets (`$VAR`, `$(..)`, braces, classes) are left to
  `path_guard`; a bare `patch < diff` names its files only inside the diff; `curl -O` and
  `wget -P` are not write targets.
- Destroying a directory that merely CONTAINS a deny repo (`rm -rf ~/projects` over a
  checkout, `mv` of an ancestor) is not caught: only targets inside a repo, or the repo
  root itself, are judged; the filesystem is not walked for nested repos.
- Glob matching is case-sensitive, also on case-insensitive filesystems (`SRC/a.py` evades
  `src/**` there).
- A `.git` dir reached only through a submodule's own git dir under the parent's
  `.git/modules` is judged as part of the parent repo.
- The system git config (`/etc/gitconfig`) and `GIT_CONFIG_*` variables in the server
  environment are not read; a `push.default`/`remote.*.push` set there evades the
  bare-push check.
- A git dir chosen through other git environment variables (`GIT_COMMON_DIR`, ...) or
  an external `git-<name>` command on PATH that pushes.
- Directory tracking is sequential and best-effort (`cd` inside a subshell, `pushd`
  stacks), as described under "Rules files".
- Protected commits: there is no index-level path precision (a deny entry over-blocks
  every commit in the repo, not only those touching its paths); git run through
  scripts, libgit2 or other tools (including `python -c` code that commits); a variable
  git executable (`$G commit`); `GIT_DIR`/`GIT_WORK_TREE` exported in an earlier,
  separate request; and direct writes into `.git` (shell writes to it are PR2's).
  Alias or config forms the resolver cannot read fail closed rather than pass.
- Shell variables are resolved only when their value is known statically (the request
  env, earlier `VAR=value` / `export` in the same command, a nested shell's prefix
  assignments). A command held in a variable that is set elsewhere
  (`eval "$CMD"`, `sh -c "$CMD"`), a URL or GraphQL query built from an unknown
  variable, and a bare unknown `"$D"` write target are not caught here (the last is left
  to path_guard).
- A push is checked against the branch checked out when the command is classified; a
  concurrent checkout of main/development between classification and execution is not
  prevented (the gate does not serialise commands).
- `curl --config` files are read when they exist and parsed loosely (an unreadable one
  is refused); other curl features that read request parts from elsewhere are not.

## License

MIT License - see [LICENSE](LICENSE) for details.
