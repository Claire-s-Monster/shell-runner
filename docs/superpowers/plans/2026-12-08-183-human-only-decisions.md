# #183 PR1: Human-Only Decisions over a Peer-Authenticated Unix Socket — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every prompt decision (`approve_once`, `approve_template`, `approve_template_global`, `approve_verb`, `approve_script`, `deny`) and every revoke (deny bans, script approvals, extra PATH dirs, plus adding an extra PATH dir) is accepted only from a human surface: the desktop banner (`shell-runner-banner.service`) or the web UI (`shell-runner-ui.service`). The server authenticates the caller by the kernel (SO_PEERCRED/SO_PEERPIDFD + cgroup unit + unit MainPID) on a unix socket. The self-claimed `approver_agent_id` is ignored. Agents raise prompts and wait; they cannot decide.
**Architecture:** A second uvicorn `Server` runs in the same process and event loop, started from the FastAPI lifespan, bound to `$XDG_RUNTIME_DIR/shell-runner/decide.sock` (dir 0700, socket 0600). Its HTTP protocol is an `H11Protocol` subclass that resolves the peer in `connection_made` and wraps the per-connection ASGI app so that `scope["extensions"]["shell_runner.peer"]` carries the verdict. The decision and revoke routes read the approver only from that extension, so on TCP 4111 they return 403 "human-only". The MCP tools stay registered and refuse.
**Tech Stack:** Python 3.14 (pixi `dev`), FastAPI 0.136.1, Starlette 1.0.0, uvicorn 0.46.0 (h11 protocol), httpx 0.28.1 (`HTTPTransport(uds=...)`), stdlib `socket`/`struct`/`signal.pidfd_send_signal`/`http.client` (banner, system python 3.11), pytest, ruff, mypy, systemd user units.

---

## Decisions (user, 2026-12-08)

1. **Revoke gap: accepted.** PR1 ships with no human revoke screen, and PR2 follows right after it. The README documents the interim gap and its manual workaround: stop `shell-runner-ui.service`, then from a human terminal run `systemd-run --user --unit=shell-runner-ui.service --wait --pipe curl --unix-socket "$XDG_RUNTIME_DIR/shell-runner/decide.sock" -X POST http://decide/<route> -H 'Content-Type: application/json' -d '<json>'`. The curl process is that transient unit's MainPID, so it passes the check.
2. **MainPID check: kept.** Only the MainPID of an allowlisted unit may decide.
3. **T0 scope:** POSTs (and other writes) to `127.0.0.1`/`localhost` port 4111 made with curl, wget, httpie or similar tools; websocket clients (websocat, wscat and similar) aimed at the Streamlit port 8511. Read-only GETs to 4111 stay allowed (T3 through `<unsafe_url>`, as today).
4. **The `development/` checkout being agent-editable is an accepted residual risk**, documented in the README.

The original questions follow for the record.

## Implementation notes (deviations, 2026-12-08)

- The pidfd liveness check polls the pidfd for exit (`select.poll`). The pinned conda Python 3.14 has neither `signal.pidfd_send_signal` nor `os.pidfd_open`.
- `PeerVerdict.main_pid_confirmed`: `human_approver` refuses an accepted verdict that `confirm_main_pid` has not confirmed, so the MainPID check cannot be skipped.
- Lifespan tests call `_start_decision_socket` directly. `TestClient`'s lifespan thread cannot install the SIGHUP handler, and no existing test enters it.
- The banner's urllib TCP approve client (`post_json`, `approve_url`, `extra_path_dirs_url`) was removed, not kept unused. `banner.approve`/`trust_dirs` take a request path, and `send` defaults to the configured socket.
- The UI page shows the server's 403 detail (`decision_error_detail`).
- The README edits (planned under Task 18 step 1) were made with Task 17. Task 18 is now only the manual live smoke test.
- Task 16 (`ProtectControlGroups=yes`) was skipped. The MainPID check already closes the cgroup-migration hole. A read-only cgroupfs for the server and every job unit could break rootless container/build tooling that agents run. It is also untestable here and needs a live check of the user manager under `PrivateUsers=yes`.
- The T0 rule set also covers `systemctl edit`/drop-in writes, `ln`/`cp`/`mv` of the socket, short IPv4 forms (`127.1`, decimal/hex), `lwp-request`/`POST` and `Upgrade: websocket` to 8511.

## Open questions (resolved above)

1. **Revokes have no human client in PR1.** After this PR, `/deny_bans/revoke`, `/script_approvals/revoke` and `/extra_path_dirs/revoke` work only from the banner or UI units, and neither has a revoke screen. Until PR2 adds UI pages, the only way to lift a ban is for a human to run `systemd-run --user --unit=shell-runner-ui.service --wait curl --unix-socket …` while the UI unit is stopped. That is exactly the path the T0 rule blocks for agents. Accept this as the documented PR1 admin path, or add a `Revoke` page to the UI in PR1?
2. **MainPID check (addition to the approved design).** A cgroup-unit check alone can be bypassed: a same-uid process can write its PID into `…/shell-runner-banner.service/cgroup.procs`, because the user owns the delegated `user@<uid>.service` subtree. Children of the banner, such as `xdg-open` and a browser it launches, also sit in that cgroup. The plan therefore also requires `peer pid == MainPID` of the matched unit, read with `systemctl --user show -p MainPID --value <unit>`. This needs the UI's `ExecStart` in PR2 to `exec` Streamlit directly, not through a `pixi run` parent. Agree?
3. **`ProtectControlGroups=yes`.** Should PR1 also add it to `scripts/shell-runner.service.d/sandbox.conf` and to `sandbox_config.sandbox_properties()`? It makes `/sys/fs/cgroup` read-only for the server, inline commands and job units, which is a second layer against cgroup migration. Its cost: commands that legitimately write cgroups break, and we know of none. The plan includes it as Task 16, which can be dropped.
4. **Approver ids `banner` / `ui`** are recorded verbatim in `approver_agent_id`/`approved_by`/`added_by`/`revoked_by`. Task 9 reserves them, so an agent cannot execute as `banner` or `ui` (cap DENY). That also keeps the self-approval check meaningful. Should they be prefixed instead, e.g. `human:banner`?
5. **T0 on port 4111.** The approved design T0-blocks *POSTs* to 4111. Read-only `curl -s http://127.0.0.1:4111/health` stays allowed (T3 via `<unsafe_url>`, as today). Should every client access to 4111 and to the Streamlit port 8511 (websocket clients) be T0?
6. **Old clients during rollout.** An old banner keeps posting to TCP and gets 403 → `Outcome.REFUSED` with the human-only detail, which is visible on the row. Restart the banner right after the server. No compat shim is planned.

## Risks

- **uvicorn internals.** The peer hook overrides `H11Protocol.connection_made` and replaces `self.app` per connection. In 0.46.0, `self.app` is set in `__init__` (`h11_impl.py:53`) and read per request in `handle_events` (`h11_impl.py:231`). This is not public API. Task 4 adds a tripwire test that runs a real uvicorn server on a tmp unix socket. The lock pins 0.46.0 (`pixi.lock:112`), and pyproject only says `uvicorn>=0.27.0` (`pyproject.toml:57`). No dependency change is planned: pixi lock v6 constraint.
- **Signal handlers.** `uvicorn.Server.serve()` wraps itself in `capture_signals()` (`server.py:321-339`), which replaces SIGINT/SIGTERM handlers in the main thread. The decision server overrides `capture_signals` with a no-op, so the TCP server keeps sole ownership of signals. It also needs `lifespan="off"`, so `_lifespan` does not run twice, and `log_config=None`, so the uvicorn loggers are not reconfigured.
- **Sandbox namespaces.** The live unit runs with `PrivateUsers=yes` (`scripts/shell-runner.service.d/sandbox.conf:10`). SO_PEERCRED uids are translated into the server's user namespace, where the server's own uid is mapped to itself, so `uid == os.getuid()` holds. No PID or cgroup namespace is created, so `/proc/<pid>/cgroup` paths are host paths. Task 18's manual smoke check verifies this on the live host.
- **The banner runs code from the `development/` checkout** (`scripts/shell-runner-banner.service.example:55-57`), and agents can edit that checkout. An edited `banner.py` takes effect on the next banner restart. Mutating systemctl/systemd-run on the banner unit is T0 (Task 12), but a human restart, a reboot or a logout still loads the edited code. This is residual and documented. PR2 should run the banner from a read-only install.
- **Accepted residual risk (README):** browser automation or xdotool clicks on the banner or UI; agents that control systemd user units (`systemd-run --user --unit=shell-runner-banner.service …` while the banner is stopped, or drop-ins under `~/.config/systemd/user/`). Those commands are T3/T4-gated, and the named-unit forms are T0.
- **Live socket collision.** The test suite, the `mcp_restart` smoke instance (`src/shell_runner/data/restart_registry.toml:43-48`) and the live server must never fight over the default socket path. Tests set `SHELL_RUNNER_DECIDE_SOCKET=off`, and the smoke instance gets `{tmpdir}/decide.sock`. Startup never unlinks a socket that accepts connections.

## Constraints (read first, HARD)

- NEVER edit `pyproject.toml` or `pixi.lock` (pixi lock v6: CI pins pixi 0.49.0 `--locked`; any `pyproject.toml` edit forces a v7 re-solve that breaks CI). No new dependencies, tasks or entry points.
- `banner.py`, `notifier.py` and the new `decide_path.py` stay stdlib-only. The banner runs on system `/usr/bin/python3` 3.11. `banner_ui.py` imports `gi` only inside functions. `notifier.py`, `tray.py`, `test_notifier.py` and `test_tray.py` are NOT touched. Of the GUI modules, only `banner.py` may contain the strings `approve_pending` or `/approve` (`tests/unit/test_desktop_gui_guard.py`).
- `peer_auth.py` is stdlib-only (it is imported by `classifier.py`, and the test fixture patches it).
- No production switch disables peer auth. `SHELL_RUNNER_DECIDE_SOCKET=off` only removes the socket, which fails closed: nobody can decide.
- Keep the shell_wait / `approval_wait_s` / `approve_token` execution flow byte-for-byte unchanged apart from the guidance texts.
- Work in `/home/memento/ClaudeCode/Servers/shell-runner/worktrees/features` on branch `feat/183-human-only-decisions`. It was created from `origin/development` (d70e22a) with the #188 commit cherry-picked (`NOTE_SECONDS` 10.0 → 5.0). Do not push.
- Commits stage explicit paths only and use `feat(auth): …` / `test(auth): …` / `docs(auth): …` / `test(deny-ban): …` messages ending with `(#183)` (or `(#184)`). Agents use `mcp__git__execute_tool` (`git_add` with an explicit `files` list, then `git_commit`). Never use bare `git stash`. Append the harness's `Co-Authored-By` / `Claude-Session` trailers.

### How to run commands

Always pass `-e dev`. Agents use the pixi-task MCP `pixi_run_task` with `manifest_path=/home/memento/ClaudeCode/Servers/shell-runner/worktrees/features/pyproject.toml`, `environment="dev"`.

- One file: `pixi run -e dev pytest tests/unit/test_peer_auth.py -q`
- Unit suite: `pixi run -e dev pytest tests/unit -q`; integration: `pixi run -e dev pytest tests/integration -q`
- Lint/format/types: `pixi run -e dev lint`, `pixi run -e dev format-check`, `pixi run -e dev type-check`

### Per-task quality gate (before every commit touching `.py`)

```bash
pixi run -e dev ruff check --fix <touched .py files>
pixi run -e dev ruff format <touched .py files>
pixi run -e dev lint && pixi run -e dev format-check && pixi run -e dev type-check
pixi run -e dev pytest tests/unit tests/integration -q
```

## File Structure

| File | Action | Responsibility |
|---|---|---|
| `src/shell_runner/decide_path.py` | Create | Stdlib-only: `SOCKET_ENV="SHELL_RUNNER_DECIDE_SOCKET"`, `socket_path(environ) -> Path \| None` (`off` → None), `DECIDE_HOST="decide"`. Imported by the server, the banner and the UI (the UI duplicates it, with a drift test). |
| `src/shell_runner/peer_auth.py` | Create | Stdlib-only: `PeerVerdict` dataclass, `PEER_SCOPE_KEY`, `allowed_units()` (env `SHELL_RUNNER_DECIDE_UNITS`), `unit_from_cgroup(text, uid)`, `peer_creds(sock)`, `identify(sock, *, proc_root, own_uid)`, `async confirm_main_pid(verdict, *, show)`, `human_approver(scope) -> str` (the seam), `HUMAN_APPROVER_IDS`. |
| `src/shell_runner/decide_server.py` | Create | `PeerH11Protocol`, `decision_app(main_app)` ASGI router (only `DECISION_PATHS`, else 404), `bind_socket(path)` (dir/perm checks, stale handling), `DecisionServer(uvicorn.Server)` with no-op `capture_signals`, `start(app) / stop()`. |
| `src/shell_runner/server.py` | Modify | Lifespan start/stop of the decision server (811-878). Decision/revoke routes take `request: Request` and use `peer_auth.human_approver` (2615-2859, 2943-3016, 3022-3031, 3115-3202). MCP refusals (4034-4040, 4066-4072, 4082-4088). Guidance texts (1165-1168, 2387-2391, 3418-3426, 3435-3457). |
| `src/shell_runner/classifier.py` | Modify | `is_reserved_primary_id` also reserves `peer_auth.HUMAN_APPROVER_IDS` (116-119); `is_primary_identity` docstring note (87-113). |
| `src/shell_runner/catalog.py` | Modify | New T0 raw rules (category `human-only`) after the host-power rule (111-117). |
| `src/shell_runner/mcp_wrapper.py` | Modify | Descriptions: 23-37, 70-75, 107-121, 141-202, 383-403, 417-435, 461-477. |
| `src/shell_runner/banner.py` | Modify | `UnixHTTPConnection`, `post_json_uds`, `uds_sender(path)`. The approve/trust bodies drop `approver_agent_id`, and the trust dialog text changes (509, 526-581, 568). |
| `src/shell_runner/banner_ui.py` | Modify | `--decide-socket` flag (109-120); `post_url`/`trust_url` → paths + sender (303-304, 243); script-approval hint (583-587). |
| `ui/data.py`, `ui/app.py` | Modify | `approve_prompt` over httpx uds transport (89-121); header text (`ui/app.py:22`); docstring (19-21). |
| `src/shell_runner/persistence.py` | Modify | `restore_approval` docstring (2063-2072), #184. |
| `src/shell_runner/sandbox_config.py`, `scripts/shell-runner.service.d/sandbox.conf` | Modify (Task 16, optional) | `ProtectControlGroups=yes`. |
| `src/shell_runner/data/restart_registry.toml` | Modify | `smoke_env` adds `SHELL_RUNNER_DECIDE_SOCKET = "{tmpdir}/decide.sock"` (45-48). |
| `scripts/shell-runner.service`, `scripts/shell-runner.service.example`, `scripts/shell-runner-banner.service.example` | Modify | `RuntimeDirectory=shell-runner`, `RuntimeDirectoryMode=0700`, `Environment=SHELL_RUNNER_DECIDE_SOCKET=%t/shell-runner/decide.sock`; banner unit: same env, `After=shell-runner.service`. |
| `tests/conftest.py` | Modify | `SHELL_RUNNER_DECIDE_SOCKET=off` at import; autouse `_human_peer` fixture and `real_peer_auth` marker. |
| `tests/unit/test_decide_path.py`, `test_peer_auth.py`, `test_decide_server.py`, `test_human_only_guard.py`, `test_classifier_human_only.py` | Create | See the tasks. |
| `tests/integration/test_human_only_routes.py`, `test_human_only_mcp.py` | Create | TCP 403s, peer-verdict routing, MCP refusals. |
| `tests/integration/test_approve_guard.py`, `test_audit_route.py`, `test_audit_decisions_route.py`, `test_wait_for_approval.py`, `test_extra_path_dirs.py`, `test_deny_ban.py`, `test_script_approval_flow.py`, `tests/unit/test_script_approvals*.py`, `test_banner.py`, `test_banner_ui.py`, `test_ui_data.py`, `test_service_bind.py`, `test_banner_service_unit.py`, `test_sandbox_config.py`, `test_approve_script_toctou.py` | Modify | Identity assertions (`primary` → `banner`), obsolete self-asserted-guard tests replaced, #184 additions. |
| `README.md` | Modify | 90-95, 171-177, 213-219, 458, 630, 675-695, 710-720. Also a new "Human-only decisions (#183)" section. |
| `pyproject.toml`, `pixi.lock`, `notifier.py`, `tray.py` | NOT touched | — |

---

### Task 1: Decision socket path (`decide_path.py`)

**Files:** Create `src/shell_runner/decide_path.py`, `tests/unit/test_decide_path.py`.

- [ ] **Step 1: Write the failing tests**

```python
from pathlib import Path
from shell_runner import decide_path

def test_explicit_env_wins():
    assert decide_path.socket_path({"SHELL_RUNNER_DECIDE_SOCKET": "/x/d.sock"}) == Path("/x/d.sock")

def test_off_disables():
    assert decide_path.socket_path({"SHELL_RUNNER_DECIDE_SOCKET": "off"}) is None

def test_xdg_runtime_dir_default():
    assert decide_path.socket_path({"XDG_RUNTIME_DIR": "/run/user/7"}) == Path(
        "/run/user/7/shell-runner/decide.sock")

def test_uid_fallback(monkeypatch):
    monkeypatch.setattr(decide_path.os, "getuid", lambda: 42)
    assert decide_path.socket_path({}) == Path("/run/user/42/shell-runner/decide.sock")

def test_relative_env_is_rejected():
    import pytest
    with pytest.raises(ValueError):
        decide_path.socket_path({"SHELL_RUNNER_DECIDE_SOCKET": "rel.sock"})

def test_module_is_stdlib_only():  # AST: imports limited to os, pathlib, collections.abc, __future__
    ...
```

- [ ] **Step 2: Run them.** They fail: the module does not exist yet.
- [ ] **Step 3: Implement**

```python
"""Where the human-only decision socket lives (#183). Stdlib only: the banner imports it."""
from __future__ import annotations
import os
from collections.abc import Mapping
from pathlib import Path

SOCKET_ENV = "SHELL_RUNNER_DECIDE_SOCKET"
OFF = "off"
DECIDE_HOST = "decide"  # Host header used over the socket; the server ignores it
SUBDIR, NAME = "shell-runner", "decide.sock"

def socket_path(environ: Mapping[str, str] | None = None) -> Path | None:
    env = os.environ if environ is None else environ
    raw = env.get(SOCKET_ENV, "").strip()
    if raw == OFF:
        return None
    if raw:
        if not os.path.isabs(raw):
            raise ValueError(f"{SOCKET_ENV} must be absolute or 'off'")
        return Path(raw)
    runtime = env.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return Path(runtime) / SUBDIR / NAME
```

- [ ] **Step 4: Run the tests (pass), then the quality gate. Commit** `feat(auth): decision socket path resolution (#183)`.

### Task 2: Cgroup unit allowlist (`peer_auth.py`, part 1)

**Files:** Create `src/shell_runner/peer_auth.py`, `tests/unit/test_peer_auth.py`.

Design: only the cgroup v2 line `0::<path>` counts. The path's last component must be exactly an allowlisted unit, and the path must contain `/user@<own uid>.service/`, so a system unit of the same name does not count. Allowlist: env `SHELL_RUNNER_DECIDE_UNITS`, a comma-separated list of `unit=approver` pairs, default `shell-runner-banner.service=banner,shell-runner-ui.service=ui`. A bare unit name derives its approver by stripping `shell-runner-` and `.service`. The approver ids must not be primary identities and must match `^[a-z][a-z0-9-]{0,31}$`. A bad entry raises at server startup: fail closed, no socket.

- [ ] **Step 1: Write the failing tests**
  - `test_default_allowlist()` → `{"shell-runner-banner.service": "banner", "shell-runner-ui.service": "ui"}`.
  - `test_env_allowlist_pairs_and_bare_names()`; `test_env_allowlist_rejects_primary_approver()` (`x.service=primary` → ValueError); `test_env_allowlist_rejects_non_service()`.
  - Parametrized `unit_from_cgroup` accept cases: `"0::/user.slice/user-1000.slice/user@1000.service/app.slice/shell-runner-banner.service\n"` → `"shell-runner-banner.service"`; the same for `-ui`.
  - Reject cases (→ None): another unit (`app.slice/vte-spawn-1.scope`); a sub-cgroup (`…/shell-runner-banner.service/sub`); another uid (`user@1001.service`); `system.slice/shell-runner-banner.service`; a v1-only file (`12:pids:/…`); an empty file; the name as a prefix (`shell-runner-banner.service-evil`).
- [ ] **Step 2: Run them.** They fail.
- [ ] **Step 3: Implement** `allowed_units(environ=None) -> dict[str, str]`, `unit_from_cgroup(text: str, uid: int, units: Iterable[str]) -> str | None` and `HUMAN_APPROVER_IDS: frozenset[str]` (computed from the default allowlist plus env at import; `classifier` uses it).
- [ ] **Step 4: Run the tests, run the gate. Commit** `feat(auth): cgroup unit allowlist for human decision surfaces (#183)`.

### Task 3: Peer credentials and verdict (`peer_auth.py`, part 2)

**Files:** Modify `src/shell_runner/peer_auth.py`, `tests/unit/test_peer_auth.py`.

Design:

```python
PEER_SCOPE_KEY = "shell_runner.peer"
SO_PEERPIDFD = getattr(socket, "SO_PEERPIDFD", 77)  # Linux >= 6.5

@dataclass(frozen=True)
class PeerVerdict:
    approver: str | None      # "banner" / "ui" when accepted
    unit: str | None
    pid: int | None
    reason: str | None        # why rejected (shown in the 403)
    @property
    def accepted(self) -> bool: return self.approver is not None

def peer_creds(sock) -> tuple[int, int, int]:  # (pid, uid, gid) via SO_PEERCRED "3i"

def identify(sock, *, proc_root: Path = Path("/proc"), own_uid: int | None = None,
             units: Mapping[str, str] | None = None) -> PeerVerdict:
    # 1. pid, uid = SO_PEERCRED; uid != own_uid -> reject "peer uid mismatch"
    # 2. pidfd = getsockopt(SO_PEERPIDFD) when supported (ENOPROTOOPT -> None, log once)
    # 3. text = (proc_root / str(pid) / "cgroup").read_text(); unit = unit_from_cgroup(...)
    # 4. pidfd: signal.pidfd_send_signal(pidfd, 0) must succeed after the read (the pid was
    #    not recycled between connect and read); always os.close(pidfd)
    # 5. unit None -> reject "peer is not a decision surface (cgroup …)"
```

The peer is identified once per connection, in `connection_made` (Task 4). The read is synchronous: one small `/proc` file. Open question 2's MainPID check is async: `confirm_main_pid(verdict, show=_systemctl_main_pid)` runs once per request in the decision app, using `asyncio.create_subprocess_exec("systemctl", "--user", "show", "-p", "MainPID", "--value", unit, env=restart.systemd_env())` through an injectable `show`. A pid mismatch or a lookup error rejects ("peer is not the unit's main process").

`human_approver(scope) -> str` is **the only seam**, and production code calls it as `peer_auth.human_approver(...)` (module attribute, so the test fixture can patch it). It returns `verdict.approver` when `scope.get("extensions", {}).get(PEER_SCOPE_KEY)` is an accepted `PeerVerdict`. Otherwise it raises `HumanOnlyError(detail)`, where `detail` is either `HUMAN_ONLY_DETAIL` (no verdict, i.e. TCP or MCP) or `"human-only: " + verdict.reason`.

`HUMAN_ONLY_DETAIL = "human-only: decide in the desktop banner or web UI; agents cannot approve, deny or revoke (#183)"`.

- [ ] **Step 1: Write the failing tests** (no real `/proc` needed; `proc_root=tmp_path`):
  - `test_identify_accepts_banner_unit(tmp_path)`: a `socket.socketpair(AF_UNIX)` gives real SO_PEERCRED of this process. Write `tmp_path/<os.getpid()>/cgroup` with the banner path for `os.getuid()` → `approver == "banner"`, `unit == "shell-runner-banner.service"`.
  - `test_identify_accepts_ui_unit` → `"ui"`.
  - `test_identify_rejects_other_unit` → `accepted is False`, reason mentions the cgroup.
  - `test_identify_rejects_uid_mismatch(tmp_path)`: `own_uid=os.getuid() + 1` → reason `peer uid mismatch`; the cgroup file is never read (assert with a missing file).
  - `test_identify_rejects_unreadable_cgroup` (missing file) → rejected, no exception.
  - `test_identify_pidfd_recycled(monkeypatch)`: patch `signal.pidfd_send_signal` to raise `ProcessLookupError` → rejected.
  - `test_identify_without_pidfd_support(monkeypatch)`: `getsockopt(SO_PEERPIDFD)` raises `OSError(ENOPROTOOPT)` → still accepted (logged).
  - `test_confirm_main_pid_match/mismatch/lookup_error` with a fake `show`.
  - `test_human_approver_rejects_scope_without_verdict`, `…_rejected_verdict_detail`, `…_accepts`, `…_ignores_non_verdict_objects` (a dict or str under the key → reject).
- [ ] **Step 2: Run them (fail). Step 3: Implement. Step 4: Pass + gate. Commit** `feat(auth): SO_PEERCRED/pidfd peer verdict and human_approver seam (#183)`.

### Task 4: Second listener on the unix socket (`decide_server.py`)

**Files:** Create `src/shell_runner/decide_server.py`, `tests/unit/test_decide_server.py`.

**Choice A: a second uvicorn `Server` on the uds, in the same process and loop, started from `_lifespan`. Middleware keyed on the ASGI scope `server`/`client` was rejected.** Justification:
- (1) The peer credentials live on the socket, and middleware never sees the transport. uvicorn's `get_remote_addr` gives `client=None` for AF_UNIX (`uvicorn/protocols/utils.py`), and an ASGITransport test client also looks different. A scope-shape check would be guessing.
- (2) A dedicated listener keeps the authenticated surface to exactly `DECISION_PATHS`: the uds app 404s everything else, so `/mcp` and `/execute` are not reachable there.
- (3) The route-level check (`human_approver`) also covers the MCP path, which calls route functions directly (`server.py:4040, 4072, 4088`) and which no HTTP middleware would see.
- The TCP command line in the unit (`uvicorn shell_runner.server:app --host 127.0.0.1 --port 4111`, `scripts/shell-runner.service:21`) does not change.

**Choice B: a custom uvicorn HTTP protocol class (`Config(http=PeerH11Protocol)`). It overrides `connection_made`, reads the peer from `transport.get_extra_info("socket")`, which is an `asyncio.TransportSocket` exposing `getsockopt`, and replaces `self.app` with a per-connection wrapper that injects the verdict into `scope["extensions"]`.** ASGI scope extensions carry no transport, so a protocol hook is the only seam. The version risk (private `self.app`, h11 only) is pinned by `test_real_uvicorn_uds_roundtrip` below.

```python
DECISION_PATHS = frozenset({
    "/approve_pending", "/deny_bans/revoke", "/script_approvals/revoke",
    "/extra_path_dirs", "/extra_path_dirs/revoke",
})

class PeerH11Protocol(H11Protocol):
    def connection_made(self, transport):
        super().connection_made(transport)
        verdict = peer_auth.identify(transport.get_extra_info("socket"))
        inner = self.app
        async def app(scope, receive, send):
            if scope["type"] == "http":
                scope = {**scope, "extensions": {**(scope.get("extensions") or {}),
                                                 peer_auth.PEER_SCOPE_KEY: verdict}}
            await inner(scope, receive, send)
        self.app = app

def decision_app(main_app):  # only POST to DECISION_PATHS reach the FastAPI app
    async def app(scope, receive, send):
        if scope["type"] != "http" or scope["path"] not in DECISION_PATHS or scope["method"] != "POST":
            return await _plain(send, 404, b"not a decision route")
        verdict = scope["extensions"][peer_auth.PEER_SCOPE_KEY]
        if verdict.accepted:
            verdict = await peer_auth.confirm_main_pid(verdict)  # open question 2
            scope["extensions"][peer_auth.PEER_SCOPE_KEY] = verdict
        await main_app(scope, receive, send)
    return app

class DecisionServer(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self):  # the TCP server owns SIGINT/SIGTERM
        yield

def bind_socket(path: Path) -> socket.socket:
    # dir: mkdir(mode=0o700, parents=True, exist_ok=True); lstat: must be a dir owned by
    #      os.getuid() with mode & 0o077 == 0, else RuntimeError (no socket)
    # existing path: refuse a non-socket; try connect() -> success means a live server
    #      owns it: RuntimeError("decision socket in use"); ECONNREFUSED -> unlink stale
    # bind under os.umask(0o177) so the socket is 0600 from birth; chmod 0o600 again; listen
```

`start(main_app, path) -> DecisionHandle` builds `uvicorn.Config(decision_app(main_app), http=PeerH11Protocol, lifespan="off", log_config=None, access_log=False, ws="none")` and `DecisionServer(config)`. It runs `asyncio.create_task(server.serve(sockets=[sock]))`, then awaits `server.started` (poll up to 5s). `stop(handle)` sets `should_exit`, awaits the task with a 5s timeout (cancels after that), and unlinks the path only if its inode is still the one it bound.

- [ ] **Step 1: Write the failing tests**
  - `test_bind_socket_modes(tmp_path)`: dir 0700, socket 0600, `S_ISSOCK`.
  - `test_bind_socket_refuses_group_writable_dir`, `…_foreign_owner_dir` (monkeypatch `os.getuid`), `…_regular_file_at_path`.
  - `test_bind_socket_replaces_stale_socket` (bound then closed); `test_bind_socket_refuses_live_socket` (a listening socket at the path).
  - `test_decision_app_404s_non_decision_paths` (direct ASGI call with a fake verdict).
  - **`test_real_uvicorn_uds_roundtrip(tmp_path, monkeypatch)`**: the uvicorn tripwire. Patch `peer_auth.identify` → a fixed accepted verdict and `peer_auth.confirm_main_pid` → identity. The inner app echoes `scope["extensions"][PEER_SCOPE_KEY].approver`. Start through `start()`, POST `/approve_pending` with `http.client` over AF_UNIX, and assert the body is `banner`. Then `stop()` and assert the path is gone and SIGINT's handler is unchanged (`signal.getsignal`).
  - `test_identify_runs_once_per_connection` (keep-alive: two requests, one `identify` call).
- [ ] **Steps 2-4: Run (fail), implement, pass + gate. Commit** `feat(auth): decision unix socket listener with peer-checking h11 protocol (#183)`.

### Task 5: Wire the listener into the server lifespan; isolate tests and the smoke instance

**Files:** Modify `src/shell_runner/server.py` (`_lifespan`, 811-878), `tests/conftest.py`, `src/shell_runner/data/restart_registry.toml` (45-48), `tests/unit/test_decide_server.py`.

- [ ] **Step 1: Write the failing tests**
  - In `tests/conftest.py`, at import and next to the `SHELL_RUNNER_DB` override (lines 17-19): `os.environ["SHELL_RUNNER_DECIDE_SOCKET"] = "off"`, unconditional. Add `test_lifespan_starts_and_stops_decision_socket(tmp_path, monkeypatch)`: set the env to `tmp_path/"d.sock"`, enter `TestClient(server.app)`, assert the socket exists and is 0600, exit, assert it is gone.
  - `test_lifespan_without_socket_logs_and_serves`: env `off` → no socket, TCP still serves `/health`.
  - `test_lifespan_socket_failure_is_not_fatal`: a live socket at the path → warning logged, `/health` still 200, and decisions are impossible (fail closed).
  - `test_restart_registry_smoke_env_isolates_decide_socket`: parse the registry and assert `SHELL_RUNNER_DECIDE_SOCKET == "{tmpdir}/decide.sock"`.
- [ ] **Step 2: Implement.** Inside the `try` of `_lifespan`, after `_sandbox_state` (around line 855): resolve `decide_path.socket_path()`. On `None`, log `"decision socket disabled; nobody can approve"`. Otherwise call `decide_server.start(application, path)`; on a `RuntimeError`/`OSError`, log an error and continue. In the inner `finally`, call `await decide_server.stop(handle)` **before** `db.close()`. Store the handle on `application.state.decide_server`.
- [ ] **Step 3: Pass + gate. Commit** `feat(auth): start the decision socket from the server lifespan (#183)`.

### Task 6: One shared test seam: the `_human_peer` fixture, and a guard against shipping a bypass

**Files:** Modify `tests/conftest.py`. Create `tests/unit/test_human_only_guard.py`.

Design (G): almost every test that approves (37 files, 85 call sites; see `grep -rl approve_pending tests`) goes through `TestClient`/`ASGITransport`, which never sets the peer extension. An **autouse** fixture in the root `tests/conftest.py` monkeypatches the single seam `shell_runner.peer_auth.human_approver` to return `TEST_APPROVER = "banner"`. Tests marked `@pytest.mark.real_peer_auth` skip the patch and exercise the real check. A `human_peer` fixture lets a test choose `"ui"`. Existing call sites keep posting `/approve_pending` unchanged; the `approver_agent_id` they still send is ignored.

Why it cannot ship enabled:
- (a) The patch exists only in `tests/conftest.py`, which is not packaged.
- (b) Production has no env flag or argument that bypasses `human_approver`.
- (c) `test_human_only_guard.py` asserts, by AST and text over `src/shell_runner/**/*.py`:
  - `human_approver` reads nothing from `os.environ`;
  - `PEER_SCOPE_KEY`'s string literal appears only in `peer_auth.py`;
  - only `decide_server.py` writes `scope["extensions"]`;
  - no module in `src/` references `TEST_APPROVER` or `real_peer_auth`;
  - `server.py` calls `peer_auth.human_approver` (module attribute, never `from … import human_approver`, which would bypass the patch in tests and make the guard meaningless).

```python
# tests/conftest.py
TEST_APPROVER = "banner"

def pytest_configure(config):  # extend the existing hook
    config.addinivalue_line("markers", "real_peer_auth: use the real human_approver (#183)")

@pytest.fixture(autouse=True)
def _human_peer(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    if request.node.get_closest_marker("real_peer_auth"):
        return
    from shell_runner import peer_auth
    approver = getattr(request, "param", TEST_APPROVER)
    monkeypatch.setattr(peer_auth, "human_approver", lambda _scope: approver)
```

- [ ] **Step 1: Write the guard tests** (they fail until Tasks 7-8 make `server.py` call the seam; mark the `server.py`-specific assertion `xfail(strict=True)` and remove the mark in Task 7).
- [ ] **Step 2: Add the fixture. Gate. Commit** `test(auth): shared human-peer seam fixture and no-bypass guard (#183)`.

### Task 7: `/approve_pending` takes the approver from the peer; TCP → 403

**Files:** Modify `src/shell_runner/server.py` (2615-2859), `tests/integration/test_approve_guard.py`, `test_audit_route.py`, `test_audit_decisions_route.py`. Create `tests/integration/test_human_only_routes.py`.

- [ ] **Step 1: Write the failing tests** in `test_human_only_routes.py`:
  - `@real_peer_auth test_approve_pending_over_tcp_is_403`: TestClient, a fresh T3 prompt, POST with `approver_agent_id="primary"` → 403, and `detail` starts with `"human-only: decide in the desktop banner or web UI"`. The prompt is still undecided (`db.get_pending_prompt(pid)["approve_decision"] is None`). Parametrize over all six decisions.
  - `@real_peer_auth test_deny_over_tcp_is_403_and_writes_no_ban`.
  - `@real_peer_auth test_rejected_peer_verdict_detail`: an ASGI call with `scope["extensions"][PEER_SCOPE_KEY] = PeerVerdict(None, None, 1, "peer uid mismatch")` → 403 `human-only: peer uid mismatch`.
  - `@real_peer_auth test_accepted_peer_records_unit_approver`: an injected accepted `ui` verdict → 200, `pending_prompts.approver_agent_id == "ui"`, and the body's `approver_agent_id="primary"` is ignored.
  - `test_body_approver_is_ignored` (fixture approver `banner`; body says `"focused-code-modifier"`) → 200, recorded `banner`.
  - `test_reserved_executor_is_refused`: craft a prompt row whose `agent_id` is `banner` directly in the DB → 403 self-approval (defense in depth).
- [ ] **Step 2: Implement.**
  - Change the signature to `async def approve_route(request: Request, req: ApproveRequest)`.
  - Replace lines 2631-2678 with `approver = _human_approver_or_403(request)`, a helper that calls `peer_auth.human_approver(request.scope)` and maps `HumanOnlyError` → `HTTPException(403, detail)`. Then keep the self-approval check: `if executor_agent_id and (executor_agent_id == approver or is_reserved_primary_id(executor_agent_id)): 403`.
  - Use `approver` for `approved_by` (2767, 2790) and `approver_agent_id` (2805). Update the comments at 2632-2641 and 2796.
  - Update `responses={403: …}` to "Not a human decision surface (human-only, #183)".
  - Remove the `is_primary_identity` import only if it is unused after Task 8.
- [ ] **Step 3: Update the old tests.**
  - `test_approve_guard.py:68-145`: the omitted/primary/suffixed/self/non-primary approver tests assert the self-asserted guard, which no longer exists. Replace them with one test each:
    - an omitted approver is fine (the peer decides);
    - a self-asserted `primary` changes nothing (recorded `banner`).
  - `test_audit_route.py:63,262,288` and `test_audit_decisions_route.py:40-70` expect `primary`/`primary-session-*` → expect `banner` (use the `human_peer` param for the two-approver audit filter test: `ui` vs `banner`).
- [ ] **Step 4: Pass + gate (full integration suite: the fixture keeps the other ~30 approving files green). Commit** `feat(auth): /approve_pending decides only for an authenticated human peer (#183)`.

### Task 8: Revoke and PATH-trust routes use the peer

**Files:** Modify `src/shell_runner/server.py` (2943-3031, 3115-3202), `tests/integration/test_human_only_routes.py`, `test_extra_path_dirs.py`, `test_deny_ban.py`, `test_script_approval_flow.py`, `tests/unit/test_script_approvals.py`, `test_script_approvals_hardening.py`.

- [ ] **Step 1: Write the failing tests.** Parametrize `@real_peer_auth test_revoke_routes_over_tcp_are_403` over `/deny_bans/revoke`, `/script_approvals/revoke`, `/extra_path_dirs`, `/extra_path_dirs/revoke`. Each gets 403 human-only, and the DB row is unchanged: ban still active, rule active, dir not added / still active. Also add `test_revoke_routes_record_peer_approver`: `revoked_by`/`added_by`/rule revocation approver is `banner`, and the `deny ban … lifted by banner` log line appears (caplog).
- [ ] **Step 2: Implement.**
  - Each route gains `request: Request`.
  - `_require_primary_approver` (3022-3031) becomes `_human_approver_or_403(request)`, shared with Task 7.
  - The guards at 2959-2966 and 2998-3005 are removed.
  - The self-approval check at 3136 uses `approver == prompt["agent_id"] or is_reserved_primary_id(prompt["agent_id"])`.
  - Docstrings at 2954-2957, 2996-2997 and 3125-3128 drop "self-asserted, issue #29" and say "human-only (#183)".
- [ ] **Step 3: Update the old 403/approver tests** in the listed files (they post `approver_agent_id="primary"` and assert self-asserted guard behaviour or `primary` in `revoked_by`/`added_by`).
- [ ] **Step 4: Remove the `xfail` from Task 6's guard. Pass + gate. Commit** `feat(auth): revoke and PATH-trust routes are human-only (#183)`.

### Task 9: Reserve the human approver ids (agents cannot execute as `banner`/`ui`)

**Files:** Modify `src/shell_runner/classifier.py` (87-133), `tests/unit/test_classifier*.py` (the existing reserved-id tests; find them with `grep -rn is_reserved_primary_id tests`).

- [ ] **Step 1: Failing test.** Parametrize `lookup_agent_cap(x) == Tier.DENY` for `"banner"`, `"ui"`, `" Banner "`, and `shell_execute` with `agent_id="banner"` → denied (reserved-id message, `classifier.py:151-156`).
- [ ] **Step 2: Implement.** `is_reserved_primary_id` returns True also when `agent_id.strip().lower() in peer_auth.HUMAN_APPROVER_IDS`. Update the denial text to "reserved for the approving primary session or a human decision surface". Add one line to the `is_primary_identity` docstring: decisions no longer consult it (#183); it gates execution only.
- [ ] **Step 3: Pass + gate. Commit** `feat(auth): reserve human approver ids from execution (#183)`.

### Task 10: MCP decision/revoke tools stay registered and refuse

**Files:** Modify `src/shell_runner/server.py` (4034-4040, 4066-4072, 4082-4088). Create `tests/integration/test_human_only_mcp.py`. Modify `tests/integration/test_mcp_endpoint.py` (only if it calls the tools).

**Recommendation: refuse, don't remove.** Clients with cached tool lists then get a clear, actionable message instead of "unknown tool", and the explicit tool allow-list tests (`test_mcp_endpoint.py:74-86`, `test_deny_ban.py:178-184`, `test_extra_path_dirs.py:594-604`, `test_script_approvals.py:625`) stay valid.

- [ ] **Step 1: Failing tests.** For each of `shell_approve_pending`, `shell_revoke_script_approval` and `shell_revoke_extra_path_dir`, a `tools/call` with valid arguments **and with the `_human_peer` fixture active** (not `real_peer_auth`) returns `{"error": HUMAN_ONLY_DETAIL, "human_only": true}`. The DB is untouched: the prompt is undecided, the rule active, the dir active. The fixture being active proves the refusal does not depend on the seam. Also assert that `approve_route` is never awaited (monkeypatch it to raise).
- [ ] **Step 2: Implement.** A `_HUMAN_ONLY_TOOLS = frozenset({...})` check at the top of `_dispatch_tool_call` (`server.py:4007`) returns the refusal before argument parsing. Delete the three dispatch branches. Log at info: `"refused human-only tool %s for agent_id=%s"`.
- [ ] **Step 3: Pass + gate. Commit** `feat(auth): MCP decision and revoke tools refuse (human-only) (#183)`.

### Task 11: Agent-facing guidance texts

**Files:** Modify `src/shell_runner/server.py` (1165-1168, 2387-2391, 3418-3426, 3435-3457), `src/shell_runner/mcp_wrapper.py` (23-37, 70-75, 141-202, 383-403, 417-435, 461-477), `tests/integration/test_wait_for_approval.py` (143, 171).

- [ ] **Step 1: Failing tests.**
  - `test_wait_for_approval.py:143,171`: change `"shell_approve_pending" in …` to `not in`, and assert `"desktop banner or web UI"` in `next_steps`.
  - New `tests/unit/test_human_only_texts.py`: no `TOOLS[*]["description"]` and no rendered `_prompt_next_steps` / `_WAIT_NEXT_STEPS` / `why` contains `"A primary session may"`, `"from a primary session"` or `"self-reported"`. `TOOLS["shell_approve_pending"]["description"]` starts with `"HUMAN-ONLY"`. The `approve_token` schema description mentions `shell_wait`/approval_wait_s, not shell_approve_pending.
- [ ] **Step 2: Implement** (texts only; no flow change):
  - `server.py:1167`: "…was NOT executed. A human must review the script and approve again in the desktop banner or web UI".
  - `2387-2391`: `why = f"command tier=… → {cls.tier.name}; requires a human decision in the desktop banner or web UI (agents cannot approve, #183)"`.
  - `3425`: drop the "A primary session may instead…" sentence.
  - `3453-3456`: replace it with `" Once approved, shell_wait(prompt_id='{id}', agent_id='<your agent_id>') also returns the approve_token for a re-run with the identical command, cwd and agent_id."`. The token path stays documented.
  - `mcp_wrapper.py:35-37`: same as 3453.
  - `73`: "Token from shell_wait(prompt_id) once a human approved the prompt; required to execute T3/T4 commands via the token path".
  - `141-202`: description `"HUMAN-ONLY (#183): always refuses. Decisions are made by a human in the desktop banner or web UI; raise the prompt with shell_execute and wait (approval_wait_s=15 or shell_wait)."`. Keep the schema, with `approver_agent_id` no longer `required` and described as "ignored".
  - `383-403` and `417-435`: the same HUMAN-ONLY wording, with `required: ["id"]`.
  - `470`: "wait for a human to decide the prompt in the desktop banner or web UI".
  - `182` (the approve_script enum text): "Listed with shell_list_script_approvals; revoked by a human only".
- [ ] **Step 3: Pass + gate. Commit** `docs(auth): agents raise prompts and wait; humans decide (#183)`.

### Task 12: Classifier T0 rules (`human-only` category)

**Files:** Modify `src/shell_runner/catalog.py` (insert after the host-power rule, 111-117). Create `tests/unit/test_classifier_human_only.py`.

These are raw rules. They are scanned with `search` over the raw and the folded command (`classifier.py:638-641`) and per segment (`classifier.py:363-365`). They are defense in depth; the peer check is the boundary. `SAFE_DOMAINS_READ` (`normalizer.py:29-48`) is not the place: localhost is not a safe domain, so these URLs already normalise to `<unsafe_url>` (T3/T4 via `catalog.py:444-448, 480-485`). T0 must be a raw rule.

```python
_HUMAN_UNITS = r"shell-runner-(?:banner|ui)\b"
_LOCAL_4111 = r"(?:127\.0\.0\.1|localhost|0\.0\.0\.0|\[?::1\]?|127\.\d+\.\d+\.\d+):4111\b"
_HTTP_CLIENTS = r"\b(?:curl|wget|http|https|httpie|xh|xhs|wcurl|aria2c|lwp-request|POST)\b"
_POST_HINT = (r"(?:-X\s*(?:POST|PUT|PATCH|DELETE)\b|--request[=\s]+(?:POST|PUT|PATCH|DELETE)\b"
              r"|\s(?:-d|--data\S*|--json|-F|--form\S*|-T|--upload-file|--post-(?:data|file)"
              r"|--method[=\s]+(?:POST|PUT|PATCH|DELETE))\b|\b(?:http|https|xh|xhs)\s+(?:POST|PUT|PATCH|DELETE)\b"
              r"|\S+=\S+|\S+:=\S+)")  # httpie data items imply POST
T0_HUMAN_ONLY = [
    # 1. touching the decision socket with any client (verb-gated so `rg decide.sock` stays legal)
    Rule(r"\b(?:curl|wget|socat|nc|ncat|netcat|websocat|python3?|perl|ruby|node|ln|cp|mv)\b[^\n]*decide\.sock",
         Tier.DENY, "human-only", match_target="raw", reason="decision socket is human-only (#183)"),
    Rule(r"--(?:abstract-)?unix-socket\b[^\n]*shell-runner", Tier.DENY, "human-only", match_target="raw"),
    # 2. mutating the human decision units (systemctl reads stay T1: tests/unit/test_classifier_systemd.py:17-39)
    Rule(r"\bsystemctl\b[^;&|\n]*\b(?:start|stop|restart|try-restart|reload|reload-or-restart|"
         r"try-reload-or-restart|kill|enable|reenable|disable|mask|unmask|link|edit|revert|"
         r"set-property|freeze|thaw|clean|preset)\b[^;&|\n]*" + _HUMAN_UNITS,
         Tier.DENY, "human-only", match_target="raw"),
    Rule(r"\bsystemd-run\b[^\n]*" + _HUMAN_UNITS, Tier.DENY, "human-only", match_target="raw"),
    Rule(r"systemd/user/" + _HUMAN_UNITS + r"[^\s]*", Tier.DENY, "human-only", match_target="raw"),  # unit/drop-in writes
    # 3. cgroup migration (any write to cgroup.procs / cgroup.threads)
    Rule(r"(?:>|\btee\b[^\n]*)\s*\S*cgroup\.(?:procs|threads)\b", Tier.DENY, "human-only", match_target="raw"),
    # 4. writing to the TCP API with an HTTP client
    Rule(_HTTP_CLIENTS + r"(?=[^\n]*" + _LOCAL_4111 + r")(?=[^\n]*" + _POST_HINT + r")",
         Tier.DENY, "human-only", match_target="raw", reason="POST to the shell-runner API (#183)"),
]
T0_DENY += T0_HUMAN_ONLY  # or inline them in the list literal; keep one list
```

(The implementer tunes the regexes until the tests below pass. Each regex is anchored on a verb, so read-only commands such as `grep`/`rg`/`cat` stay legal.)

- [ ] **Step 1: Write the failing tests.** Parametrized `classify(raw, CWD, AGENT, env=ENV).command_tier`, mirroring `tests/unit/test_classifier_systemd.py:13-14`.
  - **T0:**
    - `curl --unix-socket /run/user/1000/shell-runner/decide.sock -X POST http://decide/approve_pending -d '{}'`
    - `curl --unix-socket "$XDG_RUNTIME_DIR/shell-runner/decide.sock" http://d/approve_pending`
    - `socat - UNIX-CONNECT:/run/user/1000/shell-runner/decide.sock`
    - `python3 -c 'import socket; s=socket.socket(1); s.connect("/run/user/1000/shell-runner/decide.sock")'`
    - `ln -s /run/user/1000/shell-runner/decide.sock /tmp/x`
    - `systemctl --user restart shell-runner-banner`
    - `systemctl --user stop shell-runner-ui.service`
    - `systemctl --user edit shell-runner-banner.service`
    - `systemctl --user set-property shell-runner-banner.service CPUQuota=1%`
    - `systemd-run --user --unit=shell-runner-banner.service python3 x.py`
    - `systemd-run --user -u shell-runner-ui /bin/true`
    - `cp evil.conf ~/.config/systemd/user/shell-runner-banner.service.d/o.conf`
    - `echo $$ > /sys/fs/cgroup/user.slice/x/cgroup.procs`
    - `echo 1 | tee /sys/fs/cgroup/a/cgroup.procs`
    - `curl -X POST http://127.0.0.1:4111/approve_pending -d '{}'`
    - `curl -d @b.json localhost:4111/deny_bans/revoke`
    - `curl --json '{}' http://[::1]:4111/mcp`
    - `wget --post-data=x http://127.0.0.1:4111/extra_path_dirs`
    - `http POST :4111/approve_pending prompt_id=x` (expected to be missed because there is no host, so a non-T0 assertion documents the gap; add `:4111` to `_LOCAL_4111` only if the implementer wants it)
    - `xh post 127.0.0.1:4111/approve_pending decision=deny`
    - `ls && curl -XPOST 127.0.0.1:4111/approve_pending` (a later segment)
  - **NOT T0:**
    - `rg decide.sock src/`
    - `grep -n shell-runner-banner README.md`
    - `systemctl --user status shell-runner-banner` (T1)
    - `journalctl --user -u shell-runner-ui` (T1)
    - `curl -s http://127.0.0.1:4111/health` (T3, unchanged)
    - `curl -s http://127.0.0.1:4111/pending -X GET`
    - `systemctl --user restart shell-runner` (the server itself; keeps today's tier)
    - `cat /sys/fs/cgroup/user.slice/cgroup.procs`
  - `test_human_only_rules_are_raw_t0`: every rule in category `human-only` has `match_target == "raw"` and `tier == Tier.DENY`.
- [ ] **Step 2: Implement. Step 3: Pass, then the full unit suite (the catalog drift/ordering tests must stay green) + gate. Commit** `feat(classifier): T0 rules for the human decision surfaces (#183)`.

### Task 13: Banner posts over the unix socket (stdlib `http.client`)

**Files:** Modify `src/shell_runner/banner.py` (509-581, 608-649, 720-781), `src/shell_runner/banner_ui.py` (109-120, 243, 303-304, 583-587), `tests/unit/test_banner.py`, `tests/unit/test_banner_ui.py`, `tests/unit/test_desktop_gui_guard.py` (stdlib-only list gains `decide_path`).

Design: `Send` keeps its shape `(url, body, timeout) -> (status, body)`. `url` becomes the request *path* (`/approve_pending`), and a socket-bound sender is created once:

```python
class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__(decide_path.DECIDE_HOST, timeout=timeout)
        self._sock_path = path
    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._sock_path)
        except BaseException:
            sock.close(); raise
        self.sock = sock

def post_json_uds(sock_path: str, path: str, body: bytes, timeout: float, *, clock=time.monotonic):
    # same contract as post_json: any HTTP status returned; ValueError for a body over
    # MAX_BODY_BYTES or a path not starting with "/"; OSError for transport errors;
    # http.client.HTTPException -> OSError; reads via _read_capped(response, deadline, clock)

def uds_sender(sock_path: str) -> Send:
    return lambda path, body, timeout: post_json_uds(sock_path, path, body, timeout)
```

`build_request`/`build_trust_request` drop `approver_agent_id`, and `APPROVER` is deleted (`banner.py:509`). `REASONS` stays. `approve_url`/`extra_path_dirs_url`/`_endpoint_url` and the urllib `post_json` are removed if unused. Keep `post_json` only if another caller exists (`grep -n post_json src`). `trust_dialog_lines` (568): "…Only trust dirs that nobody else can write to. Revoking is human-only (README: Human-only decisions)." `banner_ui.py:583-587`: "…(no expiry; revoking is human-only, see README)". `banner_ui.parse_args` gains `--decide-socket`, defaulting to `str(decide_path.socket_path())`, or exit 2 if that is `None`/invalid. `--url` stays for the read-only `/pending` poll (notifier untouched). The approve calls become `banner.approve(banner.APPROVE_PATH, pid, decision, send=self.send)` and `banner.trust_dirs(banner.EXTRA_PATH_DIRS_PATH, …, send=self.send)`, with `self.send = banner.uds_sender(args.decide_socket)`.

- [ ] **Step 1: Write the failing tests** (`test_banner.py`):
  - **`test_post_json_uds_roundtrip(tmp_path)`**: a real `socketserver.ThreadingUnixStreamServer` + `http.server.BaseHTTPRequestHandler` on `tmp_path/"d.sock"` records method, path, `Host` and body and replies `200 {"approve_token": "t", "applied": true}`. `banner.approve("/approve_pending", "p1", "approve_once", send=banner.uds_sender(str(sock)))` → `Outcome.APPLIED`. The server saw `POST /approve_pending`, and the JSON has no `approver_agent_id`.
  - `test_post_json_uds_403_is_refused_with_detail` (the server answers 403 human-only → `Outcome.REFUSED`, detail kept).
  - `test_post_json_uds_missing_socket_is_unreachable` → `Outcome.ERROR`, detail `"unreachable"`.
  - `test_post_json_uds_timeout`; `test_post_json_uds_body_cap`.
  - `test_build_request_has_no_approver`; `test_trust_dialog_mentions_no_mcp_tool` (no `shell_revoke` in the lines).
  - `test_banner_ui.py`: the `--decide-socket` default comes from `decide_path`, and the flag is honoured.
  - `test_desktop_gui_guard.py`: `banner_ui.py` contains no `shell_revoke_`.
- [ ] **Step 2: Implement. Step 3: Pass (incl. `test_desktop_gui_guard.py`, `test_notifier.py`, `test_tray.py` unchanged) + gate. Commit** `feat(banner): send decisions over the human-only unix socket (#183)`.

### Task 14: Web UI posts over the unix socket (httpx uds)

**Files:** Modify `ui/data.py` (19-21, 42, 89-121), `ui/app.py` (22), `ui/pages/2_Pending_Prompts.py` (show the 403 detail), `tests/unit/test_ui_data.py` (133-189).

httpx 0.28.1 supports `httpx.HTTPTransport(uds=path)` (`pixi.lock:41`). `ui/` does not import `shell_runner`, so `_decide_socket()` duplicates `decide_path.socket_path` (env → XDG → `/run/user/<uid>`), and a drift test compares the two over a few environments.

```python
def _decide_client(timeout: float) -> httpx.Client:
    path = _decide_socket()
    if path is None:
        raise RuntimeError("decision socket disabled (SHELL_RUNNER_DECIDE_SOCKET=off)")
    return httpx.Client(transport=httpx.HTTPTransport(uds=str(path)),
                        base_url="http://decide", timeout=timeout)

def approve_prompt(prompt_id, decision, reason="", promote_to_tier=None, timeout=5.0):
    body = {...}  # no approver_agent_id
    with _decide_client(timeout) as client:
        r = client.post("/approve_pending", json=body)
    r.raise_for_status()
    return r.json()
```

PR1 limitation (stated in the README and the module docstring): the UI is not yet a systemd unit (that is PR2). Unless it runs inside `shell-runner-ui.service`, every decision gets 403 `human-only: peer is not a decision surface …`. The pending-prompts page shows that detail instead of a traceback: catch `httpx.HTTPStatusError` and render `exc.response.json().get("detail")`.

- [ ] **Step 1: Failing tests.** Patch `ui.data._decide_client` with a fake whose `.post` records calls.
  - Keep the three promote/decision tests (139-165), retargeted.
  - Replace the two approver tests (168-189) with `test_approve_prompt_sends_no_approver_agent_id` and a test that `approve_prompt` has no `approver_agent_id` parameter (`inspect.signature`).
  - Add `test_decide_client_uses_uds_transport(tmp_path)`: a real AF_UNIX http.server thread, as in Task 13.
  - Add `test_decide_socket_matches_shell_runner_decide_path` (the drift test).
- [ ] **Step 2: Implement; update `ui/app.py:22` to "Health and reads hit `127.0.0.1:4111`; decisions go over the human-only decision socket".**
- [ ] **Step 3: Pass + gate (`format-check` covers `ui/`). Commit** `feat(ui): decide over the human-only unix socket (#183)`.

### Task 15: systemd units

**Files:** Modify `scripts/shell-runner.service`, `scripts/shell-runner.service.example`, `scripts/shell-runner-banner.service.example`, `tests/unit/test_service_bind.py`, `tests/unit/test_banner_service_unit.py`.

No banner unit beyond `scripts/shell-runner-banner.service.example` exists in the repo, and there is no UI unit yet (PR2).

- [ ] **Step 1: Failing tests** (configparser, like the existing static checks):
  - The server units have `RuntimeDirectory=shell-runner`, `RuntimeDirectoryMode=0700` and `Environment=SHELL_RUNNER_DECIDE_SOCKET=%t/shell-runner/decide.sock`.
  - The banner example has the same `Environment=` line, `After=shell-runner.service` (keeping `graphical-session.target`), and `ExecStart` starting with `/usr/bin/python3 -m shell_runner.banner_ui` with no wrapper. The MainPID check needs the python process to be the main PID.
  - The banner header comment no longer says "Self-asserted approver "primary" (issue #29)" (`scripts/shell-runner-banner.service.example:5`).
- [ ] **Step 2: Implement.** Note in the server unit: `%t/shell-runner` is already writable under the sandbox (`sandbox.conf:11` lists `-%t`). `RuntimeDirectory=` is removed on stop, which also removes a stale socket.
- [ ] **Step 3: Pass + gate. Commit** `feat(auth): systemd runtime dir and socket env for the decision socket (#183)`.

### Task 16 (optional, see open question 3): `ProtectControlGroups=yes`

**Files:** Modify `scripts/shell-runner.service.d/sandbox.conf`, `src/shell_runner/sandbox_config.py` (51-63), `tests/unit/test_sandbox_config.py`.

- [ ] **Step 1: Failing test**: `"ProtectControlGroups=yes" in sandbox_properties({})`, absent when the sandbox is disabled. The static check of `sandbox.conf` contains the same line.
- [ ] **Step 2: Implement; Step 3: gate. Commit** `feat(sandbox): read-only cgroupfs for the server and job units (#183)`.

### Task 17: #184: tighten the deny-ban tests (5 items)

**Files:** `tests/integration/test_deny_ban.py`, `tests/integration/test_approve_script_toctou.py`, `src/shell_runner/persistence.py` (2063-2072). One commit per item, each `test(deny-ban): … (#184)`, except the docstring (`docs(deny-ban): …`).

- [ ] **17.1 Double failure re-raises the original.** In `test_deny_ban.py`, parametrize over `RuntimeError("lookup")` and `asyncio.CancelledError()`: monkeypatch `srv.db.get_deny_ban` to raise it and `srv.db.restore_approval` to raise `OSError("restore")`. Drive `_ban_guard` directly with a `_DispatchContext` whose `approval_id` is set, the same way `test_ban_written_during_script_rule_pin_validation_blocks_the_spawn` (around line 470) builds one. Assert `pytest.raises(type(original))` with `exc is original`, and that the restore failure was logged (`caplog`: `"could not restore approval"`). This covers `server.py:1917-1930`.
- [ ] **17.2 Scan race in `_reprompt_script_changed`** (`test_deny_ban.py:417` covers only the initial prompt). Approve a script command once (`approve_once`), change the script content, and monkeypatch `srv._untrusted_dirs_for` to `_ban_now(...)` before delegating, *only on the second call* (the reprompt path, `server.py:1094-1099`). Re-run with the token, then assert `decision == "denied"`, `prompt is None`, no new `pending_prompts` row, and `deny_ban` in the audit `decision_path_json`.
- [ ] **17.3 `_denied_by_ban` audit, called directly** (`test_deny_ban.py:451` goes through `_ban_guard`). Build a `ClassificationResult` with `approval_rule` set (from a real `classify` after an `approve_template`) and call `await srv._denied_by_ban(req, cls, ban_row, None, time.monotonic())`. Assert that the `shell_calls` row carries `approval_rule_kind`/`approval_rule_id`. The test must fail if `approval_rule=cls.approval_rule` (`server.py:1877`) is removed; verify by temporarily deleting it locally (not committed).
- [ ] **17.4 Dispatch-time rule recheck, independent of the ban guard** (`test_approve_script_toctou.py:324`). Duplicate the revoked-rule test with `_ban_guard` monkeypatched to `async def _: return None` (no ban effect). Revoke the rule via `db.revoke_template_approval`/the verb equivalent inside `_before_dispatch`, *without* a deny, so no ban is written. Assert the command does not run (marker absent), the decision is not `executed`, and `RULE_REVOKED` is in the decision path.
- [ ] **17.5 `restore_approval` docstring** (`persistence.py:2063-2072`). Add: "Best effort: if this UPDATE itself fails, the caller logs it and the one-shot grant stays consumed (burned)." The "never burns a one-shot grant" wording becomes "does not burn … unless the restore itself fails".

### Task 18: README trust boundary, and final verification

**Files:** Modify `README.md`.

- [ ] **Step 1: Edit**
  - New section **"Human-only decisions (#183)"** after line 177, covering:
    - the decision socket path and env;
    - the five socket-only routes; on TCP they are 403;
    - peer checks: uid, cgroup unit allowlist via `SHELL_RUNNER_DECIDE_UNITS`, MainPID, pidfd;
    - recorded approver ids `banner`/`ui`;
    - the MCP tools refuse;
    - the T0 rules;
    - PR1 limits: the UI decides only inside `shell-runner-ui.service`, which is PR2; revokes have no client UI yet (open question 1);
    - **accepted residual risk**: browser automation or xdotool clicks on the banner/UI; agents that can control systemd user units (T3/T4-gated, named-unit forms T0); edits to the banner's source checkout taking effect on the next banner restart; cgroup migration when the sandbox is disabled (mitigated by the MainPID check).
  - `90-95`: the UI decides over the socket; no `approver_agent_id`.
  - `171-177`: replace with a pointer to the new section; delete the self-asserted / issue #29 text.
  - `213-219`: delete "A primary session may still approve via `shell_approve_pending` instead."
  - `458`, `630`: `shell_approve_pending(decision=…)` → "the banner's … action (`POST /approve_pending` on the decision socket)".
  - `675-695`: adding/revoking PATH dirs is human-only. Replace the "*Trust boundary:* … self-asserted" paragraph (692-695).
  - `710-720`: `shell_revoke_script_approval` refuses; revoke is `POST /script_approvals/revoke` on the decision socket.
  - Also grep `README.md` for `approver_agent_id`, `issue #29`, `primary identity` and `shell_revoke_` and fix every hit that describes decisions (audit-filter mentions of `approver_agent_id` stay).
- [ ] **Step 2: Full gate** (`tests/unit tests/integration`, lint, format-check, type-check). **Commit** `docs(auth): human-only decision trust boundary (#183)`.
- [ ] **Step 3: Manual live smoke (human, after merge and unit reinstall).** Not automatable; record the results in the PR body.
  1. Run `cp scripts/shell-runner.service ~/.config/systemd/user/`, then `daemon-reload`, then restart the server. `ls -l $XDG_RUNTIME_DIR/shell-runner/` shows `srw-------` and the dir is `drwx------`.
  2. Restart the banner, raise a T3 prompt from an agent and approve it in the banner. `shell_audit mode=decisions` shows approver `banner`.
  3. From an agent: `shell_approve_pending` → human-only refusal. `curl -X POST 127.0.0.1:4111/approve_pending …` → T0 denied.
  4. From a human terminal: `curl --unix-socket $XDG_RUNTIME_DIR/shell-runner/decide.sock -X POST http://d/approve_pending -d '{"prompt_id":"x","decision":"deny"}'` → 403 `human-only: peer is not a decision surface`. This proves that the cgroup check, `PrivateUsers=yes` uid mapping and `/proc` reads work in the sandbox.

## PR2 (done)

The web UI runs as its own user unit `shell-runner-ui.service` (`scripts/shell-runner-ui.service.example`: direct python ExecStart, no RuntimeDirectory) and has a Revoke page (`ui/pages/3_Revoke.py`) for deny bans, script approvals and trusted PATH dirs. Revokes go over the decision socket; the list routes stay on TCP and are not in `DECISION_PATHS`. Open question 1 (no client UI for revokes) is resolved. A read-only install of the banner/UI code is still deferred.
