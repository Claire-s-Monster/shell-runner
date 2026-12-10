"""Where the human-only decision socket lives (#183).

Stdlib only: the desktop banner (system python) imports it. The server listens on this
unix socket for prompt decisions and revokes; ``SHELL_RUNNER_DECIDE_SOCKET=off`` disables
the socket, which fails closed (nobody can decide).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

SOCKET_ENV = "SHELL_RUNNER_DECIDE_SOCKET"
OFF = "off"
# Host header sent over the socket; the server ignores it.
DECIDE_HOST = "decide"
SUBDIR = "shell-runner"
NAME = "decide.sock"


def socket_path(environ: Mapping[str, str] | None = None) -> Path | None:
    """The decision socket path, or None when disabled (``off``).

    ``SHELL_RUNNER_DECIDE_SOCKET`` (absolute) wins; else ``$XDG_RUNTIME_DIR/shell-runner/
    decide.sock``; else ``/run/user/<uid>/shell-runner/decide.sock``. Raises ValueError for a
    relative path.
    """
    env = os.environ if environ is None else environ
    raw = env.get(SOCKET_ENV, "").strip()
    if raw == OFF:
        return None
    if raw:
        if not os.path.isabs(raw):
            raise ValueError(f"{SOCKET_ENV} must be an absolute path or 'off', got {raw!r}")
        return Path(raw)
    runtime = env.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{os.getuid()}"
    if not os.path.isabs(runtime):
        raise ValueError(f"XDG_RUNTIME_DIR must be an absolute path, got {runtime!r}")
    return Path(runtime) / SUBDIR / NAME
