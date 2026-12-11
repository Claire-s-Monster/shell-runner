"""Unit tests for executor extra PATH dirs (config-session feedback 2026-10-15)."""

from __future__ import annotations

import importlib
import os
import stat
from pathlib import Path

import pytest

import shell_runner.executor as executor


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("SHELL_RUNNER_CWD_ROOT", "/")
    monkeypatch.delenv("SHELL_RUNNER_CWD_ROOTS", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    importlib.reload(executor)
    yield
    importlib.reload(executor)


def _mkdirs(tmp_path: Path, *names: str) -> list[str]:
    out = []
    for name in names:
        d = tmp_path / name
        d.mkdir(parents=True, exist_ok=True)
        out.append(str(d))
    return out


def test_unset_uses_default_dirs_under_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SHELL_RUNNER_EXTRA_PATH", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    _mkdirs(tmp_path, ".pixi/bin", ".cargo/bin")  # .local/bin intentionally absent
    _fake_opt_conda(monkeypatch, present=False)
    assert executor.extra_path_dirs() == [
        str(tmp_path / ".pixi/bin"),
        str(tmp_path / ".cargo/bin"),
    ]


def _fake_opt_conda(
    monkeypatch: pytest.MonkeyPatch,
    *,
    present: bool,
    uid: int = 0,
    mode: int = 0o755,
    parent_mode: int = 0o755,
) -> None:
    """Make /opt/conda/bin exist (or not) with the given owner and modes, regardless of
    the host. Every other chain member (/opt, /) is root 755 on a read-only mount."""
    real_isdir = executor.os.path.isdir
    monkeypatch.setattr(
        executor.os.path,
        "isdir",
        lambda p: present if p == "/opt/conda/bin" else real_isdir(p),
    )

    def fake_stat(path: str) -> os.stat_result:
        owner, perm = {
            "/opt/conda/bin": (uid, mode),
            "/opt/conda": (uid, parent_mode),
        }.get(path, (0, 0o755))
        return os.stat_result((stat.S_IFDIR | perm, 1, 1, 1, owner, owner, 0, 0, 0, 0))

    monkeypatch.setattr(executor, "_stat_path", fake_stat)
    monkeypatch.setattr(executor, "has_extended_acl", lambda _p: False)
    monkeypatch.setattr(executor, "_read_only_mount", lambda _p: True)
    monkeypatch.setattr(executor, "_overflow_uid", lambda: 65534)
    monkeypatch.setattr(executor.os, "geteuid", lambda: 1000)


@pytest.mark.parametrize(
    ("uid", "mode", "parent_mode", "included"),
    [
        (0, 0o755, 0o755, True),  # root-owned
        (65534, 0o755, 0o755, True),  # overflow uid under PrivateUsers=yes
        (1000, 0o755, 0o755, False),  # user-owned
        (0, 0o775, 0o755, False),  # g+w
        (0, 0o757, 0o755, False),  # o+w
        (0, 0o755, 0o775, False),  # parent /opt/conda g+w
        (0, 0o755, 0o777, False),  # parent /opt/conda o+w
    ],
)
def test_opt_conda_bin_default_requires_root_owned_and_not_writable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    uid: int,
    mode: int,
    parent_mode: int,
    included: bool,
) -> None:
    monkeypatch.delenv("SHELL_RUNNER_EXTRA_PATH", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    _fake_opt_conda(monkeypatch, present=True, uid=uid, mode=mode, parent_mode=parent_mode)
    assert ("/opt/conda/bin" in executor.extra_path_dirs()) is included


def test_explicit_override_keeps_an_unsafe_opt_conda_bin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_opt_conda(monkeypatch, present=True, uid=1000, mode=0o777)
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "/opt/conda/bin")
    assert executor.extra_path_dirs() == ["/opt/conda/bin"]


def test_opt_conda_bin_is_a_default_appended_last_when_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Issue #126: conda tools in /opt/conda/bin resolve, after the user dirs."""
    monkeypatch.delenv("SHELL_RUNNER_EXTRA_PATH", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    _mkdirs(tmp_path, ".pixi/bin")
    _fake_opt_conda(monkeypatch, present=True)
    assert executor.extra_path_dirs() == [str(tmp_path / ".pixi/bin"), "/opt/conda/bin"]
    assert executor._build_env(None)["PATH"] == f"/usr/bin:/bin:{tmp_path}/.pixi/bin:/opt/conda/bin"


def test_opt_conda_bin_skipped_when_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SHELL_RUNNER_EXTRA_PATH", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    _fake_opt_conda(monkeypatch, present=False)
    assert "/opt/conda/bin" not in executor.extra_path_dirs()


def test_env_override_replaces_the_opt_conda_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a,) = _mkdirs(tmp_path, "a")
    _fake_opt_conda(monkeypatch, present=True)
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", a)
    assert executor.extra_path_dirs() == [a]
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")
    assert executor.extra_path_dirs() == []


def test_empty_value_disables(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    _mkdirs(tmp_path, ".pixi/bin")
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")
    assert executor.extra_path_dirs() == []
    assert executor._build_env(None)["PATH"] == "/usr/bin:/bin"


def test_nonexistent_dirs_skipped_and_order_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = _mkdirs(tmp_path, "a", "b")
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", f"{b}:{tmp_path}/missing:{a}")
    assert executor.extra_path_dirs() == [b, a]


def test_dirs_already_on_path_not_duplicated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = _mkdirs(tmp_path, "a", "b")
    monkeypatch.setenv("PATH", f"{a}:/usr/bin")
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", f"{a}:{b}")
    assert executor._build_env(None)["PATH"] == f"{a}:/usr/bin:{b}"


def test_path_absent_uses_fallback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (a,) = _mkdirs(tmp_path, "a")
    monkeypatch.delenv("PATH")
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", a)
    assert executor._build_env(None)["PATH"] == f"/usr/local/bin:/usr/bin:/bin:{a}"


def test_path_not_in_passthrough_is_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (a,) = _mkdirs(tmp_path, "a")
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", a)
    assert "PATH" not in executor._build_env(["HOME"])


def test_execute_shows_extra_dir_last(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (a,) = _mkdirs(tmp_path, "a")
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", a)
    result = executor.execute(command="printenv PATH", cwd=str(tmp_path))
    assert result.exit_code == 0
    assert result.stdout.strip() == f"/usr/bin:/bin:{a}"
