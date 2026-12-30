"""executor.resolve_trusted_executable: the PATH resolution check behind the codex-gate rule (#255)."""

import os
import stat

import pytest

from shell_runner import executor


def _exe(directory, name="codex-review", mode=0o755):
    directory.mkdir(exist_ok=True)
    path = directory / name
    path.write_text("#!/bin/sh\n")
    path.chmod(mode)
    return path


@pytest.fixture
def path_env(monkeypatch):
    """Control the spawn PATH, the untrusted set and the dir-chain check."""
    state = {"path": "", "untrusted": [], "unsafe": None}
    monkeypatch.setattr(executor, "spawn_path", lambda: state["path"])
    monkeypatch.setattr(executor, "untrusted_path_dirs", lambda: list(state["untrusted"]))
    monkeypatch.setattr(executor, "unsafe_chain_reason", lambda real: state["unsafe"])
    return state


def test_trusted_hit_returns_realpath(tmp_path, path_env):
    exe = _exe(tmp_path / "bin")
    path_env["path"] = f"{tmp_path / 'bin'}:/usr/bin"
    assert executor.resolve_trusted_executable("codex-review") == os.path.realpath(exe)


def test_missing_executable_is_none(tmp_path, path_env):
    (tmp_path / "bin").mkdir()
    path_env["path"] = str(tmp_path / "bin")
    assert executor.resolve_trusted_executable("codex-review") is None


def test_untrusted_dir_before_the_hit_refuses_even_without_the_file(tmp_path, path_env):
    evil, good = tmp_path / "evil", tmp_path / "good"
    evil.mkdir()
    _exe(good)
    path_env["path"] = f"{evil}:{good}"
    path_env["untrusted"] = [str(evil)]
    assert executor.resolve_trusted_executable("codex-review") is None


def test_substitute_in_untrusted_dir_refuses(tmp_path, path_env):
    evil, good = tmp_path / "evil", tmp_path / "good"
    _exe(evil)
    _exe(good)
    path_env["path"] = f"{evil}:{good}"
    path_env["untrusted"] = [str(evil)]
    assert executor.resolve_trusted_executable("codex-review") is None


def test_untrusted_dir_after_the_hit_is_irrelevant(tmp_path, path_env):
    good, evil = tmp_path / "good", tmp_path / "evil"
    exe = _exe(good)
    _exe(evil)
    path_env["path"] = f"{good}:{evil}"
    path_env["untrusted"] = [str(evil)]
    assert executor.resolve_trusted_executable("codex-review") == os.path.realpath(exe)


@pytest.mark.parametrize("path", ["", "rel/bin", ":/usr/bin", "/usr/bin:", "/usr/bin::/bin", "."])
def test_empty_or_relative_path_entry_refuses(path, tmp_path, path_env):
    _exe(tmp_path / "bin")
    path_env["path"] = path or f":{tmp_path / 'bin'}"
    assert executor.resolve_trusted_executable("codex-review") is None


def test_unsafe_dir_chain_refuses(tmp_path, path_env):
    _exe(tmp_path / "bin")
    path_env["path"] = str(tmp_path / "bin")
    path_env["unsafe"] = "world-writable"
    assert executor.resolve_trusted_executable("codex-review") is None


@pytest.mark.parametrize("mode", [0o775, 0o757, 0o777])
def test_group_or_world_writable_file_refuses(mode, tmp_path, path_env):
    _exe(tmp_path / "bin", mode=mode)
    path_env["path"] = str(tmp_path / "bin")
    assert executor.resolve_trusted_executable("codex-review") is None


def test_symlink_is_judged_by_its_target(tmp_path, path_env):
    target = _exe(tmp_path / "real")
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "codex-review").symlink_to(target)
    path_env["path"] = str(tmp_path / "bin")
    assert executor.resolve_trusted_executable("codex-review") == os.path.realpath(target)
    target.chmod(stat.S_IRWXU | stat.S_IWOTH)
    assert executor.resolve_trusted_executable("codex-review") is None


@pytest.mark.parametrize("name", ["", "a/codex-review", "../codex-review", "/bin/sh"])
def test_only_bare_names_resolve(name, path_env):
    path_env["path"] = "/usr/bin"
    assert executor.resolve_trusted_executable(name) is None


def test_non_executable_file_is_skipped(tmp_path, path_env):
    _exe(tmp_path / "a", mode=0o644)
    exe = _exe(tmp_path / "b")
    path_env["path"] = f"{tmp_path / 'a'}:{tmp_path / 'b'}"
    assert executor.resolve_trusted_executable("codex-review") == os.path.realpath(exe)
