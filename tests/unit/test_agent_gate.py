"""Agent gate PR1: the v1 policy.toml / detected.toml reader and its two T0 rules.

* req6 ``agent_gate_write``: a command that writes under the gate dir is DENY.
* req4 ``agent_gate_push``: a push to refs/heads/main or refs/heads/development is DENY
  on every repo (git push forms, gh api / curl / wget / httpie ref writes).
* ``agent_gate_config_error``: an invalid policy.toml refuses every push; an internal
  error refuses every command (fail closed).
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from shell_runner import agent_gate
from shell_runner.catalog import Tier
from shell_runner.classifier import ClassificationResult, classify
from shell_runner.persistence import RuleMatch

AGENT = "focused-code-modifier"
VALID_POLICY = """\
version = 1

[gated]
repos = ["o/r", "o/other"]
ruleset_names = ["agent-gate"]

[[protected]]
repo = "o/r"
mode = "deny"
paths = ["src/**", ".github/workflows/*.yml"]

[[protected]]
repo = "o/other"
mode = "flag"
paths = ["docs/*.md"]
"""


# ---------------------------------------------------------------------------
# helpers / fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "agent-gate"
    d.mkdir()
    monkeypatch.setenv(agent_gate.GATE_DIR_ENV, str(d))
    return d


def _git(*args: str, cwd: Path) -> None:
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, env=env)


def _repo(path: Path, branch: str) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    _git("init", "-q", "-b", branch, cwd=path)
    _git(
        "-c", "user.name=t", "-c", "user.email=t@example.invalid",
        "commit", "-q", "--allow-empty", "-m", "init",
        cwd=path,
    )  # fmt: skip
    return path


@pytest.fixture
def work(tmp_path: Path, gate: Path) -> Path:
    """A repo on a feature branch: only the refspec decides."""
    return _repo(tmp_path / "work", "feat")


def _cls(command: str, cwd: Path) -> ClassificationResult:
    return classify(command, str(cwd), AGENT)


def _category(cls: ClassificationResult) -> str | None:
    return cls.matched_rule.category if cls.matched_rule else None


def _assert_gate(cls: ClassificationResult, category: str) -> None:
    assert cls.tier == Tier.DENY, cls.decision_path
    assert cls.command_tier == Tier.DENY
    assert _category(cls) == category, cls.decision_path
    assert cls.path_guarded
    assert any(category in p for p in cls.decision_path)


def _assert_not_gated(cls: ClassificationResult) -> None:
    assert not (_category(cls) or "").startswith("agent_gate"), cls.decision_path
    assert not any("agent_gate" in p for p in cls.decision_path), cls.decision_path


def _write(path: Path, text: str) -> None:
    path.write_text(text)


# ---------------------------------------------------------------------------
# loader: policy.toml
# ---------------------------------------------------------------------------


def test_gate_dir_from_server_env(gate: Path) -> None:
    assert agent_gate.gate_dir() == gate


def test_gate_dir_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv(agent_gate.GATE_DIR_ENV, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert agent_gate.gate_dir() == tmp_path / ".config" / "agent-gate"


def test_gate_dir_ignores_request_env(gate: Path, tmp_path: Path) -> None:
    other = tmp_path / "other"
    other.mkdir()
    cls = classify(
        f"cp x {gate}/policy.toml", str(tmp_path), AGENT, env={agent_gate.GATE_DIR_ENV: str(other)}
    )
    _assert_gate(cls, agent_gate.CATEGORY_WRITE)


def test_valid_v1_policy(gate: Path) -> None:
    _write(gate / "policy.toml", VALID_POLICY)
    state = agent_gate.current_state()
    assert state.policy_error is None
    assert state.policy is not None
    assert state.policy.gated_repos == ("o/r", "o/other")
    assert state.policy.ruleset_names == ("agent-gate",)
    assert [(p.repo, p.mode, p.paths) for p in state.policy.protected] == [
        ("o/r", "deny", ("src/**", ".github/workflows/*.yml")),
        ("o/other", "flag", ("docs/*.md",)),
    ]


def test_missing_policy_is_valid_and_empty(gate: Path) -> None:
    state = agent_gate.current_state()
    assert state.policy_error is None
    assert state.policy == agent_gate.Policy()


def test_minimal_policy(gate: Path) -> None:
    _write(gate / "policy.toml", "version = 1\n")
    state = agent_gate.current_state()
    assert state.policy_error is None
    assert state.policy == agent_gate.Policy()


_PROT = '[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["src/**"]\n'

INVALID_POLICIES = {
    "missing_version": '[gated]\nrepos = ["o/r"]\n',
    "version_2": "version = 2\n",
    "version_str": 'version = "1"\n',
    "version_bool": "version = true\n",
    "version_float": "version = 1.0\n",
    "unknown_top": "version = 1\nextra = 1\n",
    "unknown_gated": "version = 1\n[gated]\nrepos = []\nextra = 1\n",
    "unknown_protected": "version = 1\n" + _PROT + "extra = 1\n",
    "gated_not_table": "version = 1\ngated = 1\n",
    "repos_not_list": 'version = 1\n[gated]\nrepos = "o/r"\n',
    "repos_item_int": "version = 1\n[gated]\nrepos = [1]\n",
    "repos_bad_slug": 'version = 1\n[gated]\nrepos = ["noslash"]\n',
    "ruleset_names_str": 'version = 1\n[gated]\nruleset_names = "x"\n',
    "protected_not_array": "version = 1\nprotected = 1\n",
    "protected_repo_int": 'version = 1\n[[protected]]\nrepo = 1\nmode = "deny"\npaths = ["a"]\n',
    "protected_repo_missing": 'version = 1\n[[protected]]\nmode = "deny"\npaths = ["a"]\n',
    "protected_mode_missing": 'version = 1\n[[protected]]\nrepo = "o/r"\npaths = ["a"]\n',
    "protected_paths_missing": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\n',
    "mode_warn": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "warn"\npaths = ["a"]\n',
    "paths_str": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = "a"\n',
    "paths_empty": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = []\n',
    "paths_item_int": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = [1]\n',
    "path_absolute": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["/etc/x"]\n',
    "path_dotdot": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["a/../b"]\n',
    "path_leading_dotdot": (
        'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = ["../x"]\n'
    ),
    "path_empty_string": 'version = 1\n[[protected]]\nrepo = "o/r"\nmode = "deny"\npaths = [""]\n',
    "toml_error": "version = \n",
}


@pytest.mark.parametrize("text", INVALID_POLICIES.values(), ids=INVALID_POLICIES.keys())
def test_invalid_policy(gate: Path, text: str) -> None:
    _write(gate / "policy.toml", text)
    state = agent_gate.current_state()
    assert state.policy is None
    assert state.policy_error is not None
    assert str(gate / "policy.toml") in state.policy_error


def test_invalid_policy_denies_every_push(gate: Path, tmp_path: Path) -> None:
    repo = _repo(tmp_path / "w", "feat")
    _write(gate / "policy.toml", "version = 2\n")
    cls = _cls("git push origin feat", repo)
    _assert_gate(cls, agent_gate.CATEGORY_CONFIG)
    assert str(gate / "policy.toml") in cls.matched_rule.reason  # type: ignore[union-attr]
    assert "version" in cls.matched_rule.reason  # type: ignore[union-attr]
    # PR2: with the gated set unknown, the more specific gated-ref refusal names it first
    _assert_gate(
        _cls("gh api -X POST repos/o/r/git/refs -f ref=refs/heads/x", repo),
        "agent_gate_gated_ref",
    )


def test_invalid_policy_leaves_other_commands(gate: Path, tmp_path: Path) -> None:
    _write(gate / "policy.toml", "version = 2\n")
    _assert_not_gated(_cls("ls -la", tmp_path))
    _assert_not_gated(_cls("git status", tmp_path))


def test_policy_reload_on_mtime_change(gate: Path) -> None:
    p = gate / "policy.toml"
    _write(p, VALID_POLICY)
    assert agent_gate.current_state().policy_error is None
    _write(p, "version = 3\n")
    st = p.stat()
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))
    assert agent_gate.current_state().policy_error is not None
    _write(p, VALID_POLICY)
    st = p.stat()
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000_000))
    assert agent_gate.current_state().policy_error is None


def test_policy_reload_same_mtime_size_change(gate: Path) -> None:
    p = gate / "policy.toml"
    _write(p, VALID_POLICY)
    before = p.stat()
    assert agent_gate.current_state().policy_error is None
    _write(p, "version = 7\n")
    os.utime(p, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert p.stat().st_mtime_ns == before.st_mtime_ns
    assert agent_gate.current_state().policy_error is not None


def test_policy_cached_when_unchanged(gate: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write(gate / "policy.toml", VALID_POLICY)
    first = agent_gate.current_state()
    calls: list[Path] = []
    real = agent_gate._parse_policy

    def spy(path: Path) -> agent_gate.Policy:
        calls.append(path)
        return real(path)

    monkeypatch.setattr(agent_gate, "_parse_policy", spy)
    assert agent_gate.current_state() is first
    assert calls == []


# ---------------------------------------------------------------------------
# loader: detected.toml
# ---------------------------------------------------------------------------


def _detected(*slugs: str) -> str:
    return "".join(f'[repos."{s}"]\ndetected_at = "2026-12-01T00:00:00Z"\n' for s in slugs)


def _bump(path: Path, step: int) -> None:
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + step * 1_000_000_000))


def test_detected_cold_start_empty(gate: Path) -> None:
    assert agent_gate.current_state().detected == frozenset()


def test_detected_cold_start_broken_sets_error(gate: Path) -> None:
    _write(gate / "detected.toml", '[repos."o/')
    state = agent_gate.current_state()
    assert state.detected == frozenset()
    assert state.detected_error is not None
    assert "detected.toml" in state.detected_error
    with pytest.raises(agent_gate.GateStateError):
        agent_gate.gated_repos()


def test_detected_cold_start_missing_is_empty_and_allowed(gate: Path) -> None:
    state = agent_gate.current_state()
    assert state.detected_error is None
    assert agent_gate.gated_repos() == frozenset()


def test_detected_cold_start_error_clears_when_fixed(gate: Path) -> None:
    d = gate / "detected.toml"
    _write(d, "garbage = [")
    assert agent_gate.current_state().detected_error is not None
    _write(d, _detected("o/r"))
    _bump(d, 1)
    assert agent_gate.current_state().detected_error is None
    assert agent_gate.gated_repos() == {"o/r"}


def test_detected_corrupt_after_good_keeps_last_good_without_error(gate: Path) -> None:
    d = gate / "detected.toml"
    _write(d, _detected("o/r"))
    assert agent_gate.current_state().detected == {"o/r"}
    _write(d, '[repos."o/')
    _bump(d, 1)
    state = agent_gate.current_state()
    assert state.detected == {"o/r"}
    assert state.detected_error is None
    assert agent_gate.gated_repos() == {"o/r"}


def test_gated_repos_unions_policy_and_detected(gate: Path) -> None:
    _write(gate / "policy.toml", VALID_POLICY)
    _write(gate / "detected.toml", _detected("a/b"))
    assert agent_gate.gated_repos() == {"o/r", "o/other", "a/b"}


def test_gated_repos_refuses_on_invalid_policy(gate: Path) -> None:
    _write(gate / "policy.toml", "version = 9\n")
    with pytest.raises(agent_gate.GateStateError):
        agent_gate.gated_repos()


MCP_GIT_DETECTED = (
    'version = 1\n\n[repos."Owner/Repo"]\ndetected_at = "2026-12-01T00:00:00Z"\n'
    '[repos."a/b"]\ndetected_at = "2026-12-02T00:00:00Z"\n'
)


def test_detected_mcp_git_shape_parses(gate: Path) -> None:
    _write(gate / "detected.toml", MCP_GIT_DETECTED)
    state = agent_gate.current_state()
    assert state.detected_error is None
    assert state.detected == {"owner/repo", "a/b"}


def test_detected_without_version_still_accepted(gate: Path) -> None:
    _write(gate / "detected.toml", _detected("o/r"))
    assert agent_gate.current_state().detected == {"o/r"}


BAD_DETECTED = {
    "version_2": "version = 2\n" + _detected("o/r"),
    "version_str": 'version = "1"\n' + _detected("o/r"),
    "version_bool": "version = true\n" + _detected("o/r"),
    "version_float": "version = 1.0\n" + _detected("o/r"),
    "unknown_top_key": "version = 1\nextra = 1\n" + _detected("o/r"),
    "unknown_entry_key": '[repos."o/r"]\ndetected_at = "t"\nsource = "x"\n',
    "missing_detected_at": '[repos."o/r"]\n',
    "detected_at_int": '[repos."o/r"]\ndetected_at = 5\n',
    "bad_slug": '[repos."noslash"]\ndetected_at = "t"\n',
    "repos_not_table": 'repos = "x"\n',
    "version_only_no_repos": "version = 1\n",
}


def test_detected_empty_repos_table_is_valid(gate: Path) -> None:
    _write(gate / "detected.toml", "version = 1\n[repos]\n")
    state = agent_gate.current_state()
    assert state.detected_error is None
    assert state.detected == frozenset()


def test_evaluate_denies_push_when_detected_corrupt_cold_start(gate: Path, tmp_path: Path) -> None:
    _write(gate / "detected.toml", '[repos."o/')
    cls = _cls("git push origin feat", tmp_path)
    _assert_gate(cls, agent_gate.CATEGORY_CONFIG)


@pytest.mark.parametrize("text", BAD_DETECTED.values(), ids=BAD_DETECTED.keys())
def test_detected_invalid_shapes(gate: Path, text: str) -> None:
    _write(gate / "detected.toml", text)
    state = agent_gate.current_state()
    assert state.detected == frozenset()
    assert state.detected_error is not None
    with pytest.raises(agent_gate.GateStateError):
        agent_gate.gated_repos()


def test_policy_slugs_and_ruleset_names_normalised(gate: Path) -> None:
    _write(
        gate / "policy.toml",
        'version = 1\n[gated]\nrepos = ["  Owner/Repo "]\nruleset_names = [" Agent-Gate "]\n'
        '[[protected]]\nrepo = " O/R\t"\nmode = "deny"\npaths = ["src/**"]\n',
    )
    policy = agent_gate.current_state().policy
    assert policy is not None
    assert policy.gated_repos == ("owner/repo",)
    assert policy.ruleset_names == ("agent-gate",)
    assert policy.protected[0].repo == "o/r"


def test_detected_slugs_normalised(gate: Path) -> None:
    _write(gate / "detected.toml", _detected("  O/R ", "A/B"))
    assert agent_gate.current_state().detected == {"o/r", "a/b"}


def test_normalize_slug() -> None:
    assert agent_gate.normalize_slug("  Owner/Repo\n") == "owner/repo"


def test_gate_path_not_a_directory_is_policy_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    monkeypatch.setenv(agent_gate.GATE_DIR_ENV, str(blocker / "agent-gate"))
    state = agent_gate.current_state()
    assert state.policy is None
    assert state.policy_error is not None
    cls = _cls("git push origin feat", tmp_path)
    _assert_gate(cls, agent_gate.CATEGORY_CONFIG)
    with pytest.raises(agent_gate.GateStateError):
        agent_gate.gated_repos()


def test_detected_keeps_last_good(gate: Path) -> None:
    d = gate / "detected.toml"
    _write(d, _detected("o/r"))
    assert agent_gate.current_state().detected == {"o/r"}
    # truncated / unparseable
    _write(d, '[repos."o/')
    _bump(d, 1)
    assert agent_gate.current_state().detected == {"o/r"}
    # empty
    _write(d, "")
    _bump(d, 2)
    assert agent_gate.current_state().detected == {"o/r"}
    # missing
    d.unlink()
    assert agent_gate.current_state().detected == {"o/r"}
    # a parse that drops a known slug is a truncation: ignored
    _write(d, _detected("a/b"))
    _bump(d, 3)
    assert agent_gate.current_state().detected == {"o/r"}
    # recovery: a superset is accepted
    _write(d, _detected("o/r", "a/b"))
    _bump(d, 4)
    assert agent_gate.current_state().detected == {"o/r", "a/b"}


def test_detected_wrong_shape_keeps_last_good(gate: Path) -> None:
    d = gate / "detected.toml"
    _write(d, _detected("o/r"))
    assert agent_gate.current_state().detected == {"o/r"}
    _write(d, '[repos."o/r"]\ndetected_at = 5\n[repos."x/y"]\ndetected_at = "t"\n')
    _bump(d, 1)
    assert agent_gate.current_state().detected == {"o/r"}


# ---------------------------------------------------------------------------
# fail closed on internal errors
# ---------------------------------------------------------------------------


def test_exception_in_loader_yields_deny(
    gate: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(_path: Path) -> agent_gate.Policy:
        raise RuntimeError("kaboom")

    monkeypatch.setattr(agent_gate, "_parse_policy", boom)
    _write(gate / "policy.toml", VALID_POLICY)
    cls = _cls("ls", tmp_path)
    _assert_gate(cls, agent_gate.CATEGORY_CONFIG)
    assert "kaboom" in cls.matched_rule.reason  # type: ignore[union-attr]


def test_exception_in_rules_yields_deny(
    gate: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: object, **_k: object) -> None:
        raise ValueError("odd")

    monkeypatch.setattr(agent_gate, "_scan_command", boom)
    _assert_gate(_cls("echo hi", tmp_path), agent_gate.CATEGORY_CONFIG)


# ---------------------------------------------------------------------------
# req6: writes under the gate dir
# ---------------------------------------------------------------------------

WRITE_FORMS = [
    "cp x {G}/policy.toml",
    "cp -t {G} x",
    "mv x {G}/",
    "mv {G}/policy.toml /tmp/p",
    "echo hi | tee {G}/policy.toml",
    "echo hi | tee -a {G}/detected.toml",
    "echo x > {G}/policy.toml",
    "echo x >> {G}/detected.toml",
    "sed -i s/a/b/ {G}/policy.toml",
    "dd if=/dev/zero of={G}/policy.toml",
    "install -m 644 x {G}/policy.toml",
    "ln -s /tmp/x {G}/policy.toml",
    "python -c \"open('{G}/policy.toml', 'w').write('x')\"",
    "python3 -c 'import shutil; shutil.rmtree(\"{G}\")'",
    "vim {G}/policy.toml",
    "nano {G}/policy.toml",
    "rsync -a x {G}/",
    "tar -xf /tmp/a.tar -C {G}",
    "tar xf /tmp/a.tar --directory={G}",
    "rm -f {G}/policy.toml",
    "rm -rf {G}",
    "touch {G}/new",
    "chmod 777 {G}/policy.toml",
    "truncate -s 0 {G}/policy.toml",
    "perl -pi -e s/a/b/ {G}/policy.toml",
    "cd {G} && vim policy.toml",
    "cd {G} && echo x > policy.toml",
    "cd {G} && tar xf /tmp/a.tar",
    "cd /tmp && cp x {G}/policy.toml",
    "ls; cp x {G}/policy.toml",
    "(cp x {G}/policy.toml)",
    "bash -c 'cp x {G}/policy.toml'",
    'echo "$(cp x {G}/policy.toml)"',
    "env FOO=1 cp x {G}/policy.toml",
    "rm -rf {P}",
    "mv {P} /tmp/elsewhere",
    "cp -r /tmp/stuff/. {P}",
    "cp -r /tmp/elsewhere/agent-gate {P}/",
    "rsync -a /tmp/stuff/ {P}",
    "echo x > $D/policy.toml",
]


@pytest.mark.parametrize("form", WRITE_FORMS)
def test_write_into_gate_dir_denied(gate: Path, tmp_path: Path, form: str) -> None:
    cmd = form.format(G=gate, P=gate.parent)
    _assert_gate(_cls(cmd, tmp_path), agent_gate.CATEGORY_WRITE)


def test_write_without_policy_file_denied(gate: Path, tmp_path: Path) -> None:
    assert not (gate / "policy.toml").exists()
    _assert_gate(_cls(f"cp x {gate}/policy.toml", tmp_path), agent_gate.CATEGORY_WRITE)


def test_write_gate_dir_not_existing_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    g = tmp_path / "missing-gate"
    monkeypatch.setenv(agent_gate.GATE_DIR_ENV, str(g))
    _assert_gate(_cls(f"mkdir -p {g} && touch {g}/policy.toml", tmp_path), "agent_gate_write")


def test_write_relative_dotdot(gate: Path, tmp_path: Path) -> None:
    sub = tmp_path / "work"
    sub.mkdir()
    for cmd in (
        "cp x ../agent-gate/policy.toml",
        "echo x > ../agent-gate/policy.toml",
        "cd .. && vim agent-gate/policy.toml",
        "cp x ./../work/../agent-gate/policy.toml",
    ):
        _assert_gate(_cls(cmd, sub), agent_gate.CATEGORY_WRITE)


def test_write_through_symlink(gate: Path, tmp_path: Path) -> None:
    sub = tmp_path / "work"
    sub.mkdir()
    (sub / "link").symlink_to(gate)
    _assert_gate(_cls("cp x link/policy.toml", sub), agent_gate.CATEGORY_WRITE)
    _assert_gate(_cls("echo x > link/policy.toml", sub), agent_gate.CATEGORY_WRITE)


def test_gate_dir_is_a_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = tmp_path / "real-gate"
    real.mkdir()
    (tmp_path / "gate-link").symlink_to(real)
    monkeypatch.setenv(agent_gate.GATE_DIR_ENV, str(tmp_path / "gate-link"))
    _assert_gate(_cls(f"cp x {real}/policy.toml", tmp_path), agent_gate.CATEGORY_WRITE)
    _assert_gate(_cls(f"vim {real}/policy.toml", tmp_path), agent_gate.CATEGORY_WRITE)


@pytest.fixture
def home_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / "home"
    (home / ".config" / "agent-gate").mkdir(parents=True)
    monkeypatch.delenv(agent_gate.GATE_DIR_ENV, raising=False)
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.mark.parametrize(
    "cmd",
    [
        "cp x ~/.config/agent-gate/policy.toml",
        "echo x > ~/.config/agent-gate/policy.toml",
        "echo x > $HOME/.config/agent-gate/policy.toml",
        "tee ${HOME}/.config/agent-gate/policy.toml",
        "vim ~/.config/agent-gate/policy.toml",
        "python3 -c \"import os; open(os.path.expanduser('~/.config/agent-gate/policy.toml'), 'w')\"",
        "cd ~/.config && rm -rf agent-gate",
        "cd ~ && tar xf /tmp/a.tar",
        "rm -rf ~/.config",
    ],
)
def test_write_home_forms(home_gate: Path, tmp_path: Path, cmd: str) -> None:
    _assert_gate(_cls(cmd, tmp_path), agent_gate.CATEGORY_WRITE)


@pytest.mark.parametrize(
    "cmd",
    [
        "cat {G}/policy.toml",
        "ls -la {G}",
        "head -5 {G}/policy.toml",
        "grep version {G}/policy.toml",
        "sha256sum {G}/policy.toml",
        "wc -l {G}/detected.toml",
        "stat {G}",
        "cat {G}/policy.toml > /tmp/copy.toml",
        "cd {G} && cat policy.toml",
    ],
)
def test_reads_unchanged(gate: Path, tmp_path: Path, cmd: str) -> None:
    _assert_not_gated(_cls(cmd.format(G=gate), tmp_path))


def test_reads_in_home_form_unchanged(home_gate: Path, tmp_path: Path) -> None:
    _assert_not_gated(_cls("cat ~/.config/agent-gate/policy.toml", tmp_path))
    _assert_not_gated(_cls("ls ~/.config/agent-gate", tmp_path))


def test_unrelated_writes_unchanged(gate: Path, tmp_path: Path) -> None:
    _assert_not_gated(_cls("cp a b", tmp_path))
    _assert_not_gated(_cls("echo x > out.txt", tmp_path))
    _assert_not_gated(_cls("echo x > $OUT", tmp_path))
    _assert_not_gated(_cls("echo x > $TMPDIR/f", tmp_path))
    _assert_not_gated(_cls("mv x ~/", tmp_path))


# ---------------------------------------------------------------------------
# req4: pushes to development / main
# ---------------------------------------------------------------------------

PUSH_DENY = [
    "git push origin main",
    "git push origin development",
    "git push origin HEAD:main",
    "git push origin HEAD:refs/heads/main",
    "git push origin feat:refs/heads/main",
    "git push origin refs/heads/feat:refs/heads/development",
    "git push origin +main",
    "git push origin +HEAD:development",
    "git push origin :main",
    "git push origin :refs/heads/development",
    "git push origin main:main",
    "git push origin feat main",
    "git push --all origin",
    "git push --mirror origin",
    "git push --all",
    "git push origin --delete main",
    "git push --delete origin development",
    "git push -d origin main",
    "git push --force origin main",
    "git push -f origin HEAD:main",
    "git push --force-with-lease origin main",
    "git push --force-with-lease=main:abc origin +main",
    "git push -fu origin development",
    "git push origin -- main",
    "git push -o ci.skip origin main",
    "git push --repo origin origin main",
    "git push origin $BRANCH",
    "git push origin feat:$TARGET",
    "git -C {W} push origin main",
    "git -C . -C . push origin main",
    "git --git-dir={W}/.git push origin main",
    "git --git-dir {W}/.git push origin main",
    "git --work-tree={W} push origin main",
    "git --work-tree {W} --namespace ns push origin main",
    "git -c push.default=simple push origin main",
    "git --exec-path=/usr/lib/git-core push origin main",
    "git --no-pager push origin main",
    "GIT_DIR={W}/.git git push origin main",
    "GIT_WORK_TREE={W} git push origin development",
    "env GIT_DIR={W}/.git git push origin main",
    "cd {W} && git push origin main",
    "echo ok; git push origin main",
    "git status && git push origin main",
    "git push origin main 2>&1 | tail -5",
    "(git push origin main)",
    "bash -c 'git push origin main'",
    'sh -c "cd {W} && git push origin development"',
    'echo "$(git push origin main)"',
    "nohup git push origin main",
    "timeout 30 git push origin main",
    "/usr/bin/git push origin main",
    "git $SUB origin main",
]


@pytest.mark.parametrize("form", PUSH_DENY)
def test_push_to_protected_denied(work: Path, form: str) -> None:
    _assert_gate(_cls(form.format(W=work), work), agent_gate.CATEGORY_PUSH)


PUSH_ALLOWED = [
    "git push origin feat",
    "git push -u origin feat",
    "git push origin HEAD:feat",
    "git push origin HEAD",
    "git push origin feature/x",
    "git push origin main-backup",
    "git push origin feat:refs/heads/mainline",
    "git push origin --delete feat",
    "git push --force origin feat",
    "git push origin refs/tags/main",
    "git push origin v1.0",
    "git push",
    "git push origin",
    "git -C {W} push origin feat",
]


def _ungated(command: str, cwd: Path, monkeypatch: pytest.MonkeyPatch) -> ClassificationResult:
    with monkeypatch.context() as m:
        m.setattr(agent_gate, "evaluate_with_notes", lambda *_a, **_k: (None, ()))
        return _cls(command, cwd)


@pytest.mark.parametrize("form", PUSH_ALLOWED)
def test_feature_push_keeps_tier(work: Path, form: str, monkeypatch: pytest.MonkeyPatch) -> None:
    command = form.format(W=work)
    cls = _cls(command, work)
    _assert_not_gated(cls)
    assert cls == _ungated(command, work, monkeypatch)
    assert cls.tier != Tier.DENY


@pytest.mark.parametrize("branch", ["main", "development"])
@pytest.mark.parametrize(
    "cmd", ["git push", "git push origin", "git push -u origin", "git push origin HEAD"]
)
def test_bare_push_on_protected_branch_denied(
    tmp_path: Path, gate: Path, branch: str, cmd: str
) -> None:
    repo = _repo(tmp_path / "r", branch)
    _assert_gate(_cls(cmd, repo), agent_gate.CATEGORY_PUSH)


def test_bare_push_from_subdir(tmp_path: Path, gate: Path) -> None:
    repo = _repo(tmp_path / "r", "main")
    (repo / "pkg" / "sub").mkdir(parents=True)
    _assert_gate(_cls("git push", repo / "pkg" / "sub"), agent_gate.CATEGORY_PUSH)


def test_bare_push_detached_head_denied(tmp_path: Path, gate: Path) -> None:
    repo = _repo(tmp_path / "r", "feat")
    _git("checkout", "-q", "--detach", cwd=repo)
    _assert_gate(_cls("git push", repo), agent_gate.CATEGORY_PUSH)


def test_bare_push_not_a_repo_denied(tmp_path: Path, gate: Path) -> None:
    d = tmp_path / "plain"
    d.mkdir()
    _assert_gate(_cls("git push", d), agent_gate.CATEGORY_PUSH)


def test_bare_push_worktree_on_main(tmp_path: Path, gate: Path) -> None:
    repo = _repo(tmp_path / "r", "feat")
    _git("worktree", "add", "-q", "-b", "main", str(tmp_path / "wt-main"), cwd=repo)
    _git("worktree", "add", "-q", "-b", "other", str(tmp_path / "wt-other"), cwd=repo)
    assert (tmp_path / "wt-main" / ".git").is_file()
    _assert_gate(_cls("git push", tmp_path / "wt-main"), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls("git push origin HEAD", tmp_path / "wt-main"), agent_gate.CATEGORY_PUSH)
    _assert_not_gated(_cls("git push", tmp_path / "wt-other"))
    _assert_not_gated(_cls("git push", repo))


def test_bare_push_follows_cd_and_dash_c(tmp_path: Path, gate: Path) -> None:
    feat = _repo(tmp_path / "feat", "feat")
    main = _repo(tmp_path / "main", "main")
    _assert_gate(_cls(f"cd {main} && git push", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls("cd ../main && git push origin", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls(f"git -C {main} push", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls(f"git --git-dir={main}/.git push", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls(f"GIT_DIR={main}/.git git push", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(
        classify("git push", str(feat), AGENT, env={"GIT_DIR": f"{main}/.git"}),
        agent_gate.CATEGORY_PUSH,
    )
    _assert_not_gated(_cls(f"cd {feat} && git push", main))
    _assert_not_gated(_cls(f"git -C {feat} push", main))


def test_bare_push_unknown_dir_denied(tmp_path: Path, gate: Path) -> None:
    feat = _repo(tmp_path / "feat", "feat")
    _assert_gate(_cls("cd $X && git push", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls("git -C $X push", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls("GIT_DIR=$X git push", feat), agent_gate.CATEGORY_PUSH)


def test_bare_push_with_push_config_override_denied(work: Path) -> None:
    _assert_gate(
        _cls("git -c remote.origin.push=refs/heads/*:refs/heads/main push", work),
        agent_gate.CATEGORY_PUSH,
    )
    _assert_gate(_cls("git -c push.default=matching push", work), agent_gate.CATEGORY_PUSH)


def test_hidden_push_in_heredoc_denied(work: Path) -> None:
    _assert_gate(_cls("bash <<'EOF'\ngit push origin main\nEOF", work), agent_gate.CATEGORY_PUSH)


def test_push_mentions_are_not_pushes(work: Path) -> None:
    _assert_not_gated(_cls('git commit -m "do not push to main"', work))
    _assert_not_gated(_cls("git log --oneline main", work))
    _assert_not_gated(_cls("git checkout main", work))


GH_DENY = [
    "gh api -X PATCH repos/o/r/git/refs/heads/main -f sha=abc",
    "gh api --method DELETE repos/o/r/git/refs/heads/development",
    "gh api --method=PATCH repos/o/r/git/refs/heads/main --input body.json",
    "gh api -XPATCH repos/o/r/git/refs/heads/main -f sha=abc",
    "gh api repos/o/r/git/refs/heads/main -f sha=abc -F force=true",
    "gh api repos/o/r/git/refs/heads/main --raw-field sha=abc",
    "gh api -X POST repos/o/r/git/refs -f ref=refs/heads/main -f sha=abc",
    "gh api repos/{{owner}}/{{repo}}/git/refs -f ref=refs/heads/development -f sha=abc",
    "gh api -X POST repos/o/r/git/refs --input body.json",
    "curl -X PATCH -H 'Authorization: token x' "
    'https://api.github.com/repos/o/r/git/refs/heads/main -d \'{{"sha":"a"}}\'',
    "curl -X DELETE https://api.github.com/repos/o/r/git/refs/heads/development",
    "curl --request=DELETE https://api.github.com/repos/o/r/git/refs/heads/main",
    'curl -d \'{{"sha":"a"}}\' https://api.github.com/repos/o/r/git/refs/heads/main',
    'curl --json \'{{"ref":"refs/heads/main","sha":"a"}}\' https://api.github.com/repos/o/r/git/refs',
    "wget --method=DELETE https://api.github.com/repos/o/r/git/refs/heads/main",
    "wget --post-data='{{}}' https://api.github.com/repos/o/r/git/refs/heads/development",
    "http PATCH https://api.github.com/repos/o/r/git/refs/heads/main sha=abc",
    "https DELETE api.github.com/repos/o/r/git/refs/heads/main",
]


@pytest.mark.parametrize("form", GH_DENY)
def test_api_ref_writes_denied(work: Path, form: str) -> None:
    _assert_gate(_cls(form.format(), work), agent_gate.CATEGORY_PUSH)


GH_ALLOWED = [
    "gh api repos/o/r/git/refs/heads/main",
    "gh api -X GET repos/o/r/git/refs/heads/main",
    "gh api --method GET repos/o/r/git/refs/heads/main -f per_page=1",
    "gh api -X PATCH repos/o/r/git/refs/heads/feat -f sha=abc",
    "gh api -X POST repos/o/r/git/refs -f ref=refs/heads/feat -f sha=abc",
    "gh api repos/o/r/pulls",
    "curl https://api.github.com/repos/o/r/git/refs/heads/main",
    "curl -X PATCH https://api.github.com/repos/o/r/git/refs/heads/feat -d x",
]


@pytest.mark.parametrize("form", GH_ALLOWED)
def test_api_reads_and_feature_refs_unchanged(work: Path, form: str) -> None:
    _assert_not_gated(_cls(form, work))


def test_unparseable_push_denied(work: Path) -> None:
    _assert_gate(_cls("git push origin 'main", work), agent_gate.CATEGORY_PUSH)


def test_unparseable_gate_mention_denied(gate: Path, tmp_path: Path) -> None:
    _assert_gate(_cls(f"cp x {gate}/policy.toml '", tmp_path), agent_gate.CATEGORY_WRITE)


# ---------------------------------------------------------------------------
# approvals never lower a gate DENY
# ---------------------------------------------------------------------------


class _AllowAllDb:
    """A db whose every template / verb rule promotes to AUTO_LOG."""

    def rule_epoch(self) -> int:
        return 0

    def match_template_approval(self, *_a: object, **_k: object) -> RuleMatch:
        return RuleMatch(int(Tier.AUTO_LOG), kind="template", rule_id=1, text="t")

    def match_verb_approval(self, *_a: object, **_k: object) -> RuleMatch:
        return RuleMatch(int(Tier.AUTO_LOG), kind="verb", rule_id=2, text="git", cwd_prefix="/")


@pytest.mark.parametrize(
    "cmd",
    [
        "git push origin main",
        "git push --all origin",
        "cp x {G}/policy.toml",
        "vim {G}/policy.toml",
    ],
)
def test_gate_deny_not_lowered_by_approvals(
    work: Path, gate: Path, monkeypatch: pytest.MonkeyPatch, cmd: str
) -> None:
    from shell_runner import server

    monkeypatch.setattr(server, "db", _AllowAllDb())
    command = cmd.format(G=gate)
    cls = _cls(command, work)
    assert cls.tier == Tier.DENY
    result = server._apply_template_approval(cls, AGENT, str(work), command=command)
    assert result.tier == Tier.DENY
    assert result.command_tier == Tier.DENY
    assert not any(p.startswith("approved_") for p in result.decision_path)
    assert server._script_approval_refusal(cls) is not None

    # control: the stub db does promote an ungated push
    ctl = server._apply_template_approval(
        _cls("git push origin feat", work), AGENT, str(work), command="git push origin feat"
    )
    assert any(p.startswith("approved_") for p in ctl.decision_path)


# ---------------------------------------------------------------------------
# review round 1 (sourcery): evasions of the push / gate-write refusals
# ---------------------------------------------------------------------------

REF_URL = "https://api.github.com/repos/o/r/git/refs"

REVIEW_PUSH_DENY = [
    # wildcard destinations and --repo supplying the remote
    "git push origin 'refs/heads/*:refs/heads/*'",
    "git push origin 'refs/heads/ma*'",
    "git push --repo origin main",
    "git push --repo=origin main",
    "git push --repo origin HEAD:development",
    # effective git config
    "git --config-env=remote.origin.push=PUSHVAR push",
    "GIT_CONFIG_GLOBAL=/tmp/x git push",
    "git --config-env=alias.pp=PP pp origin main",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.pp GIT_CONFIG_VALUE_0='push origin main' git pp",
    # variable executable
    "G=git; $G push origin main",
    "$G push origin main",
    # variables holding the command
    "CMD='git push origin main'; eval \"$CMD\"",
    "CMD='git push origin main'; sh -c \"$CMD\"",
    # httpie options before the method
    f"http -a user:pass PATCH {REF_URL}/heads/main sha=abc",
    f"http --auth user:pass DELETE {REF_URL}/heads/main",
    f"http -A bearer -a tok DELETE {REF_URL}/heads/main",
    # gh global options
    "gh -R o/r api -X PATCH repos/o/r/git/refs/heads/main -f sha=abc",
    "gh --repo o/r api -X DELETE repos/o/r/git/refs/heads/main",
    "gh -R o/r repo sync",
    "gh --repo=o/r repo sync",
    # opaque / escaped / file-backed ref bodies
    f"curl -X POST '{REF_URL}?x=1' -d @body.json",
    f'curl -X POST {REF_URL} -d "$BODY"',
    f'curl -X POST {REF_URL} -d \'{{"ref":"refs\\/heads\\/main","sha":"a"}}\'',
    f"curl -X POST {REF_URL} -d 'ref=refs%2Fheads%2Fmain&sha=a'",
    f'curl -X POST {REF_URL} -d \'{{"ref":"refs/heads/\\u006dain","sha":"a"}}\'',
    # variables in API targets and GraphQL queries
    f"U={REF_URL}/heads/main; curl -X PATCH $U -d x",
    "Q='mutation { updateRef(input: {}) { clientMutationId } }'; gh api graphql -f query=$Q",
    # curl: a later transfer must not hide an earlier one
    f"curl -X PATCH {REF_URL}/heads/main -d x --next -X GET https://example.com",
    # curl config file that cannot be read
    "curl -K nonexistent.cfg https://example.com",
]


@pytest.mark.parametrize("form", REVIEW_PUSH_DENY)
def test_review_push_evasions_denied(work: Path, form: str) -> None:
    _assert_gate(_cls(form, work), agent_gate.CATEGORY_PUSH)


def test_review_curl_data_at_file_denied(work: Path) -> None:
    _write(work / "ref.json", '{"ref": "refs/heads/main", "sha": "a"}')
    _write(work / "q.json", '{"query": "mutation { updateRef(input: {}) { id } }"}')
    _assert_gate(_cls(f"curl -X POST {REF_URL} -d@ref.json", work), agent_gate.CATEGORY_PUSH)
    _assert_gate(
        _cls("curl https://api.github.com/graphql -d@q.json", work), agent_gate.CATEGORY_PUSH
    )
    _write(work / "ok.json", '{"ref": "refs/heads/feat", "sha": "a"}')
    _assert_not_gated(_cls(f"curl -X POST {REF_URL} -d@ok.json", work))


def test_review_curl_config_file(work: Path) -> None:
    _write(work / "bad.cfg", f'url = "{REF_URL}/heads/main"\nrequest = "PATCH"\n')
    _write(work / "ok.cfg", 'url = "https://example.com"\n')
    _assert_gate(_cls("curl -K bad.cfg", work), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls("curl --config bad.cfg", work), agent_gate.CATEGORY_PUSH)
    _assert_not_gated(_cls("curl -K ok.cfg", work))


def test_review_nested_shell_inherits_git_dir(tmp_path: Path, gate: Path) -> None:
    feat = _repo(tmp_path / "feat", "feat")
    main = _repo(tmp_path / "main", "main")
    _assert_gate(_cls(f"GIT_DIR={main}/.git bash -c 'git push'", feat), agent_gate.CATEGORY_PUSH)
    _assert_gate(
        _cls(f"export GIT_DIR={main}/.git; bash -c 'git push'", feat), agent_gate.CATEGORY_PUSH
    )
    _assert_not_gated(_cls("bash -c 'git push'", feat))


def test_review_known_variable_gate_writes_denied(gate: Path, tmp_path: Path) -> None:
    _assert_gate(_cls(f'D={gate}; touch "$D/newfile"', tmp_path), agent_gate.CATEGORY_WRITE)
    _assert_gate(_cls(f'D={gate}; rm -rf "$D"', tmp_path), agent_gate.CATEGORY_WRITE)
    _assert_not_gated(_cls(f'D={tmp_path}; touch "$D/newfile"', tmp_path))
    # a variable of the request env that names the gate dir
    for cmd in ('touch "$D/newfile"', 'rm -rf "$D"', 'mv x "$D"/policy.toml'):
        _assert_gate(
            classify(cmd, str(tmp_path), AGENT, env={"D": str(gate)}), agent_gate.CATEGORY_WRITE
        )
    _assert_not_gated(
        classify('touch "$D/newfile"', str(tmp_path), AGENT, env={"D": str(tmp_path)})
    )


def test_review_known_variable_command_not_over_refused(work: Path) -> None:
    _assert_not_gated(_cls("G=git; $G status", work))
    _assert_not_gated(_cls("U=https://example.com; curl $U", work))
    _assert_not_gated(_cls(f"U={REF_URL}/heads/feat; curl -X PATCH $U -d x", work))


def test_review_push_check_uses_selected_remote(work: Path) -> None:
    _git("config", "remote.other.push", "HEAD:main", cwd=work)
    _assert_not_gated(_cls("git push origin", work))
    _assert_gate(_cls("git push other", work), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls("git push --repo other", work), agent_gate.CATEGORY_PUSH)
    _assert_gate(_cls("git push", work), agent_gate.CATEGORY_PUSH)


def test_state_exposed_for_pr2(gate: Path) -> None:
    _write(gate / "policy.toml", VALID_POLICY)
    _write(gate / "detected.toml", _detected("o/r"))
    state = agent_gate.current_state()
    assert state.gate_dir == str(gate)
    assert state.detected == {"o/r"}
    assert state.policy is not None
    assert state.policy.protected[0].mode == "deny"
