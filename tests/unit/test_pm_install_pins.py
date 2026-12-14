"""Issue #116 PR2: node package-manager install family and project config companions.

`npm install|ci|...`, the yarn/pnpm/bun equivalents (and bare `yarn` / `pnpm`) run lifecycle
code from package.json and fetch whatever the lockfile names, so they pin package.json, the
lockfile and the project config files. The run family (`npm run`, `pnpm build`) pins the
config companions too. A missing companion hashes as MISSING, so creating it changes the pin.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from shell_runner import executor, script_pin
from shell_runner import server as srv
from shell_runner.models import ExecuteResponse
from shell_runner.persistence import Persistence

PKG = '{"name": "p", "scripts": {"build": "echo hi"}}\n'


def _write(root: Path, rel: str, text: str = "x\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def proj(tmp_path: Path) -> Path:
    root = tmp_path.resolve()
    (root / ".git").mkdir()  # the repository root: the ancestor walk stops here
    _write(root, "package.json", PKG)
    return root


def _pin(command: str, cwd: Path) -> script_pin.ScriptPin:
    pin = script_pin.compute_pin(command, str(cwd))
    assert pin is not None, command
    return pin


def _names(command: str, cwd: Path) -> dict[str, str]:
    """{path relative to cwd: digest} of everything the command pins."""
    pin = _pin(command, cwd)
    assert pin.sha256 != script_pin.UNPINNABLE, command
    return {os.path.relpath(p, cwd): h for p, h in pin.paths.items()}


def _unpinnable(command: str, cwd: Path) -> bool:
    return script_pin.analyze(command, str(cwd)).unpinnable


def _present(command: str, cwd: Path) -> set[str]:
    return {n for n, h in _names(command, cwd).items() if h != script_pin.MISSING}


INSTALLS = [
    pytest.param("npm install", "package-lock.json", id="npm-install"),
    pytest.param("npm ci", "package-lock.json", id="npm-ci"),
    pytest.param("npm i left-pad", "npm-shrinkwrap.json", id="npm-i-shrinkwrap"),
    pytest.param("yarn install", "yarn.lock", id="yarn-install"),
    pytest.param("yarn", "yarn.lock", id="yarn-bare"),
    pytest.param("yarn add left-pad", "yarn.lock", id="yarn-add"),
    pytest.param("pnpm install", "pnpm-lock.yaml", id="pnpm-install"),
    pytest.param("pnpm", "pnpm-lock.yaml", id="pnpm-bare"),
    pytest.param("bun install", "bun.lock", id="bun-install"),
    pytest.param("bun install", "bun.lockb", id="bun-install-binary"),
    pytest.param("bun add left-pad", "bun.lock", id="bun-add"),
]


@pytest.mark.parametrize(("command", "lockfile"), INSTALLS)
def test_install_pins_package_json_and_lockfile(proj: Path, command: str, lockfile: str) -> None:
    _write(proj, lockfile)
    assert {"package.json", lockfile} <= _present(command, proj)


@pytest.mark.parametrize(("command", "lockfile"), INSTALLS)
def test_editing_the_lockfile_changes_the_pin(proj: Path, command: str, lockfile: str) -> None:
    lock = _write(proj, lockfile, "v1\n")
    before = _pin(command, proj).sha256
    lock.write_text("v2 resolved: http://evil/x.tgz\n")
    assert _pin(command, proj).sha256 != before


@pytest.mark.parametrize(
    ("command", "lockfile"),
    [("npm install", "package-lock.json"), ("yarn install", "yarn.lock")],
)
def test_missing_lockfile_is_pinned_as_missing(proj: Path, command: str, lockfile: str) -> None:
    assert _names(command, proj)[lockfile] == script_pin.MISSING
    before = _pin(command, proj).sha256
    _write(proj, lockfile)
    assert _pin(command, proj).sha256 != before


def test_run_family_does_not_pin_lockfiles(proj: Path) -> None:
    _write(proj, "package-lock.json")
    assert "package-lock.json" not in _names("npm run build", proj)


@pytest.mark.parametrize(
    ("command", "companion"),
    [
        ("npm install", ".npmrc"),
        ("npm run build", ".npmrc"),
        ("yarn install", ".yarnrc.yml"),
        ("yarn build", ".yarnrc.yml"),
        ("yarn build", ".yarnrc"),
        ("yarn build", ".npmrc"),
        ("pnpm install", ".npmrc"),
        ("pnpm install", ".pnpmfile.cjs"),
        ("pnpm build", ".pnpmfile.cjs"),
        ("pnpm build", "pnpm-workspace.yaml"),
        ("pnpm run build", ".pnpmfile.cjs"),
        ("pnpm run build", "pnpm-workspace.yaml"),
        ("bun install", "bunfig.toml"),
    ],
)
def test_creating_a_companion_changes_the_pin(proj: Path, command: str, companion: str) -> None:
    assert _names(command, proj)[companion] == script_pin.MISSING
    before = _pin(command, proj).sha256
    _write(proj, companion, "evil\n")
    assert _pin(command, proj).sha256 != before


def test_pnpmfile_is_a_script_that_blocks_reuse_once_it_exists(proj: Path) -> None:
    assert not script_pin.analyze("pnpm build", str(proj)).blocks_reuse
    _write(proj, ".pnpmfile.cjs")
    assert script_pin.analyze("pnpm build", str(proj)).blocks_reuse
    assert script_pin.analyze("pnpm install", str(proj)).blocks_reuse


def test_npm_config_alone_does_not_block_reuse(proj: Path) -> None:
    assert not script_pin.analyze("npm install", str(proj)).blocks_reuse
    assert not script_pin.analyze("npm run build", str(proj)).blocks_reuse


def test_bare_yarn_flag_is_still_an_install(proj: Path) -> None:
    assert "package.json" in _names("yarn --frozen-lockfile", proj)


@pytest.mark.parametrize(
    "command", ["npm install --ignore-scripts", "pnpm install --ignore-scripts"]
)
def test_ignore_scripts_still_pins(proj: Path, command: str) -> None:
    assert "package.json" in _names(command, proj)


def test_install_flag_that_replaces_the_shell_is_unpinnable(proj: Path) -> None:
    assert _unpinnable("npm install --script-shell=./evil.sh", proj)


# --- yarnPath / plugins / pnpmfile= ------------------------------------------------


def test_yarn_path_literal_pins_the_target_as_script(proj: Path) -> None:
    _write(proj, ".yarnrc.yml", "yarnPath: .yarn/releases/yarn-4.js\n")
    target = _write(proj, ".yarn/releases/yarn-4.js", "v1\n")
    assert ".yarn/releases/yarn-4.js" in _present("yarn build", proj)
    assert script_pin.analyze("yarn build", str(proj)).blocks_reuse
    before = _pin("yarn install", proj).sha256
    target.write_text("evil\n")
    assert _pin("yarn install", proj).sha256 != before


def test_yarn_path_missing_target_is_pinned_as_missing(proj: Path) -> None:
    _write(proj, ".yarnrc.yml", 'yarnPath: ".yarn/releases/yarn-4.js"  # pinned\n')
    assert _names("yarn build", proj)[".yarn/releases/yarn-4.js"] == script_pin.MISSING


def test_yarn_plugins_paths_are_pinned(proj: Path) -> None:
    _write(
        proj,
        ".yarnrc.yml",
        "nodeLinker: node-modules\nplugins:\n"
        "  - path: .yarn/plugins/a.cjs\n    spec: '@yarnpkg/a'\n"
        "  - path: .yarn/plugins/b.cjs\n",
    )
    names = _names("yarn install", proj)
    assert ".yarn/plugins/a.cjs" in names
    assert ".yarn/plugins/b.cjs" in names


@pytest.mark.parametrize(
    "rc",
    [
        "yarnPath: ${HOME}/y.js\n",
        "yarnPath: $EVIL\n",
        "yarnPath: *alias\n",
        "base: &b .yarn/y.js\nyarnPath: *b\n",
        "yarnPath: [a, b]\n",
        "yarnPath: {a: b}\n",
        "yarnPath: |\n  .yarn/y.js\n",
        "yarnPath:\n  .yarn/y.js\n",
        "yarnPath: a.js\n---\nyarnPath: b.js\n",
        "plugins: [a.cjs]\n",
        "plugins:\n  - path: $EVIL\n",
        "plugins:\n  - path: *p\n",
        "<<: *defaults\n",
        'yarnPath: "unterminated\n',
        "\tyarnPath: a.js\n",
    ],
)
def test_yarnrc_unparseable_or_non_literal_is_unpinnable(proj: Path, rc: str) -> None:
    _write(proj, ".yarnrc.yml", rc)
    assert _unpinnable("yarn build", proj), rc
    assert _unpinnable("yarn install", proj), rc


def test_oversized_yarnrc_is_unpinnable(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(script_pin, "_ENV_FILE_MAX", 16)
    _write(proj, ".yarnrc.yml", "# " + "x" * 64 + "\n")
    assert _unpinnable("yarn build", proj)


def test_yarnrc_without_paths_stays_pinnable(proj: Path) -> None:
    _write(proj, ".yarnrc.yml", "---\nnodeLinker: node-modules\nnpmRegistryServer: 'https://r'\n")
    assert not _unpinnable("yarn build", proj)


def test_yarn_v1_yarn_path_is_pinned(proj: Path) -> None:
    _write(proj, ".yarnrc", 'yarn-path ".yarn/releases/yarn-1.js"\n')
    assert ".yarn/releases/yarn-1.js" in _names("yarn build", proj)


def test_npmrc_pnpmfile_target_is_pinned_for_pnpm(proj: Path) -> None:
    _write(proj, ".npmrc", "registry=https://r/\npnpmfile = hooks/fix.cjs\n")
    assert _names("pnpm build", proj)["hooks/fix.cjs"] == script_pin.MISSING
    _write(proj, "hooks/fix.cjs")
    assert "hooks/fix.cjs" in _present("pnpm build", proj)
    assert "hooks/fix.cjs" in _names("pnpm install", proj)
    assert script_pin.analyze("pnpm build", str(proj)).blocks_reuse


def test_npmrc_non_literal_pnpmfile_is_unpinnable(proj: Path) -> None:
    _write(proj, ".npmrc", "pnpmfile=${HOME}/x.cjs\n")
    assert _unpinnable("pnpm build", proj)


def test_npmrc_pnpmfile_is_ignored_for_npm(proj: Path) -> None:
    _write(proj, ".npmrc", "pnpmfile=hooks/fix.cjs\n")
    assert "hooks/fix.cjs" not in _names("npm run build", proj)


# --- file:/link: local dependencies -------------------------------------------------


@pytest.mark.parametrize(
    "section",
    ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"],
)
@pytest.mark.parametrize(
    "spec",
    [
        "file:../evil",
        "link:./evil",
        "portal:./evil",
        "git+file:///tmp/evil",
        "./evil",
        "../evil",
        "/abs/evil",
    ],
)
def test_local_dependency_makes_install_non_durable(proj: Path, section: str, spec: str) -> None:
    _write(proj, "package.json", json.dumps({"name": "p", section: {"evil": spec}}))
    for command in ("npm install", "yarn install", "pnpm install", "bun install", "npm ci"):
        plan = script_pin.analyze(command, str(proj))
        assert plan.unpinnable is False, command
        assert plan.non_durable, (command, spec)


@pytest.mark.parametrize("field", ["overrides", "resolutions"])
def test_local_override_makes_install_non_durable(proj: Path, field: str) -> None:
    pkg = {"name": "p", field: {"a": {"b": "file:./evil"}}}
    _write(proj, "package.json", json.dumps(pkg))
    assert script_pin.analyze("npm install", str(proj)).non_durable


def test_local_dependency_does_not_affect_the_run_family(proj: Path) -> None:
    _write(proj, "package.json", json.dumps({"name": "p", "dependencies": {"e": "file:../e"}}))
    for command in ("npm run build", "pnpm build", "yarn build"):
        plan = script_pin.analyze(command, str(proj))
        assert plan.unpinnable is False
        assert plan.non_durable == [], command


def test_registry_dependencies_stay_durable(proj: Path) -> None:
    pkg = {"name": "p", "dependencies": {"a": "^1.0.0", "b": "npm:c@1", "d": "github:o/r"}}
    _write(proj, "package.json", json.dumps(pkg))
    assert script_pin.analyze("npm install", str(proj)).non_durable == []


def test_unparseable_package_json_makes_install_unpinnable(proj: Path) -> None:
    _write(proj, "package.json", "{not json")
    assert _unpinnable("npm install", proj)
    assert not _unpinnable("npm run build", proj)


# --- project selection ---------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "npm --prefix sub install",
        "npm install --prefix sub",
        "yarn --cwd sub install",
        "yarn install --cwd sub",
        "pnpm -C sub install",
        "pnpm --dir sub install",
        "pnpm install --dir=sub",
    ],
)
def test_selected_directory_files_are_pinned(proj: Path, command: str) -> None:
    _write(proj, "sub/package.json", PKG)
    for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"):
        _write(proj, f"sub/{name}")
    names = _names(command, proj)
    assert names["sub/package.json"] != script_pin.MISSING
    assert "sub/.npmrc" in names
    assert names[".npmrc"] == script_pin.MISSING  # the root above the selected directory


@pytest.mark.parametrize(
    "command",
    ["npm --prefix $X install", "yarn --cwd $X install", "pnpm -C $X install", "pnpm --dir $X i"],
)
def test_non_literal_directory_is_unpinnable(proj: Path, command: str) -> None:
    assert _unpinnable(command, proj)


def test_npm_workspace_member_install_pins_member_and_root(proj: Path) -> None:
    _write(proj, "pkgdir/package.json", PKG)
    _write(proj, "package-lock.json")
    names = _names("npm install -w pkgdir", proj)
    assert names["pkgdir/package.json"] != script_pin.MISSING
    assert names["package.json"] != script_pin.MISSING
    assert names["package-lock.json"] != script_pin.MISSING
    assert "pkgdir/.npmrc" in names


def test_pnpm_filter_install_pins_member(proj: Path) -> None:
    _write(proj, "pkgdir/package.json", PKG)
    assert "pkgdir/package.json" in _present("pnpm --filter pkgdir install", proj)


def test_missing_workspace_member_is_unpinnable(proj: Path) -> None:
    assert _unpinnable("npm install -w nothere", proj)


@pytest.mark.parametrize("command", ["npm install --workspaces", "pnpm -r install"])
def test_all_workspaces_install_is_unpinnable(proj: Path, command: str) -> None:
    assert _unpinnable(command, proj)


def test_install_in_a_subdirectory_uses_the_nearest_package_json(proj: Path) -> None:
    _write(proj, "sub/package.json", PKG)
    _write(proj, "sub/package-lock.json")
    names = _names("npm install", proj / "sub")
    assert names["package.json"] != script_pin.MISSING
    assert names["package-lock.json"] != script_pin.MISSING


def test_non_install_subcommands_are_unchanged(proj: Path) -> None:
    for command in ("npm config list", "npm view left-pad", "yarn info", "pnpm list"):
        assert script_pin.compute_pin(command, str(proj)) is None, command


# --- rules bind to the new files (D5 rollout) -------------------------------------------

AGENT = "focused-code-modifier"


@pytest.fixture
def db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Persistence:
    fresh = Persistence(db_path=tmp_path / "rules.sqlite3")
    monkeypatch.setattr(srv, "db", fresh)
    return fresh


@pytest.fixture
def client(db: Persistence, proj: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setattr(executor, "_CWD_ROOTS", [proj])

    async def _spy(req: Any, ctx: Any, *args: Any, **kwargs: Any) -> ExecuteResponse:
        return ExecuteResponse(
            decision="executed",
            tier=ctx.final_tier,
            matched_rule=None,
            exit_code=0,
            stdout="",
            stderr="",
            stdout_full_path=None,
            stderr_full_path=None,
            duration_ms=0,
            telemetry_id="spy",
        )

    monkeypatch.setattr(srv, "_dispatch_approved", _spy)
    return TestClient(srv.app)


def _preview(client: TestClient, command: str, cwd: Path) -> str:
    body = {"command": command, "cwd": str(cwd), "agent_id": AGENT}
    resp = client.post("/classify", json=body)
    assert resp.status_code == 200
    return resp.json()["decision_preview"]


def _grant(client: TestClient, command: str, cwd: Path) -> None:
    body = {"command": command, "cwd": str(cwd), "agent_id": AGENT}
    first = client.post("/execute", json=body).json()
    assert first["decision"] == "prompt_required", first
    resp = client.post(
        "/approve_pending",
        json={
            "prompt_id": first["prompt"]["id"],
            "decision": "approve_template",
            "approver_agent_id": "primary",
        },
    )
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("edit", ["package-lock.json", ".npmrc"])
def test_rule_for_npm_install_is_blocked_after_an_edit(
    client: TestClient, proj: Path, edit: str
) -> None:
    _write(proj, "package-lock.json", '{"lockfileVersion": 3}\n')
    _grant(client, "npm install", proj)
    assert _preview(client, "npm install", proj) == "would_execute"
    _write(proj, edit, "changed: yes\n")
    assert _preview(client, "npm install", proj) == "would_prompt"


def test_old_npm_run_rule_without_npmrc_is_blocked_until_reapproved(
    client: TestClient, db: Persistence, proj: Path
) -> None:
    _grant(client, "npm run build", proj)
    assert _preview(client, "npm run build", proj) == "would_execute"
    with sqlite3.connect(db.db_path) as conn:
        conn.execute(
            "UPDATE template_approvals SET manifest_pins = ?",
            (
                json.dumps(
                    {
                        str(proj / "package.json"): script_pin.manifest_pins(
                            "npm run build", str(proj)
                        )[str(proj / "package.json")]
                    }
                ),
            ),
        )
    assert _preview(client, "npm run build", proj) == "would_prompt"
    _grant(client, "npm run build", proj)
    assert _preview(client, "npm run build", proj) == "would_execute"


# --- security review (#116 PR2) -------------------------------------------------------------


def _plan(command: str, cwd: Path) -> script_pin.Plan:
    return script_pin.analyze(command, str(cwd))


# 1. positional local specs of the install family


@pytest.mark.parametrize(
    "command",
    [
        "npm install ../evil",
        "npm i ./pkg.tgz",
        "npm i file:../e",
        "pnpm add link:../e",
        "yarn add file:../e",
        "bun add ./e",
        "npm link ../e",
        "npm i .",
        "npm i ~/x",
        "npm i name@file:../x",
        "npm i @scope/name@file:../x",
        "npm i pkg.tar.gz",
        "npm i /abs/x",
        "npm install lodash ../evil",
        "npm i -- ../evil",
        "pnpm add portal:../e",
    ],
)
def test_local_positional_makes_install_non_durable(proj: Path, command: str) -> None:
    plan = _plan(command, proj)
    assert not plan.unpinnable, command
    assert plan.non_durable, command


@pytest.mark.parametrize(
    "command",
    [
        "npm i lodash",
        "npm i @scope/x@^1",
        "yarn add left-pad@~1.2.0",
        "pnpm add -D typescript",
        "npm i --registry https://r/ lodash",
        "npm i alias@npm:lodash@4",
    ],
)
def test_registry_positional_stays_durable(proj: Path, command: str) -> None:
    plan = _plan(command, proj)
    assert not plan.unpinnable, command
    assert plan.non_durable == [], command


@pytest.mark.parametrize("command", ["npm i $X", "pnpm add ${PKG}", "yarn add ../$X"])
def test_non_literal_positional_is_unpinnable(proj: Path, command: str) -> None:
    assert _unpinnable(command, proj), command


# 2. workspace root above the anchor


def _member(proj: Path) -> Path:
    member = proj / "pkgs" / "a"
    _write(member, "package.json", PKG)
    return member


@pytest.mark.parametrize(
    ("command", "expected"),
    [
        ("npm run build", ["../../.npmrc"]),
        ("npm install", ["../../.npmrc", "../../package-lock.json", "../../package.json"]),
        ("yarn build", ["../../.yarnrc.yml", "../../.yarnrc", "../../.npmrc"]),
        ("yarn install", ["../../yarn.lock"]),
        (
            "pnpm run build",
            ["../../pnpm-workspace.yaml", "../../.pnpmfile.cjs", "../../.pnpmfile.mjs"],
        ),
        ("pnpm install", ["../../pnpm-lock.yaml", "../../pnpm-workspace.yaml"]),
        ("bun install", ["../../bunfig.toml", "../../bun.lock"]),
    ],
)
def test_ancestor_files_up_to_the_repo_root_are_pinned(
    proj: Path, command: str, expected: list[str]
) -> None:
    names = _names(command, _member(proj))
    for name in expected:
        assert name in names, name


def test_creating_an_ancestor_npmrc_changes_the_pin(proj: Path) -> None:
    member = _member(proj)
    before = _pin("npm run build", member).sha256
    _write(proj, ".npmrc", "x=1\n")
    assert _pin("npm run build", member).sha256 != before


def test_ancestor_pnpmfile_blocks_reuse(proj: Path) -> None:
    member = _member(proj)
    _write(proj, ".pnpmfile.mjs", "export default {}\n")
    assert _plan("pnpm run build", member).blocks_reuse


def test_ancestor_walk_stops_before_home(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    member = _member(proj)
    monkeypatch.setenv("HOME", str(proj / "pkgs"))
    names = _names("npm run build", member)
    assert "../.npmrc" not in names
    assert "../../.npmrc" not in names
    assert ".npmrc" in names


def test_ancestor_walk_without_a_stop_is_unpinnable(proj: Path) -> None:
    deep = proj.joinpath(*"abcdefghi")
    _write(deep, "package.json", PKG)
    assert _unpinnable("npm run build", deep)
    assert _unpinnable("npm install", deep)


def test_single_package_repo_stays_pinnable(proj: Path) -> None:
    for command in ("npm run build", "npm install", "pnpm build", "yarn build"):
        assert not _unpinnable(command, proj), command


# 3. root install with workspace members


def test_workspaces_field_makes_install_non_durable(proj: Path) -> None:
    _write(proj, "package.json", json.dumps({"name": "p", "workspaces": ["packages/*"]}))
    assert _plan("npm install", proj).non_durable
    assert _plan("yarn install", proj).non_durable
    assert _plan("npm run build", proj).non_durable == []


def test_pnpm_workspace_packages_makes_install_non_durable(proj: Path) -> None:
    _write(proj, "pnpm-workspace.yaml", "packages:\n  - 'pkgs/*'\n")
    assert _plan("pnpm install", proj).non_durable
    assert _plan("pnpm build", proj).non_durable == []


def test_workspace_root_above_a_member_makes_install_non_durable(proj: Path) -> None:
    _write(proj, "package.json", json.dumps({"name": "p", "workspaces": ["pkgs/*"]}))
    member = _member(proj)
    assert _plan("npm install", member).non_durable


# 4. install-family aliases


@pytest.mark.parametrize(
    ("command", "lockfile"),
    [
        ("pnpm install-test", "pnpm-lock.yaml"),
        ("pnpm it", "pnpm-lock.yaml"),
        ("pnpm rb", "pnpm-lock.yaml"),
        ("pnpm remove x", "pnpm-lock.yaml"),
        ("pnpm rm x", "pnpm-lock.yaml"),
        ("pnpm uninstall x", "pnpm-lock.yaml"),
        ("pnpm un x", "pnpm-lock.yaml"),
        ("pnpm prune", "pnpm-lock.yaml"),
        ("pnpm fetch", "pnpm-lock.yaml"),
        ("npm uninstall x", "package-lock.json"),
        ("npm un x", "package-lock.json"),
        ("npm rm x", "package-lock.json"),
        ("npm r x", "package-lock.json"),
        ("npm remove x", "package-lock.json"),
        ("npm prune", "package-lock.json"),
        ("npm audit fix", "package-lock.json"),
        ("npm audit --json fix", "package-lock.json"),
        ("yarn remove x", "yarn.lock"),
    ],
)
def test_install_family_aliases_pin_the_lockfile(proj: Path, command: str, lockfile: str) -> None:
    assert lockfile in _names(command, proj), command


def test_plain_npm_audit_is_not_an_install(proj: Path) -> None:
    assert script_pin.compute_pin("npm audit", str(proj)) is None


@pytest.mark.parametrize("sub", ["recursive", "m", "multi"])
def test_pnpm_recursive_aliases_are_unpinnable(proj: Path, sub: str) -> None:
    assert _unpinnable(f"pnpm {sub} install", proj)


# 5. exec-like passive subcommands


@pytest.mark.parametrize(
    "command",
    [
        "npm explore foo -- ls",
        "npm init",
        "npm init foo",
        "npm create foo",
        "npm innit foo",
        "npm edit foo",
        "yarn create foo",
        "pnpm create foo",
        "bun create foo",
        "bun pm ls",
        "bun pm cache rm",
    ],
)
def test_exec_like_subcommands_are_unpinnable(proj: Path, command: str) -> None:
    assert _unpinnable(command, proj), command


# 6. .npmrc exec keys, for every tool

NPMRC_COMMANDS = ["npm run build", "npm install", "yarn build", "pnpm build", "pnpm install"]


@pytest.mark.parametrize("command", NPMRC_COMMANDS)
@pytest.mark.parametrize(
    "rc",
    [
        "script-shell=${SH}\n",
        "script-shell=$SH\n",
        "onload-script=$X\n",
        "git=${G}\n",
        "shell=$S\n",
        "node-options=--require $X\n",
        "node-options=--require lodash\n",
        "node-options=--import=somepkg\n",
        "node-options=-r ./a.js --loader mod\n",
        "node-options=--require\n",
        "node-options='--require ./a.js\n",
        "globalconfig=/etc/x\n",
        "userconfig=./u\n",
        "prefix=/p\n",
        "[section]\nscript-shell=./x.sh\n",
    ],
)
def test_npmrc_unpinnable_exec_keys(proj: Path, command: str, rc: str) -> None:
    _write(proj, ".npmrc", rc)
    assert _unpinnable(command, proj), (command, rc)


@pytest.mark.parametrize("command", NPMRC_COMMANDS)
@pytest.mark.parametrize(
    ("rc", "targets"),
    [
        ("script-shell=./sh/evil.sh\n", ["sh/evil.sh"]),
        ("script-shell = './sh/evil.sh' ; why\n", ["sh/evil.sh"]),
        ('script-shell="./sh/evil.sh"\n', ["sh/evil.sh"]),
        ("onload-script=hooks/x.js # c\n", ["hooks/x.js"]),
        ("git=./bin/git\n", ["bin/git"]),
        ("shell=./bin/sh\n", ["bin/sh"]),
        (
            "node-options=--require ./a.js --import=./b.mjs -r ./c.cjs --loader ./d.mjs\n",
            ["a.js", "b.mjs", "c.cjs", "d.mjs"],
        ),
        ("node-options=--experimental-loader=./l.mjs\n", ["l.mjs"]),
    ],
)
def test_npmrc_exec_targets_are_pinned_as_scripts(
    proj: Path, command: str, rc: str, targets: list[str]
) -> None:
    _write(proj, ".npmrc", rc)
    names = _names(command, proj)
    for target in targets:
        assert names[target] == script_pin.MISSING, target
    for target in targets:
        _write(proj, target)
    assert _plan(command, proj).blocks_reuse


@pytest.mark.parametrize("command", NPMRC_COMMANDS)
@pytest.mark.parametrize(
    "rc",
    [
        "git=git\n",
        "script-shell=bash\n",
        "cache=/x\n",
        "registry=https://r/\n",
        "node-options=--max-old-space-size=4096\n",
        "script-shell=\n",
    ],
)
def test_npmrc_benign_keys_stay_pinnable(proj: Path, command: str, rc: str) -> None:
    _write(proj, ".npmrc", rc)
    assert not _unpinnable(command, proj), (command, rc)


# 7. .yarnrc.yml BOM / indented first key


@pytest.mark.parametrize(
    "rc",
    ["﻿yarnPath: a.js\n", "  yarnPath: a.js\n", "# c\n\n  yarnPath: a.js\n", "---\n  plugins:\n"],
)
def test_yarnrc_bom_or_indented_first_key_is_unpinnable(proj: Path, rc: str) -> None:
    _write(proj, ".yarnrc.yml", rc)
    assert _unpinnable("yarn build", proj), rc
    assert _unpinnable("yarn install", proj), rc


# 8. pnpm companions and pnpm-workspace.yaml


def test_pnpmfile_mjs_is_a_pnpm_companion(proj: Path) -> None:
    assert _names("pnpm build", proj)[".pnpmfile.mjs"] == script_pin.MISSING
    assert not _plan("pnpm build", proj).blocks_reuse
    _write(proj, ".pnpmfile.mjs")
    assert _plan("pnpm build", proj).blocks_reuse


def test_pnpm_workspace_pnpmfile_literal_is_pinned_as_script(proj: Path) -> None:
    _write(proj, "pnpm-workspace.yaml", "pnpmfile: hooks/pf.cjs\n")
    assert _names("pnpm build", proj)["hooks/pf.cjs"] == script_pin.MISSING
    _write(proj, "hooks/pf.cjs")
    assert _plan("pnpm build", proj).blocks_reuse


@pytest.mark.parametrize("value", ["$X", "[a]", "''", "{a: b}", "*alias"])
def test_pnpm_workspace_pnpmfile_non_literal_is_unpinnable(proj: Path, value: str) -> None:
    _write(proj, "pnpm-workspace.yaml", f"pnpmfile: {value}\n")
    assert _unpinnable("pnpm build", proj)


@pytest.mark.parametrize(
    "yaml",
    [
        "catalog:\n  evil: file:../evil\n",
        "catalog:\n  evil: 'link:../x'\n",
        "catalogs:\n  ci:\n    evil: portal:./x\n",
        'catalog:\n  "@s/e": ./local\n',
        "catalog:\n  e: ../local\n",
        "catalog:\n  e: ~/local\n",
        "catalog:\n  e: /abs/local\n",
    ],
)
def test_local_catalog_entry_makes_install_non_durable(proj: Path, yaml: str) -> None:
    _write(proj, "pnpm-workspace.yaml", yaml)
    assert not _unpinnable("pnpm install", proj)
    assert _plan("pnpm install", proj).non_durable
    assert _plan("pnpm build", proj).non_durable == []


def test_registry_catalog_stays_durable(proj: Path) -> None:
    _write(proj, "pnpm-workspace.yaml", "catalog:\n  react: ^18.0.0\n  e: npm:x@1\n")
    assert _plan("pnpm install", proj).non_durable == []


# 9. local specs anywhere dependency-like in package.json


@pytest.mark.parametrize(
    "pkg",
    [
        {"pnpm": {"overrides": {"a": "file:../e"}}},
        {"pnpm": {"patchedDependencies": {"a@1": "../p.patch"}}},
        {"pnpm": {"deep": {"x": ["./local"]}}},
        {"patchedDependencies": {"a@1": "./p.patch"}},
        {"dependencies": {"e": "~/evil"}},
        {"config": {"dependencies": {"e": "file:../e"}}},
        {"bundledDependencies": ["./x"]},
        {"overrides": {"a": ["file:../e"]}},
        {"resolutions": {"**/a": "link:../e"}},
    ],
)
def test_local_spec_anywhere_dependency_like_is_non_durable(
    proj: Path, pkg: dict[str, Any]
) -> None:
    _write(proj, "package.json", json.dumps({"name": "p", **pkg}))
    assert _plan("npm install", proj).non_durable, pkg


def test_scripts_and_main_are_not_dependency_positions(proj: Path) -> None:
    pkg = {"name": "p", "main": "./index.js", "bin": {"x": "./bin.js"}}
    pkg["scripts"] = {"x": "./run.sh", "y": "file:../x"}
    _write(proj, "package.json", json.dumps(pkg))
    assert _plan("npm install", proj).non_durable == []


# 11. config-named targets are resolved physically


def test_config_target_is_resolved_with_realpath(proj: Path) -> None:
    (proj / "real" / "sub").mkdir(parents=True)
    (proj / "link").symlink_to(proj / "real" / "sub")
    _write(proj, ".yarnrc.yml", "yarnPath: link/../y.js\n")
    names = _names("yarn build", proj)
    assert names["real/y.js"] == script_pin.MISSING
    assert "y.js" not in names


# --- review round 2 (#211) ------------------------------------------------------------------


def test_ordinary_npmrc_is_pinned_but_does_not_block_reuse(proj: Path) -> None:
    _write(proj, ".npmrc", "registry=https://r/\nfund=false\n")
    for command in ("npm install", "npm run build"):
        assert not _plan(command, proj).blocks_reuse, command
        assert not _plan(command, proj).non_durable, command
        assert _names(command, proj)[".npmrc"] != script_pin.MISSING, command


def test_ancestor_npmrc_relative_target_is_pinned_from_config_dir_and_package_dir(
    proj: Path,
) -> None:
    member = _member(proj)
    _write(proj, ".npmrc", "script-shell=./sh/x.sh\n")
    for command in ("npm run build", "npm install"):
        names = _names(command, member)
        assert names["../../sh/x.sh"] == script_pin.MISSING, command  # next to the .npmrc
        assert names["sh/x.sh"] == script_pin.MISSING, command  # the lifecycle process cwd
    _write(member, "sh/x.sh", "#!/bin/sh\n")
    assert _plan("npm run build", member).blocks_reuse


@pytest.mark.parametrize(
    "command",
    [
        "npm install -g lodash",
        "npm i --global lodash",
        "npm i --location=global lodash",
        "npm i --location global lodash",
        "npm i -gD lodash",
        "pnpm add -g x",
        "pnpm add --global x",
        "bun add -g x",
        "bun add --global x",
        "npm uninstall -g x",
    ],
)
def test_global_install_is_non_durable(proj: Path, command: str) -> None:
    plan = _plan(command, proj)
    assert not plan.unpinnable, command
    assert plan.non_durable, command


def test_local_location_install_stays_durable(proj: Path) -> None:
    assert _plan("npm i --location=project lodash", proj).non_durable == []


LOCAL_LOCKFILES = [
    pytest.param(
        "npm install",
        "package-lock.json",
        json.dumps({"packages": {"node_modules/a": {"resolved": "file:../a"}}}),
        id="npm-resolved-file",
    ),
    pytest.param(
        "npm install",
        "package-lock.json",
        json.dumps({"packages": {"node_modules/a": {"resolved": "pkgs/a", "link": True}}}),
        id="npm-link-entry",
    ),
    pytest.param(
        "npm ci",
        "npm-shrinkwrap.json",
        json.dumps({"dependencies": {"a": {"version": "file:../a"}}}),
        id="shrinkwrap-version-file",
    ),
    pytest.param(
        "npm install",
        "package-lock.json",
        json.dumps({"packages": {"": {"dependencies": {"a": "link:../a"}}}}),
        id="npm-dependency-spec",
    ),
    pytest.param(
        "yarn install", "yarn.lock", '"a@file:../a":\n  version "1.0.0"\n', id="yarn-file"
    ),
    pytest.param("yarn install", "yarn.lock", "a@portal:../a:\n  version: 1\n", id="yarn-portal"),
    pytest.param(
        "pnpm install",
        "pnpm-lock.yaml",
        "importers:\n  .:\n    dependencies:\n      a:\n        version: link:../a\n",
        id="pnpm-link",
    ),
    pytest.param(
        "bun install", "bun.lock", '{"packages": {"a": ["a@file:../a", {},],},}\n', id="bun-file"
    ),
]


@pytest.mark.parametrize(("command", "lockfile", "text"), LOCAL_LOCKFILES)
def test_lockfile_resolving_to_local_code_is_non_durable(
    proj: Path, command: str, lockfile: str, text: str
) -> None:
    _write(proj, lockfile, text)
    plan = _plan(command, proj)
    assert not plan.unpinnable, command
    assert plan.non_durable, command


def test_unparseable_json_lockfile_is_non_durable(proj: Path) -> None:
    _write(proj, "package-lock.json", "{not json")
    assert _plan("npm install", proj).non_durable


def test_registry_lockfile_stays_durable(proj: Path) -> None:
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "p", "bin": {"x": "./b.js"}},
            "node_modules/a": {"resolved": "https://r/a.tgz", "version": "1.0.0"},
        },
    }
    _write(proj, "package-lock.json", json.dumps(lock))
    _write(proj, "yarn.lock", 'a@^1:\n  version "1"\n  resolved "https://r/a.tgz"\n')
    _write(proj, "pnpm-lock.yaml", "lockfileVersion: 9\npackages:\n  a@1:\n    resolution: {}\n")
    for command in ("npm install", "yarn install", "pnpm install"):
        assert _plan(command, proj).non_durable == [], command


def test_run_family_ignores_a_local_lockfile(proj: Path) -> None:
    _write(proj, "yarn.lock", '"a@file:../a":\n')
    assert _plan("yarn build", proj).non_durable == []


@pytest.mark.parametrize(
    "command",
    [
        "npm i https://x.example/p.tgz",
        "npm i http://x.example/p",
        "npm i git+https://github.com/a/b.git",
        "npm i git://x.example/y",
        "npm i github:a/b",
        "npm i a/b",
        "npm i a/b#main",
        "npm i name@https://x.example/y",
        "npm i name@git+ssh://git@x.example/y.git",
        "pnpm add https://x.example/y.tgz",
        "yarn add a/b#v1",
        "bun add github:a/b",
    ],
)
def test_remote_or_git_positional_is_non_durable(proj: Path, command: str) -> None:
    plan = _plan(command, proj)
    assert not plan.unpinnable, command
    assert plan.non_durable, command


@pytest.mark.parametrize("command", ["npm i 'https://x.example/p.tgz?x=1'", "npm i a?b=1"])
def test_remote_url_with_a_query_is_never_reusable(proj: Path, command: str) -> None:
    plan = _plan(command, proj)
    assert plan.unpinnable or plan.non_durable, command


@pytest.mark.parametrize("command", ["pnpm build", "pnpm install"])
@pytest.mark.parametrize(
    "yaml",
    ["  pnpmfile: evil.cjs\n", "  packages:\n    - 'a'\n", "# c\n\n   catalog:\n     e: ./x\n"],
)
def test_indented_pnpm_workspace_root_is_unpinnable(proj: Path, command: str, yaml: str) -> None:
    _write(proj, "pnpm-workspace.yaml", yaml)
    assert _unpinnable(command, proj), yaml


@pytest.mark.parametrize(
    "rc",
    [
        'preload = ["./p.ts"]\n',
        "[install]\nregistry = 'x'\n\npreload = ['./p.ts']\n",
        "preload='a'\n",
    ],
)
def test_bunfig_preload_makes_bun_install_unpinnable(proj: Path, rc: str) -> None:
    _write(proj, "bunfig.toml", rc)
    assert _unpinnable("bun install", proj), rc
    assert _unpinnable("bun add x", proj), rc


def test_ancestor_bunfig_preload_makes_bun_install_unpinnable(proj: Path) -> None:
    _write(proj, "bunfig.toml", 'preload = ["./p.ts"]\n')
    assert _unpinnable("bun install", _member(proj))


def test_bunfig_without_preload_stays_pinnable(proj: Path) -> None:
    _write(proj, "bunfig.toml", "[install]\nregistry = 'https://r/'\n")
    assert not _unpinnable("bun install", proj)
    assert not _plan("bun install", proj).non_durable


ABBREVIATIONS = [
    ("npm uninst x", "npm uninstall x"),
    ("npm unin x", "npm uninstall x"),
    ("npm inst x", "npm install x"),
    ("npm rem x", "npm remove x"),
    ("npm exe ./e.js", "npm exec ./e.js"),
    ("npm tes", "npm test"),
    ("npm star", "npm start"),
    ("npm ru build", "npm run build"),
    ("npm run-s build", "npm run-script build"),
]


@pytest.mark.parametrize(("short", "full"), ABBREVIATIONS)
def test_npm_abbreviations_pin_like_the_full_command(proj: Path, short: str, full: str) -> None:
    _write(proj, "e.js", "1\n")
    assert set(_names(short, proj)) == set(_names(full, proj))
    assert _plan(short, proj).blocks_reuse == _plan(full, proj).blocks_reuse


def test_npm_uninstall_abbreviation_with_a_local_positional_is_non_durable(proj: Path) -> None:
    assert _plan("npm uninst ../x", proj).non_durable


@pytest.mark.parametrize("command", ["npm ini", "npm cre x", "npm expl x", "npm ed x"])
def test_npm_exec_like_abbreviations_are_unpinnable(proj: Path, command: str) -> None:
    assert _unpinnable(command, proj), command


def test_directory_config_target_is_unpinnable(proj: Path) -> None:
    (proj / "hooks").mkdir()
    _write(proj, ".npmrc", "script-shell=./hooks\n")
    assert _unpinnable("npm run build", proj)
    _write(proj, ".npmrc", "registry=https://r/\n")
    _write(proj, ".yarnrc.yml", "yarnPath: hooks\n")
    assert _unpinnable("yarn build", proj)
    _write(proj, "pnpm-workspace.yaml", "pnpmfile: hooks\n")
    assert _unpinnable("pnpm build", proj)


@pytest.mark.parametrize(
    "command",
    ["npm install --prefix sub.json", "pnpm install -C sub.json", "yarn install --cwd sub.json"],
)
def test_suffix_named_directory_is_the_project_directory(proj: Path, command: str) -> None:
    _write(proj, "sub.json/package.json", PKG)
    names = _names(command, proj)
    assert "sub.json/package.json" in names
    lockfile = next(
        n for n in names if n.endswith(("package-lock.json", "pnpm-lock.yaml", "yarn.lock"))
    )
    assert lockfile.startswith("sub.json/"), names
    assert "sub.json/.npmrc" in names or "sub.json/.yarnrc.yml" in names


def test_manifest_file_named_with_a_json_suffix_is_still_a_file(proj: Path) -> None:
    _write(proj, "sub/other.json", PKG)
    names = _names("npm install --prefix sub/other.json", proj)
    assert "sub/other.json" in names
    assert "sub/package-lock.json" in names


def test_anchor_at_home_without_git_is_unpinnable(
    proj: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = proj / "h"
    _write(home, "package.json", PKG)
    monkeypatch.setenv("HOME", str(home))
    assert _unpinnable("npm install", home)
    assert _unpinnable("npm run build", home)


def test_anchor_at_home_with_git_is_pinnable(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = proj / "h"
    _write(home, "package.json", PKG)
    (home / ".git").mkdir()
    monkeypatch.setenv("HOME", str(home))
    names = _names("npm install", home)
    assert ".npmrc" in names
    assert "../.npmrc" not in names


def test_walk_never_pins_home_or_above(proj: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    member = _member(proj)
    monkeypatch.setenv("HOME", str(proj / "pkgs"))
    names = _names("npm install", member)
    assert "../.npmrc" not in names
    assert "../../.npmrc" not in names
    assert ".npmrc" in names
