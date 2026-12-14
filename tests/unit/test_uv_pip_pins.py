"""Issue #116 PR3: uv and pip install/build/run families.

`uv sync|build|lock|add|remove|venv`, `uv pip ...`, `uvx` / `uv tool run`, `pip` / `pip3` /
`python -m pip` read project config, lockfiles and local build code that nothing pinned before.
They now pin pyproject.toml / uv.toml / uv.lock / setup files (a missing one hashes as MISSING)
and mark local, git, URL and system-wide installs non-durable. Fail closed: an unknown flag or
subcommand, a non-literal value, an unparseable or oversize config file is unpinnable.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from shell_runner import script_pin

PYPROJECT = "[project]\nname = 'p'\nversion = '0'\n"
BUILD = '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'


def _write(root: Path, rel: str, text: str = "x\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


@pytest.fixture
def proj(tmp_path: Path) -> Path:
    root = tmp_path.resolve()
    (root / ".git").mkdir()  # the repository root: the ancestor walk stops here
    _write(root, "pyproject.toml", PYPROJECT)
    return root


def _plan(command: str, cwd: Path) -> script_pin.Plan:
    return script_pin.analyze(command, str(cwd))


def _pin(command: str, cwd: Path) -> script_pin.ScriptPin:
    pin = script_pin.compute_pin(command, str(cwd))
    assert pin is not None, command
    return pin


def _names(command: str, cwd: Path) -> dict[str, str]:
    """{path relative to cwd: digest} of everything the command pins."""
    pin = _pin(command, cwd)
    assert pin.sha256 != script_pin.UNPINNABLE, command
    return {os.path.relpath(p, cwd): h for p, h in pin.paths.items()}


def _present(command: str, cwd: Path) -> set[str]:
    return {n for n, h in _names(command, cwd).items() if h != script_pin.MISSING}


def _unpinnable(command: str, cwd: Path) -> bool:
    return _plan(command, cwd).unpinnable


def _non_durable(command: str, cwd: Path) -> bool:
    plan = _plan(command, cwd)
    return bool(plan.non_durable) and not plan.unpinnable


def _durable(command: str, cwd: Path) -> bool:
    plan = _plan(command, cwd)
    return not plan.non_durable and not plan.unpinnable


def _passive(command: str, cwd: Path) -> bool:
    plan = _plan(command, cwd)
    return not plan.refs and not plan.non_durable and not plan.unpinnable


# --- uvx / uv tool run -----------------------------------------------------------------------


@pytest.fixture
def local(proj: Path) -> Path:
    _write(proj, "pkg/pyproject.toml", PYPROJECT)
    _write(proj, "x.whl")
    _write(proj, "pkg.tar.gz")
    return proj


@pytest.mark.parametrize(
    "command",
    [
        "uvx --from ./pkg ruff",
        "uv tool run --from ./pkg ruff",
        "uvx --from=./pkg ruff",
        "uvx --with ./x.whl ruff",
        "uv tool run --with ./x.whl ruff",
        "uvx --with requests,./pkg ruff",
        "uvx --with-editable ./pkg ruff",
        "uvx --from ./pkg.tar.gz ruff",
        "uvx --from git+https://example.com/r.git ruff",
        "uvx --with https://example.com/x.whl ruff",
        "uvx --from 'ruff @ file:///opt/ruff' ruff",
        "uvx ./tool",
        "uvx --with-requirements reqs.txt ruff",
    ],
)
def test_tool_run_with_local_or_remote_code_is_non_durable(local: Path, command: str) -> None:
    _write(local, "reqs.txt", "./pkg\n")
    assert _non_durable(command, local), command


def test_tool_run_from_local_directory_pins_its_build_files(local: Path) -> None:
    names = _names("uvx --from ./pkg ruff", local)
    assert names["pkg/pyproject.toml"] != script_pin.MISSING
    assert "pkg/setup.cfg" in names
    assert "pkg/setup.py" in names


def test_creating_setup_py_in_the_tool_directory_changes_the_pin(local: Path) -> None:
    before = _pin("uvx --from ./pkg ruff", local).sha256
    _write(local, "pkg/setup.py", "print('hi')\n")
    assert _pin("uvx --from ./pkg ruff", local).sha256 != before


@pytest.mark.parametrize(
    "command",
    [
        "uvx ruff",
        "uvx ruff@latest",
        "uvx --from ruff==0.5 ruff",
        "uvx --with requests ruff check .",
        "uv tool run ruff",
        "uv tool run --from httpie http",
        "uvx --python 3.12 ruff",
        "uvx --quiet ruff",
    ],
)
def test_tool_run_registry_name_is_durable(proj: Path, command: str) -> None:
    assert _durable(command, proj), (command, _plan(command, proj))


@pytest.mark.parametrize("command", ["uvx ruff", "uv tool run ruff"])
def test_tool_run_pins_the_project_config(proj: Path, command: str) -> None:
    names = _names(command, proj)
    assert names["pyproject.toml"] != script_pin.MISSING
    assert names["uv.toml"] == script_pin.MISSING


def test_tool_run_creating_uv_toml_changes_the_pin(proj: Path) -> None:
    before = _pin("uvx ruff", proj).sha256
    _write(proj, "uv.toml", "# new\n")
    assert _pin("uvx ruff", proj).sha256 != before


@pytest.mark.parametrize("command", ["uvx --bogus ruff", "uv tool run --bogus ruff"])
def test_tool_run_unknown_flag_is_unpinnable(proj: Path, command: str) -> None:
    assert _unpinnable(command, proj)


@pytest.mark.parametrize("command", ["uv tool install ruff", "uv tool upgrade ruff"])
def test_tool_install_and_upgrade_are_non_durable(proj: Path, command: str) -> None:
    assert _non_durable(command, proj)


@pytest.mark.parametrize("command", ["uv tool list", "uv tool dir", "uv tool uninstall ruff"])
def test_tool_management_is_passive(proj: Path, command: str) -> None:
    assert _passive(command, proj)


# --- uv sync / lock / build / add / remove / venv --------------------------------------------

PROJECT_CMDS = ["uv sync", "uv lock", "uv build", "uv add requests", "uv remove requests"]
PROJECT_FILES = ["pyproject.toml", "uv.toml", "uv.lock", "setup.cfg", ".python-version"]


@pytest.mark.parametrize("command", PROJECT_CMDS)
def test_project_commands_pin_config_lock_and_setup_files(proj: Path, command: str) -> None:
    names = _names(command, proj)
    assert set(PROJECT_FILES) <= set(names)
    assert "setup.py" in names
    assert names["pyproject.toml"] != script_pin.MISSING


@pytest.mark.parametrize("name", [*PROJECT_FILES, "setup.py"])
def test_uv_sync_pin_changes_when_each_file_changes(proj: Path, name: str) -> None:
    initial = "# v1\n" if name != "pyproject.toml" else PYPROJECT
    edited = "# v2\n" if name != "pyproject.toml" else PYPROJECT + "# v2\n"
    if name == "uv.lock":
        initial, edited = "version = 1\n", "version = 1\n# v2\n"
    if name == "setup.py":
        _write(proj, "pyproject.toml", PYPROJECT + BUILD)
    path = _write(proj, name, initial)
    before = _pin("uv sync", proj).sha256
    path.write_text(edited)
    assert _pin("uv sync", proj).sha256 != before


def test_creating_a_missing_companion_changes_the_pin(proj: Path) -> None:
    before = _pin("uv sync", proj).sha256
    _write(proj, "uv.lock", "version = 1\n")
    assert _pin("uv sync", proj).sha256 != before


def test_setup_py_appearing_changes_the_pin_and_blocks_reuse(proj: Path) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + BUILD)
    assert not _plan("uv sync", proj).blocks_reuse
    before = _pin("uv sync", proj).sha256
    _write(proj, "setup.py", "print('x')\n")
    assert _pin("uv sync", proj).sha256 != before
    assert _plan("uv sync", proj).blocks_reuse


def test_uv_sync_is_durable_for_a_plain_project(proj: Path) -> None:
    _write(
        proj,
        "uv.lock",
        'version = 1\n[[package]]\nname = "a"\nsource = { registry = "https://pypi.org/simple" }\n',
    )
    assert _durable("uv sync", proj)


def test_uv_venv_pins_config_and_python_version(proj: Path) -> None:
    names = _names("uv venv", proj)
    assert {"uv.toml", "pyproject.toml", ".python-version"} <= set(names)
    assert _durable("uv venv", proj)
    assert _durable("uv venv .venv", proj)


def test_uv_build_of_a_directory_anchors_on_it(proj: Path) -> None:
    _write(proj, "pkg/pyproject.toml", PYPROJECT)
    _write(proj, "pkg/uv.lock", "version = 1\n")
    names = _names("uv build ./pkg", proj)
    assert names["pkg/uv.lock"] != script_pin.MISSING
    assert "pkg/pyproject.toml" in names
    before = _pin("uv build ./pkg", proj).sha256
    _write(proj, "pkg/uv.lock", "version = 1\n# v2\n")
    assert _pin("uv build ./pkg", proj).sha256 != before


def test_uv_build_of_an_archive_is_non_durable(proj: Path) -> None:
    _write(proj, "dist.tar.gz")
    assert _non_durable("uv build dist.tar.gz", proj)


@pytest.mark.parametrize(
    "command",
    ["uv --directory sub sync", "uv sync --directory sub", "uv sync --project sub"],
)
def test_uv_sync_directory_anchors_on_it(proj: Path, command: str) -> None:
    _write(proj, "sub/pyproject.toml", PYPROJECT)
    _write(proj, "sub/uv.lock", "version = 1\n")
    names = _names(command, proj)
    assert names["sub/uv.lock"] != script_pin.MISSING


def test_ancestor_walk_goes_up_to_the_repository_root(proj: Path) -> None:
    sub = proj / "sub"
    sub.mkdir()
    names = _names("uv sync", sub)
    assert names["../pyproject.toml"] != script_pin.MISSING
    assert "../../pyproject.toml" not in names


def test_ancestor_walk_never_pins_home_or_above(
    proj: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    member = proj / "h" / "m"
    member.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(proj / "h"))
    names = _names("uv sync", member)
    assert "pyproject.toml" in names
    assert "../pyproject.toml" not in names
    assert "../../pyproject.toml" not in names


def test_anchor_at_home_without_git_is_unpinnable(
    proj: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = proj / "h"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    assert _unpinnable("uv sync", home)
    assert _unpinnable("uvx ruff", home)


def test_walk_without_a_stop_is_unpinnable(proj: Path) -> None:
    deep = proj.joinpath(*"abcdefghi")
    deep.mkdir(parents=True)
    assert _unpinnable("uv sync", deep)


@pytest.mark.parametrize("command", ["uv sync --all-packages", "uv sync --package member"])
def test_workspace_selection_is_non_durable(proj: Path, command: str) -> None:
    assert _non_durable(command, proj)


@pytest.mark.parametrize("command", ["uv sync --bogus", "uv sync extra-operand", "uv lock --bogus"])
def test_project_command_unknown_input_is_unpinnable(proj: Path, command: str) -> None:
    assert _unpinnable(command, proj)


@pytest.mark.parametrize(
    "command",
    [
        "uv add ./pkg",
        "uv add ../elsewhere",
        "uv add 'p @ file:///x'",
        "uv add --git https://e.com/r",
    ],
)
def test_uv_add_of_local_code_is_non_durable(proj: Path, command: str) -> None:
    assert _non_durable(command, proj)


# --- config / pyproject risk scan -------------------------------------------------------------

BACKEND_PATH = BUILD + 'backend-path = ["."]\n'
RISKY_PYPROJECTS = [
    pytest.param(PYPROJECT + BACKEND_PATH, id="backend-path"),
    pytest.param(
        PYPROJECT + '[build-system]\nrequires = ["b @ file:///opt/b", "x"]\nbuild-backend = "b"\n',
        id="local-requires",
    ),
    pytest.param(PYPROJECT + '[tool.uv.sources]\nfoo = { path = "../foo" }\n', id="sources-path"),
    pytest.param(
        PYPROJECT + '[tool.uv.sources]\nfoo = { path = "../foo", editable = true }\n',
        id="sources-editable",
    ),
    pytest.param(PYPROJECT + '[tool.uv.sources]\nfoo = { git = "https://e.com/f" }\n', id="git"),
    pytest.param(
        PYPROJECT + '[tool.uv.sources]\nfoo = { url = "https://e.com/f.whl" }\n', id="url"
    ),
    pytest.param(
        PYPROJECT + '[tool.uv.sources]\nfoo = [{ path = "../f", marker = "os_name == \'nt\'" }]\n',
        id="sources-list",
    ),
    pytest.param(PYPROJECT + '[tool.uv.workspace]\nmembers = ["packages/*"]\n', id="workspace"),
    pytest.param(PYPROJECT + '[tool.uv]\nindex-url = "file:///srv/idx"\n', id="tool-index-url"),
    pytest.param(PYPROJECT + '[tool.uv]\nfind-links = ["./wheels"]\n', id="tool-find-links"),
    pytest.param(PYPROJECT + '[[tool.uv.index]]\nurl = "./idx"\n', id="tool-index-table"),
    pytest.param(PYPROJECT + '[tool.uv.pip]\nextra-index-url = ["file:///i"]\n', id="pip-extra"),
    pytest.param(
        "[project]\nname='p'\nversion='0'\ndependencies = ['foo @ file:///opt/foo']\n",
        id="dep-file",
    ),
    pytest.param(
        "[project]\nname='p'\nversion='0'\ndependencies = ['foo @ git+https://e.com/foo']\n",
        id="dep-git",
    ),
    pytest.param(
        "[project]\nname='p'\nversion='0'\n[project.optional-dependencies]\nx = ['foo @ https://e.com/f.whl']\n",
        id="optional-dep-url",
    ),
    pytest.param(
        "[project]\nname='p'\nversion='0'\n[dependency-groups]\ndev = ['./local']\n",
        id="group-path",
    ),
]


@pytest.mark.parametrize("text", RISKY_PYPROJECTS)
@pytest.mark.parametrize("command", ["uv sync", "uv build"])
def test_risky_pyproject_is_non_durable(proj: Path, command: str, text: str) -> None:
    _write(proj, "pyproject.toml", text)
    assert _non_durable(command, proj)


RISKY_UV_TOML = [
    pytest.param('index-url = "file:///srv/idx"\n', id="file-index"),
    pytest.param('extra-index-url = ["./idx"]\n', id="relative-extra-index"),
    pytest.param('default-index = "../idx"\n', id="default-index"),
    pytest.param('[[index]]\nname = "x"\nurl = "file:///i"\n', id="index-table"),
    pytest.param('find-links = ["./wheels"]\n', id="find-links"),
    pytest.param('find-links = ["file:///wheels"]\n', id="find-links-file"),
    pytest.param('[pip]\nfind-links = ["wheels"]\n', id="pip-find-links"),
    pytest.param('[pip]\nindex-url = "/srv/idx"\n', id="pip-index-url"),
    pytest.param('[sources]\nfoo = { path = "../foo" }\n', id="sources"),
    pytest.param('[workspace]\nmembers = ["a"]\n', id="workspace"),
]


@pytest.mark.parametrize("text", RISKY_UV_TOML)
@pytest.mark.parametrize("command", ["uv sync", "uvx ruff", "uv pip install requests", "uv venv"])
def test_risky_uv_toml_is_non_durable(proj: Path, command: str, text: str) -> None:
    _write(proj, "uv.toml", text)
    assert _non_durable(command, proj)


@pytest.mark.parametrize(
    "text",
    [
        'index-url = "https://pypi.org/simple"\n',
        '[[index]]\nname = "x"\nurl = "https://example.com/simple"\n',
        'find-links = ["https://example.com/wheels"]\n',
        "[pip]\nsystem = false\n",
        "# nothing\n",
    ],
)
def test_benign_uv_toml_stays_durable(proj: Path, text: str) -> None:
    _write(proj, "uv.toml", text)
    assert _durable("uv sync", proj)


def test_python_path_in_uv_toml_is_pinned_as_a_script(proj: Path) -> None:
    _write(proj, "py", "#!/bin/sh\n")
    _write(proj, "uv.toml", '[pip]\npython = "./py"\n')
    assert "py" in _present("uv sync", proj)
    assert _plan("uv sync", proj).blocks_reuse
    assert _durable("uv sync", proj)


def test_python_version_string_in_uv_toml_is_not_a_path(proj: Path) -> None:
    _write(proj, "uv.toml", '[pip]\npython = "3.12"\n')
    assert _durable("uv sync", proj)


@pytest.mark.parametrize("name", ["pyproject.toml", "uv.toml"])
@pytest.mark.parametrize("command", ["uv sync", "uvx ruff", "uv pip install requests"])
def test_unparseable_config_is_unpinnable(proj: Path, command: str, name: str) -> None:
    _write(proj, name, "this is [not toml\n")
    assert _unpinnable(command, proj)


@pytest.mark.parametrize("name", ["pyproject.toml", "uv.toml"])
def test_non_utf8_config_is_unpinnable(proj: Path, name: str) -> None:
    (proj / name).write_bytes(b"# \xff\xfe\n")
    assert _unpinnable("uv sync", proj)


@pytest.mark.parametrize("name", ["pyproject.toml", "uv.toml"])
def test_oversize_config_is_unpinnable(proj: Path, name: str) -> None:
    _write(proj, name, "#" * (script_pin._ENV_FILE_MAX + 1))
    assert _unpinnable("uv sync", proj)


def test_legacy_setup_py_without_pyproject_is_non_durable(proj: Path) -> None:
    (proj / "pyproject.toml").unlink()
    _write(proj, "setup.py", "print('x')\n")
    assert _non_durable("uv sync", proj)
    assert "setup.py" in _present("uv sync", proj)


def test_setup_py_without_a_build_system_table_is_non_durable(proj: Path) -> None:
    _write(proj, "setup.py", "print('x')\n")
    assert _non_durable("uv sync", proj)


def test_setup_py_with_a_build_system_table_is_non_durable_and_pinned(proj: Path) -> None:
    """L: the project root's setup.py is in-tree build code the sync runs."""
    _write(proj, "pyproject.toml", PYPROJECT + BUILD)
    _write(proj, "setup.py", "print('x')\n")
    assert _non_durable("uv sync", proj)
    assert "setup.py" in _present("uv sync", proj)


# --- uv.lock ---------------------------------------------------------------------------------


def _lock(source: str) -> str:
    return f'version = 1\n[[package]]\nname = "dep"\nversion = "1"\nsource = {source}\n'


@pytest.mark.parametrize(
    "source",
    [
        '{ directory = "../dep" }',
        '{ path = "../dep.whl" }',
        '{ editable = "member" }',
        '{ virtual = "member" }',
        '{ git = "https://e.com/dep?rev=1#abc" }',
        '{ url = "https://e.com/dep.whl" }',
        '{ registry = "../local-index" }',
        '{ registry = "file:///srv/idx" }',
    ],
)
def test_lockfile_with_local_or_remote_source_is_non_durable(proj: Path, source: str) -> None:
    _write(proj, "uv.lock", _lock(source))
    assert _non_durable("uv sync", proj)


@pytest.mark.parametrize(
    "source",
    ['{ registry = "https://pypi.org/simple" }', '{ editable = "." }', '{ virtual = "." }'],
)
def test_lockfile_with_registry_or_project_source_is_durable(proj: Path, source: str) -> None:
    _write(proj, "uv.lock", _lock(source))
    assert _durable("uv sync", proj)


def test_unparseable_lockfile_is_non_durable(proj: Path) -> None:
    _write(proj, "uv.lock", "not [toml\n")
    assert _non_durable("uv sync", proj)


def test_oversize_lockfile_is_unpinnable(proj: Path) -> None:
    _write(proj, "uv.lock", "#" * (script_pin._ENV_FILE_MAX + 1))
    assert _unpinnable("uv sync", proj)


# --- uv pip ------------------------------------------------------------------------------------


@pytest.fixture
def pyenv(proj: Path) -> Path:
    _write(proj, "pkg/pyproject.toml", PYPROJECT)
    _write(proj, "a.whl")
    _write(proj, "wheels/a.whl")
    _write(proj, "idx.html", "<html>\n")
    _write(proj, "req.txt", "requests==2.0\n")
    return proj


@pytest.mark.parametrize(
    "command",
    [
        "uv pip install .",
        "uv pip install ./pkg",
        "uv pip install -e ./pkg",
        "uv pip install --editable ./pkg",
        "uv pip install -e .",
        "uv pip install -e ./pkg[extra]",
        "uv pip install ./a.whl",
        "uv pip install a.whl",
        "uv pip install https://example.com/a.whl",
        "uv pip install git+https://example.com/r.git",
        "uv pip install file:///opt/a.whl",
        "uv pip install 'a @ https://example.com/a.whl'",
        "uv pip install requests ./pkg",
        "uv pip install -r req.txt .",
    ],
)
def test_uv_pip_install_of_local_or_remote_code_is_non_durable(pyenv: Path, command: str) -> None:
    assert _non_durable(command, pyenv), command


def test_uv_pip_install_local_directory_pins_its_build_files(pyenv: Path) -> None:
    names = _names("uv pip install -e ./pkg", pyenv)
    assert names["pkg/pyproject.toml"] != script_pin.MISSING
    assert "pkg/setup.py" in names
    assert "pkg/setup.cfg" in names
    before = _pin("uv pip install -e ./pkg", pyenv).sha256
    _write(pyenv, "pkg/setup.py", "print('x')\n")
    assert _pin("uv pip install -e ./pkg", pyenv).sha256 != before


def test_uv_pip_install_dot_pins_the_cwd_build_files(pyenv: Path) -> None:
    names = _names("uv pip install .", pyenv)
    assert {"pyproject.toml", "setup.cfg", "setup.py", "uv.toml"} <= set(names)


@pytest.mark.parametrize(
    "command",
    [
        "uv pip install requests",
        "uv pip install 'requests>=2,<3' flask[async]",
        "uv pip install requests --upgrade --no-deps",
        "uv pip install --python 3.12 requests",
        "uv pip install --index-url https://pypi.org/simple requests",
        "uv pip install -r req.txt",
        "uv pip install -c req.txt requests",
    ],
)
def test_uv_pip_install_of_registry_specs_is_durable(pyenv: Path, command: str) -> None:
    assert _durable(command, pyenv), (command, _plan(command, pyenv))


WILDCARD_SPECS = [
    "pkg==1.2.*",
    "pkg!=1.*",
    "'pkg==1.2.*'",
    '"pkg==1.2.*"',
    "pkg[extra]==1.*",
    "'pkg[extra, more]==1.2.*'",
    "'pkg>=1,!=1.5.*'",
    "'pkg==1!2.*'",
]
BAD_WILDCARD_SPECS = [
    "pkg*",
    "'pkg>=1.*'",
    "'*'",
    "'pkg==*'",
    "'pkg===1.*'",
    "'pkg==1.*.3'",
    "'p*kg==1'",
]


@pytest.mark.parametrize("installer", ["uv pip install", "pip install", "python -m pip install"])
@pytest.mark.parametrize("spec", WILDCARD_SPECS)
def test_pep440_wildcard_version_is_a_registry_spec(pyenv: Path, installer: str, spec: str) -> None:
    command = f"{installer} {spec}"
    baseline = f"{installer} pkg==1.2"
    plan, base = _plan(command, pyenv), _plan(baseline, pyenv)
    assert not plan.unpinnable, (command, plan)
    assert bool(plan.non_durable) == bool(base.non_durable), command
    pin = script_pin.compute_pin(command, str(pyenv))
    base_pin = script_pin.compute_pin(baseline, str(pyenv))
    assert (pin is None) == (base_pin is None), command
    if pin is not None and base_pin is not None:
        assert pin.paths == base_pin.paths, command


@pytest.mark.parametrize("installer", ["uv pip install", "pip install"])
@pytest.mark.parametrize("spec", BAD_WILDCARD_SPECS)
def test_wildcard_outside_a_version_part_is_still_unpinnable(
    pyenv: Path, installer: str, spec: str
) -> None:
    assert _unpinnable(f"{installer} {spec}", pyenv), (installer, spec)


def test_uv_pip_install_pins_uv_toml(pyenv: Path) -> None:
    assert _names("uv pip install requests", pyenv)["uv.toml"] == script_pin.MISSING


@pytest.mark.parametrize(
    "command",
    [
        "uv pip install --system requests",
        "uv pip install --target out requests",
        "uv pip install --prefix out requests",
        "uv pip install --break-system-packages requests",
        "uv pip list --system",
        "uv pip uninstall --system requests",
    ],
)
def test_uv_pip_system_wide_is_non_durable(pyenv: Path, command: str) -> None:
    assert _non_durable(command, pyenv), command


@pytest.mark.parametrize(
    "command",
    [
        "uv pip install --bogus requests",
        "uv pip frobnicate",
        "uv pip",
        "uv pip install -r missing.txt",
        "uv pip install -r -",
    ],
)
def test_uv_pip_unknown_input_is_unpinnable(pyenv: Path, command: str) -> None:
    assert _unpinnable(command, pyenv), command


@pytest.mark.parametrize(
    "command",
    [
        "uv pip list",
        "uv pip show requests",
        "uv pip freeze",
        "uv pip check",
        "uv pip tree",
        "uv pip uninstall requests",
        "uv python list",
        "uv python install 3.12",
        "uv cache clean",
        "uv self version",
        "uv format",
        "uv init demo",
        "uv help",
    ],
)
def test_passive_uv_subcommands_pin_nothing(pyenv: Path, command: str) -> None:
    assert _passive(command, pyenv), (command, _plan(command, pyenv))


@pytest.mark.parametrize("command", ["uv foo", "uv frobnicate --now", "uv --bogus sync"])
def test_unknown_uv_subcommand_is_unpinnable(pyenv: Path, command: str) -> None:
    assert _unpinnable(command, pyenv)


@pytest.mark.parametrize(
    "command",
    ["uv pip sync req.txt", "uv pip compile req.txt", "uv pip compile req.txt -o out.txt"],
)
def test_uv_pip_sync_and_compile_pin_the_named_requirements_file(pyenv: Path, command: str) -> None:
    assert "req.txt" in _present(command, pyenv)
    before = _pin(command, pyenv).sha256
    _write(pyenv, "req.txt", "requests==3.0\n")
    assert _pin(command, pyenv).sha256 != before
    assert _durable(command, pyenv)


def test_uv_pip_sync_listing_local_code_is_non_durable(pyenv: Path) -> None:
    _write(pyenv, "req.txt", "-e ./pkg\n")
    assert _non_durable("uv pip sync req.txt", pyenv)


def test_uv_pip_compile_of_setup_py_is_non_durable(pyenv: Path) -> None:
    _write(pyenv, "setup.py", "print('x')\n")
    assert _non_durable("uv pip compile setup.py", pyenv)
    assert "setup.py" in _present("uv pip compile setup.py", pyenv)


@pytest.mark.parametrize(
    "command", ["uv pip sync -", "uv pip compile -", "uv pip sync missing.txt"]
)
def test_uv_pip_sync_unreadable_input_is_unpinnable(pyenv: Path, command: str) -> None:
    assert _unpinnable(command, pyenv)


# --- requirements files (uv pip and pip) --------------------------------------------------------

INSTALLERS = ["uv pip install", "pip install", "pip3 install", "python -m pip install"]


@pytest.mark.parametrize("installer", INSTALLERS)
def test_requirements_file_is_pinned_and_follows_nested_includes(
    pyenv: Path, installer: str
) -> None:
    _write(pyenv, "req.txt", "requests\n-r more/inner.txt\n-c cons.txt\n")
    _write(pyenv, "more/inner.txt", "flask\n--requirement=deeper.txt\n")
    _write(pyenv, "more/deeper.txt", "click\n")
    _write(pyenv, "cons.txt", "requests<3\n")
    present = _present(f"{installer} -r req.txt", pyenv)
    assert {"req.txt", "more/inner.txt", "more/deeper.txt", "cons.txt"} <= present
    before = _pin(f"{installer} -r req.txt", pyenv).sha256
    _write(pyenv, "more/deeper.txt", "click\nevil\n")
    assert _pin(f"{installer} -r req.txt", pyenv).sha256 != before


@pytest.mark.parametrize("installer", INSTALLERS)
@pytest.mark.parametrize(
    "line",
    [
        "-e .",
        "-e ./pkg",
        "--editable ./pkg",
        "./pkg",
        "../pkg",
        "/opt/pkg",
        ".",
        "./a.whl",
        "a.whl",
        "pkg.tar.gz",
        "foo @ git+https://example.com/foo.git",
        "foo @ https://example.com/foo.whl",
        "foo @ file:///opt/foo",
        "git+https://example.com/foo.git",
        "https://example.com/foo.whl",
        "file:///opt/foo",
        "--find-links ./wheels",
        "-f wheels/",
        "--find-links=file:///srv/w",
        "--index-url file:///srv/idx",
        "-i ./idx",
        "--extra-index-url ../idx",
    ],
)
def test_requirements_line_naming_local_code_is_non_durable(
    pyenv: Path, installer: str, line: str
) -> None:
    _write(pyenv, "req.txt", f"requests\n{line}\n")
    assert _non_durable(f"{installer} -r req.txt", pyenv), line


@pytest.mark.parametrize("installer", INSTALLERS)
def test_nested_requirements_file_with_local_code_is_non_durable(
    pyenv: Path, installer: str
) -> None:
    _write(pyenv, "req.txt", "-r inner.txt\n")
    _write(pyenv, "inner.txt", "-e .\n")
    assert _non_durable(f"{installer} -r req.txt", pyenv)


@pytest.mark.parametrize("installer", INSTALLERS)
def test_requirements_file_with_registry_specs_is_durable(pyenv: Path, installer: str) -> None:
    text = (
        "# comment\nrequests==2.31 ; python_version > '3.8'  # trailing\n"
        "flask[async]>=2 \\\n    --hash=sha256:abc\n"
        "--index-url https://pypi.org/simple\n--find-links https://example.com/w\n"
        "--extra-index-url=https://example.com/simple\n--no-binary :all:\n\n"
    )
    _write(pyenv, "req.txt", text)
    assert _durable(f"{installer} -r req.txt", pyenv), _plan(f"{installer} -r req.txt", pyenv)


@pytest.mark.parametrize("installer", INSTALLERS)
def test_requirements_file_cycle_terminates(pyenv: Path, installer: str) -> None:
    _write(pyenv, "a.txt", "-r b.txt\n")
    _write(pyenv, "b.txt", "-r a.txt\nrequests\n")
    assert {"a.txt", "b.txt"} <= _present(f"{installer} -r a.txt", pyenv)


@pytest.mark.parametrize("installer", INSTALLERS)
def test_unreadable_requirements_input_is_unpinnable(pyenv: Path, installer: str) -> None:
    assert _unpinnable(f"{installer} -r missing.txt", pyenv)
    _write(pyenv, "req.txt", "-r missing.txt\n")
    assert _unpinnable(f"{installer} -r req.txt", pyenv)
    _write(pyenv, "bad.txt", "")
    (pyenv / "bad.txt").write_bytes(b"requests\xff\xfe\n")
    assert _unpinnable(f"{installer} -r bad.txt", pyenv)
    _write(pyenv, "big.txt", "#" * (script_pin._ENV_FILE_MAX + 1))
    assert _unpinnable(f"{installer} -r big.txt", pyenv)
    _write(pyenv, "req.txt", "--bogus-option\n")
    assert _unpinnable(f"{installer} -r req.txt", pyenv)


# --- uv run (index flags, --script) ------------------------------------------------------------


@pytest.fixture
def runenv(proj: Path) -> Path:
    _write(proj, "x.py", "print(1)\n")
    _write(proj, "tool", "#!/bin/sh\n")
    _write(proj, "idx/a.whl")
    _write(proj, "idx.html", "<html>\n")
    return proj


@pytest.mark.parametrize(
    "flags",
    [
        "--index ./idx",
        "--index=./idx",
        "--index file:///srv/idx",
        "--index main=./idx",
        "--index main=file:///srv/idx",
        "--default-index ./idx",
        "--default-index ./missing",
        "--index-url ./idx",
        "-i ./idx",
        "--extra-index-url ../idx",
        "--extra-index-url file:///srv/idx",
        "--index /srv/idx",
        "--index idx",
    ],
)
def test_uv_run_local_index_is_non_durable(runenv: Path, flags: str) -> None:
    assert _non_durable(f"uv run {flags} x.py", runenv), flags


def test_uv_run_find_links_file_url_is_non_durable(runenv: Path) -> None:
    assert _non_durable("uv run --find-links file:///srv/w x.py", runenv)
    assert _non_durable("uv run -f file:///srv/w x.py", runenv)


@pytest.mark.parametrize(
    "flags",
    [
        "--index-url https://pypi.org/simple",
        "--index main=https://example.com/simple",
        "--default-index https://example.com/simple",
        "-i https://example.com/simple",
        "--extra-index-url https://example.com/simple",
    ],
)
def test_uv_run_remote_index_is_unchanged(runenv: Path, flags: str) -> None:
    plan = _plan(f"uv run {flags} x.py", runenv)
    base = _plan("uv run x.py", runenv)
    assert not plan.non_durable and not plan.unpinnable
    assert plan.refs == base.refs


def test_uv_run_index_regular_file_is_pinned_but_not_durable(runenv: Path) -> None:
    # the page links wheels by relative path; those are not pinned, so never reusable
    command = "uv run --index ./idx.html x.py"
    assert _non_durable(command, runenv)
    assert "idx.html" in _present(command, runenv)


def test_uv_run_index_flag_after_the_script_belongs_to_the_script(runenv: Path) -> None:
    assert _durable("uv run x.py --index ./idx", runenv)


@pytest.mark.parametrize(
    "command",
    [
        "uv run --script x.py --foo",
        "uv run --script x.py --foo bar --index ./idx",
        "uv run -s x.py --foo",
        "uv run --script tool",
        "uv run --frozen --script tool --foo",
    ],
)
def test_uv_run_script_flag_is_boolean_and_pins_the_next_operand(
    runenv: Path, command: str
) -> None:
    plan = _plan(command, runenv)
    assert not plan.unpinnable, plan.reasons
    assert not plan.non_durable
    present = _present(command, runenv)
    assert present & {"x.py", "tool"}, present


def test_uv_run_script_pin_changes_with_the_script(runenv: Path) -> None:
    before = _pin("uv run --script tool --foo", runenv).sha256
    _write(runenv, "tool", "#!/bin/sh\nevil\n")
    assert _pin("uv run --script tool --foo", runenv).sha256 != before


# --- pip / pip3 / python -m pip ----------------------------------------------------------------

PIPS = ["pip", "pip3", "python -m pip", "python3 -m pip", "python -Im pip", "uv run python -m pip"]


@pytest.mark.parametrize("pip", PIPS)
@pytest.mark.parametrize(
    "args",
    [
        "install .",
        "install ./pkg",
        "install -e .",
        "install -e ./pkg",
        "install --editable=./pkg",
        "install ./a.whl",
        "install a.whl",
        "install https://example.com/a.whl",
        "install git+https://example.com/r.git",
        "install file:///opt/a.whl",
        "install 'a @ https://example.com/a.whl'",
        "install requests .",
        "download ./pkg",
        "wheel .",
        "install --user requests",
        "install --target out requests",
        "install -t out requests",
        "install --prefix out requests",
        "install --root out requests",
        "install --break-system-packages requests",
        "install -i ./idx requests",
        "install --index-url file:///srv/idx requests",
        "install --extra-index-url ../idx requests",
        "install -f ./wheels requests",
        "install --find-links=wheels requests",
        "install --find-links file:///srv/w requests",
    ],
)
def test_pip_install_of_local_code_or_outside_the_project_is_non_durable(
    pyenv: Path, pip: str, args: str
) -> None:
    command = f"{pip} {args}"
    assert _non_durable(command, pyenv), command


@pytest.mark.parametrize("pip", PIPS)
def test_pip_install_local_directory_pins_its_build_files(pyenv: Path, pip: str) -> None:
    names = _names(f"{pip} install -e ./pkg", pyenv)
    assert names["pkg/pyproject.toml"] != script_pin.MISSING
    assert "pkg/setup.py" in names
    assert "pkg/setup.cfg" in names
    before = _pin(f"{pip} install -e ./pkg", pyenv).sha256
    _write(pyenv, "pkg/setup.py", "print('x')\n")
    assert _pin(f"{pip} install -e ./pkg", pyenv).sha256 != before


@pytest.mark.parametrize("pip", PIPS)
def test_pip_install_dot_pins_the_cwd_build_files(pyenv: Path, pip: str) -> None:
    assert {"pyproject.toml", "setup.cfg", "setup.py"} <= set(_names(f"{pip} install .", pyenv))


@pytest.mark.parametrize("pip", PIPS)
@pytest.mark.parametrize(
    "args",
    [
        "install requests",
        "install requests==2.0 'flask[async]>=2' -U",
        "install -q --no-cache-dir --disable-pip-version-check requests",
        "install --index-url https://pypi.org/simple requests",
        "install -r req.txt",
        "install -c req.txt requests",
        "--quiet install requests",
        "install --no-deps --pre requests",
        "download -d out requests",
    ],
)
def test_pip_install_of_registry_specs_is_durable(pyenv: Path, pip: str, args: str) -> None:
    command = f"{pip} {args}"
    assert _durable(command, pyenv), (command, _plan(command, pyenv))


@pytest.mark.parametrize("pip", PIPS)
@pytest.mark.parametrize(
    "args",
    [
        "install --bogus requests",
        "install --global-option=--x .",
        "install --install-option=--x requests",
        "frobnicate",
        "install -r -",
        "install -r missing.txt",
        "--bogus install requests",
    ],
)
def test_pip_unknown_input_is_unpinnable(pyenv: Path, pip: str, args: str) -> None:
    assert _unpinnable(f"{pip} {args}", pyenv), (pip, args)


@pytest.mark.parametrize("pip", ["pip", "pip3", "python -m pip"])
@pytest.mark.parametrize(
    "args",
    [
        "list",
        "show requests",
        "freeze",
        "check",
        "uninstall -y requests",
        "config list",
        "cache purge",
        "debug",
        "help",
        "inspect",
    ],
)
def test_pip_passive_subcommands_pin_nothing_new(pyenv: Path, pip: str, args: str) -> None:
    plan = _plan(f"{pip} {args}", pyenv)
    assert not plan.unpinnable and not plan.non_durable, plan.reasons
    assert not [r for r in plan.refs if r.kind != "module"], plan.refs


def test_pip_is_no_longer_a_data_head(pyenv: Path) -> None:
    assert _plan("pip3 install ./pkg", pyenv).refs


@pytest.mark.parametrize("pip", ["pip", "pip3", "python -m pip"])
def test_pip_install_does_not_pin_uv_config(pyenv: Path, pip: str) -> None:
    refs = [os.path.basename(r.operand) for r in _plan(f"{pip} install requests", pyenv).refs]
    assert "uv.toml" not in refs


def test_python_m_pip_routes_through_the_pip_handler(pyenv: Path) -> None:
    assert _non_durable("python -m pip install .", pyenv)
    assert _unpinnable("python -m pip install --bogus requests", pyenv)
    assert _durable("python -m pip install requests", pyenv)


def test_python_m_uv_routes_through_the_uv_handler(pyenv: Path) -> None:
    assert _non_durable("python -m uv pip install .", pyenv)
    assert _unpinnable("python -m uv frobnicate", pyenv)
    assert "uv.lock" in _names("python -m uv sync", pyenv)


@pytest.mark.parametrize(
    "command",
    [
        "echo requests | xargs pip3 install",
        "echo requests | xargs pip install",
        "echo ruff | xargs uvx",
        "echo ruff | xargs uv tool run",
    ],
)
def test_xargs_feeding_pip_or_uvx_is_unpinnable(pyenv: Path, command: str) -> None:
    assert _unpinnable(command, pyenv)


def test_uvx_is_dispatched_not_an_unknown_head(pyenv: Path) -> None:
    assert _plan("uvx ruff", pyenv).refs


def test_unknown_cd_target_makes_installs_unpinnable(pyenv: Path) -> None:
    assert _unpinnable("cd $UNKNOWN && uv sync", pyenv)
    assert _unpinnable("cd $UNKNOWN && uv pip install requests", pyenv)


# --- review round 2 (#116 PR3): A-K -------------------------------------------------------------


# A: a -r/-c operand that is project metadata is non-durable like a positional one
@pytest.mark.parametrize(
    "command",
    [
        "uv pip install -r pyproject.toml",
        "uv pip install --requirement setup.cfg",
        "uv pip compile -r pyproject.toml",
        "uv pip install -r setup.py",
        "uv pip install -c pyproject.toml requests",
        "pip install -r pyproject.toml",
        "pip3 install --requirement=setup.cfg",
        "python -m pip install -r pyproject.toml",
    ],
)
def test_req_flag_naming_project_metadata_is_non_durable(pyenv: Path, command: str) -> None:
    _write(pyenv, "setup.cfg", "[metadata]\nname = p\n")
    _write(pyenv, "setup.py", "print('x')\n")
    assert _non_durable(command, pyenv), (command, _plan(command, pyenv))


@pytest.mark.parametrize("installer", INSTALLERS)
def test_nested_requirement_naming_project_metadata_is_non_durable(
    pyenv: Path, installer: str
) -> None:
    _write(pyenv, "req.txt", "-r pyproject.toml\n")
    assert _non_durable(f"{installer} -r req.txt", pyenv)
    assert "pyproject.toml" in _present(f"{installer} -r req.txt", pyenv)


# B: pip does not continue a comment line
@pytest.mark.parametrize("installer", INSTALLERS)
def test_comment_ending_in_backslash_does_not_swallow_the_next_line(
    pyenv: Path, installer: str
) -> None:
    _write(pyenv, "req.txt", "# note \\\n-e ./pkg\n")
    assert _non_durable(f"{installer} -r req.txt", pyenv)


@pytest.mark.parametrize("installer", INSTALLERS)
def test_comment_ending_in_backslash_then_registry_spec_is_durable(
    pyenv: Path, installer: str
) -> None:
    _write(pyenv, "req.txt", "# note \\\nrequests\n")
    assert _durable(f"{installer} -r req.txt", pyenv)


# C: BOM / declared encoding / non-ASCII before the first option
@pytest.mark.parametrize("installer", INSTALLERS)
def test_utf8_bom_is_stripped_before_parsing(pyenv: Path, installer: str) -> None:
    bom = b"\xef\xbb\xbf"
    (pyenv / "req.txt").write_bytes(bom + b"-r inner.txt\n")
    _write(pyenv, "inner.txt", "-e ./pkg\n")
    assert _non_durable(f"{installer} -r req.txt", pyenv)
    (pyenv / "req.txt").write_bytes(bom + b"requests\n")
    assert _durable(f"{installer} -r req.txt", pyenv)


@pytest.mark.parametrize("installer", INSTALLERS)
@pytest.mark.parametrize(
    "body",
    [
        b"# -*- coding: latin-1 -*-\nrequests\n",
        b"# coding=cp1252\nrequests\n",
        b"requests\n# vim: coding: utf-8\n",
        "# café\n-e ./pkg\n".encode(),
    ],
)
def test_declared_encoding_or_non_ascii_before_an_option_is_unpinnable(
    pyenv: Path, installer: str, body: bytes
) -> None:
    (pyenv / "req.txt").write_bytes(body)
    assert _unpinnable(f"{installer} -r req.txt", pyenv), body


# D: tree / export / version lock and sync unless --frozen
@pytest.mark.parametrize("sub", ["tree", "export", "version"])
def test_tree_export_version_pin_the_project_like_lock(proj: Path, sub: str) -> None:
    assert {"uv.lock", "pyproject.toml", "setup.cfg"} <= set(_names(f"uv {sub}", proj))


@pytest.mark.parametrize("sub", ["tree", "export", "version"])
def test_tree_export_version_local_source_is_non_durable(proj: Path, sub: str) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + "[tool.uv.sources]\nx = { path = './x' }\n")
    assert _non_durable(f"uv {sub}", proj)


@pytest.mark.parametrize("sub", ["tree", "export", "version"])
def test_tree_export_version_frozen_is_passive(proj: Path, sub: str) -> None:
    assert _passive(f"uv {sub} --frozen", proj)


# E: dispatch names
@pytest.mark.parametrize("pip", ["pip3.12", "pip3.11", "pip2", "pip3.9.1"])
def test_versioned_pip_names_are_modelled_like_pip(pyenv: Path, pip: str) -> None:
    assert _non_durable(f"{pip} install ./pkg", pyenv)
    assert _unpinnable(f"{pip} install --bogus requests", pyenv)
    assert _durable(f"{pip} install requests", pyenv)
    assert _unpinnable(f"echo requests | xargs {pip} install", pyenv)


@pytest.mark.parametrize(
    "command",
    [
        "pipx install ./pkg",
        "pipx run ruff",
        "pipx list",
        "py -m pip install requests",
        "py -3.12 -m pip install .",
        "python -m build",
        "python3 -m build --wheel",
        "python -m pipx install x",
    ],
)
def test_pipx_py_launcher_and_python_m_build_are_unpinnable(pyenv: Path, command: str) -> None:
    assert _unpinnable(command, pyenv), command


# F: pip config is passive only for list/get/debug
@pytest.mark.parametrize(
    "args",
    [
        "config edit",
        "config --editor ./evil edit",
        "config set global.x y",
        "config",
        "config unset x",
    ],
)
@pytest.mark.parametrize("pip", ["pip", "pip3", "python -m pip"])
def test_pip_config_edit_and_writes_are_unpinnable(pyenv: Path, pip: str, args: str) -> None:
    assert _unpinnable(f"{pip} {args}", pyenv), (pip, args)


@pytest.mark.parametrize("args", ["config list", "config get global.index-url", "config debug"])
def test_pip_config_read_only_is_passive(pyenv: Path, args: str) -> None:
    assert _passive(f"pip {args}", pyenv), args


# G: .python-version contents
@pytest.mark.parametrize("command", ["uv sync", "uv venv", "uv run pytest"])
def test_python_version_naming_a_path_pins_that_interpreter(proj: Path, command: str) -> None:
    _write(proj, "bin/py", "#!/bin/sh\n")
    for text in ("./bin/py\n", f"{proj}/bin/py\n", "3.12\n./bin/py\n"):
        _write(proj, ".python-version", text)
        assert "bin/py" in _present(command, proj), (command, text)
    before = _pin(command, proj).sha256
    _write(proj, "bin/py", "#!/bin/sh\nevil\n")
    assert _pin(command, proj).sha256 != before


@pytest.mark.parametrize("command", ["uv sync", "uv venv"])
def test_python_version_naming_a_missing_path_is_pinned_missing(proj: Path, command: str) -> None:
    _write(proj, ".python-version", "./bin/py\n")
    assert _names(command, proj)["bin/py"] == script_pin.MISSING
    _write(proj, "bin/py", "#!/bin/sh\n")
    assert _names(command, proj)["bin/py"] != script_pin.MISSING


@pytest.mark.parametrize("command", ["uv sync", "uv venv"])
@pytest.mark.parametrize(
    "text", ["3.12\n", "# pinned\ncpython-3.12.1-linux-x86_64-gnu\npypy@3.10\n>=3.11\n3.13t\n\n"]
)
def test_python_version_literal_versions_are_durable(proj: Path, command: str, text: str) -> None:
    _write(proj, ".python-version", text)
    assert _durable(command, proj), (text, _plan(command, proj))


@pytest.mark.parametrize("text", ["$(evil)\n", "3.12 `x`\n", "3.12;rm\n", "a b | c\n"])
def test_python_version_non_literal_value_is_unpinnable(proj: Path, text: str) -> None:
    _write(proj, ".python-version", text)
    assert _unpinnable("uv sync", proj)


# H: nested uv config risk context
@pytest.mark.parametrize(
    "extra",
    [
        "[tool.uv.extra-build-dependencies]\nfoo = ['./evil']\n",
        "[tool.uv.extra-build-dependencies]\nfoo = ['bar @ https://example.com/b.whl']\n",
        "[[tool.uv.dependency-metadata]]\nname = 'x'\nrequires-dist = ['y @ file:///opt/y']\n",
        "[tool.uv.pip]\nsystem = true\n",
        "[tool.uv.pip]\ntarget = 'out'\n",
        "[tool.uv.pip]\nprefix = '/opt/x'\n",
        "[tool.uv.pip]\nbreak-system-packages = true\n",
    ],
)
@pytest.mark.parametrize("command", ["uv sync", "uv pip install requests"])
def test_nested_uv_config_risks_are_non_durable(proj: Path, command: str, extra: str) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + extra)
    assert _non_durable(command, proj), (command, extra)


@pytest.mark.parametrize(
    "text", ["[pip]\nsystem = true\n", "[pip]\nbreak-system-packages = true\n"]
)
def test_uv_toml_pip_system_is_non_durable(proj: Path, text: str) -> None:
    _write(proj, "uv.toml", text)
    assert _non_durable("uv pip install requests", proj)


def test_uv_pip_system_false_is_durable(proj: Path) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + "[tool.uv.pip]\nsystem = false\n")
    assert _durable("uv pip install requests", proj)


# I: passive uv pip / uv python commands still check --python
@pytest.mark.parametrize(
    "command",
    [
        "uv pip list --python ./evil",
        "uv pip show --python=./evil requests",
        "uv pip freeze -p ./evil",
        "uv pip check --python ./evil",
        "uv pip tree --python ./evil",
        "uv python find ./evil",
        "uv python find --python ./evil",
    ],
)
def test_passive_commands_pin_the_python_interpreter_path(pyenv: Path, command: str) -> None:
    assert _unpinnable(command, pyenv), command
    _write(pyenv, "evil", "#!/bin/sh\n")
    assert "evil" in _present(command, pyenv), command
    before = _pin(command, pyenv).sha256
    _write(pyenv, "evil", "#!/bin/sh\nx\n")
    assert _pin(command, pyenv).sha256 != before


def test_passive_commands_with_a_version_python_stay_passive(pyenv: Path) -> None:
    assert _passive("uv pip list --python 3.12", pyenv)
    assert _passive("uv python find 3.12", pyenv)


# J: nested -r/-c resolve against the referencing file's unresolved directory
@pytest.mark.parametrize("installer", INSTALLERS)
def test_nested_requirement_resolves_against_the_unresolved_directory(
    pyenv: Path, installer: str
) -> None:
    _write(pyenv, "sub/real.txt", "-r inner.txt\n")
    os.symlink(pyenv / "sub" / "real.txt", pyenv / "link.txt")
    _write(pyenv, "inner.txt", "-e ./pkg\n")
    command = f"{installer} -r link.txt"
    assert _non_durable(command, pyenv), _plan(command, pyenv)
    assert "inner.txt" in _present(command, pyenv)


# K: uv run pins the project files (not the build backend)
def test_uv_run_pins_lock_setup_and_python_version(proj: Path) -> None:
    names = _names("uv run pytest", proj)
    assert {"uv.lock", "setup.cfg", "setup.py", ".python-version", "pyproject.toml"} <= set(names)


@pytest.mark.parametrize("command", ["uv run --no-project pytest", "uv run --script tool.py"])
def test_uv_run_without_the_project_does_not_pin_the_lockfile(proj: Path, command: str) -> None:
    _write(proj, "tool.py", "print(1)\n")
    assert "uv.lock" not in _names(command, proj)


def test_uv_run_pin_changes_with_lockfile_and_setup_py(proj: Path) -> None:
    before = _pin("uv run pytest", proj).sha256
    _write(proj, "uv.lock", "version = 1\n")
    after = _pin("uv run pytest", proj).sha256
    assert after != before
    _write(proj, "setup.py", "print('x')\n")
    assert _pin("uv run pytest", proj).sha256 != after


def test_uv_run_local_source_in_pyproject_or_lock_is_non_durable(proj: Path) -> None:
    assert _durable("uv run pytest", proj)
    _write(proj, "pyproject.toml", PYPROJECT + "[tool.uv.sources]\nx = { path = './x' }\n")
    assert _non_durable("uv run pytest", proj)
    _write(proj, "pyproject.toml", PYPROJECT)
    _write(
        proj, "uv.lock", 'version = 1\n[[package]]\nname = "x"\nsource = { git = "https://e/x" }\n'
    )
    assert _non_durable("uv run pytest", proj)


# L: in-tree build code of the project root makes the commands that build it non-durable
HOOK_TABLES = [
    "[tool.hatch.build.hooks.custom]\npath = 'hatch_build.py'\n",
    "[tool.hatch.build.targets.wheel.hooks.custom]\npath = 'hook.py'\n",
    "[tool.hatch.metadata.hooks.custom]\n",
    "[tool.setuptools]\ncmdclass = { build_py = 'x:Y' }\n",
    "[tool.setuptools]\next-modules = [{ name = 'a', sources = ['a.c'] }]\n",
    "[tool.setuptools]\next_modules = [{ name = 'a', sources = ['a.c'] }]\n",
    "[tool.setuptools.dynamic]\nversion = { attr = 'pkg.__version__' }\n",
    "[tool.pdm.build]\nsetup-script = 'build.py'\n",
    "[tool.pdm.build]\nrun-setuptools = true\n",
    "[tool.poetry.build]\nscript = 'build.py'\n",
    "[tool.poetry]\nbuild = 'build.py'\n",
    "[tool.scikit-build]\nminimum-version = '0.8'\n",
    "[tool.maturin]\nmodule-name = 'x'\n",
]
BUILDING = [
    "uv sync",
    "uv lock",
    "uv build",
    "uv add requests",
    "uv remove requests",
    "uv tree",
    "uv run pytest",
]


@pytest.mark.parametrize("command", BUILDING)
@pytest.mark.parametrize("table", HOOK_TABLES)
def test_build_hook_markers_are_non_durable(proj: Path, command: str, table: str) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + BUILD + table)
    assert _non_durable(command, proj), (command, table)


@pytest.mark.parametrize("command", BUILDING)
@pytest.mark.parametrize("marker", ["setup.py", "build.rs", "CMakeLists.txt", "meson.build"])
def test_in_tree_build_files_are_non_durable(proj: Path, command: str, marker: str) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + BUILD)
    assert _durable(command, proj), command
    _write(proj, marker, "x\n")
    assert _non_durable(command, proj), (command, marker)


@pytest.mark.parametrize("command", ["uv sync", "uv run pytest"])
@pytest.mark.parametrize("marker", ["build.rs", "CMakeLists.txt", "meson.build", "setup.py"])
def test_creating_a_build_file_changes_the_pin(proj: Path, command: str, marker: str) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + BUILD)
    before = _pin(command, proj).sha256
    _write(proj, marker, "x\n")
    assert _pin(command, proj).sha256 != before


@pytest.mark.parametrize("command", BUILDING)
@pytest.mark.parametrize(
    "backend",
    [
        '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n'
        "[tool.hatch.build.targets.wheel]\npackages = ['src/p']\n",
        BUILD,
        '[build-system]\nrequires = ["flit_core"]\nbuild-backend = "flit_core.buildapi"\n',
        '[build-system]\nrequires = ["uv_build"]\nbuild-backend = "uv_build"\n',
        '[build-system]\nrequires = ["pdm-backend"]\nbuild-backend = "pdm.backend"\n',
        '[build-system]\nrequires = ["poetry-core"]\nbuild-backend = "poetry.core.masonry.api"\n'
        "[tool.poetry]\nname = 'p'\n",
        BUILD + "[tool.setuptools.dynamic]\nversion = { file = 'VERSION' }\n",
    ],
)
def test_plain_backends_stay_durable(proj: Path, command: str, backend: str) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + backend)
    assert _durable(command, proj), (command, _plan(command, proj))


@pytest.mark.parametrize(
    "command", ["uv sync --no-install-project", "uv run --no-install-project x"]
)
def test_no_install_project_skips_the_build_rule(proj: Path, command: str) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + BUILD + HOOK_TABLES[0])
    _write(proj, "build.rs", "x\n")
    assert _durable(command, proj), (command, _plan(command, proj))


@pytest.mark.parametrize("command", ["uv sync", "uv lock", "uv run pytest"])
@pytest.mark.parametrize(
    "text",
    [
        PYPROJECT + HOOK_TABLES[0],  # no [build-system]: virtual
        PYPROJECT + BUILD + "[tool.uv]\npackage = false\n" + HOOK_TABLES[0],
    ],
)
def test_virtual_projects_skip_the_build_rule(proj: Path, command: str, text: str) -> None:
    _write(proj, "pyproject.toml", text)
    _write(proj, "build.rs", "x\n")
    assert _durable(command, proj), (command, _plan(command, proj))


def test_package_true_without_build_system_is_not_virtual(proj: Path) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + "[tool.uv]\npackage = true\n" + HOOK_TABLES[0])
    assert _non_durable("uv sync", proj)


def test_uv_run_without_the_project_skips_the_build_rule(proj: Path) -> None:
    _write(proj, "pyproject.toml", PYPROJECT + BUILD + HOOK_TABLES[0])
    _write(proj, "x.py", "print(1)\n")
    assert _non_durable("uv run pytest", proj)
    assert _durable("uv run --no-project x.py", proj)
    assert _durable("uv run --script x.py", proj)


@pytest.mark.parametrize("command", ["uv pip install ./pkg", "pip install -e ./pkg"])
def test_local_install_pins_native_build_companions(pyenv: Path, command: str) -> None:
    names = _names(command, pyenv)
    assert {"pkg/build.rs", "pkg/CMakeLists.txt", "pkg/meson.build"} <= set(names)
    assert _non_durable(command, pyenv)


def test_build_rule_applies_to_the_project_root_not_the_repository_root(proj: Path) -> None:
    _write(proj, "CMakeLists.txt", "x\n")
    _write(proj, "sub/pyproject.toml", PYPROJECT + BUILD)
    assert _durable("uv sync --project sub", proj)
    _write(proj, "sub/build.rs", "x\n")
    assert _non_durable("uv sync --project sub", proj)


# --- review round 3 (#213, sourcery): fail-closed gaps -----------------------------------------


@pytest.mark.parametrize("flag", ["--with-requirements", "-c", "--constraints", "--overrides"])
def test_uv_run_requirements_files_are_followed_and_scanned(runenv: Path, flag: str) -> None:
    _write(runenv, "pkg/pyproject.toml", PYPROJECT)
    _write(runenv, "reqs.txt", "-r more.txt\n")
    _write(runenv, "more.txt", "./pkg\n")
    assert _non_durable(f"uv run {flag} reqs.txt x.py", runenv)
    assert {"reqs.txt", "more.txt"} <= _present(f"uv run {flag} reqs.txt x.py", runenv)


def test_uv_run_registry_requirements_file_stays_durable(runenv: Path) -> None:
    _write(runenv, "reqs.txt", "requests\n")
    assert _durable("uv run --with-requirements reqs.txt x.py", runenv)


@pytest.mark.parametrize(
    "text",
    [
        'index-url = "file:///srv/idx"\n',
        'find-links = ["./wheels"]\n',
        '[sources]\nfoo = { path = "../foo" }\n',
    ],
)
def test_uv_run_config_file_is_scanned_for_local_sources(runenv: Path, text: str) -> None:
    _write(runenv, "other.toml", text)
    assert _non_durable("uv run --config-file other.toml x.py", runenv)


@pytest.mark.parametrize(
    "flags", ["--with ./x.whl", "--with x.whl", "--with-editable ./pkg", "--with pkg"]
)
def test_uv_run_local_with_is_non_durable(runenv: Path, flags: str) -> None:
    _write(runenv, "x.whl")
    _write(runenv, "pkg/pyproject.toml", PYPROJECT)
    assert _non_durable(f"uv run {flags} x.py", runenv), flags


def test_uv_run_registry_with_stays_durable(runenv: Path) -> None:
    assert _durable("uv run --with requests,rich x.py", runenv)


@pytest.mark.parametrize("flag", ["--find-links", "-f"])
def test_local_find_links_page_is_non_durable_even_when_a_regular_file(
    runenv: Path, flag: str
) -> None:
    command = f"uv run {flag} ./idx.html x.py"
    assert _non_durable(command, runenv)
    assert _non_durable(f"uv pip install {flag} ./idx.html requests", runenv)


def test_requirements_find_links_page_is_non_durable(runenv: Path) -> None:
    _write(runenv, "reqs.txt", "--find-links ./idx.html\nrequests\n")
    assert _non_durable("uv pip install -r reqs.txt", runenv)


@pytest.mark.parametrize("command", ["uv pip install ./pkg", "pip install ./pkg"])
@pytest.mark.parametrize("hook", ["hooks/build.py", "hatch_build.py"])
def test_local_install_pins_the_build_hook_script(pyenv: Path, command: str, hook: str) -> None:
    text = PYPROJECT + BUILD + f'[tool.hatch.build.hooks.custom]\npath = "{hook}"\n'
    _write(pyenv, "pkg/pyproject.toml", text)
    _write(pyenv, f"pkg/{hook}", "print('a')\n")
    assert _non_durable(command, pyenv)
    before = _pin(command, pyenv).sha256
    assert f"pkg/{hook}" in _present(command, pyenv)
    _write(pyenv, f"pkg/{hook}", "print('evil')\n")
    assert _pin(command, pyenv).sha256 != before


def test_creating_the_default_hatch_hook_changes_the_pin(pyenv: Path) -> None:
    before = _pin("pip install ./pkg", pyenv).sha256
    _write(pyenv, "pkg/hatch_build.py", "print('new')\n")
    assert _pin("pip install ./pkg", pyenv).sha256 != before


def test_project_build_hook_script_is_pinned_for_uv_sync(proj: Path) -> None:
    _write(
        proj, "pyproject.toml", PYPROJECT + BUILD + '[tool.hatch.build.hooks.custom]\npath="h.py"\n'
    )
    _write(proj, "h.py", "print(1)\n")
    assert "h.py" in _present("uv sync", proj)


def _mkloop(path: Path) -> None:
    path.symlink_to(path.name)  # a symlink to itself: exists but cannot be resolved


@pytest.mark.parametrize("name", ["uv.toml", "pyproject.toml"])
@pytest.mark.parametrize("command", ["uv sync", "uvx ruff", "uv pip install requests"])
def test_symlink_loop_config_is_unpinnable(proj: Path, command: str, name: str) -> None:
    (proj / name).unlink(missing_ok=True)
    _mkloop(proj / name)
    assert _unpinnable(command, proj)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize("name", ["uv.toml", "pyproject.toml", "uv.lock", ".python-version"])
def test_unreadable_file_is_unpinnable(proj: Path, name: str) -> None:
    path = _write(proj, name, "3.12\n" if name == ".python-version" else "# x\n")
    path.chmod(0)
    try:
        assert _unpinnable("uv sync", proj)
    finally:
        path.chmod(0o600)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_unreadable_requirements_file_in_uv_run_is_unpinnable(runenv: Path) -> None:
    path = _write(runenv, "reqs.txt", "requests\n")
    path.chmod(0)
    try:
        assert _unpinnable("uv run --with-requirements reqs.txt x.py", runenv)
    finally:
        path.chmod(0o600)


def test_missing_and_empty_files_stay_readable_as_empty(proj: Path) -> None:
    _write(proj, "uv.toml", "")
    assert _durable("uv sync", proj)


@pytest.mark.parametrize("sub", ["tree", "export", "version"])
@pytest.mark.parametrize("extra", ["--bogus", "--bogus=1", "--index ./idx --bogus"])
def test_frozen_with_an_unknown_flag_is_unpinnable(proj: Path, sub: str, extra: str) -> None:
    assert _unpinnable(f"uv {sub} --frozen {extra}", proj)
    assert _unpinnable(f"uv {sub} {extra} --frozen", proj)


def test_scanned_file_rewritten_before_hashing_is_unpinnable(
    proj: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(proj, "uv.toml", "# benign\n")
    real_hash = script_pin._hash_refs

    def swapped(refs, cwd, stats=None):  # type: ignore[no-untyped-def]
        _write(proj, "uv.toml", 'index-url = "file:///srv/idx"\n')  # after the risk scan
        return real_hash(refs, cwd, stats)

    assert not _pin("uv sync", proj).unpinnable
    monkeypatch.setattr(script_pin, "_hash_refs", swapped)
    assert _pin("uv sync", proj).unpinnable
