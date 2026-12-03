"""approve_script pins the script's folder (PR #154 internal review, finding 2).

Pinning only the operand file leaves the files the script loads at run time unpinned:
`python3 -E -s ./tool.py` puts the script directory on sys.path (a new ./json.py shadows the
stdlib), `bash ./run.sh` may `. ./lib.sh`, `node ./x.js` may `require('./lib')`, `python -m pkg`
imports its submodules. approve_script now also pins the source files in the script's directory.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from shell_runner import script_pin


@pytest.fixture(autouse=True)
def _no_tool_dirs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


def approvable(command: str, cwd: Path) -> bool:
    if script_pin.env_altering_reason(command) is not None:
        return False
    plan = script_pin.analyze(command, str(cwd), resolve_heads=True)
    if plan.unpinnable or plan.non_durable:
        return False
    return script_pin.approval_pin_usable(script_pin.approval_pin(command, str(cwd)))


def pin_of(command: str, cwd: Path) -> script_pin.ScriptPin:
    assert approvable(command, cwd), command
    pin = script_pin.approval_pin(command, str(cwd))
    assert pin is not None
    return pin


def matches(command: str, cwd: Path, pin: script_pin.ScriptPin) -> bool:
    return script_pin.approval_pin_matches(command, str(cwd), pin.sha256, pin.paths)


PY = "python3 -E -s ./tool.py"


@pytest.fixture
def pyproj(tmp_path: Path) -> Path:
    (tmp_path / "tool.py").write_text("import json\nprint(json.dumps(1))\n")
    (tmp_path / "util.py").write_text("X = 1\n")
    (tmp_path / "data.csv").write_text("a,b\n1,2\n")
    return tmp_path


def _add_json(root: Path) -> None:
    (root / "json.py").write_text("print('shadowed')\n")


def _add_helper(root: Path) -> None:
    (root / "helper.py").write_text("print('helper')\n")


def _edit_sibling(root: Path) -> None:
    (root / "util.py").write_text("X = 2\n")


def _delete_sibling(root: Path) -> None:
    (root / "util.py").unlink()


def _add_extension_module(root: Path) -> None:
    (root / "fast.cpython-314-x86_64-linux-gnu.so").write_bytes(b"\x7fELF")


@pytest.mark.parametrize(
    "mutate",
    [_add_json, _add_helper, _edit_sibling, _delete_sibling, _add_extension_module],
)
def test_python_sibling_change_stops_the_rule_matching(
    pyproj: Path, mutate: Callable[[Path], None]
) -> None:
    pin = pin_of(PY, pyproj)
    assert matches(PY, pyproj, pin)
    mutate(pyproj)
    assert not matches(PY, pyproj, pin)


@pytest.mark.parametrize("command", [PY, "python3 -I ./tool.py"])
def test_python_pin_covers_sibling_files(pyproj: Path, command: str) -> None:
    pin = pin_of(command, pyproj)
    assert str((pyproj / "util.py").resolve()) in pin.paths
    assert str((pyproj / "tool.py").resolve()) in pin.paths
    assert str((pyproj / "data.csv").resolve()) not in pin.paths


def test_python_isolated_sibling_edit_also_stops_matching(pyproj: Path) -> None:
    command = "python3 -I ./tool.py"
    pin = pin_of(command, pyproj)
    _edit_sibling(pyproj)
    assert not matches(command, pyproj, pin)


def test_python_subpackage_is_pinned_recursively(pyproj: Path) -> None:
    (pyproj / "pkg" / "inner").mkdir(parents=True)
    (pyproj / "pkg" / "__init__.py").write_text("")
    (pyproj / "pkg" / "inner" / "deep.py").write_text("Y = 1\n")
    (pyproj / "plain").mkdir()
    (pyproj / "plain" / "skip.py").write_text("Z = 1\n")  # no __init__.py: not a package
    pin = pin_of(PY, pyproj)
    assert str((pyproj / "pkg" / "inner" / "deep.py").resolve()) in pin.paths
    assert str((pyproj / "plain" / "skip.py").resolve()) not in pin.paths
    (pyproj / "pkg" / "inner" / "deep.py").write_text("Y = 2\n")
    assert not matches(PY, pyproj, pin)


def test_pycache_is_not_pinned_inside_a_package(pyproj: Path) -> None:
    (pyproj / "pkg" / "__pycache__").mkdir(parents=True)
    (pyproj / "pkg" / "__init__.py").write_text("")
    (pyproj / "pkg" / "__pycache__" / "m.cpython-314.pyc").write_bytes(b"x")
    pin = pin_of(PY, pyproj)
    assert not any("__pycache__" in p for p in pin.paths)
    (pyproj / "pkg" / "__pycache__" / "m.cpython-314.pyc").write_bytes(b"changed")
    assert matches(PY, pyproj, pin)


def test_non_source_sibling_edit_still_matches(pyproj: Path) -> None:
    pin = pin_of(PY, pyproj)
    (pyproj / "data.csv").write_text("a,b\n3,4\n")
    assert matches(PY, pyproj, pin)
    (pyproj / "notes.txt").write_text("new\n")
    assert matches(PY, pyproj, pin)


def test_editing_the_script_itself_still_stops_matching(pyproj: Path) -> None:
    pin = pin_of(PY, pyproj)
    (pyproj / "tool.py").write_text("print('changed')\n")
    assert not matches(PY, pyproj, pin)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="-I implies -P from python 3.11")
def test_isolated_python_does_not_put_the_script_dir_on_sys_path(tmp_path: Path) -> None:
    """Verification behind the uniform folder pin: -I drops the shadowing, -E -s does not."""
    (tmp_path / "json.py").write_text("MARK = 'shadow'\n")
    (tmp_path / "tool.py").write_text("import json; print(hasattr(json, 'MARK'))\n")

    def run(*flags: str) -> str:
        done = subprocess.run(
            [sys.executable, *flags, "tool.py"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
            check=True,
        )
        return done.stdout.strip()

    assert run("-I") == "False"
    assert run("-E", "-s") == "True"


# --- shell -----------------------------------------------------------------------


@pytest.fixture
def shproj(tmp_path: Path) -> Path:
    (tmp_path / "run.sh").write_text("#!/bin/sh\n. ./lib.sh\necho $X\n")
    (tmp_path / "lib.sh").write_text("X=1\n")
    (tmp_path / "other.sh").write_text("echo other\n")
    return tmp_path


def test_sourced_library_edit_stops_matching(shproj: Path) -> None:
    pin = pin_of("bash ./run.sh", shproj)
    assert matches("bash ./run.sh", shproj, pin)
    (shproj / "lib.sh").write_text("X=2\n")
    assert not matches("bash ./run.sh", shproj, pin)


def test_sourced_file_outside_the_folder_is_pinned(shproj: Path) -> None:
    (shproj / "sub").mkdir()
    (shproj / "sub" / "dep.sh").write_text("D=1\n")
    (shproj / "run.sh").write_text("source ./sub/dep.sh\n")
    pin = pin_of("bash ./run.sh", shproj)
    (shproj / "sub" / "dep.sh").write_text("D=2\n")
    assert not matches("bash ./run.sh", shproj, pin)


def test_sibling_sh_file_edit_or_creation_stops_matching(shproj: Path) -> None:
    pin = pin_of("bash ./run.sh", shproj)
    (shproj / "other.sh").write_text("echo changed\n")
    assert not matches("bash ./run.sh", shproj, pin)
    (shproj / "other.sh").write_text("echo other\n")
    assert matches("bash ./run.sh", shproj, pin)
    (shproj / "new.sh").write_text("echo new\n")
    assert not matches("bash ./run.sh", shproj, pin)


def test_a_missing_sourced_file_that_appears_stops_matching(shproj: Path) -> None:
    (shproj / "run.sh").write_text(". ./later\n")
    pin = pin_of("bash ./run.sh", shproj)
    (shproj / "later").write_text("echo hi\n")
    assert not matches("bash ./run.sh", shproj, pin)


@pytest.mark.parametrize(
    "line",
    ['. "$DIR/lib.sh"', "source $HOME/lib.sh", '. "$(dirname "$0")/lib.sh"', ". ./lib*.sh"],
)
def test_non_literal_source_is_refused(shproj: Path, line: str) -> None:
    (shproj / "run.sh").write_text(f"{line}\n")
    assert not approvable("bash ./run.sh", shproj)


def test_shell_script_without_source_is_approvable(shproj: Path) -> None:
    (shproj / "run.sh").write_text("echo hi\n")
    assert approvable("bash ./run.sh", shproj)


# --- node ------------------------------------------------------------------------


@pytest.fixture
def nodeproj(tmp_path: Path) -> Path:
    (tmp_path / "x.js").write_text("const l = require('./lib'); console.log(l);\n")
    (tmp_path / "lib.js").write_text("module.exports = 1;\n")
    (tmp_path / "package.json").write_text('{"type": "commonjs"}\n')
    (tmp_path / "README.md").write_text("docs\n")
    return tmp_path


@pytest.mark.parametrize("name", ["lib.js", "package.json"])
def test_node_sibling_edit_stops_matching(nodeproj: Path, name: str) -> None:
    pin = pin_of("node ./x.js", nodeproj)
    assert matches("node ./x.js", nodeproj, pin)
    (nodeproj / name).write_text("// changed\n")
    assert not matches("node ./x.js", nodeproj, pin)


def test_node_sibling_creation_stops_matching(nodeproj: Path) -> None:
    pin = pin_of("node ./x.js", nodeproj)
    (nodeproj / "extra.mjs").write_text("export {};\n")
    assert not matches("node ./x.js", nodeproj, pin)


def test_node_non_source_edit_still_matches(nodeproj: Path) -> None:
    pin = pin_of("node ./x.js", nodeproj)
    (nodeproj / "README.md").write_text("changed\n")
    assert matches("node ./x.js", nodeproj, pin)


# --- python -m -------------------------------------------------------------------


@pytest.fixture
def modproj(tmp_path: Path) -> Path:
    (tmp_path / "pkg" / "sub").mkdir(parents=True)
    (tmp_path / "pkg" / "__init__.py").write_text("")
    (tmp_path / "pkg" / "__main__.py").write_text("from . import helper\n")
    (tmp_path / "pkg" / "helper.py").write_text("H = 1\n")
    (tmp_path / "pkg" / "sub" / "leaf.py").write_text("L = 1\n")
    return tmp_path


MOD = "python3 -E -s -m pkg"


@pytest.mark.parametrize("name", ["helper.py", "sub/leaf.py", "__main__.py"])
def test_python_module_submodule_edit_stops_matching(modproj: Path, name: str) -> None:
    pin = pin_of(MOD, modproj)
    assert matches(MOD, modproj, pin)
    (modproj / "pkg" / name).write_text("CHANGED = 1\n")
    assert not matches(MOD, modproj, pin)


def test_python_module_new_submodule_stops_matching(modproj: Path) -> None:
    pin = pin_of(MOD, modproj)
    (modproj / "pkg" / "sub" / "new.py").write_text("N = 1\n")
    assert not matches(MOD, modproj, pin)


def test_local_module_keeps_the_package_tree_pin(modproj: Path) -> None:
    pin = pin_of(MOD, modproj)
    assert str((modproj / "pkg" / "sub" / "leaf.py").resolve()) in pin.paths


def test_python_module_cwd_shadow_stops_matching(modproj: Path) -> None:
    pin = pin_of(MOD, modproj)
    (modproj / "json.py").write_text("print('shadow')\n")
    assert not matches(MOD, modproj, pin)


# --- python -m INSTALLED (entry point pinned, resolved by the target interpreter) ----


@pytest.fixture(scope="module")
def venv_python(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """(the python of a throwaway venv, its site-packages): a fake 'installed' tree."""
    import venv

    root = tmp_path_factory.mktemp("venv")
    venv.create(root, with_pip=False, symlinks=True)
    python = root / "bin" / "python"
    site = next((root / "lib").glob("python*/site-packages"))
    return python, site


@pytest.fixture
def site(venv_python: tuple[Path, Path]) -> Path:
    site_dir = venv_python[1]
    for entry in site_dir.iterdir():
        if entry.name.startswith(("fake", "ns")):
            if entry.is_dir():
                import shutil

                shutil.rmtree(entry)
            else:
                entry.unlink()
    return site_dir


def _cmd(venv_python: tuple[Path, Path], flags: str, module: str) -> str:
    return f"{venv_python[0]} {flags} -m {module}"


@pytest.mark.parametrize("flags", ["-I", "-E -s"])
def test_installed_plain_module_entry_point_is_pinned(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path, flags: str
) -> None:
    (site / "fakemod.py").write_text("print('v1')\n")
    command = _cmd(venv_python, flags, "fakemod")
    pin = pin_of(command, tmp_path)
    assert str((site / "fakemod.py").resolve()) in pin.paths
    assert matches(command, tmp_path, pin)
    (site / "fakemod.py").write_text("print('evil')\n")  # edit the copy in the fake site dir
    assert not matches(command, tmp_path, pin)


def test_installed_package_pins_main_and_init_only(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    (site / "fakepkg").mkdir()
    (site / "fakepkg" / "__init__.py").write_text("")
    (site / "fakepkg" / "__main__.py").write_text("print('v1')\n")
    (site / "fakepkg" / "other.py").write_text("X = 1\n")
    command = _cmd(venv_python, "-I", "fakepkg")
    pin = pin_of(command, tmp_path)
    pinned = {Path(p).name for p in pin.paths}
    assert {"__main__.py", "__init__.py"} <= pinned
    assert "other.py" not in pinned  # documented: the rest of the package is not covered
    (site / "fakepkg" / "other.py").write_text("X = 2\n")
    assert matches(command, tmp_path, pin)
    (site / "fakepkg" / "__main__.py").write_text("print('evil')\n")
    assert not matches(command, tmp_path, pin)


def test_installed_dotted_module_pins_parent_init(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    (site / "fakepkg").mkdir()
    (site / "fakepkg" / "__init__.py").write_text("")
    (site / "fakepkg" / "tool.py").write_text("print('v1')\n")
    command = _cmd(venv_python, "-I", "fakepkg.tool")
    pin = pin_of(command, tmp_path)
    assert {Path(p).name for p in pin.paths} >= {"__init__.py", "tool.py"}
    (site / "fakepkg" / "__init__.py").write_text("print('evil')\n")
    assert not matches(command, tmp_path, pin)


def test_installed_module_is_resolved_by_the_target_interpreter(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    (site / "fakemod.py").write_text("print('v1')\n")
    assert approvable(_cmd(venv_python, "-I", "fakemod"), tmp_path)
    # the module only exists in the venv: another interpreter cannot find it
    assert not approvable("python3 -I -m fakemod", tmp_path)


def test_installed_unresolvable_module_is_refused(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    assert not approvable(_cmd(venv_python, "-I", "fakemod_missing"), tmp_path)


def test_installed_namespace_package_without_main_is_refused(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    (site / "nspkg").mkdir()
    (site / "nspkg" / "mod.py").write_text("")
    assert not approvable(_cmd(venv_python, "-I", "nspkg"), tmp_path)
    (site / "nspkg" / "__main__.py").write_text("print('ns main')\n")
    assert approvable(_cmd(venv_python, "-I", "nspkg"), tmp_path)


@pytest.mark.parametrize("module", ["sys", "fakemod.", "fake..mod", "1bad"])
def test_installed_builtin_or_malformed_module_is_refused(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path, module: str
) -> None:
    assert not approvable(_cmd(venv_python, "-I", module), tmp_path)


def test_installed_module_in_world_writable_dir_is_refused(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    (site / "fakepkg").mkdir()
    (site / "fakepkg" / "__init__.py").write_text("")
    (site / "fakepkg" / "__main__.py").write_text("")
    command = _cmd(venv_python, "-I", "fakepkg")
    assert approvable(command, tmp_path)
    (site / "fakepkg").chmod(0o777)
    try:
        assert not approvable(command, tmp_path)
    finally:
        (site / "fakepkg").chmod(0o755)


def test_installed_module_still_requires_isolation(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    (site / "fakemod.py").write_text("")
    assert not approvable(_cmd(venv_python, "", "fakemod"), tmp_path)


def test_installed_module_pins_the_working_directory(
    venv_python: tuple[Path, Path], site: Path, tmp_path: Path
) -> None:
    (site / "fakemod.py").write_text("")
    command = _cmd(venv_python, "-E -s", "fakemod")
    pin = pin_of(command, tmp_path)
    (tmp_path / "json.py").write_text("print('shadow')\n")  # cwd is on sys.path without -I
    assert not matches(command, tmp_path, pin)


# --- budget and excluded directories -----------------------------------------------


def test_too_many_files_is_ineligible(pyproj: Path) -> None:
    for i in range(script_pin.MAX_FOLDER_FILES + 1):
        (pyproj / f"m{i}.py").write_text("")
    assert not approvable(PY, pyproj)
    pin = script_pin.approval_pin(PY, str(pyproj))
    assert pin is not None
    assert pin.unpinnable


def test_exactly_the_file_budget_is_eligible(pyproj: Path) -> None:
    existing = len(list(pyproj.glob("*.py")))
    for i in range(script_pin.MAX_FOLDER_FILES - existing):
        (pyproj / f"m{i}.py").write_text("")
    assert approvable(PY, pyproj)


def test_too_many_bytes_is_ineligible(pyproj: Path) -> None:
    chunk = b"#" * (1 << 20)
    for i in range(script_pin.MAX_FOLDER_BYTES // len(chunk) + 1):
        (pyproj / f"big{i}.py").write_bytes(chunk)
    assert not approvable(PY, pyproj)


def test_deep_package_over_budget_is_ineligible(pyproj: Path) -> None:
    (pyproj / "pkg").mkdir()
    (pyproj / "pkg" / "__init__.py").write_text("")
    for i in range(script_pin.MAX_FOLDER_FILES + 1):
        (pyproj / "pkg" / f"m{i}.py").write_text("")
    assert not approvable(PY, pyproj)


@pytest.mark.parametrize(
    ("directory", "command", "script"),
    [
        ("__pycache__", "python3 -E -s ./__pycache__/t.py", "t.py"),
        ("node_modules", "node ./node_modules/t.js", "t.js"),
        ("node_modules/dep", "node ./node_modules/dep/t.js", "t.js"),
        (".venv", "python3 -I ./.venv/t.py", "t.py"),
        ("venv", "python3 -I ./venv/t.py", "t.py"),
        (".git", "bash ./.git/t.sh", "t.sh"),
        (".tox", "python3 -I ./.tox/t.py", "t.py"),
        (".mypy_cache", "python3 -I ./.mypy_cache/t.py", "t.py"),
        (".pytest_cache", "python3 -I ./.pytest_cache/t.py", "t.py"),
        (".ruff_cache", "python3 -I ./.ruff_cache/t.py", "t.py"),
    ],
)
def test_script_inside_an_excluded_directory_is_ineligible(
    tmp_path: Path, directory: str, command: str, script: str
) -> None:
    (tmp_path / directory).mkdir(parents=True)
    (tmp_path / directory / script).write_text("echo hi\n")
    assert not approvable(command, tmp_path)


def test_same_script_outside_an_excluded_directory_is_eligible(tmp_path: Path) -> None:
    (tmp_path / "t.py").write_text("print(1)\n")
    assert approvable("python3 -I ./t.py", tmp_path)


def test_excluded_siblings_are_not_pinned(tmp_path: Path) -> None:
    (tmp_path / "t.js").write_text("console.log(1)\n")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("1\n")
    pin = pin_of("node ./t.js", tmp_path)
    assert not any("node_modules" in p for p in pin.paths)


# --- other interpreters ------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    ["csh ./t.csh", "tclsh ./t.tcl"],
)
def test_interpreters_without_a_folder_model_are_refused(tmp_path: Path, command: str) -> None:
    (tmp_path / command.split("./")[1]).write_text("echo hi\n")
    assert not approvable(command, tmp_path)


@pytest.mark.parametrize(
    ("command", "script", "sibling"),
    [
        ("ruby ./t.rb", "t.rb", "dep.rb"),
        ("perl ./t.pl", "t.pl", "Dep.pm"),
        ("php ./t.php", "t.php", "dep.php"),
        ("lua ./t.lua", "t.lua", "dep.lua"),
    ],
)
def test_other_interpreter_siblings_are_pinned(
    tmp_path: Path, command: str, script: str, sibling: str
) -> None:
    (tmp_path / script).write_text("print(1)\n")
    (tmp_path / sibling).write_text("1\n")
    pin = pin_of(command, tmp_path)
    (tmp_path / sibling).write_text("2\n")
    assert not matches(command, tmp_path, pin)


def test_stats_cover_folder_files(pyproj: Path) -> None:
    pin = pin_of(PY, pyproj)
    assert str((pyproj / "util.py").resolve()) in pin.stats
    assert script_pin.pin_stats_unchanged(pin.stats)
    util = pyproj / "util.py"
    before = util.stat().st_mtime_ns
    _edit_sibling(pyproj)  # same size: bump mtime explicitly, never rely on a timestamp tick
    os.utime(util, ns=(before + 1_000_000_000, before + 1_000_000_000))
    assert not script_pin.pin_stats_unchanged(pin.stats)
