"""script_pin.seal_plan: which approve_script commands run from the stored script copy
(#158/#160).

Eligible: one simple command of literal words, shaped `./x.sh`, `bash|sh x.sh` or
`python|python3 [FLAGS] x.py`. A shell script must be the only file in its pin (the
interpreter apart) and must not locate itself; a python script may have pinned neighbours.
Everything else must come back None (detect-only).
"""

from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

import pytest

from shell_runner import executor, script_pin
from shell_runner.executor import SealPlan

PYTHON_OK = shutil.which("python") is not None and shutil.which("python3") is not None
STORE = "/nonexistent/script-store"  # seal_plan only names the entry; nothing is written


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")  # no user tool dirs: head pins are inert


def _write(path: Path, text: str, *, mode: int = 0o644) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(mode)
    return path


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _pin_of(*files: Path) -> script_pin.ScriptPin:
    """A pin holding exactly `files`: the shape/text rules are then the only variable."""
    paths = {str(f.resolve()): _sha(f) for f in files}
    return script_pin.ScriptPin(sha256="", paths=paths)


def _seal(command: str, cwd: Path, pin: script_pin.ScriptPin) -> SealPlan | None:
    return script_pin.seal_plan(command, str(cwd), pin, store_dir=STORE)


def _plan(command: str, cwd: Path, *files: Path) -> SealPlan | None:
    return _seal(command, cwd, _pin_of(*files))


def _real_plan(command: str, cwd: Path) -> SealPlan | None:
    """seal_plan over the pin approve_script itself would record."""
    pin = script_pin.approval_pin(command, str(cwd))
    assert pin is not None
    assert script_pin.approval_pin_usable(pin), pin
    return _seal(command, cwd, pin)


# --- accepted shapes ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("bash ./a.sh", ()),
        ("bash a.sh", ()),
        ("sh ./a.sh one two", ("one", "two")),
        ("/bin/bash ./a.sh --flag=1", ("--flag=1",)),
        ("bash ./a.sh 'quoted words stay one word'", ("quoted words stay one word",)),
    ],
)
def test_interpreter_shapes_are_sealed(tmp_path: Path, command: str, args: tuple[str, ...]) -> None:
    script = _write(tmp_path / "a.sh", "echo $1 $#\n")
    plan = _real_plan(command, tmp_path)
    assert plan is not None
    assert plan.kind == "shell"
    assert plan.args == args
    assert plan.real_path == str(script.resolve())
    assert plan.script_path == str(tmp_path / "a.sh")
    assert plan.sha256 == _sha(script)
    assert plan.store_path == f"{STORE}/{plan.sha256}.sh"
    interp = plan.argv_prefix[0]
    assert os.path.isabs(interp)
    assert Path(interp).name in {"bash", "sh"}
    assert len(plan.argv_prefix) == 1


@pytest.mark.parametrize(
    "shebang",
    ["#!/bin/bash", "#!/usr/bin/env bash", "#!/bin/sh", "#!/usr/bin/env sh"],
)
@pytest.mark.parametrize("spelling", ["relative", "absolute"])
def test_direct_execution_with_a_shell_shebang_is_sealed(
    tmp_path: Path, shebang: str, spelling: str
) -> None:
    script = _write(tmp_path / "a.sh", f"{shebang}\necho hi\n", mode=0o755)
    command = "./a.sh arg" if spelling == "relative" else f"{script} arg"
    plan = _real_plan(command, tmp_path)
    assert plan is not None
    assert plan.kind == "shell"
    assert plan.args == ("arg",)
    assert plan.real_path == str(script.resolve())


def test_a_shebang_may_carry_one_shell_option(tmp_path: Path) -> None:
    _write(tmp_path / "a.sh", "#!/bin/bash -eu\necho hi\n", mode=0o755)
    plan = _real_plan("./a.sh", tmp_path)
    assert plan is not None
    assert plan.argv_prefix[1:] == ("-eu",)


@pytest.mark.skipif(not PYTHON_OK, reason="python and python3 are not both on the PATH")
@pytest.mark.parametrize("command", ["python p.py a b", "python3 ./p.py a b"])
def test_python_shapes_are_sealed(tmp_path: Path, command: str) -> None:
    script = _write(tmp_path / "p.py", "import sys\nprint(sys.argv)\n")
    plan = _real_plan(command, tmp_path)
    assert plan is not None
    assert plan.kind == "python"
    assert plan.args == ("a", "b")
    assert plan.real_path == str(script.resolve())
    assert len(plan.argv_prefix) == 1


@pytest.mark.skipif(not PYTHON_OK, reason="python3 is not on the PATH")
def test_direct_execution_with_an_env_python_shebang_is_sealed(tmp_path: Path) -> None:
    _write(tmp_path / "p.py", "#!/usr/bin/env python3\nprint(1)\n", mode=0o755)
    plan = _real_plan("./p.py", tmp_path)
    assert plan is not None
    assert plan.kind == "python"


def test_a_linked_script_is_opened_by_its_realpath(tmp_path: Path) -> None:
    real = _write(tmp_path / "real" / "a.sh", "echo hi\n")
    link = tmp_path / "work" / "a.sh"
    link.parent.mkdir()
    link.symlink_to(real)
    plan = _seal("bash ./a.sh", link.parent, _pin_of(real))
    assert plan is not None
    assert plan.real_path == str(real.resolve())
    assert plan.script_path == str(link)


# --- rejected: the command is not one plain simple command ---------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "bash ./a.sh > out.txt",
        "bash ./a.sh 2>&1",
        "bash ./a.sh | cat",
        "cat a.sh | bash",
        "bash < ./a.sh",
        "bash ./a.sh && bash ./b.sh",
        "bash ./a.sh; bash ./b.sh",
        "bash ./a.sh &",
        "(bash ./a.sh)",
        "{ bash ./a.sh; }",
        "if true; then bash ./a.sh; fi",
        "for i in 1; do bash ./a.sh; done",
        "! bash ./a.sh",
        "X=1 bash ./a.sh",
        "nohup bash ./a.sh",
        "env bash ./a.sh",
        "timeout 5 bash ./a.sh",
        "time bash ./a.sh",
        "bash ./a.sh $HOME",
        "bash ./a.sh ${HOME}",
        'bash ./a.sh "$HOME"',
        "bash ./a.sh '$HOME'",
        "bash ./a.sh `id`",
        "bash ./a.sh $(id)",
        "bash ./a.sh *",
        "bash ./a.sh ?",
        "bash ./a.sh {a,b}",
        "bash ./a.sh ~",
        "bash ./a.sh ~/x",
        "bash ./a.sh # comment",
        "bash $S",
        "$SHELL ./a.sh",
        "bash ./a.sh <<EOF\nx\nEOF",
        "bash ./a.sh\nbash ./b.sh",
        "bash",
        "bash --",
        "",
    ],
)
def test_anything_but_one_literal_simple_command_is_not_sealed(
    tmp_path: Path, command: str
) -> None:
    a = _write(tmp_path / "a.sh", "echo hi\n")
    b = _write(tmp_path / "b.sh", "echo ho\n")
    assert _plan(command, tmp_path, a, b) is None


@pytest.mark.parametrize(
    "command",
    [
        "bash -e ./a.sh",
        "bash -x ./a.sh",
        "bash -c 'echo hi'",
        "bash --norc ./a.sh",
        "sh -eu ./a.sh",
        "zsh ./a.sh",
        "dash ./a.sh",
        "ksh ./a.sh",
        "source ./a.sh",
        ". ./a.sh",
        "eval ./a.sh",
        "exec ./a.sh",
        "cat ./a.sh",
        "/usr/bin/cat ./a.sh",
        "sh",
    ],
)
def test_interpreter_options_and_other_heads_are_not_sealed(tmp_path: Path, command: str) -> None:
    a = _write(tmp_path / "a.sh", "echo hi\n", mode=0o755)
    assert _plan(command, tmp_path, a) is None


@pytest.mark.parametrize(
    "command",
    [
        "python -m pkg",
        "python -c 'print(1)'",
        "python -I -c 'print(1)'",
        "python -",
        "python -i p.py",
        "python -x p.py",
        "python -W ignore p.py",
        "python -X dev p.py",
        "python3 -Ic p.py",
        "python3.12 p.py",
        "pypy p.py",
        "python",
        "python -I",
    ],
)
def test_python_with_other_options_or_another_name_is_not_sealed(
    tmp_path: Path, command: str
) -> None:
    p = _write(tmp_path / "p.py", "print(1)\n")
    assert _plan(command, tmp_path, p) is None


@pytest.mark.skipif(not PYTHON_OK, reason="python and python3 are not both on the PATH")
@pytest.mark.parametrize(
    ("command", "options"),
    [
        ("python -I p.py", ("-I",)),
        ("python3 -E -s ./p.py", ("-E", "-s")),
        ("python3 -Es -u p.py x", ("-Es", "-u")),
        ("python -B p.py", ("-B",)),
    ],
)
def test_python_flag_words_are_reproduced(
    tmp_path: Path, command: str, options: tuple[str, ...]
) -> None:
    p = _write(tmp_path / "p.py", "print(1)\n")
    plan = _plan(command, tmp_path, p)
    assert plan is not None
    assert plan.kind == "python"
    assert plan.argv_prefix[1:] == options
    assert plan.store_path == f"{STORE}/{plan.sha256}.py"


# --- rejected: the script / its pin -------------------------------------------------------


def test_a_script_missing_from_the_pin_is_not_sealed(tmp_path: Path) -> None:
    a = _write(tmp_path / "a.sh", "echo hi\n")
    assert _plan("bash ./other.sh", tmp_path, a) is None
    assert _seal("bash ./a.sh", tmp_path, script_pin.ScriptPin("", {})) is None


@pytest.mark.parametrize("state", [script_pin.MISSING, script_pin.UNREADABLE, "over_budget"])
def test_an_unhashed_script_is_not_sealed(tmp_path: Path, state: str) -> None:
    a = _write(tmp_path / "a.sh", "echo hi\n")
    pin = script_pin.ScriptPin("", {str(a.resolve()): state})
    assert _seal("bash ./a.sh", tmp_path, pin) is None


def test_a_sibling_in_the_script_folder_pin_means_detect_only(tmp_path: Path) -> None:
    _write(tmp_path / "a.sh", "echo hi\n")
    assert _real_plan("bash ./a.sh", tmp_path) is not None  # alone: sealed
    _write(tmp_path / "b.sh", "echo ho\n")  # now pinned beside it by the folder pin
    pin = script_pin.approval_pin("bash ./a.sh", str(tmp_path))
    assert pin is not None
    assert len(pin.paths) == 2
    assert _seal("bash ./a.sh", tmp_path, pin) is None


@pytest.mark.skipif(not PYTHON_OK, reason="python is not on the PATH")
def test_a_python_neighbour_module_stays_on_disk_and_the_script_is_still_stored(
    tmp_path: Path,
) -> None:
    script = _write(tmp_path / "p.py", "import helper\n")
    _write(tmp_path / "helper.py", "X = 1\n")
    pin = script_pin.approval_pin("python -I p.py", str(tmp_path))
    assert pin is not None
    assert str((tmp_path / "helper.py").resolve()) in pin.paths  # guarded, not stored
    plan = _seal("python -I p.py", tmp_path, pin)
    assert plan is not None
    assert plan.real_path == str(script.resolve())
    assert plan.sha256 == _sha(script)


@pytest.mark.skipif(not PYTHON_OK, reason="python is not on the PATH")
def test_the_operand_spelling_is_kept_for_argv0(tmp_path: Path) -> None:
    script = _write(tmp_path / "p.py", "print(1)\n")
    plan = _plan("python -I ./p.py", tmp_path, script)
    assert plan is not None
    assert plan.argv0 == "./p.py"
    assert plan.script_path == str(script)
    argv = executor._sealed_argv(plan, 9)
    assert argv[argv.index("-c") + 4] == "./p.py"  # BOOT, fd, store, then the script operand


@pytest.mark.skipif(not PYTHON_OK, reason="python is not on the PATH")
@pytest.mark.parametrize(
    "data",
    [
        b"PK\x03\x04zipped",
        b"#!/usr/bin/env python3\nPK\x03\x04zipped",
        b"\xcb\x0d\x0d\x0a\x00\x00\x00\x00bytecode",
    ],
    ids=["zipapp", "zipapp-with-shebang", "pyc"],
)
def test_a_zipapp_or_bytecode_operand_is_not_sealed(tmp_path: Path, data: bytes) -> None:
    script = tmp_path / "app.pyz"
    script.write_bytes(data)
    assert _plan("python -I app.pyz", tmp_path, script) is None


def test_any_extra_pinned_file_means_detect_only(tmp_path: Path) -> None:
    a = _write(tmp_path / "a.sh", "echo hi\n")
    lib = _write(tmp_path / "elsewhere" / "lib.txt", "data\n")
    assert _plan("bash ./a.sh", tmp_path, a, lib) is None
    assert _plan("bash ./a.sh", tmp_path, a) is not None


def test_dir_and_tree_pins_mean_detect_only(tmp_path: Path) -> None:
    a = _write(tmp_path / "a.sh", "echo hi\n")
    pkg = _write(tmp_path / "pkg" / "__main__.py", "print(1)\n")
    pin = script_pin.approval_pin("python -m pkg", str(tmp_path))
    assert pin is not None
    assert str(pkg.resolve()) in pin.paths  # the package tree pin
    with_script = script_pin.ScriptPin("", {**pin.paths, str(a.resolve()): _sha(a)})
    assert _seal("bash ./a.sh", tmp_path, with_script) is None
    assert _plan("python -m pkg", tmp_path, pkg) is None  # and `-m` is an interpreter option


# --- rejected: a shell script that locates itself ------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'echo "$0"',
        "echo ${0##*/}",
        "echo $0",
        'cd "$(dirname "$BASH_SOURCE")"',
        'echo "${BASH_SOURCE[0]}"',
        "BASH_ARGV0=x",
        "d=$(dirname x)",
        "readlink -f x",
        "realpath .",
        "ls /proc/self/fd",
        "cat /dev/fd/0",
        "source ./lib.sh",
        "source lib.sh",
        ". ./lib.sh",
        "  . lib.sh",
        "true && . lib.sh",
        'source "$HOME/lib.sh"',
        "if true; then source lib.sh; fi",
    ],
)
def test_a_shell_script_that_locates_itself_is_not_sealed(tmp_path: Path, line: str) -> None:
    a = _write(tmp_path / "a.sh", f"#!/bin/bash\n{line}\n", mode=0o755)
    assert _plan("bash ./a.sh", tmp_path, a) is None
    assert _plan("./a.sh", tmp_path, a) is None


@pytest.mark.parametrize(
    "line",
    ["echo $1 $# $@", "echo 'a.b'", "cp a .", "echo . x", "x=1; echo $x", "echo $10 ${11}"],
)
def test_ordinary_shell_text_is_sealed(tmp_path: Path, line: str) -> None:
    a = _write(tmp_path / "a.sh", f"#!/bin/bash\n{line}\n", mode=0o755)
    assert _plan("bash ./a.sh", tmp_path, a) is not None


@pytest.mark.skipif(not PYTHON_OK, reason="python is not on the PATH")
@pytest.mark.parametrize(
    "line",
    [
        "import multiprocessing",
        "import os\nprint(os.path.dirname(__file__))",
        "import runpy",
        "mp.set_start_method('forkserver')",
    ],
)
def test_a_python_script_is_stored_whatever_its_text(tmp_path: Path, line: str) -> None:
    # spawn / forkserver children re-run __main__ from __file__, which is the stored copy
    p = _write(tmp_path / "p.py", f"{line}\n")
    assert _plan("python p.py", tmp_path, p) is not None


@pytest.mark.skipif(not PYTHON_OK, reason="python is not on the PATH")
def test_the_shebang_and_self_references_come_from_the_pinned_bytes_not_the_path(
    tmp_path: Path,
) -> None:
    # the pin holds the digest of the harmless text; the path now holds something else
    p = _write(tmp_path / "p.py", "#!/usr/bin/env python3\nprint(1)\n", mode=0o755)
    pin = _pin_of(p)
    p.write_text("#!/usr/bin/env python3\nprint(1)  # swapped\n")
    assert _seal("./p.py", tmp_path, pin) is None
    a = _write(tmp_path / "a.sh", "echo hi\n")
    shell_pin = _pin_of(a)
    a.write_text("echo hi$0\n")
    assert _seal("bash ./a.sh", tmp_path, shell_pin) is None


# --- rejected: shebangs --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "mode"),
    [
        ("echo hi\n", 0o755),  # no shebang
        ("#!/usr/bin/perl\nprint 1;\n", 0o755),  # not bash/sh/python
        ("#!/bin/zsh\necho hi\n", 0o755),
        ("#!/bin/bash -e -x\necho hi\n", 0o755),  # two options are one argument to the kernel
        ("#!/bin/bash -o pipefail\necho hi\n", 0o755),
        ("#!/bin/bash --norc\necho hi\n", 0o755),
        ("#!/usr/bin/env -S bash -e\necho hi\n", 0o755),
        ("#!/usr/bin/env bash -e\necho hi\n", 0o755),
        ("#!/usr/bin/env\necho hi\n", 0o755),
        ("#!/usr/bin/env FOO=1 bash\necho hi\n", 0o755),
        ("#!/usr/bin/env /bin/bash\necho hi\n", 0o755),
        ("#!/usr/bin/env python3 -u\nprint(1)\n", 0o755),
        ("#!/opt/evil/bin/bash\necho hi\n", 0o755),  # interpreter outside the trusted dirs
        ("#!bash\necho hi\n", 0o755),
        ("#!\necho hi\n", 0o755),
        ("#!/bin/bash\necho hi\n", 0o644),  # not executable: the plain run says so
    ],
)
def test_unreproducible_shebangs_are_not_sealed(tmp_path: Path, body: str, mode: int) -> None:
    a = _write(tmp_path / "a.sh", body, mode=mode)
    assert _plan("./a.sh", tmp_path, a) is None


@pytest.mark.skipif(not Path("/usr/bin/python3").exists(), reason="no /usr/bin/python3")
@pytest.mark.parametrize(("option", "sealed"), [("-u", True), ("-Es", True), ("-I -s", False)])
def test_a_python_shebang_keeps_one_flag_word(tmp_path: Path, option: str, sealed: bool) -> None:
    p = _write(tmp_path / "p.py", f"#!/usr/bin/python3 {option}\nprint(1)\n", mode=0o755)
    plan = _plan("./p.py", tmp_path, p)
    assert (plan is not None) == sealed
    if plan is not None:
        assert plan.argv_prefix[1:] == (option,)


# --- rejected: untrusted interpreters (issue #157) -----------------------------------------


def _fake_tool(directory: Path, name: str) -> Path:
    return _write(directory / name, "#!/bin/sh\nexit 0\n", mode=0o755)


def test_an_interpreter_found_in_an_untrusted_path_dir_is_not_sealed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = _write(tmp_path / "work" / "a.sh", "echo hi\n")
    cwd = a.parent
    assert _plan("bash ./a.sh", cwd, a) is not None  # the system bash: sealed
    shadow = tmp_path / "shadow"
    _fake_tool(shadow, "bash")
    monkeypatch.setenv("PATH", f"{shadow}:{os.environ['PATH']}")
    assert _plan("bash ./a.sh", cwd, a) is None


def test_an_interpreter_path_outside_the_trusted_dirs_is_not_sealed(tmp_path: Path) -> None:
    a = _write(tmp_path / "work" / "a.sh", "echo hi\n")
    fake = _fake_tool(tmp_path / "opt", "bash")
    assert _plan(f"{fake} ./a.sh", a.parent, a) is None


def test_a_world_writable_interpreter_is_not_sealed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    a = _write(tmp_path / "work" / "a.sh", "echo hi\n")
    shadow = tmp_path / "shadow"
    _fake_tool(shadow, "bash").chmod(0o777)
    monkeypatch.setattr(executor, "unsafe_chain_reason", lambda _real: None)
    executor.set_extra_dir_provider(lambda: [str(shadow)])
    monkeypatch.setenv("PATH", f"{shadow}:{os.environ['PATH']}")
    try:
        assert _plan("bash ./a.sh", a.parent, a) is None
    finally:
        executor.set_extra_dir_provider(None)


def test_an_interpreter_in_a_db_trusted_dir_is_sealed_and_may_be_pinned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "work"
    a = _write(work / "a.sh", "echo hi\n")
    trusted = tmp_path / "trusted"
    tool = _fake_tool(trusted, "bash")
    monkeypatch.setattr(executor, "unsafe_chain_reason", lambda _real: None)
    executor.set_extra_dir_provider(lambda: [str(trusted)])
    monkeypatch.setenv("PATH", f"{trusted}:{os.environ['PATH']}")
    try:
        pin = script_pin.approval_pin("bash ./a.sh", str(work))
        assert pin is not None
        assert str(tool.resolve()) in pin.paths  # the interpreter itself is pinned (#153)
        plan = _seal("bash ./a.sh", work, pin)
        assert plan is not None
        assert plan.argv_prefix == (str(tool),)
    finally:
        executor.set_extra_dir_provider(None)
    assert a.exists()
