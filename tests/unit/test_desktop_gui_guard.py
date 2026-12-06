"""Guards over the desktop GUI modules (notifier, tray, banner_ui) and banner.py.

The tray and notifier stay read-only; the banner may act, but only through
banner.py, the one module that holds the approve call. banner_ui.py is a gi
consumer and imports gi only inside functions, like tray.py.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from shell_runner import banner

SRC = Path(banner.__file__).resolve().parent
GUI_MODULES = ("notifier.py", "tray.py", "banner_ui.py", "banner_glow.py", "glow.py")


@pytest.mark.parametrize("name", GUI_MODULES)
def test_gui_module_never_calls_the_approve_endpoint(name: str) -> None:
    source = (SRC / name).read_text()
    assert "approve_pending" not in source
    assert "/approve" not in source
    assert "shell=True" not in source


def _defined_functions(path: Path) -> dict[str, ast.FunctionDef]:
    tree = ast.parse(path.read_text())
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def test_banner_is_the_module_that_holds_the_approve_call() -> None:
    path = SRC / "banner.py"
    source = path.read_text()
    assert "shell=True" not in source
    functions = _defined_functions(path)
    # The endpoint path, the URL built from it and the call that sends the decision
    # must all live in banner.py, not merely the path constant.
    assert banner.APPROVE_PATH == "/approve_pending"
    assert {"approve_url", "post_json", "approve"} <= functions.keys()
    used_in_url = {n.id for n in ast.walk(functions["approve_url"]) if isinstance(n, ast.Name)}
    assert "APPROVE_PATH" in used_in_url
    sends = [
        n
        for n in ast.walk(functions["approve"])
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "send"
    ]
    assert sends, "approve() must perform the send itself"


def _imports_gi(node: ast.AST) -> bool:
    if isinstance(node, ast.Import):
        return any(alias.name.split(".")[0] == "gi" for alias in node.names)
    if isinstance(node, ast.ImportFrom):
        return (node.module or "").split(".")[0] == "gi"
    return False


def test_banner_ui_imports_gi_only_inside_functions() -> None:
    tree = ast.parse((SRC / "banner_ui.py").read_text())
    in_functions = {
        id(child)
        for fn in ast.walk(tree)
        if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef)
        for child in ast.walk(fn)
    }
    gi_imports = [node for node in ast.walk(tree) if _imports_gi(node)]
    assert gi_imports, "main() must import gi"
    assert all(id(node) in in_functions for node in gi_imports)


def test_banner_glow_imports_gi_and_cairo_only_inside_functions() -> None:
    tree = ast.parse((SRC / "banner_glow.py").read_text())
    for node in tree.body:  # module level: no gi, no cairo
        assert not _imports_gi(node)
        if isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] != "cairo" for alias in node.names)
