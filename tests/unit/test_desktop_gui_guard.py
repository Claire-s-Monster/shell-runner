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
GUI_MODULES = ("notifier.py", "tray.py", "banner_ui.py")


@pytest.mark.parametrize("name", GUI_MODULES)
def test_gui_module_never_calls_the_approve_endpoint(name: str) -> None:
    source = (SRC / name).read_text()
    assert "approve_pending" not in source
    assert "/approve" not in source
    assert "shell=True" not in source


def test_banner_is_the_module_that_holds_the_approve_call() -> None:
    source = (SRC / "banner.py").read_text()
    assert "approve_pending" in source
    assert "shell=True" not in source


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
