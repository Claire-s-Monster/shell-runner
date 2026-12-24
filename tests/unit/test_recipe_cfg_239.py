"""#239: <recipe_cfg> placeholder and the approve_script recipe-dir pin for rattler-build."""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner import script_pin
from shell_runner.catalog import Tier, compiled_for, rules_by_category
from shell_runner.normalizer import PATH_PLACEHOLDERS, normalize

CWD = "/home/test/work"
ENV = {"HOME": "/home/test"}
BUILD = "rattler-build build -m .ci_support/linux64.yaml --target-platform linux-64 -r "
TEMPLATE = "rattler-build build -m <variant_cfg> --target-platform linux-64 -r <recipe_cfg>"


@pytest.fixture(autouse=True)
def _no_tool_dirs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_EXTRA_PATH", "")


def _template(raw: str, cwd: str = CWD) -> str:
    return normalize(raw, cwd, env=ENV).template


# --- normalizer ---------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "recipes/hadolint/recipe.yaml",
        "recipes/haskell-splitmix/recipe.yaml",
        "recipes/a/recipe.yml",
        "recipe/recipe.yaml",
        "recipe/recipe.yml",
    ],
)
def test_packages_share_one_template(value: str) -> None:
    assert _template(BUILD + value) == TEMPLATE


@pytest.mark.parametrize(
    ("flag", "expected"),
    [
        ("--recipe recipes/a/recipe.yaml", "--recipe <recipe_cfg>"),
        ("--recipe=recipes/a/recipe.yaml", "--recipe=<recipe_cfg>"),
    ],
)
def test_long_flag_forms(flag: str, expected: str) -> None:
    assert _template(f"rattler-build build {flag}") == f"rattler-build build {expected}"


def test_not_a_path_placeholder() -> None:
    assert "<recipe_cfg>" not in PATH_PLACEHOLDERS


@pytest.mark.parametrize(
    "value",
    [
        "/abs/recipes/a/recipe.yaml",
        "../recipes/a/recipe.yaml",
        "recipes/../recipe.yaml",
        "recipes/../../a/recipe.yaml",
        "recipes/*/recipe.yaml",
        "recipes/a?/recipe.yaml",
        "recipes/a[b]/recipe.yaml",
        "recipes/$X/recipe.yaml",
        "recipes/a/b/recipe.yaml",
        "recipes/recipe.yaml",
        "recipes/a/other.yaml",
        "recipes/a/recipe.txt",
        "./recipes/a/recipe.yaml",
        "'recipes/a/recipe.yaml'",
    ],
)
@pytest.mark.parametrize("flag", ["-r", "--recipe", "--recipe="])
def test_negatives(flag: str, value: str) -> None:
    sep = "" if flag.endswith("=") else " "
    assert "<recipe_cfg>" not in _template(f"rattler-build build {flag}{sep}{value}")


def test_only_for_rattler_build() -> None:
    assert "<recipe_cfg>" not in _template("conda-build -r recipes/a/recipe.yaml")


def test_symlink_escape_not_normalized(tmp_path: Path) -> None:
    (tmp_path / "recipes" / "ok").mkdir(parents=True)
    (tmp_path / "recipes" / "ok" / "recipe.yaml").write_text("x: 1\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "recipe.yaml").write_text("x: 2\n")
    (tmp_path / "recipes" / "evil").symlink_to(outside)
    (tmp_path / "recipes" / "link").mkdir()
    (tmp_path / "recipes" / "link" / "recipe.yaml").symlink_to(outside / "recipe.yaml")
    base = "rattler-build build -r "
    cwd = str(tmp_path)
    assert "<recipe_cfg>" in _template(base + "recipes/ok/recipe.yaml", cwd)
    assert "<recipe_cfg>" not in _template(base + "recipes/evil/recipe.yaml", cwd)
    assert "<recipe_cfg>" not in _template(base + "recipes/link/recipe.yaml", cwd)


# --- catalog: render-only stays auto ------------------------------------------


def test_render_only_with_recipe_cfg_still_auto() -> None:
    template = _template("rattler-build build --render-only -r recipes/a/recipe.yaml")
    assert "<recipe_cfg>" in template
    rules = rules_by_category("rattler-build-render-only")
    assert len(rules) == 1
    assert rules[0].tier == Tier.AUTO_CAPPED
    assert compiled_for(rules[0]).match(template)
    full = _template("rattler-build build -r recipes/a/recipe.yaml")
    assert not compiled_for(rules[0]).match(full)


# --- approve_script recipe-dir pin --------------------------------------------


def _recipe(root: Path, name: str) -> None:
    d = root / "recipes" / name
    (d / "patches").mkdir(parents=True)
    (d / "recipe.yaml").write_text(f"package: {name}\n")
    (d / "build.sh").write_text("make\n")
    (d / "patches" / "fix.patch").write_text("--- a\n+++ b\n")


def _sha(root: Path, name: str) -> str:
    cmd = BUILD + f"recipes/{name}/recipe.yaml"
    pin = script_pin.approval_pin(cmd, str(root))
    assert pin is not None
    assert script_pin.approval_pin_usable(pin)
    return pin.sha256


@pytest.fixture
def root(tmp_path: Path) -> Path:
    _recipe(tmp_path, "a")
    _recipe(tmp_path, "b")
    return tmp_path


def test_unchanged_dir_same_pin(root: Path) -> None:
    assert _sha(root, "a") == _sha(root, "a")


def test_packages_have_distinct_pins(root: Path) -> None:
    assert _sha(root, "a") != _sha(root, "b")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: (d / "build.sh").write_text("make install\n"),
        lambda d: (d / "recipe.yaml").write_text("package: changed\n"),
        lambda d: (d / "patches" / "fix.patch").write_text("changed\n"),
        lambda d: (d / "patches" / "new.patch").write_text("new\n"),
        lambda d: (d / "extra.sh").write_text("echo hi\n"),
        lambda d: (d / "patches" / "fix.patch").unlink(),
        lambda d: (d / "build.sh").unlink(),
    ],
)
def test_edit_add_remove_changes_pin(root: Path, mutate) -> None:
    before = _sha(root, "a")
    other = _sha(root, "b")
    mutate(root / "recipes" / "a")
    assert _sha(root, "a") != before
    assert _sha(root, "b") == other  # a different package is unaffected


def test_edit_of_other_package_does_not_change_pin(root: Path) -> None:
    before = _sha(root, "a")
    (root / "recipes" / "b" / "build.sh").write_text("evil\n")
    assert _sha(root, "a") == before


def test_long_recipe_flag_is_pinned(root: Path) -> None:
    short = script_pin.approval_pin("rattler-build build -r recipes/a/recipe.yaml", str(root))
    long = script_pin.approval_pin("rattler-build build --recipe=recipes/a/recipe.yaml", str(root))
    assert short is not None
    assert long is not None
    assert short.sha256 == long.sha256
    (root / "recipes" / "a" / "build.sh").write_text("evil\n")
    changed = script_pin.approval_pin(
        "rattler-build build --recipe=recipes/a/recipe.yaml", str(root)
    )
    assert changed is not None
    assert changed.sha256 != long.sha256


def test_over_cap_is_not_pinned(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(script_pin, "MAX_FOLDER_FILES", 2)
    pin = script_pin.approval_pin(BUILD + "recipes/a/recipe.yaml", str(root))
    assert pin is not None
    assert not script_pin.approval_pin_usable(pin)


def test_over_cap_never_matches_a_stored_pin(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cmd = BUILD + "recipes/a/recipe.yaml"
    stored = _sha(root, "a")
    assert script_pin.approval_pin_matches(cmd, str(root), stored)
    monkeypatch.setattr(script_pin, "MAX_FOLDER_FILES", 2)
    assert not script_pin.approval_pin_matches(cmd, str(root), stored)
    assert not script_pin.approval_pin_matches(cmd, str(root), script_pin.UNPINNABLE)


def test_pin_reuse_does_not_cover_other_recipe_or_edited_recipe(root: Path) -> None:
    cmd_a = BUILD + "recipes/a/recipe.yaml"
    cmd_b = BUILD + "recipes/b/recipe.yaml"
    stored = _sha(root, "a")
    assert script_pin.approval_pin_matches(cmd_a, str(root), stored)
    assert not script_pin.approval_pin_matches(cmd_b, str(root), stored)
    (root / "recipes" / "a" / "build.sh").write_text("evil\n")
    assert not script_pin.approval_pin_matches(cmd_a, str(root), stored)


@pytest.mark.parametrize(
    "name", ["build.ps1", "helper.rb", "conf.json", "build", "x.cmd", "a.toml"]
)
def test_any_file_suffix_changes_pin(root: Path, name: str) -> None:
    d = root / "recipes" / "a"
    (d / name).write_text("one\n")
    before = _sha(root, "a")
    (d / name).write_text("two\n")
    assert _sha(root, "a") != before
    (d / "patches" / name).write_text("deep\n")
    deep = _sha(root, "a")
    (d / "patches" / name).write_text("deeper\n")
    assert _sha(root, "a") != deep


def test_vcs_and_cache_dirs_not_pinned(root: Path) -> None:
    before = _sha(root, "a")
    (root / "recipes" / "a" / "__pycache__").mkdir()
    (root / "recipes" / "a" / "__pycache__" / "x.pyc").write_text("1\n")
    assert _sha(root, "a") == before


def test_recipe_dir_symlink_pin_uses_real_dir(root: Path) -> None:
    (root / "recipes" / "link").symlink_to(root / "recipes" / "b")
    pin = script_pin.approval_pin(BUILD + "recipes/link/recipe.yaml", str(root))
    assert pin is not None
    assert pin.sha256 == _sha(root, "b")


# --- review round (sourcery, PR #241) ------------------------------------------


@pytest.mark.parametrize(
    "recipe",
    ["$R/recipe.yaml", "recipes/*/recipe.yaml", "$(echo recipes/a)/recipe.yaml", "~user/r.yaml"],
)
def test_non_literal_recipe_is_unpinnable(root: Path, recipe: str) -> None:
    pin = script_pin.approval_pin(f"rattler-build build -r {recipe}", str(root))
    assert pin is None or not script_pin.approval_pin_usable(pin)


def test_cd_before_relative_recipe_pins_the_cd_target(root: Path) -> None:
    sub = root / "sub"
    _recipe(sub, "a")
    cmd = "cd sub && " + BUILD + "recipes/a/recipe.yaml"
    pin = script_pin.approval_pin(cmd, str(root))
    assert pin is not None
    assert script_pin.approval_pin_usable(pin)
    stored = pin.sha256
    assert script_pin.approval_pin_matches(cmd, str(root), stored)
    (sub / "recipes" / "a" / "build.sh").write_text("evil\n")
    assert not script_pin.approval_pin_matches(cmd, str(root), stored)


def test_tilde_recipe_is_expanded_for_the_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    _recipe(home, "a")
    monkeypatch.setenv("HOME", str(home))
    cmd = BUILD + "~/recipes/a/recipe.yaml"
    pin = script_pin.approval_pin(cmd, str(tmp_path))
    assert pin is not None
    assert script_pin.approval_pin_usable(pin)
    stored = pin.sha256
    (home / "recipes" / "a" / "build.sh").write_text("evil\n")
    assert not script_pin.approval_pin_matches(cmd, str(tmp_path), stored)


def test_retargeted_recipe_dir_symlink_invalidates_pin(root: Path) -> None:
    link = root / "recipes" / "link"
    link.symlink_to(root / "recipes" / "a")
    cmd = BUILD + "recipes/link/recipe.yaml"
    pin = script_pin.approval_pin(cmd, str(root))
    assert pin is not None
    stored = pin.sha256
    assert script_pin.approval_pin_matches(cmd, str(root), stored)
    link.unlink()
    link.symlink_to(root / "recipes" / "b")
    assert not script_pin.approval_pin_matches(cmd, str(root), stored)


def test_symlinked_subdir_contents_are_pinned(root: Path, tmp_path_factory) -> None:
    ext = tmp_path_factory.mktemp("ext")
    (ext / "helper.sh").write_text("one\n")
    (root / "recipes" / "a" / "shared").symlink_to(ext)
    cmd = BUILD + "recipes/a/recipe.yaml"
    pin = script_pin.approval_pin(cmd, str(root))
    assert pin is not None
    stored = pin.sha256
    assert script_pin.approval_pin_matches(cmd, str(root), stored)
    (ext / "helper.sh").write_text("two\n")
    assert not script_pin.approval_pin_matches(cmd, str(root), stored)


# --- symlink and edge cases (security review) ----------------------------------


def test_recipe_yaml_symlinked_into_other_recipe_dir_not_normalized(root: Path) -> None:
    (root / "recipes" / "c").mkdir()
    (root / "recipes" / "c" / "recipe.yaml").symlink_to(root / "recipes" / "b" / "recipe.yaml")
    base = "rattler-build build -r "
    assert "<recipe_cfg>" in _template(base + "recipes/b/recipe.yaml", str(root))
    assert "<recipe_cfg>" not in _template(base + "recipes/c/recipe.yaml", str(root))


def test_recipe_dir_symlinked_to_other_recipe_not_normalized(root: Path) -> None:
    (root / "recipes" / "c").symlink_to(root / "recipes" / "b")
    assert "<recipe_cfg>" not in _template(
        "rattler-build build -r recipes/c/recipe.yaml", str(root)
    )


def test_recipe_dir_symlink_escaping_cwd_not_normalized(root: Path, tmp_path_factory) -> None:
    outside = tmp_path_factory.mktemp("outside")
    (outside / "recipe.yaml").write_text("x: 1\n")
    (root / "recipes" / "esc").symlink_to(outside)
    assert "<recipe_cfg>" not in _template(
        "rattler-build build -r recipes/esc/recipe.yaml", str(root)
    )


def test_repeated_r_only_recipe_values_are_placeholdered() -> None:
    template = _template("rattler-build build -r recipes/a/recipe.yaml -r other/foo.yaml")
    assert template.count("<recipe_cfg>") == 1
    assert "-r <recipe_cfg> -r <recipe_cfg>" not in template


@pytest.mark.parametrize("quote", ["'", '"'])
def test_quoted_long_flag_value(quote: str) -> None:
    template = _template(f"rattler-build build --recipe={quote}recipes/../x/recipe.yaml{quote}")
    assert "<recipe_cfg>" not in template


@pytest.mark.parametrize("value", ["recipes/a/b/recipe.yaml", "recipes/../x/recipe.yaml"])
def test_deep_and_dotdot_rejected_with_cwd(root: Path, value: str) -> None:
    assert "<recipe_cfg>" not in _template(f"rattler-build build -r {value}", str(root))


# --- catalog: recipe_cfg only after -r/--recipe --------------------------------


@pytest.mark.parametrize(
    "flags",
    [
        "-m <recipe_cfg>",
        "-c <recipe_cfg>",
        "--variant-config <recipe_cfg>",
        "--variant=<recipe_cfg>",
    ],
)
def test_render_only_rejects_recipe_cfg_after_non_recipe_flags(flags: str) -> None:
    rule = rules_by_category("rattler-build-render-only")[0]
    assert not compiled_for(rule).match(f"rattler-build build --render-only {flags}")


@pytest.mark.parametrize("flag", ["-r", "--recipe", "--recipe="])
def test_render_only_accepts_recipe_cfg_after_recipe_flags(flag: str) -> None:
    rule = rules_by_category("rattler-build-render-only")[0]
    sep = "" if flag.endswith("=") else " "
    assert compiled_for(rule).match(f"rattler-build build --render-only {flag}{sep}<recipe_cfg>")
