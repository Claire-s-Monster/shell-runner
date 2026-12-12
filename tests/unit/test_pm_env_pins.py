"""Issue #116 PR1: package-manager environment variables make a run non-durable."""

from __future__ import annotations

from pathlib import Path

import pytest

from shell_runner import script_pin

# One representative name per prefix, plus the exact names.
NON_DURABLE = [
    "UV_PYTHON",
    "UV_CACHE_DIR",
    "UV_INDEX_URL",
    "npm_config_script_shell",
    "npm_config_registry",
    "NPM_CONFIG_SCRIPT_SHELL",
    "Npm_Config_Node_Options",
    "YARN_RC_FILENAME",
    "PNPM_HOME",
    "PIP_INDEX_URL",
    "PIP_REQUIRE_VIRTUALENV",
    "COREPACK_HOME",
    "PIXI_PROJECT_MANIFEST",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
    "XDG_CONFIG_HOME",
]

# Display, verbosity and interactivity only; none can name a path, URL or script.
BENIGN = [
    "UV_NO_PROGRESS",
    "PIP_DISABLE_PIP_VERSION_CHECK",
    "PIP_NO_INPUT",
    "npm_config_loglevel",
    "NPM_CONFIG_LOGLEVEL",
]

# Not allowlisted: they can redirect code, so they stay non-durable.
STILL_NON_DURABLE = ["UV_FROZEN", "UV_OFFLINE", "PIP_QUIET", "PIXI_ENVIRONMENT", "UV_HTTP_TIMEOUT"]


@pytest.fixture(autouse=True)
def _script(tmp_path: Path) -> None:
    (tmp_path / "x.py").write_text("print('hi')\n")
    (tmp_path / "x.sh").write_text("echo hi\n")


def _forms(assignment: str) -> list[str]:
    return [
        f"{assignment} python ./x.py",
        f"env {assignment} python ./x.py",
        f"export {assignment}; python ./x.py",
        f"declare -x {assignment}; python ./x.py",
        f"find . -name '*.sh' -exec env {assignment} bash x.sh \\;",
    ]


def _non_durable(command: str, cwd: Path) -> list[str]:
    plan = script_pin.analyze(command, str(cwd))
    assert plan.unpinnable is False, command
    return plan.non_durable


@pytest.mark.parametrize("var", NON_DURABLE + STILL_NON_DURABLE)
def test_pm_var_is_loader_var(var: str) -> None:
    assert script_pin._is_loader_var(var)


@pytest.mark.parametrize("var", BENIGN)
def test_benign_var_is_not_loader_var(var: str) -> None:
    assert not script_pin._is_loader_var(var)


@pytest.mark.parametrize("var", NON_DURABLE)
def test_pm_var_forms_are_non_durable(tmp_path: Path, var: str) -> None:
    for command in _forms(f"{var}=./evil"):
        reasons = _non_durable(command, tmp_path)
        assert reasons, command
        assert var in " ".join(reasons), command


@pytest.mark.parametrize("var", NON_DURABLE)
def test_pm_var_via_xargs_env_is_recorded(tmp_path: Path, var: str) -> None:
    # `xargs env ... pixi run` is itself unpinnable; the env reason must still be recorded.
    (tmp_path / "pixi.toml").write_text("[project]\n")
    plan = script_pin.analyze(
        f"printf 'a\\n' | xargs env {var}=./evil pixi run test", str(tmp_path)
    )
    assert var in " ".join(plan.non_durable)


@pytest.mark.parametrize("var", BENIGN)
def test_benign_var_forms_stay_durable(tmp_path: Path, var: str) -> None:
    for command in _forms(f"{var}=1"):
        assert _non_durable(command, tmp_path) == [], command


def test_uv_env_file_with_pm_var_is_non_durable(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("UV_PYTHON=./evil\n")
    reasons = _non_durable("uv run --env-file .env x.py", tmp_path)
    assert "UV_PYTHON" in " ".join(reasons)


def test_read_into_pm_var_is_non_durable(tmp_path: Path) -> None:
    reasons = _non_durable("read -r UV_PYTHON; python ./x.py", tmp_path)
    assert "UV_PYTHON" in " ".join(reasons)
