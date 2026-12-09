"""Agent-facing guidance: agents raise prompts and wait; humans decide (#183)."""

from __future__ import annotations

import pytest

from shell_runner import server as srv
from shell_runner.mcp_wrapper import TOOLS

FORBIDDEN = (
    "A primary session may",
    "from a primary session",
    "self-reported",
    "via shell_approve_pending",
    "Token from shell_approve_pending",
    "PRIMARY SESSION ONLY",
)


def _texts() -> list[str]:
    texts = [srv._prompt_next_steps("p1"), srv._prompt_next_steps("p1", drop_old_token=True)]
    texts += list(srv._WAIT_NEXT_STEPS.values())
    for name, meta in TOOLS.items():
        texts.append(f"{name}: {meta['description']}")
        texts.extend(f"{name}.{k}: {v}" for k, v in _descriptions(meta["schema"]))
    return texts


def _descriptions(schema: dict) -> list[tuple[str, str]]:
    out = []
    for key, prop in schema.get("properties", {}).items():
        if isinstance(prop, dict) and "description" in prop:
            out.append((key, prop["description"]))
    return out


@pytest.mark.parametrize("phrase", FORBIDDEN)
def test_no_agent_approval_guidance_left(phrase: str) -> None:
    offenders = [t for t in _texts() if phrase in t]
    assert offenders == []


@pytest.mark.parametrize(
    "tool", ["shell_approve_pending", "shell_revoke_script_approval", "shell_revoke_extra_path_dir"]
)
def test_human_only_tools_say_so(tool: str) -> None:
    meta = TOOLS[tool]
    assert meta["description"].startswith("HUMAN-ONLY")
    assert "approver_agent_id" not in meta["schema"].get("required", [])


def test_approve_token_points_at_shell_wait() -> None:
    desc = TOOLS["shell_execute"]["schema"]["properties"]["approve_token"]["description"]
    assert "shell_wait" in desc


def test_prompt_next_steps_keep_the_token_path() -> None:
    steps = srv._prompt_next_steps("p1")
    assert "desktop banner" in steps
    assert "shell_wait(prompt_id='p1'" in steps
    assert "approve_token" in steps
