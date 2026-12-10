"""Human decision-surface approver ids are reserved: agents cannot execute as them (#183)."""

from __future__ import annotations

import pytest

from shell_runner.catalog import Tier
from shell_runner.classifier import (
    classify,
    denial_reason,
    is_reserved_primary_id,
    lookup_agent_cap,
)


@pytest.mark.parametrize("agent_id", ["banner", "ui", " Banner ", "UI", "primary", ""])
def test_reserved_ids_have_deny_cap(agent_id: str) -> None:
    assert is_reserved_primary_id(agent_id)
    assert lookup_agent_cap(agent_id) == Tier.DENY


@pytest.mark.parametrize("agent_id", ["banner-bot", "ui2", "focused-code-modifier"])
def test_other_ids_are_not_reserved(agent_id: str) -> None:
    assert not is_reserved_primary_id(agent_id)


def test_configured_surface_id_is_reserved(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SHELL_RUNNER_DECIDE_UNITS", "kiosk.service=kiosk")
    assert is_reserved_primary_id("kiosk")


def test_executing_as_banner_is_denied() -> None:
    result = classify("ls", "/tmp", "banner")
    assert result.tier == Tier.DENY
    assert "human decision surface" in denial_reason(
        result.command_tier, result.matched_rule, "banner"
    )
