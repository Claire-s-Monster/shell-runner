"""df is read-only: long options classify T1 (fs-read); redirection/chaining does not."""

import pytest

from shell_runner.catalog import Tier
from shell_runner.classifier import classify

CWD = "/home/test/work"
ENV = {"HOME": "/home/test"}
AGENT = "focused-ghc-ci-analyzer"


@pytest.mark.parametrize(
    "raw",
    [
        "df",
        "df -h",
        "df -h /tmp",
        "df -h --output=pcent,avail /home/memento/x",
        "df --total -h",
        "df --si",
        "df --type=ext4",
        "df --exclude-type=tmpfs -h",
        "df --block-size=1M /tmp",
        "df -B 1M /tmp/x",
        "df -h 2>&1",
    ],
)
def test_df_is_t1(raw):
    r = classify(raw, CWD, AGENT, env=ENV)
    assert r.command_tier == Tier.AUTO_LOG, f"{raw!r}: {r.decision_path}"


@pytest.mark.parametrize(
    "raw",
    [
        "df -h > /tmp/out",
        "df -h >> /tmp/out",
        "df -h; rm -rf x",
        "df -h && rm x",
        "df -h | tee f",
        "df $(echo /tmp)",
        "df `echo /tmp`",
        "df -h < /tmp/in",
        "df --files0-from=/home/memento/list",
        "df --sync -h",
    ],
)
def test_df_with_redirection_or_chaining_is_not_t1(raw):
    r = classify(raw, CWD, AGENT, env=ENV)
    assert r.command_tier != Tier.AUTO_LOG, f"{raw!r}: {r.decision_path}"
