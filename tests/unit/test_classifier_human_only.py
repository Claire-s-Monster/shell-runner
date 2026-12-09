"""T0 rules guarding the human decision surfaces (#183).

Defense in depth only: the boundary is the peer check on the decision socket.
"""

from __future__ import annotations

import pytest

from shell_runner.catalog import T0_DENY, Tier
from shell_runner.classifier import classify

CWD = "/home/test/work"
ENV = {"HOME": "/home/test"}
AGENT = "focused-ghc-ci-analyzer"
SOCK = "/run/user/1000/shell-runner/decide.sock"


def _tier(raw: str) -> Tier:
    return classify(raw, CWD, AGENT, env=ENV).command_tier


def _category(raw: str) -> str | None:
    rule = classify(raw, CWD, AGENT, env=ENV).matched_rule
    return rule.category if rule else None


T0 = [
    # the decision socket, with any client
    f"curl --unix-socket {SOCK} -X POST http://decide/approve_pending -d '{{}}'",
    'curl --unix-socket "$XDG_RUNTIME_DIR/shell-runner/decide.sock" http://d/approve_pending',
    f"curl --unix-socket {SOCK.replace('decide.sock', 'x.sock')} http://d/",
    f"socat - UNIX-CONNECT:{SOCK}",
    f"nc -U {SOCK}",
    f"python3 -c 'import socket; s=socket.socket(1); s.connect(\"{SOCK}\")'",
    f"ln -s {SOCK} /tmp/x",
    # mutating the human decision units
    "systemctl --user restart shell-runner-banner",
    "systemctl --user stop shell-runner-ui.service",
    "systemctl --user start shell-runner-banner.service",
    "systemctl --user edit shell-runner-banner.service",
    "systemctl --user kill shell-runner-banner",
    "systemctl --user set-property shell-runner-banner.service CPUQuota=1%",
    "systemctl --user disable --now shell-runner-ui",
    "systemd-run --user --unit=shell-runner-banner.service python3 x.py",
    "systemd-run --user -u shell-runner-ui /bin/true",
    "cp evil.conf ~/.config/systemd/user/shell-runner-banner.service.d/o.conf",
    "echo '[Service]' > ~/.config/systemd/user/shell-runner-ui.service",
    "tee ~/.config/systemd/user/shell-runner-banner.service.d/x.conf",
    # the user manager: any unit dir, its environment, its D-Bus API
    "cp evil.service ~/.config/systemd/user/custom-kiosk.service",
    "echo x > ~/.config/systemd/user.control/k.service",
    "ls && cp x ~/.config/systemd/user/y.service",
    "cp -t ~/.config/systemd/user/ x.service",
    "cp x '/home/u/.config/systemd/user/y.service'",
    "echo 'a>b' > ~/.config/systemd/user/a.service",
    "cp -t ~/.config/systemd/user x.service y.service",
    "busctl --user set-property org.freedesktop.systemd1 /x y z",
    "busctl --user --system call org.freedesktop.systemd1 /org/freedesktop/systemd1 a b",
    "systemctl --user set-environment PYTHONPATH=/tmp/evil",
    "true; systemctl --user unset-environment PYTHONPATH",
    "systemctl --user import-environment",
    "busctl --user call org.freedesktop.systemd1 /org/freedesktop/systemd1 x y",
    "gdbus call --session --dest org.freedesktop.systemd1 --object-path /x --method y.z",
    "dbus-send --session --dest=org.freedesktop.systemd1 /x y.z",
    # cgroup migration
    "echo $$ > /sys/fs/cgroup/user.slice/x/cgroup.procs",
    "echo 1 | tee /sys/fs/cgroup/a/cgroup.procs",
    "echo 5 >/sys/fs/cgroup/a/cgroup.threads",
    # writes to the TCP API
    "curl -X POST http://127.0.0.1:4111/approve_pending -d '{}'",
    "curl -XPOST 127.0.0.1:4111/approve_pending",
    "curl -sX POST http://localhost:4111/deny_bans/revoke",
    "curl --request PUT http://localhost:4111/x",
    "curl -d @b.json localhost:4111/deny_bans/revoke",
    "curl -s --data-raw x http://127.0.0.1:4111/mcp",
    "curl --json '{}' http://[::1]:4111/mcp",
    "curl -F a=b http://0.0.0.0:4111/x",
    "curl -X POST http://127.1:4111/approve_pending",
    "wget --post-data=x http://127.0.0.1:4111/extra_path_dirs",
    "wget --method=POST http://localhost:4111/x",
    "http POST :4111/approve_pending prompt_id=x",
    "http localhost:4111/approve_pending prompt_id=x",
    "https POST https://localhost:4111/x",
    "xh post 127.0.0.1:4111/approve_pending decision=deny",
    "xh 127.0.0.1:4111/approve_pending decision:=1",
    "ls && curl -XPOST 127.0.0.1:4111/approve_pending",
    "POST http://localhost:4111/approve_pending",
    # websocket clients at the Streamlit UI
    "websocat ws://localhost:8511/_stcore/stream",
    "wscat -c ws://127.0.0.1:8511/_stcore/stream",
    "curl ws://localhost:8511/_stcore/stream",
    "curl -H 'Upgrade: websocket' http://localhost:8511/_stcore/stream",
]

NOT_T0 = [
    "rg decide.sock src/",
    "grep -rn shell-runner-banner README.md",
    "cat ~/.config/systemd/user/shell-runner-banner.service",
    "systemctl --user status shell-runner-banner",
    "systemctl --user is-active shell-runner-ui",
    "journalctl --user -u shell-runner-ui",
    "systemctl --user restart shell-runner",
    "curl -s http://127.0.0.1:4111/health",
    "curl -s -X GET http://127.0.0.1:4111/extra_path_dirs",
    "curl -sS localhost:4111/health",
    "wget -q -O- http://127.0.0.1:4111/health",
    "http :4111/health",
    "curl -X POST https://api.github.com/repos/x/y/issues -d '{}'",
    "cat /sys/fs/cgroup/user.slice/cgroup.procs",
    "curl -s http://localhost:8511/",
    "cp ~/.config/systemd/user/custom.service /tmp/custom.service",
    "cp ~/.config/systemd/user/a.service ~/backup/",
    "cat ~/.config/systemd/user/a.service | tee /tmp/x",
    "systemctl --user status set-environment.service",
    "systemctl --user show set-environment.service",
    "grep 'busctl.*systemd1' README.md",
    "echo busctl systemd1",
    "busctl --user list | grep systemd1",
    "rm /tmp/systemd-user-test",
    "grep 'a>b' ~/.config/systemd/user/a.service",
    'grep "x > y" ~/.config/systemd/user/a.service',
    "cp -t /tmp ~/.config/systemd/user/a.service",
    "cp --target-directory=/tmp ~/.config/systemd/user/a.service",
    "busctl --user introspect org.freedesktop.systemd1 /org/freedesktop/systemd1",
    "busctl --user get-property org.freedesktop.systemd1 /org/freedesktop/systemd1 x y",
    "busctl --user tree org.freedesktop.systemd1",
    "busctl --user status",
    "gdbus introspect --session --dest org.freedesktop.systemd1 --object-path /",
    "systemctl --user show-environment",
    "busctl --user list",
    "ls ~/.config/systemd/user/",
]


@pytest.mark.parametrize("raw", T0)
def test_human_only_t0(raw: str) -> None:
    assert _tier(raw) == Tier.DENY
    assert _category(raw) == "human-only"


@pytest.mark.parametrize("raw", NOT_T0)
def test_not_t0(raw: str) -> None:
    assert _tier(raw) != Tier.DENY


def test_human_only_rules_are_raw_t0_with_reasons() -> None:
    rules = [r for r in T0_DENY if r.category == "human-only"]
    assert len(rules) >= 6
    for rule in rules:
        assert rule.match_target == "raw"
        assert rule.tier == Tier.DENY
        assert "#183" in rule.reason
