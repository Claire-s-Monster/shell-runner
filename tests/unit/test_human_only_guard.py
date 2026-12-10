"""No production path can bypass the human-only decision check (#183).

The test suite patches ``peer_auth.human_approver`` (tests/conftest.py ``_human_peer``).
These guards make sure that seam is the only one, that nothing in ``src/`` can switch it
off, and that only the decision socket's protocol injects a peer verdict.
"""

from __future__ import annotations

import ast
import inspect
from pathlib import Path

from shell_runner import decide_server, peer_auth

SRC = Path(peer_auth.__file__).parent
SOURCES = {p.relative_to(SRC).as_posix(): p.read_text() for p in SRC.rglob("*.py")}
DECISION_ROUTES = (
    "approve_route",
    "revoke_script_approval_route",
    "revoke_deny_ban_route",
    "add_extra_path_dir_route",
    "revoke_extra_path_dir_route",
)


def test_human_approver_reads_no_environment() -> None:
    src = inspect.getsource(peer_auth.human_approver)
    assert "environ" not in src
    assert "getenv" not in src


def test_peer_scope_key_literal_only_in_peer_auth() -> None:
    holders = {name for name, text in SOURCES.items() if '"shell_runner.peer"' in text}
    assert holders == {"peer_auth.py"}


def test_only_decide_server_injects_a_verdict() -> None:
    holders = {
        name
        for name, text in SOURCES.items()
        if "PEER_SCOPE_KEY" in text and name != "peer_auth.py"
    }
    assert holders == {"decide_server.py"}
    # and it does so from the protocol's connection hook
    assert "peer_auth.identify(" in inspect.getsource(decide_server.PeerH11Protocol)


def test_no_test_switch_in_src() -> None:
    for name, text in SOURCES.items():
        assert "TEST_APPROVER" not in text, name
        assert "real_peer_auth" not in text, name


def test_nothing_imports_human_approver_by_name() -> None:
    """``from .peer_auth import human_approver`` would freeze the function at import."""
    for name, text in SOURCES.items():
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.ImportFrom) and (node.module or "").endswith("peer_auth"):
                assert "human_approver" not in {a.name for a in node.names}, name


def test_decision_routes_resolve_the_approver_from_the_peer() -> None:
    from shell_runner import server

    for route in DECISION_ROUTES:
        src = inspect.getsource(getattr(server, route))
        assert "_human_approver_or_403(request)" in src, route
        assert "is_primary_identity(req.approver_agent_id)" not in src, route
        assert "approved_by=req.approver_agent_id" not in src, route
    helper = inspect.getsource(server._human_approver_or_403)
    assert "peer_auth.human_approver(request.scope)" in helper
