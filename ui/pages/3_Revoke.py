"""Revoke page — lift deny bans, script approvals and trusted PATH dirs."""
# ruff: noqa: N999  # Streamlit derives page order/title from the numeric-prefixed file name

import streamlit as st

from ui.data import (
    FOLDER_PIN_NOTE,
    decision_error_detail,
    list_deny_bans,
    list_extra_path_dirs,
    list_script_approvals,
    literal,
    revoke_deny_ban,
    revoke_extra_path_dir,
    revoke_script_approval,
    script_pin_lines,
)

hcol1, hcol2 = st.columns([4, 1])
with hcol1:
    st.title("Revoke")
with hcol2:
    if st.button("🔄 Refresh list", use_container_width=True):
        st.rerun()

st.caption("Revokes go over the decision socket; they work only under shell-runner-ui.service.")


MAX_ROWS = 200  # newest rows only: keeps the page responsive when the lists grow


def _act(fn, *args, label):
    try:
        fn(*args)
    except Exception as exc:  # noqa: BLE001
        st.error(f"Failed: {decision_error_detail(exc)}")
        return
    st.toast(f"revoked {label}", icon="✅")
    st.rerun()  # outside the try: it raises Streamlit's control-flow exception


def _load(fn):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001
        st.error(f"Cannot list: {exc}")
        return None


def _cap(rows):
    """The newest MAX_ROWS rows (lists arrive newest first), with a note when truncated."""
    if rows is not None and len(rows) > MAX_ROWS:
        st.caption(f"Showing the newest {MAX_ROWS} of {len(rows)}.")
        return rows[:MAX_ROWS]
    return rows


st.subheader("Deny bans")
bans = _cap(_load(lambda: list_deny_bans(limit=MAX_ROWS)))
if bans is not None and not bans:
    st.info("None.")
for ban in bans or []:
    key = ban["command_key"]
    with st.container(border=True):
        left, right = st.columns([4, 1])
        with left:
            st.code(ban.get("command", ""), language="bash")
            st.caption(
                f"denied {ban.get('denied_at', '?')} · by {ban.get('denied_by') or '?'} · "
                f"cwd {ban.get('cwd') or '?'}"
            )
        with right:
            if st.button("Revoke", key=f"revoke_ban_{key}"):
                _act(revoke_deny_ban, key, ban.get("prompt_id"), label="deny ban")

st.subheader("Script approvals")
approvals = _cap(_load(list_script_approvals))
if approvals is not None and not approvals:
    st.info("None.")
for appr in approvals or []:
    aid = appr["id"]
    with st.container(border=True):
        left, right = st.columns([4, 1])
        with left:
            st.code(appr.get("template", ""), language="bash")
            if not appr.get("active", True):
                st.caption("⚠ INACTIVE: its source prompt was re-decided; this rule is not")
                st.caption("enforced. Revoking only tidies the stale row.")
            st.caption(
                f"id {aid} · approved {literal(appr.get('created_at', '?'))} · "
                f"by {literal(appr.get('approved_by') or '?')} · "
                f"folder pin digest {literal(appr.get('sha256', '?'))}"
            )
            pin_lines, pin_hover = script_pin_lines(
                appr.get("pins") or dict.fromkeys(appr.get("paths") or [], "?"),
                appr.get("pins_omitted") or 0,
                appr.get("links") or None,
            )
            for line in pin_lines:
                st.caption(line, help="\n".join(pin_hover))
            st.caption(FOLDER_PIN_NOTE)
        with right:
            reason = st.text_input("Reason (optional)", key=f"reason_script_{aid}")
            if st.button("Revoke", key=f"revoke_script_{aid}"):
                _act(revoke_script_approval, aid, reason, label=f"script approval {aid}")

st.subheader("Trusted PATH dirs")
dirs = _cap(_load(list_extra_path_dirs))
if dirs is not None and not dirs:
    st.info("None.")
for d in dirs or []:
    did = d["id"]
    with st.container(border=True):
        left, right = st.columns([4, 1])
        with left:
            st.code(d.get("path", ""), language="text")
            st.caption(
                f"id {did} · added {d.get('added_at', '?')} · by {d.get('added_by') or '?'} · "
                f"reason {d.get('reason') or '-'}"
            )
        with right:
            reason = st.text_input("Reason (optional)", key=f"reason_dir_{did}")
            if st.button("Revoke", key=f"revoke_dir_{did}"):
                _act(revoke_extra_path_dir, did, reason, label=f"PATH dir {did}")
