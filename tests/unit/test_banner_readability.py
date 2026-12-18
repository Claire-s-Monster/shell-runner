"""Banner readability helpers (issue #192): /tmp path shortening, script-change notes and the
read-only file reader. Stdlib only; no GUI."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any

import pytest

from shell_runner import banner

SCRATCH = "/tmp/claude-1000/slug/0b8e1c5a-1111-2222-3333-444455556666/scratchpad/x.sh"


# --- shorten_tmp_paths ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"bash {SCRATCH}", "bash /tmp/…/scratchpad/x.sh"),
        (f"bash '{SCRATCH}' --flag", "bash '/tmp/…/scratchpad/x.sh' --flag"),
        (f'cat "{SCRATCH}"', 'cat "/tmp/…/scratchpad/x.sh"'),
        (f"OUT={SCRATCH} run", "OUT=/tmp/…/scratchpad/x.sh run"),
        ("run >/tmp/a/b/c/out.log", "run >/tmp/…/c/out.log"),
        ("run 2>>/var/tmp/a/b/c/err <//tmp/a/b/c/in", "run 2>>/var/tmp/…/c/err <//tmp/a/b/c/in"),
        ("cat </tmp/a/b/c/in>/tmp/a/b/c/out", "cat </tmp/…/c/in>/tmp/…/c/out"),
        (f"PATH=/bin:{SCRATCH}:/usr/bin x", "PATH=/bin:/tmp/…/scratchpad/x.sh:/usr/bin x"),
        ("ls /var/tmp/a/b/c/d.txt", "ls /var/tmp/…/c/d.txt"),
        ("cat /tmp/a/b/c", "cat /tmp/…/b/c"),
        ("cat /tmp/x.sh", "cat /tmp/x.sh"),  # short: left alone
        ("cat /tmp/dir/x.sh", "cat /tmp/dir/x.sh"),  # exactly two components
        ("cat /var/tmp/x", "cat /var/tmp/x"),
        ("cat /home/u/a/b/c/d.txt /usr/lib/x/y/z", "cat /home/u/a/b/c/d.txt /usr/lib/x/y/z"),
        ("echo /not/tmp/a/b/c", "echo /not/tmp/a/b/c"),  # /tmp must start the token
        ("echo x/tmp/a/b/c", "echo x/tmp/a/b/c"),
        ("echo hello", "echo hello"),
        ("", ""),
    ],
)
def test_shorten_tmp_paths(text: str, expected: str) -> None:
    assert banner.shorten_tmp_paths(text) == expected


def test_shorten_tmp_paths_handles_several_tokens() -> None:
    assert (
        banner.shorten_tmp_paths("diff /tmp/a/b/c/1.txt /tmp/a/b/c/2.txt")
        == "diff /tmp/…/c/1.txt /tmp/…/c/2.txt"
    )


# --- describe_script_change --------------------------------------------------------------


def _change(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "approval_id": 19,
        "approved_at": "2026-01-02T03:04:05",
        "changed": ["/w/bin/run.sh", "/w/lib/lib.sh"],
        "added": ["/w/new.sh"],
        "removed": [],
    }
    return {**base, **overrides}


def test_describe_script_change_short_names_basenames_and_counts_the_rest() -> None:
    short, _full = banner.describe_script_change(_change())  # lib.sh would not fit
    assert short == "script changed since #19: run.sh +2"


def test_describe_script_change_short_fits_when_small() -> None:
    short, _full = banner.describe_script_change(_change(changed=["/w/a.sh"], added=[]))
    assert short == "script changed since #19: a.sh"
    both, _ = banner.describe_script_change(_change(changed=["/w/a.sh", "/w/b.sh"], added=[]))
    assert both == "script changed since #19: a.sh, b.sh"  # all names fit, no "+N"


def test_describe_script_change_counts_added_and_removed() -> None:
    # a same-path sha256 difference: still "changed"; the added and removed files count in +N
    short, _ = banner.describe_script_change(
        _change(changed=["/a/0"], added=["/a/1", "/a/2"], removed=["/a/9", "/a/8"])
    )
    assert short == "script changed since #19: 0, 1, 2 +2"


def test_a_different_script_under_the_same_template_is_not_called_changed() -> None:
    short, full = banner.describe_script_change(
        _change(changed=[], added=["/w/b.sh"], removed=["/w/a.sh"])
    )
    assert short == "different script than #19: b.sh"  # the full form would exceed the cap
    assert "changed" not in short
    lines = full.splitlines()
    assert lines[0] == "Different script than approval #19 (approved 2026-01-02T03:04:05)"
    # the tooltip has room for the unabridged note
    assert lines[1] == "different script than #19: b.sh (approved: a.sh)"
    assert lines[2:] == ["added:", "  /w/b.sh", "removed:", "  /w/a.sh"]


@pytest.mark.parametrize(
    ("approval_id", "added", "removed", "expected"),
    [
        (
            1,
            ["/w/b.sh"],
            ["/w/a.sh"],
            "different script than #1: b.sh",
        ),  # "(approved: a.sh)" no fit
        (19, ["/w/b.sh", "/w/c.sh"], [], "different script than #19: b.sh +1"),
        (19, [], ["/w/a.sh"], "different script than #19 (1 files)"),
        (1, [], ["/w/a.sh"], "different script than #1 (1 files)"),
        (19, ["/w/" + "n" * 60], ["/w/a.sh"], "different script than #19 (2 files)"),
        (123456789012345, ["/w/b.sh"], [], "different script (1 files)"),
    ],
)
def test_the_different_script_note_is_bounded_and_uses_basenames(
    approval_id: int, added: list[str], removed: list[str], expected: str
) -> None:
    short, _ = banner.describe_script_change(
        _change(approval_id=approval_id, changed=[], added=added, removed=removed)
    )
    assert short == expected
    assert len(short) <= banner.NOTE_MAX_CHARS


def test_a_mixed_change_says_changed_and_names_the_new_path() -> None:
    short, _ = banner.describe_script_change(
        _change(changed=["/w/a.sh"], added=["/w/b.sh"], removed=["/w/c.sh"])
    )
    # "changed", never "different script"; the new b.sh and the removed c.sh count in +2
    assert short == "script changed since #19: a.sh +2"
    tiny, _ = banner.describe_script_change(
        _change(changed=["/w/a"], added=["/w/b"], removed=["/w/c"])
    )
    assert tiny == "script changed since #19: a, b +1"  # the new path is named when it fits


def test_a_removed_only_change_is_a_different_script() -> None:
    short, _ = banner.describe_script_change(_change(changed=[], added=[], removed=["/a/9"]))
    assert short == "different script than #19 (1 files)"


# --- script_pin_lines (issue #227) -------------------------------------------------------


def test_script_pin_lines_show_each_file_with_its_own_short_sha() -> None:
    sha_a, sha_b = "a" * 64, "b" * 64
    lines, hover = banner.script_pin_lines({"/w/a.sh": sha_a, "/w/b.sh": sha_b})
    assert lines == [f"/w/a.sh  sha256 {'a' * 12}", f"/w/b.sh  sha256 {'b' * 12}"]
    assert hover == [f"/w/a.sh  sha256 {sha_a}", f"/w/b.sh  sha256 {sha_b}"]  # full digests


def test_script_pin_lines_are_capped_and_count_the_rest() -> None:
    pins = {f"/w/{i:02}.sh": "c" * 64 for i in range(banner.MAX_PIN_LINES + 3)}
    lines, hover = banner.script_pin_lines(pins, omitted=4)
    assert len(lines) == banner.MAX_PIN_LINES + 1 == len(hover)
    assert lines[-1] == "+7 more"  # 3 beyond the cap + 4 the server left out


def test_the_folder_pin_note_names_only_what_is_pinned() -> None:
    note = banner.FOLDER_PIN_NOTE
    assert "same-type sibling files" in note and "files it loads" in note
    assert "other files in the folder are not pinned" in note
    assert "any edited" not in note


def test_script_pin_lines_label_an_absent_pin_and_never_call_it_a_digest() -> None:
    lines, hover = banner.script_pin_lines({"/w/gone.sh": "missing", "/w/a.sh": "a" * 64})
    assert lines[0] == "/w/gone.sh  pinned absent" and hover[0] == "/w/gone.sh  pinned absent"
    assert lines[1] == f"/w/a.sh  sha256 {'a' * 12}"


def test_script_pin_lines_keep_symlink_targets_out_of_the_digests_and_the_cap() -> None:
    pins = {f"/w/{i:02}.sh": "c" * 64 for i in range(banner.MAX_PIN_LINES)}
    pins["symlink:/w/link.sh"] = "/w/real.sh"
    lines, _ = banner.script_pin_lines(pins, links={"/w/other": "/w/t.sh"})
    assert not any("symlink:" in line or "real.sh" in line for line in lines)  # not a digest
    assert lines[-1] == "link /w/other -> /w/t.sh"
    assert sum(line.startswith("/w/") for line in lines) == banner.MAX_PIN_LINES  # none hidden


def test_a_row_carries_links_and_the_folder_digest_and_drops_garbage() -> None:
    raw = _raw(script_links={"/w/l": "/w/a.sh", "rel": 3}, script_pin_sha256="d" * 64)
    row = banner._row(raw, resolve=False)
    assert row.script_links == {"/w/l": "/w/a.sh"}
    assert row.script_pin_sha256 == "d" * 64
    bare = banner._row(_raw(script_links="x", script_pin_sha256=5), resolve=False)
    assert bare.script_links == {} and bare.script_pin_sha256 == ""


def test_describe_script_change_counts_and_marks_server_truncated_paths() -> None:
    change = _change(changed=[], added=["/w/b.sh"], removed=["/w/a.sh"], omitted=40)
    short, tip = banner.describe_script_change(change)
    assert "(42 files)" in short
    assert "+40 more" in tip and "not listed" in tip


def test_describe_script_change_when_no_name_fits_it_counts_files() -> None:
    short, _ = banner.describe_script_change(_change(changed=["/w/" + "n" * 200]))
    assert short == "script changed since #19 (2 files)"  # the long name and new.sh


def test_describe_script_change_with_an_overlong_prefix_is_the_bare_count() -> None:
    short, _ = banner.describe_script_change(_change(approval_id=123456789012345, changed=["/a/x"]))
    assert short == "script changed (2 files)"


@pytest.mark.parametrize(
    "names",
    [[], ["a.sh"], ["run.sh", "lib.sh"], ["x" * 30], ["a" * 12, "b" * 12, "c.sh"], ["q"] * 9],
)
@pytest.mark.parametrize("approval_id", [1, 19, 123456789012345])
def test_describe_script_change_short_never_cuts_a_name_or_overflows(
    names: list[str], approval_id: int
) -> None:
    change = _change(
        approval_id=approval_id, changed=[f"/w/{n}" for n in names], added=[], removed=["/w/gone"]
    )
    short, _ = banner.describe_script_change(change)
    assert "…" not in short
    assert len(short) <= banner.NOTE_MAX_CHARS
    listed = short.partition(": ")[2].rsplit(" +", 1)[0] if ": " in short else ""
    assert all(part in names for part in listed.split(", ") if part)


def test_describe_script_change_full_lists_paths_id_and_date() -> None:
    _short, full = banner.describe_script_change(_change(removed=["/w/gone.sh"]))
    lines = full.splitlines()
    assert lines[0] == "Script differs from approval #19 (approved 2026-01-02T03:04:05)"
    assert lines[1:] == [
        "changed:",
        "  /w/bin/run.sh",
        "  /w/lib/lib.sh",
        "added:",
        "  /w/new.sh",
        "removed:",
        "  /w/gone.sh",
    ]


# --- read_for_viewer ---------------------------------------------------------------------


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_a_regular_file_is_read_and_matches_its_pin(tmp_path: Path) -> None:
    path = tmp_path / "s.sh"
    path.write_bytes(b"echo hi\n")
    text, sha, status = banner.read_for_viewer(str(path), _sha(b"echo hi\n"))
    assert text == "echo hi\n"
    assert sha == _sha(b"echo hi\n")
    assert status == f"sha256 {sha} · matches the prompt's pin"  # the full digest


def test_a_different_pin_is_reported_as_changed(tmp_path: Path) -> None:
    path = tmp_path / "s.sh"
    path.write_bytes(b"echo hi\n")
    _text, sha, status = banner.read_for_viewer(str(path), "0" * 64)
    assert status == f"sha256 {sha} · CHANGED since the prompt was raised"


@pytest.mark.parametrize("data", [b"ok \xff\xfe\n", b"\x89PNG\r\n\x1a\n\x01\x02", b"a\x07b\x01c"])
def test_binary_without_a_nul_byte_is_refused(tmp_path: Path, data: bytes) -> None:
    path = tmp_path / "s.bin"
    path.write_bytes(data)
    text, sha, _status = banner.read_for_viewer(str(path), None)
    assert text == "binary file, not shown"
    assert sha == _sha(data)


def test_utf8_text_with_tabs_and_escapes_is_shown(tmp_path: Path) -> None:
    path = tmp_path / "s.sh"
    path.write_text("é\ttab\n\x1b[0m\n", encoding="utf-8")
    text, _sha_hex, _status = banner.read_for_viewer(str(path), None)
    assert text == "é\ttab\n\x1b[0m\n"


def test_a_cap_cutting_a_multibyte_character_is_still_text(tmp_path: Path) -> None:
    path = tmp_path / "big.txt"
    data = b"a" * (banner.VIEWER_MAX_BYTES - 1) + "é".encode() + b"tail"
    path.write_bytes(data)
    text, _sha_hex, _status = banner.read_for_viewer(str(path), None)
    assert text.startswith("a" * 100)
    assert "truncated" in text


def test_a_replaced_parent_directory_symlink_is_refused(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    (real / "s.sh").write_text("secret\n")
    (tmp_path / "dir").symlink_to(real, target_is_directory=True)
    text, sha, status = banner.read_for_viewer(str(tmp_path / "dir" / "s.sh"), None)
    assert (text, sha) == ("", "")
    assert status.startswith("cannot open")


@pytest.mark.parametrize("path", ["rel/s.sh", "/", "", "/tmp/../etc/passwd"])
def test_non_plain_paths_are_refused(path: str) -> None:
    text, sha, status = banner.read_for_viewer(path, None)
    assert (text, sha) == ("", "")
    assert status.startswith("cannot open")


def test_a_symlink_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "real.sh"
    target.write_text("secret\n")
    link = tmp_path / "link.sh"
    link.symlink_to(target)
    text, sha, status = banner.read_for_viewer(str(link), None)
    assert (text, sha) == ("", "")
    assert status.startswith("cannot open")


def test_a_fifo_is_refused_without_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    text, sha, status = banner.read_for_viewer(str(fifo), None)
    assert (text, sha) == ("", "")
    assert "not a regular file" in status


def test_a_directory_is_refused(tmp_path: Path) -> None:
    text, sha, status = banner.read_for_viewer(str(tmp_path), None)
    assert (text, sha) == ("", "")
    assert "not a regular file" in status


def test_a_missing_file_is_a_status_not_an_exception(tmp_path: Path) -> None:
    text, sha, status = banner.read_for_viewer(str(tmp_path / "nope.sh"), "x")
    assert (text, sha) == ("", "")
    assert status.startswith("cannot open")


def test_a_binary_file_is_not_shown(tmp_path: Path) -> None:
    path = tmp_path / "b.bin"
    data = b"\x7fELF\x00\x01\x02"
    path.write_bytes(data)
    text, sha, status = banner.read_for_viewer(str(path), _sha(data))
    assert text == "binary file, not shown"
    assert sha == _sha(data)
    assert "matches the prompt's pin" in status


def test_an_oversize_file_is_truncated_and_hashed_as_read(tmp_path: Path) -> None:
    path = tmp_path / "big.txt"
    data = b"a" * (banner.VIEWER_MAX_BYTES + 100)
    path.write_bytes(data)
    text, sha, status = banner.read_for_viewer(str(path), _sha(data))
    assert sha == _sha(data[: banner.VIEWER_MAX_BYTES])
    assert text.startswith("a" * 100)
    assert "truncated" in text
    assert len(text) < banner.VIEWER_MAX_BYTES + 200
    assert "first 512 KiB only" in status
    assert "matches" not in status


def test_a_file_of_exactly_the_cap_is_not_truncated(tmp_path: Path) -> None:
    path = tmp_path / "edge.txt"
    data = b"b" * banner.VIEWER_MAX_BYTES
    path.write_bytes(data)
    text, sha, status = banner.read_for_viewer(str(path), _sha(data))
    assert text == data.decode()
    assert "matches the prompt's pin" in status


# --- _row --------------------------------------------------------------------------------


def _raw(**extra: Any) -> dict[str, Any]:
    return {
        "id": "p1",
        "raw_cmd": f"bash {SCRATCH}",
        "command_tier": 3,
        "normalized_template": "bash <cwd_path>",
        **extra,
    }


def test_a_row_shortens_the_display_command_but_keeps_the_command_full() -> None:
    row = banner._row(_raw(), resolve=False)
    assert row is not None
    assert row.command == f"bash {SCRATCH}"
    assert row.display_command == "bash /tmp/…/scratchpad/x.sh"


def test_a_row_carries_the_script_pins_and_change() -> None:
    change = {
        "approval_id": 7,
        "approved_at": "2026-01-01",
        "changed": ["/w/a.sh"],
        "added": [],
        "removed": ["/w/b.sh"],
    }
    row = banner._row(_raw(script_pins={"/w/a.sh": "1" * 64}, script_change=change), resolve=False)
    assert row is not None
    assert row.script_pins == {"/w/a.sh": "1" * 64}
    assert row.script_change == {**change, "old_sha256": {}, "new_sha256": {}}


def test_a_row_carries_both_hashes_and_the_omitted_count() -> None:
    change = {
        "approval_id": 7,
        "changed": ["/w/a.sh"],
        "old_sha256": {"/w/a.sh": "a" * 64},
        "new_sha256": {"/w/a.sh": "b" * 64, "bad": 3},
    }
    row = banner._row(_raw(script_change=change, script_pins_omitted=5), resolve=False)
    assert row is not None
    assert row.script_change is not None
    assert row.script_change["old_sha256"] == {"/w/a.sh": "a" * 64}
    assert row.script_change["new_sha256"] == {"/w/a.sh": "b" * 64}
    assert row.script_pins_omitted == 5
    _short, tip = banner.describe_script_change(row.script_change)
    assert f"    sha256 {'a' * 64} -> {'b' * 64}" in tip.splitlines()
    plain = banner._row(_raw(script_pins_omitted=-2), resolve=False)
    assert plain is not None
    assert plain.script_pins_omitted == 0


def test_a_row_without_the_new_fields_has_empty_defaults() -> None:
    row = banner._row(_raw(), resolve=False)
    assert row is not None
    assert row.script_pins == {}
    assert row.script_change is None


@pytest.mark.parametrize(
    "bad",
    [
        "nope",
        {"approval_id": "7", "changed": ["/a"]},
        {"approval_id": True, "changed": ["/a"]},
        {"approval_id": 7, "changed": [], "added": [], "removed": []},
    ],
)
def test_a_malformed_or_empty_script_change_is_dropped(bad: Any) -> None:
    row = banner._row(_raw(script_change=bad), resolve=False)
    assert row is not None
    assert row.script_change is None


def test_malformed_script_pins_are_dropped() -> None:
    row = banner._row(_raw(script_pins={"rel.sh": "1", "/ok.sh": "2", "/n.sh": 3}), resolve=False)
    assert row is not None
    assert row.script_pins == {"/ok.sh": "2"}
    assert banner._row(_raw(script_pins=["x"]), resolve=False).script_pins == {}  # type: ignore[union-attr]
