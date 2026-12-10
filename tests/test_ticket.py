"""Exercise the ticket format through the local CLI."""

import os

import pytest

from logsieve.cli import main


def test_ticket_timeline_is_redacted_bounded_and_separate_from_cause(tmp_path, capsys):
    early = tmp_path / "synthetic-early.log"
    late = tmp_path / "synthetic-late.log"
    early.write_text("2026-10-21T08:01:05Z ERROR Windows Update failed with 0x8024402C at laptop.northwind.example\n", encoding="utf-8")
    late.write_text("".join(
        f"2026-10-21T08:02:{i:02}Z ERROR recurring download failure\n"
        for i in range(7)
    ), encoding="utf-8")
    assert main(["diagnose", str(late), str(early), "--format", "ticket", "--timeline-limit", "0", "--fail-on", "error"]) == 4
    stdout = capsys.readouterr().out
    assert stdout.startswith("logsieve ticket summary\nObserved: 8 events (8 error or critical).")
    assert stdout.index("synthetic-early.log") < stdout.index("synthetic-late.log")
    chronology, hypothesis = stdout.split("Possible cause (not confirmed):")
    assert chronology.count(" | error | ") == 6
    assert "2 further error events omitted" in chronology
    assert "0x8024402C" in chronology
    assert "wu-name-not-resolved" in hypothesis
    assert "laptop.northwind.example" not in stdout
    assert "LS_HOST_" in chronology


def test_ticket_writes_plain_text_in_directory_and_does_not_change_default_format(tmp_path, capsys):
    log = tmp_path / "synthetic.log"
    log.write_text("2026-10-21T08:01:05Z INFO Synthetic startup complete\n", encoding="utf-8")
    out = tmp_path / "out"
    assert main(["diagnose", str(log), "--format", "ticket", "--output", str(out)]) == 0
    assert capsys.readouterr().out == ""
    assert {p.name for p in out.iterdir()} == {"ticket.txt"}
    words = (out / "ticket.txt").read_text(encoding="utf-8")
    assert "No error or critical events in the parsed input." in words
    assert "Unmatched does not mean harmless." in words
    assert main(["diagnose", str(log)]) == 0
    assert capsys.readouterr().out.startswith("# logsieve diagnosis")


@pytest.mark.parametrize("forbidden", ["--no-redact", "--keep-ips", "--keep-guids", "--llm", "--show-payload"])
def test_ticket_refuses_unsafe_combinations_before_output(tmp_path, capsys, forbidden):
    log = tmp_path / "missing.log"
    out = tmp_path / "ticket.txt"
    assert main(["diagnose", str(log), "--format", "ticket", "--output", str(out), forbidden]) == 2
    assert not out.exists()
    result = capsys.readouterr()
    assert result.out == ""
    assert "ticket format" in result.err


def test_ticket_rejects_nontext_file_suffix(tmp_path, capsys):
    out = tmp_path / "report.html"
    assert main(["diagnose", str(tmp_path / "missing.log"), "--format", "ticket", "--output", str(out)]) == 2
    assert not out.exists()
    assert "ticket output must be a .txt file or a directory" in capsys.readouterr().err


def test_ticket_distinguishes_undated_errors_and_partial_coverage(tmp_path, capsys):
    log = tmp_path / "synthetic.log"
    log.write_text(
        "ERROR synthetic untimed note\n"
        "2026-10-21T08:01:05Z ERROR synthetic timed failure\n",
        encoding="utf-8",
    )
    assert main(["diagnose", str(log), "--format", "ticket"]) == 0
    full = capsys.readouterr().out
    assert "Input warnings: 0." in full
    assert "Coverage may be incomplete" not in full
    assert "undated events last" in full
    assert full.index("synthetic timed failure") < full.index("Unknown time | error | synthetic.log | ERROR synthetic untimed note")

    assert main(["diagnose", str(log), "--format", "ticket", "--since", "2026-10-21T08:00:00Z"]) == 0
    filtered = capsys.readouterr().out
    assert "Observed: 1 events (1 error or critical)." in filtered
    assert "Input warnings: 1." in filtered
    assert "Coverage may be incomplete. Rerun locally with --format md" in filtered
    assert "synthetic untimed note" not in filtered
    assert "event(s) without a timestamp were excluded" not in filtered


@pytest.mark.parametrize("kind", ["direct", "hardlink", "symlink", "input-directory"])
def test_ticket_refuses_to_replace_an_input_log(tmp_path, capsys, kind):
    logs = tmp_path / "logs"
    logs.mkdir()
    log = logs / "ticket.txt"
    original = b"2026-10-21T08:01:05Z ERROR Synthetic input must survive\n"
    log.write_bytes(original)
    target = log
    source = log
    if kind == "hardlink":
        target = tmp_path / "alias.txt"
        try:
            os.link(log, target)
        except OSError:
            pytest.skip("hard links are unavailable on this filesystem")
    if kind == "symlink":
        target = tmp_path / "alias.txt"
        try:
            target.symlink_to(log)
        except OSError:
            pytest.skip("symlinks are unavailable on this filesystem")
    if kind == "input-directory":
        source = logs
        target = logs

    assert main(["diagnose", str(source), "--format", "ticket", "--output", str(target)]) == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert "ticket output would overwrite an input log" in result.err
    assert log.read_bytes() == original
    if kind in {"hardlink", "symlink"}:
        assert target.read_bytes() == original


def test_ticket_can_refresh_an_existing_separate_report(tmp_path, capsys):
    log = tmp_path / "source.txt"
    target = tmp_path / "ticket.txt"
    original = b"2026-10-21T08:01:05Z ERROR Synthetic input must survive\n"
    log.write_bytes(original)
    target.write_text("Old ticket text", encoding="utf-8")
    assert main(["diagnose", str(log), "--format", "ticket", "--output", str(target)]) == 0
    assert capsys.readouterr().out == ""
    assert target.read_text(encoding="utf-8").startswith("logsieve ticket summary")
    assert log.read_bytes() == original
