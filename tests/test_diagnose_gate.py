"""Exercise the CLI without any model or live data."""

import json

from logsieve.cli import main


def _logs(tmp_path, text):
    log = tmp_path / "synthetic.log"
    log.write_text(text + "\n", encoding="utf-8")
    return log


def test_error_gate_writes_redacted_json(tmp_path, capsys):
    log = _logs(tmp_path, "2026-10-21T08:01:05Z ERROR unusual failure at laptop.northwind.example")
    out = tmp_path / "report.json"
    assert main(["diagnose", str(log), "--output", str(out), "--fail-on", "error"]) == 4
    content = out.read_text(encoding="utf-8")
    assert json.loads(content)["timeline"][0]["severity"] == "error"
    assert "laptop.northwind.example" not in content
    assert capsys.readouterr().out == ""


def test_finding_gate_is_independent_of_error_gate(tmp_path, capsys):
    log = _logs(tmp_path, "2026-10-21T08:01:05Z ERROR unusual failure without a library match")
    assert main(["diagnose", str(log), "--fail-on", "finding"]) == 0
    assert capsys.readouterr().out.startswith("# logsieve diagnosis")
    log = _logs(tmp_path, "2026-10-21T08:01:05Z ERROR Windows Update failed with error 0x8024402C")
    assert main(["diagnose", str(log), "--format", "json", "--fail-on", "finding"]) == 4
    assert json.loads(capsys.readouterr().out)["suspected_cause"]["id"] == "wu-name-not-resolved"


def test_gate_obeys_time_window_and_keeps_default_status(tmp_path, capsys):
    log = _logs(tmp_path, "2026-10-21T08:01:05Z ERROR Windows Update failed with error 0x8024402C")
    assert main(["diagnose", str(log)]) == 0
    capsys.readouterr()
    assert main(["diagnose", str(log), "--since", "2026-10-21T08:02:00Z", "--fail-on", "error"]) == 0


def test_html_stdout_and_incompatible_payload_mode(tmp_path, capsys):
    log = _logs(tmp_path, "2026-10-21T08:01:05Z ERROR synthetic failure")
    assert main(["diagnose", str(log), "--format", "html", "--fail-on", "error"]) == 4
    assert capsys.readouterr().out.startswith("<!DOCTYPE html>")
    assert main(["diagnose", str(log), "--show-payload", "--fail-on", "error"]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "cannot be used" in output.err
