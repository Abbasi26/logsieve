import json

import pytest

from logsieve.cli import main
from logsieve.patterns import load_builtin
from logsieve.patterns.matcher import match_events
from logsieve.models import LogEvent


@pytest.mark.parametrize("query", [
    "0x80200013",
    "-2145386477",
    "2149580819",
    "BG_E_INSUFFICIENT_RANGE_SUPPORT",
    "BITS download failed with 0x80200013",
])
def test_explain_bits_range_support(query, capsys):
    assert main(["explain", "--json", query]) == 0
    result = json.loads(capsys.readouterr().out)
    match, = result["matches"]
    assert match["id"] == "bits-insufficient-range-support"
    assert match["uncertain"] is False
    assert "Content-Range" in match["explanation"]
    assert match["checks"]
    assert "https://learn.microsoft.com/en-us/windows/win32/bits/bits-return-values" in match["sources"]


@pytest.mark.parametrize("message", [
    "error 0x802000130",
    "error -21453864770",
    "error 21495808190",
    "BG_E_INSUFFICIENT_RANGE_SUPPORT_EXTRA",
    "BITS download completed",
])
def test_bits_range_support_does_not_match_unrelated_values(message):
    patterns = [p for p in load_builtin() if p.id == "bits-insufficient-range-support"]
    assert len(patterns) == 1
    event = LogEvent(None, "error", "incident.log", "plain", message)
    assert match_events([event], patterns) == []


def test_diagnose_bits_range_support(tmp_path, capsys):
    log = tmp_path / "incident.log"
    log.write_text(
        "2026-10-21T08:00:00Z ERROR BITS download from files.example.test failed with 0x80200013\n",
        encoding="utf-8",
    )
    assert main(["diagnose", str(log), "--format", "json"]) == 0
    raw = capsys.readouterr().out
    report = json.loads(raw)
    assert report["suspected_cause"]["id"] == "bits-insufficient-range-support"
    assert report["events"] == report["errors"] == 1
    assert "Content-Range" in raw
    assert "files.example.test" not in raw
    assert "LS_HOST_" in raw
