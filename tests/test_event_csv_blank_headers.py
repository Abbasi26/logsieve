from pathlib import Path

import pytest

from logsieve.parsers import parse_path
from logsieve.parsers.event_csv import parse_event_csv


@pytest.mark.parametrize("parser", ["auto", "event-csv"])
def test_event_csv_leading_blank_records(tmp_path: Path, parser: str):
    path = tmp_path / "events.txt"
    path.write_text(
        "\n"
        "  , \n"
        "Level,Event ID,Message\n"
        "Error,31,before\n"
        "Error,32,malformed,private-surplus\n"
        'Warning,33,"after, retry"\n',
        encoding="utf-8",
    )

    parsed = parse_path(path, parser)

    assert [
        (event.event_id, event.message, event.severity, event.source_type)
        for event in parsed.events
    ] == [
        ("31", "before", "error", "event_csv"),
        ("33", "after, retry", "warning", "event_csv"),
    ]
    assert parsed.warnings == [
        f"{path}:5: skipped CSV row with extra fields"
    ]


@pytest.mark.parametrize("text", ["", "\n", "  , \n\n"])
def test_event_csv_blank_records_have_no_header(text: str):
    source = Path("events.csv")

    parsed = parse_event_csv(text, source)

    assert parsed.events == []
    assert parsed.warnings == [f"{source}: CSV has no header"]


def test_localized_event_severity_keeps_its_priority(tmp_path):
    from logsieve.parsers.event_csv import parse_event_csv

    csv_text = (
        "TimeCreated,LevelDisplayName,Message\n"
        "2026-10-21 08:00:00,Kritisch,Demo critical\n"
        "2026-10-21 08:01:00,Fehler,Demo error\n"
        "2026-10-21 08:02:00,Warnung,Demo warning\n"
        "2026-10-21 08:03:00,Informationen,Demo info\n"
        "2026-10-21 08:04:00,Ausführlich,Demo debug\n"
    )
    parsed = parse_event_csv(csv_text, tmp_path / "events.csv")
    assert [event.severity for event in parsed.events] == ["critical", "error", "warning", "info", "debug"]


@pytest.mark.parametrize("parser", ["auto", "event-csv"])
@pytest.mark.parametrize(("header", "row", "field"), [
    ("Event ID,Message,Level,Level", "31,example failure,Error,Information", "level"),
    ("Event ID,Message,Severity,Level", "31,example failure,Error,Information", "level"),
    ("Event ID,Message,Description", "31,example failure,other", "message"),
    ("Event ID,ID,Message", "31,32,example failure", "event_id"),
    ("Event ID,Message,HostName,Computer", "31,example failure,pc1.example,pc2.example", "computer"),
])
def test_event_csv_ambiguous_mapped_columns(tmp_path, parser, header, row, field):
    path = tmp_path / "events.txt"
    path.write_text(f"{header}\n{row}\n", encoding="utf-8")
    parsed = parse_path(path, parser)
    assert parsed.events == []
    assert parsed.warnings == [f"{path}: CSV has ambiguous {field} columns"]


@pytest.mark.parametrize("parser", ["auto", "event-csv"])
def test_ambiguous_event_csv_cli_does_not_replace_report(tmp_path, parser):
    import subprocess
    import sys

    path = tmp_path / "events.csv"
    path.write_text("Event ID,Message,Level,Level\n31,example failure,Error,Information\n",
                    encoding="utf-8")
    report = tmp_path / "report.json"
    report.write_text("previous report", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "logsieve", "diagnose", str(path),
         "--parser", parser, "--format", "json", "--output", str(report), "--fail-on", "error"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert "CSV has ambiguous level columns" in result.stderr
    assert result.stdout == ""
    assert report.read_text(encoding="utf-8") == "previous report"


def test_unrecognized_csv_can_still_fall_back_to_plain(tmp_path):
    path = tmp_path / "generic.csv"
    path.write_text("Name,Value\nexample,42\n", encoding="utf-8")
    parsed = parse_path(path)
    assert parsed.events
    assert all(event.source_type == "plain" for event in parsed.events)
