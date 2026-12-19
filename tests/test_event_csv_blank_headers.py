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
