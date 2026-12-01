import html
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import logsieve.pipeline as pipeline
from logsieve.cli import main
from logsieve.errors import LogsieveError


def _write_events(path: Path, error_count: int) -> list[str]:
    start = datetime(2026, 10, 21, 8, 0, tzinfo=timezone.utc)
    records = [
        {
            "MESSAGE": "context-before",
            "PRIORITY": "5",
            "timestamp": (start - timedelta(seconds=1)).isoformat(),
        }
    ]
    for number in range(error_count, 0, -1):
        records.append(
            {
                "MESSAGE": f"entry-{number:04d}",
                "PRIORITY": "2" if number % 2 else "3",
                "timestamp": (start + timedelta(seconds=number)).isoformat(),
            }
        )
    records.append(
        {
            "MESSAGE": "context-after",
            "PRIORITY": "4",
            "timestamp": (start + timedelta(hours=1)).isoformat(),
        }
    )
    path.write_text("\n".join(json.dumps(record) for record in records), encoding="utf-8")
    return [f"entry-{number:04d}" for number in range(1, error_count + 1)]


def _markdown_timeline_messages(text: str) -> list[str]:
    section = text.split("## Error timeline", 1)[1].split("## Warnings", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("| ")]
    return [row.rsplit(" |", 1)[0].rsplit(" | ", 1)[1] for row in rows[2:]]


def _html_timeline_messages(text: str) -> list[str]:
    section = text.split("<h2>Error timeline</h2>", 1)[1].split("<h2>Warnings</h2>", 1)[0]
    rows = re.findall(r"<tr>(.*?)</tr>", section, flags=re.DOTALL)
    messages = []
    for row in rows:
        cells = re.findall(r"<td(?: [^>]*)?>(.*?)</td>", row, flags=re.DOTALL)
        if cells:
            messages.append(html.unescape(re.sub(r"<[^>]+>", "", cells[-1])))
    return messages


@pytest.mark.parametrize(
    "error_count,limit,shown_count,truncated",
    [
        (201, None, 200, True),
        (201, 200, 200, True),
        (201, 2, 2, True),
        (201, 0, 201, False),
        (2, 2, 2, False),
        (2, 3, 2, False),
        (0, 2, 0, False),
    ],
)
def test_timeline_limit_is_consistent_in_every_format(
    tmp_path: Path,
    error_count: int,
    limit: int | None,
    shown_count: int,
    truncated: bool,
):
    log = tmp_path / "events.jsonl"
    expected = _write_events(log, error_count)[:shown_count]
    output = tmp_path / "out"
    args = ["diagnose", str(log), "--format", "all", "--output", str(output)]
    if limit is not None:
        args.extend(["--timeline-limit", str(limit)])

    assert main(args) == 0

    markdown = (output / "report.md").read_text(encoding="utf-8")
    html_report = (output / "report.html").read_text(encoding="utf-8")
    document = json.loads((output / "report.json").read_text(encoding="utf-8"))
    json_messages = [event["message"] for event in document["timeline"]]
    assert _markdown_timeline_messages(markdown) == expected
    assert _html_timeline_messages(html_report) == expected
    assert json_messages == expected
    assert document["events"] == error_count + 2
    assert document["errors"] == error_count
    assert document["timeline_truncated"] is truncated
    notice = f"Timeline truncated to {shown_count} of {error_count} error events."
    assert (notice in markdown) is truncated
    assert (notice in html_report) is truncated


def test_negative_timeline_limit_fails_before_reading(monkeypatch):
    def fail_if_called(*_args, **_kwargs):
        raise AssertionError("collect_events must not be called")

    monkeypatch.setattr(pipeline, "collect_events", fail_if_called)

    with pytest.raises(LogsieveError, match=r"^--timeline-limit must be >= 0$") as raised:
        pipeline.execute([Path("events.jsonl")], timeline_limit=-1)

    assert raised.value.code == 2


def test_negative_timeline_limit_cli_writes_nothing(tmp_path: Path, capsys):
    log = tmp_path / "events.jsonl"
    _write_events(log, 1)
    output = tmp_path / "out"
    vault = tmp_path / "mapping.json"
    key = tmp_path / "mapping.key"

    code = main(
        [
            "diagnose",
            str(log),
            "--timeline-limit",
            "-1",
            "--format",
            "all",
            "--output",
            str(output),
            "--vault",
            str(vault),
            "--vault-key",
            str(key),
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "--timeline-limit must be >= 0" in captured.err
    assert not output.exists()
    assert not vault.exists()
    assert not key.exists()


def test_non_integer_timeline_limit_cli_writes_nothing(tmp_path: Path, capsys):
    log = tmp_path / "events.jsonl"
    _write_events(log, 1)
    output = tmp_path / "out"

    code = main(
        [
            "diagnose",
            str(log),
            "--timeline-limit",
            "abc",
            "--output",
            str(output),
        ]
    )

    captured = capsys.readouterr()
    assert code == 2
    assert captured.out == ""
    assert "invalid int value" in captured.err
    assert not output.exists()
