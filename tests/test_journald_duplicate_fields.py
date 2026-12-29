import subprocess
import sys

import pytest

from logsieve.parsers import parse_path


@pytest.mark.parametrize("parser", ["auto", "journald"])
@pytest.mark.parametrize("suffix", [".jsonl", ".txt"])
@pytest.mark.parametrize("duplicate", [
    '"PRIORITY":"3","PRIORITY":"6"',
    '"PRIORITY":"3","PRIORIT\\u0059":"6"',
    '"_HOSTNAME":"a.example","_HOSTNAME":"b.example"',
    '"MESSAGE":"before","MESSAGE":"changed"',
])
def test_journald_duplicate_fields(tmp_path, parser, suffix, duplicate):
    path = tmp_path / ("events" + suffix)
    prefix = "" if duplicate.startswith('"MESSAGE"') else '"MESSAGE":"example",'
    path.write_text(
        '{"MESSAGE":"first","PRIORITY":"3"}\n'
        + "{" + prefix + duplicate + "}\n"
        + '{"MESSAGE":"last","PRIORITY":"4"}\n',
        encoding="utf-8",
    )
    parsed = parse_path(path, parser)
    assert [(event.message, event.severity) for event in parsed.events] == [
        ("first", "error"), ("last", "warning"),
    ]
    assert parsed.warnings == [
        f"{path}:2: skipped JSON object with duplicate field names"
    ]


@pytest.mark.parametrize("parser", ["auto", "journald"])
@pytest.mark.parametrize("suffix", [".jsonl", ".txt"])
def test_duplicate_priority_cli_does_not_replace_report(tmp_path, parser, suffix):
    path = tmp_path / ("events" + suffix)
    path.write_text(
        '{"MESSAGE":"example failure","PRIORITY":"3","PRIORITY":"6"}\n',
        encoding="utf-8",
    )
    report = tmp_path / "report.json"
    report.write_text("previous report", encoding="utf-8")
    result = subprocess.run(
        [sys.executable, "-m", "logsieve", "diagnose", str(path),
         "--parser", parser, "--format", "json", "--output", str(report), "--fail-on", "error"],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 1
    assert "skipped JSON object with duplicate field names" in result.stderr
    assert result.stdout == ""
    assert report.read_text(encoding="utf-8") == "previous report"
