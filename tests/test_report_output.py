"""LogSieve report output must not replace selected source logs."""

import pytest

from logsieve.cli import main


@pytest.mark.parametrize("fmt", ["md", "html", "json", "sarif"])
def test_direct_report_cannot_overwrite_input(tmp_path, capsys, fmt):
    source = tmp_path / "source.log"
    original = b"2026-10-21T08:01:05Z ERROR Synthetic input must survive\n"
    source.write_bytes(original)

    assert main(["diagnose", str(source), "--format", fmt, "--output", str(source)]) == 2
    result = capsys.readouterr()
    assert result.out == ""
    assert "report output would overwrite an input log" in result.err
    assert source.read_bytes() == original


@pytest.mark.parametrize("alias", ["symlink", "hardlink"])
def test_multifile_collision_prevents_all_report_writes(tmp_path, capsys, alias):
    source = tmp_path / "source.log"
    original = b"2026-10-21T08:01:05Z ERROR Synthetic input must survive\n"
    source.write_bytes(original)
    target = tmp_path / "review.md"
    other_report = tmp_path / "review.html"
    try:
        if alias == "symlink":
            other_report.symlink_to(source)
        else:
            other_report.hardlink_to(source)
    except OSError:
        pytest.skip(f"{alias} not available")

    assert main(["diagnose", str(source), "--format", "both", "--output", str(target)]) == 2
    assert "report output would overwrite an input log" in capsys.readouterr().err
    assert not target.exists()
    assert source.read_bytes() == original


def test_directory_report_checks_derived_paths_before_writes(tmp_path, capsys):
    source = tmp_path / "source.log"
    original = b"2026-10-21T08:01:05Z ERROR Synthetic input must survive\n"
    source.write_bytes(original)
    destination = tmp_path / "reports"
    destination.mkdir()
    json_target = destination / "report.json"
    try:
        json_target.hardlink_to(source)
    except OSError:
        pytest.skip("hardlink not available")

    assert main(["diagnose", str(source), "--format", "all", "--output", str(destination)]) == 2
    assert "report output would overwrite an input log" in capsys.readouterr().err
    assert list(destination.iterdir()) == [json_target]
    assert source.read_bytes() == original
    json_target.unlink()

    assert main(["diagnose", str(source), "--format", "all", "--output", str(destination)]) == 0
    assert {p.name for p in destination.iterdir()} == {"report.md", "report.html", "report.json"}
    assert source.read_bytes() == original
