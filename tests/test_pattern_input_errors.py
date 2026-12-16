from __future__ import annotations

import pytest

from logsieve.cli import main


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"\xff", "pattern file is not valid UTF-8"),
        (b"PATTERN_PRIVATE_FIXTURE: [", "invalid pattern YAML at line"),
    ],
)
def test_pattern_listing_reports_bad_files_without_traceback(tmp_path, capsys, payload, message):
    path = tmp_path / "custom.yaml"
    path.write_bytes(payload)
    assert main(["patterns", "--pattern-dir", str(tmp_path), "--json"]) != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "custom.yaml" in captured.err
    assert message in captured.err
    assert "Traceback" not in captured.err
    assert "PATTERN_PRIVATE_FIXTURE" not in captured.err


def test_pattern_check_continues_after_bad_encoding(tmp_path, capsys):
    (tmp_path / "a.yaml").write_bytes(b"\xff")
    (tmp_path / "b.yaml").write_text("[]\n", encoding="utf-8")
    assert main(["patterns", "--check", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert "a.yaml" in captured.out
    assert "not valid UTF-8" in captured.out
    assert "in 2 file(s)" in captured.err
