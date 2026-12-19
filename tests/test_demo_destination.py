"""The demo may only write into a fresh output directory."""

import subprocess
import sys

import pytest


@pytest.mark.parametrize("relative", ["logs/keep.txt", "notes.txt"])
def test_demo_preserves_existing_output(tmp_path, relative):
    output = tmp_path / "demo-output"
    retained = output / relative
    retained.parent.mkdir(parents=True)
    retained.write_bytes(b"synthetic user content")
    result = subprocess.run(
        [sys.executable, "-m", "logsieve", "demo", "--output", str(output)],
        capture_output=True, text=True, check=False,
    )
    assert result.returncode == 2, result.stdout + result.stderr
    assert "choose a fresh --output" in result.stderr
    assert "Traceback" not in result.stderr
    assert result.stdout == ""
    assert retained.read_bytes() == b"synthetic user content"
    assert [path for path in output.rglob("*") if path.is_file()] == [retained]
