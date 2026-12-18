from logsieve.cli import main
from logsieve.patterns.matcher import LIBRARY_DIR


def test_patterns_check_empty_directory_is_not_a_pass(tmp_path, capsys):
    (tmp_path / "README.txt").touch()
    assert main(["patterns", "--check", str(tmp_path)]) == 1
    output = capsys.readouterr()
    assert "no YAML pattern files found" in output.out
    assert "checked 0 pattern(s) in 0 file(s): 1 problem(s)" in output.err


def test_patterns_check_reports_bad_target_and_still_checks_later_file(tmp_path, capsys):
    pattern_file = next(iter(sorted(LIBRARY_DIR.glob("*.yaml"))))
    assert main(["patterns", "--check", str(tmp_path / "missing"), str(pattern_file)]) == 1
    output = capsys.readouterr()
    assert "pattern path not found:" in output.out
    assert "in 1 file(s): 1 problem(s)" in output.err
