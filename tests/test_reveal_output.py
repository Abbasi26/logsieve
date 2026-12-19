"""The reveal CLI must not replace the only copy of its decryption material."""

import os

import pytest

from logsieve.cli import main
from logsieve.pseudo import Mapping, save_mapping


@pytest.fixture
def reveal_files(tmp_path, monkeypatch):
    monkeypatch.delenv("LOGSIEVE_VAULT_PASSPHRASE", raising=False)
    mapping = Mapping()
    token = mapping.token("HOST", "demo.example", "demo.example")
    vault = tmp_path / "mapping.json"
    default_key = tmp_path / "mapping.json.key"
    custom_key = tmp_path / "separate.key"
    save_mapping(mapping, vault, key_path=default_key)
    custom_key.write_bytes(default_key.read_bytes())
    report = tmp_path / "report.txt"
    report.write_text(f"Host: {token}\n", encoding="utf-8")
    return vault, default_key, custom_key, report


@pytest.mark.parametrize(
    ("target", "alias"),
    [("vault", "direct"), ("default key", "direct"), ("custom key", "direct"),
     ("vault", "symlink"), ("default key", "hardlink")],
)
def test_reveal_refuses_vault_and_key_aliases(reveal_files, target, alias, capsys):
    vault, default_key, custom_key, report = reveal_files
    protected = {"vault": vault, "default key": default_key, "custom key": custom_key}
    selected = protected[target]
    original = {path: path.read_bytes() for path in protected.values()}
    output = selected
    if alias != "direct":
        output = vault.parent / "output.txt"
        try:
            if alias == "symlink":
                output.symlink_to(selected)
            else:
                os.link(selected, output)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"{alias} not available: {exc}")
    argv = ["reveal", "--vault", str(vault), "--input", str(report), "--output", str(output)]
    if target == "custom key":
        argv += ["--vault-key", str(custom_key)]

    assert main(argv) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "must not overwrite the vault or key file" in captured.err
    assert "demo.example" not in captured.err
    assert {path: path.read_bytes() for path in protected.values()} == original


def test_reveal_with_separate_output_and_stdout_still_works(reveal_files, capsys):
    vault, _, _, report = reveal_files
    output = vault.parent / "revealed.txt"
    argv = ["reveal", "--vault", str(vault), "--input", str(report)]
    assert main([*argv, "--output", str(output)]) == 0
    assert output.read_text(encoding="utf-8") == "Host: demo.example\n"
    assert main(argv) == 0
    assert capsys.readouterr().out == "Host: demo.example\n"


@pytest.mark.parametrize("alias", ["direct", "symlink", "hardlink"])
def test_reveal_refuses_to_replace_scrubbed_input(reveal_files, alias, capsys):
    vault, _, _, report = reveal_files
    original = report.read_bytes()
    output = report
    if alias != "direct":
        output = vault.parent / "alias.txt"
        try:
            if alias == "symlink":
                output.symlink_to(report)
            else:
                os.link(report, output)
        except (NotImplementedError, OSError) as exc:
            pytest.skip(f"{alias} not available: {exc}")

    assert main(["reveal", "--vault", str(vault), "--input", str(report), "--output", str(output)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "must not overwrite the input report" in captured.err
    assert "demo.example" not in captured.err
    assert report.read_bytes() == output.read_bytes() == original

@pytest.mark.parametrize("unreadable", ["missing", "directory", "encoding"])
def test_reveal_unreadable_report_is_a_clean_error(reveal_files, unreadable, capsys):
    vault, _, _, report = reveal_files
    output = report.parent / "existing.txt"
    output.write_bytes(b"keep this")
    if unreadable == "encoding":
        report.write_bytes(b"private marker: \xff")
    elif unreadable == "directory":
        report = report.parent
    else:
        report = report.parent / "missing.txt"

    assert main(["reveal", "--vault", str(vault), "--input", str(report), "--output", str(output)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert ("not valid UTF-8" if unreadable == "encoding" else "cannot read input report") in captured.err
    assert "private marker" not in captured.err
    assert output.read_bytes() == b"keep this"


@pytest.mark.parametrize("kind", ["directory", "blocked-parent"])
def test_reveal_unwritable_output_is_a_clean_error(reveal_files, kind, capsys):
    vault, _, _, report = reveal_files
    occupied = report.parent / "occupied"
    if kind == "directory":
        occupied.mkdir()
        sentinel = occupied / "keep.txt"
        output = occupied
    else:
        sentinel = occupied
        output = occupied / "revealed.txt"
    sentinel.write_bytes(b"keep this")

    assert main(["reveal", "--vault", str(vault), "--input", str(report), "--output", str(output)]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "cannot write revealed report" in captured.err
    assert "demo.example" not in captured.err
    assert sentinel.read_bytes() == b"keep this"
