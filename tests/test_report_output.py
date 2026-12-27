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


def test_vault_cannot_overwrite_input_log(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("LOGSIEVE_VAULT_PASSPHRASE", "synthetic-passphrase")
    source = tmp_path / "source.log"
    original = b"2026-10-21T08:01:05Z ERROR unusual failure\n"
    source.write_bytes(original)
    assert main(["diagnose", str(source), "--vault", str(source)]) == 2
    result = capsys.readouterr()
    assert "vault or key output would overwrite an input log" in result.err
    assert not result.out and source.read_bytes() == original


def test_report_cannot_overwrite_vault_or_key(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("LOGSIEVE_VAULT_PASSPHRASE", raising=False)
    source = tmp_path / "source.log"
    source.write_text("ERROR synthetic failure", encoding="utf-8")
    vault = tmp_path / "vault.json"
    key = tmp_path / "secret.key"
    for destination in (vault, key):
        assert main(["diagnose", str(source), "--vault", str(vault), "--vault-key", str(key),
                     "--format", "json", "--output", str(destination)]) == 2
        result = capsys.readouterr()
        assert "must have different paths" in result.err
        assert not result.out and not vault.exists() and not key.exists()


@pytest.mark.parametrize("alias_kind", ["symlink", "hardlink"])
def test_vault_alias_cannot_alias_input(tmp_path, capsys, monkeypatch, alias_kind):
    monkeypatch.setenv("LOGSIEVE_VAULT_PASSPHRASE", "synthetic-passphrase")
    source = tmp_path / "source.log"
    source.write_text("ERROR synthetic failure", encoding="utf-8")
    alias = tmp_path / "vault.json"
    try:
        if alias_kind == "symlink":
            alias.symlink_to(source)
        else:
            alias.hardlink_to(source)
    except OSError:
        pytest.skip(f"{alias_kind} not available")
    assert main(["diagnose", str(source), "--vault", str(alias)]) == 2
    assert "would overwrite an input log" in capsys.readouterr().err
    assert source.read_text(encoding="utf-8") == alias.read_text(encoding="utf-8") == "ERROR synthetic failure"


def test_report_alias_cannot_overwrite_existing_key(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("LOGSIEVE_VAULT_PASSPHRASE", raising=False)
    source = tmp_path / "source.log"
    source.write_text("ERROR synthetic failure", encoding="utf-8")
    vault = tmp_path / "vault.json"
    key = tmp_path / "vault.json.key"
    key.write_bytes(b"synthetic preserved content")
    output = tmp_path / "report.json"
    try:
        output.hardlink_to(key)
    except OSError:
        pytest.skip("hardlink not available")
    assert main(["diagnose", str(source), "--vault", str(vault),
                 "--format", "json", "--output", str(output)]) == 2
    assert "must have different paths" in capsys.readouterr().err
    assert not vault.exists()
    assert key.read_bytes() == output.read_bytes() == b"synthetic preserved content"


def test_vault_and_key_cannot_share_path(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("LOGSIEVE_VAULT_PASSPHRASE", raising=False)
    source = tmp_path / "source.log"
    source.write_text("ERROR synthetic failure", encoding="utf-8")
    vault = tmp_path / "vault.json"
    assert main(["diagnose", str(source), "--vault", str(vault), "--vault-key", str(vault)]) == 2
    assert "must have different paths" in capsys.readouterr().err
    assert not vault.exists()
