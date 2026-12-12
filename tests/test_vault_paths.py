import pytest

from logsieve.errors import LogsieveError
from logsieve.pseudo.vault import Mapping, save_mapping


def test_vault_cannot_replace_its_own_key(tmp_path):
    path = tmp_path / "vault"
    with pytest.raises(LogsieveError, match="different paths"):
        save_mapping(Mapping(), path, key_path=path)
    assert not path.exists()
