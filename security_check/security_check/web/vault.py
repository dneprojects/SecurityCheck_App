"""Router login, stored encrypted in the private data folder of the app."""

from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

KEY_FILE = "router.key"  # left out of backups (config.yaml: backup_exclude)
LOGIN_FILE = "router_login.bin"


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_bytes(data)
    try:
        os.chmod(temp, 0o600)
    except OSError:  # not every file system knows modes
        pass
    os.replace(temp, path)


class RouterLogin:
    """User name and password of the router. The key lies next to the data, so this guards files and backups, not the device."""

    def __init__(self, directory: Path) -> None:
        self.key_path = directory / KEY_FILE
        self.path = directory / LOGIN_FILE

    def _cipher(self, *, create: bool) -> Fernet | None:
        try:
            return Fernet(self.key_path.read_bytes().strip())
        except (OSError, ValueError):
            if not create:
                return None
        key = Fernet.generate_key()
        _write_private(self.key_path, key)
        return Fernet(key)

    def save(self, user: str, secret: str) -> None:
        cipher = self._cipher(create=True)
        assert cipher is not None
        _write_private(self.path, cipher.encrypt(json.dumps({"user": user, "secret": secret}).encode("utf-8")))

    def load(self) -> tuple[str, str] | None:
        """None when nothing is stored or the key does not fit (for example after a restore)."""
        cipher = self._cipher(create=False)
        if cipher is None:
            return None
        try:
            doc = json.loads(cipher.decrypt(self.path.read_bytes()))
            return str(doc["user"]), str(doc["secret"])
        except (OSError, InvalidToken, ValueError, KeyError, TypeError):
            return None

    def user(self) -> str | None:
        login = self.load()
        return login[0] if login else None

    def clear(self) -> None:
        for path in (self.path, self.key_path):
            path.unlink(missing_ok=True)
