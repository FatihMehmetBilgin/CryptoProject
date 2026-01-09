from __future__ import annotations

import os
from pathlib import Path


class KeyStore:
    """
    Manages the storage of each user's encrypted private key PEM files.
    
    Location:
        keys/<username>_priv.pem

    Note: This directory should be added to .gitignore to prevent secrets 
    from being committed to version control.
    """

    def __init__(self, base_dir: str = "keys") -> None:
        self.base = Path(base_dir)
        self.base.mkdir(parents=True, exist_ok=True)

    def private_key_path(self, username: str) -> Path:
        return self.base / f"{username}_priv.pem"

    def save_private_key_pem(self, username: str, pem_encrypted: bytes) -> None:
        p = self.private_key_path(username)
        p.write_bytes(pem_encrypted)
        try:
            # Set file permissions to read/write for the owner only (Unix-like systems)
            os.chmod(p, 0o600)
        except Exception:
            # Windows may ignore chmod or handle permissions differently
            pass

    def load_private_key_pem(self, username: str) -> bytes:
        p = self.private_key_path(username)
        if not p.exists():
            raise FileNotFoundError(f"Private key not found for user: {username}")
        return p.read_bytes()