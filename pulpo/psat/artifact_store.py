"""Ported from PSAT wire v1.1 (private repo spikediegel-prog/PSAT, commit cff1e1ca; local beta-poc-v1/). No wire change: the wire format, check order, and refusal names are exactly as in v1.1.
Only the import paths changed, to live under pulpo.psat.
"""
"""Immutable artifact store — v2 p.9.

A directory in the project. An artifact is a file; its identity is its
SHA-256. The store is append-only in spirit: ``put`` refuses to
overwrite an existing artifact with different bytes under the same
name. Retrieval verifies the hash on read, and the destination
verifies again at load time. If the artifact cannot be retrieved and
verified, the envelope is dropped — no execution from an unverified
load.
"""
import hashlib
import os


class ArtifactStore:
    def __init__(self, directory: str):
        self.directory = directory
        os.makedirs(directory, exist_ok=True)

    def _path(self, name: str) -> str:
        # No path traversal out of the store.
        if "/" in name or "\\" in name or name in (".", ".."):
            raise ValueError(f"bad artifact name: {name!r}")
        return os.path.join(self.directory, name)

    def put(self, name: str, data: bytes) -> str:
        """Store an artifact. Returns its SHA-256 (its code_hash)."""
        path = self._path(name)
        if os.path.exists(path):
            with open(path, "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != hashlib.sha256(data).hexdigest():
                    raise ValueError(f"artifact store is immutable: {name} already exists with different bytes")
            return hashlib.sha256(data).hexdigest()
        with open(path, "wb") as f:
            f.write(data)
        return hashlib.sha256(data).hexdigest()

    def get(self, name: str, expected_hash: str) -> bytes:
        """Retrieve + verify against the authorised code hash."""
        path = self._path(name)
        if not os.path.exists(path):
            raise FileNotFoundError(f"artifact {name} not in store")
        with open(path, "rb") as f:
            data = f.read()
        if hashlib.sha256(data).hexdigest() != expected_hash:
            raise ValueError(f"artifact {name}: hash mismatch on retrieval")
        return data

    def verify_at_load(self, name: str, expected_hash: str) -> bytes:
        """Second verification at load time — the code executed must be
        the code verified. Re-reads from disk and re-hashes."""
        return self.get(name, expected_hash)
