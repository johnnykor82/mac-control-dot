"""Dedicated native helper: key never leaves its process/Keychain."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

HELPER_NAME = "local-oauth-keychain"
HEX = re.compile(r"[0-9a-f]{64}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}\Z")


def canonical_uuid(value: str) -> str:
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("Invalid local OAuth owner ID")
    return value


def private_dir(path: Path) -> Path:
    path = Path(path).absolute()
    info = path.lstat()
    if (path.is_symlink() or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or path.resolve(strict=True) != path):
        raise PermissionError("Unsafe local OAuth data directory")
    return path


def private_file(path: Path, *, executable=False) -> os.stat_result:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o077
            or (executable and not info.st_mode & 0o100)):
        raise PermissionError("Unsafe local OAuth private file")
    return info


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class NativeKeychain:
    def __init__(self, data: Path, owner_id: str, expected_hash: str):
        if sys.platform != "darwin" or os.getuid() == 0:
            raise RuntimeError("Local OAuth requires a non-root macOS user")
        self.path = private_dir(data) / HELPER_NAME
        self.owner_id = canonical_uuid(owner_id)
        if not isinstance(expected_hash, str) or not HEX.fullmatch(expected_hash):
            raise ValueError("Invalid OAuth helper checksum")
        info = private_file(self.path, executable=True)
        if file_hash(self.path) != expected_hash:
            raise RuntimeError("Local OAuth helper integrity check failed")
        result = subprocess.run(
            ["/usr/bin/codesign", "--verify", "--strict", str(self.path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=10, check=False)
        if result.returncode:
            raise RuntimeError("Local OAuth helper signature invalid")
        self.identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def _invoke(self, op: str, record: dict | None = None, *, interactive=False) -> str:
        info = private_file(self.path, executable=True)
        if self.identity != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns):
            raise RuntimeError("Local OAuth helper changed; owner review required")
        # No tokens or approval proofs in process arguments, shell, files, or logs.
        input_bytes = json.dumps(record, ensure_ascii=True, separators=(",", ":")).encode() if record else b""
        if len(input_bytes) > 16000:
            raise ValueError("Local OAuth request too large")
        try:
            result = subprocess.run(
                [str(self.path), op, self.owner_id], input=input_bytes,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                timeout=165 if interactive else 8, check=False,
                env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())})
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("Local OAuth Keychain operation unavailable") from None
        if result.returncode or len(result.stdout) > 100:
            raise RuntimeError("Local OAuth Keychain operation refused or unavailable")
        try:
            return result.stdout.decode("ascii").strip()
        except UnicodeError:
            raise RuntimeError("Invalid local OAuth helper response") from None

    def initialize(self) -> None:
        if self._invoke("init", interactive=True) != "ready":
            raise RuntimeError("Local OAuth Keychain creation failed")

    def remove(self) -> None:
        if self._invoke("delete", interactive=True) != "deleted":
            raise RuntimeError("Local OAuth Keychain removal not confirmed")

    def probe(self) -> None:
        if self._invoke("probe") != "ready":
            raise RuntimeError("Local OAuth Keychain is not ready")

    def digest(self, domain: str, value: str) -> str:
        if domain not in {"code", "access", "refresh"} or not TOKEN.fullmatch(value):
            raise ValueError("Invalid local OAuth token")
        output = self._invoke("digest", {"domain": domain, "value": value})
        if not HEX.fullmatch(output):
            raise RuntimeError("Invalid OAuth helper digest")
        return output

    def approve(self, payload: str) -> str:
        result = self._invoke("approve", {"value": payload}, interactive=True)
        if not HEX.fullmatch(result):
            raise RuntimeError("Owner confirmation not obtained")
        return result

    def verify_approval(self, payload: str, proof: str) -> bool:
        if not isinstance(proof, str) or not HEX.fullmatch(proof):
            return False
        return self._invoke("verify-approval", {"value": payload, "proof": proof}) == "valid"
