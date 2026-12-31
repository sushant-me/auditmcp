"""Signed monotonic taint state shared by guards in one session.

A shared store lets two guard processes that front different MCP servers
propagate taint within the same authenticated session. It is optional: without
``--taint-store`` the guard keeps taint in process memory as before.

The store is a small signed JSON record, not a new trust anchor. It must live at
an absolute path outside the agent's writable workspace. The guard initializes a
signed zero-bit record at startup, rejects symlinks and non-regular files, and
fails closed if the store disappears after initialization. Rollback to an older
valid record, or deletion before a guard ever observes the store, still needs
external custody or a checkpoint; there is no built-in taint-store checkpoint.
"""

from __future__ import annotations

import contextlib
import os
import stat
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..strict_json import dumps_pretty, loads_strict
from .common import (
    DOMAIN_TAINT_STATE,
    key_fingerprint,
    now_ms,
    raw_public_hex,
    sign_domain,
    verify_domain,
)
from .errors import TaintStoreError

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

STORE_VERSION = 1
STORE_FIELDS = frozenset(
    {"version", "session_id", "subject", "bits", "issuer", "updated_at_ms", "signature"}
)
MAX_STORE_BYTES = 64 * 1024


def _payload(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": record["version"],
        "session_id": record["session_id"],
        "subject": record["subject"],
        "bits": record["bits"],
        "issuer": record["issuer"],
        "updated_at_ms": record["updated_at_ms"],
    }


class SharedTaintStore:
    """A POSIX file-locked, issuer-signed, monotonic taint summary."""

    def __init__(
        self,
        path: str | Path,
        *,
        session_id: str,
        subject: str,
        issuer_key: Ed25519PrivateKey,
        issuer_public_hex: str,
        issuer_fingerprint: str,
    ) -> None:
        if not session_id or len(session_id) > 256:
            raise TaintStoreError("session_id must be a non-empty string up to 256 chars")
        if not subject or len(subject) > 256:
            raise TaintStoreError("subject must be a non-empty string up to 256 chars")
        raw_path = Path(path).expanduser()
        if not raw_path.is_absolute():
            raise TaintStoreError("taint store path must be an absolute path")
        self.path = Path(os.path.abspath(str(raw_path)))
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.session_id = session_id
        self.subject = subject
        self.issuer_key = issuer_key
        self.issuer_public = issuer_key.public_key()
        self.issuer_public_hex = issuer_public_hex
        self.issuer_fingerprint = issuer_fingerprint
        if raw_public_hex(issuer_key) != issuer_public_hex:
            raise TaintStoreError("issuer key does not match the policy public key")
        if key_fingerprint(issuer_key) != issuer_fingerprint:
            raise TaintStoreError("issuer key does not match the policy fingerprint")
        self._thread_lock = threading.Lock()
        self._initialized = False

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
        if fcntl is None:  # pragma: no cover - non-POSIX fallback
            raise TaintStoreError("shared taint store requires POSIX file locking")
        lock_path = self.path.with_name(self.path.name + ".lock")
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise TaintStoreError(f"cannot open taint store lock {lock_path}: {exc}") from exc
        try:
            try:
                mode = os.fstat(fd).st_mode
            except OSError as exc:
                raise TaintStoreError(f"cannot stat taint store lock {lock_path}: {exc}") from exc
            if not stat.S_ISREG(mode):
                raise TaintStoreError("shared taint store lock must be a regular file")
            with contextlib.suppress(OSError):
                os.chmod(lock_path, 0o600)
            with os.fdopen(fd, "a+b", closefd=True) as handle:
                fd = -1
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            if fd != -1:
                os.close(fd)

    def _read_locked(self, *, allow_missing: bool) -> int | None:
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            if allow_missing:
                return None
            raise TaintStoreError("shared taint state is missing") from None
        except OSError as exc:
            raise TaintStoreError(f"cannot stat shared taint state: {exc}") from exc
        if stat.S_ISLNK(info.st_mode):
            raise TaintStoreError("shared taint state must not be a symlink")
        if not stat.S_ISREG(info.st_mode):
            raise TaintStoreError("shared taint state must be a regular file")
        if info.st_size > MAX_STORE_BYTES:
            raise TaintStoreError("shared taint state is too large")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(self.path, flags)
        except OSError as exc:
            raise TaintStoreError(f"cannot read shared taint state: {exc}") from exc
        try:
            try:
                opened = os.fstat(fd)
            except OSError as exc:
                raise TaintStoreError(f"cannot stat shared taint state: {exc}") from exc
            if not stat.S_ISREG(opened.st_mode):
                raise TaintStoreError("shared taint state must be a regular file")
            if opened.st_size > MAX_STORE_BYTES:
                raise TaintStoreError("shared taint state is too large")
            chunks: list[bytes] = []
            remaining = MAX_STORE_BYTES + 1
            try:
                while remaining > 0:
                    chunk = os.read(fd, min(65536, remaining))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    remaining -= len(chunk)
            except OSError as exc:
                raise TaintStoreError(f"cannot read shared taint state: {exc}") from exc
            raw_bytes = b"".join(chunks)
        finally:
            os.close(fd)
        if len(raw_bytes) > MAX_STORE_BYTES:
            raise TaintStoreError("shared taint state is too large")
        try:
            raw = loads_strict(raw_bytes, max_bytes=MAX_STORE_BYTES)
        except Exception as exc:
            raise TaintStoreError(f"shared taint state is unreadable: {exc}") from exc
        if not isinstance(raw, dict) or set(raw) != STORE_FIELDS:
            raise TaintStoreError("shared taint state fields mismatch")
        if raw.get("version") != STORE_VERSION:
            raise TaintStoreError("shared taint state version is not 1")
        if raw.get("session_id") != self.session_id:
            raise TaintStoreError("shared taint state belongs to a different session")
        if raw.get("subject") != self.subject:
            raise TaintStoreError("shared taint state belongs to a different subject")
        if raw.get("issuer") != self.issuer_public_hex:
            raise TaintStoreError("shared taint state issuer does not match the policy")
        bits = raw.get("bits")
        if isinstance(bits, bool) or not isinstance(bits, int) or bits < 0 or bits & ~3:
            raise TaintStoreError("shared taint state bits must be a subset of 0..3")
        updated = raw.get("updated_at_ms")
        if isinstance(updated, bool) or not isinstance(updated, int) or updated < 0:
            raise TaintStoreError("shared taint state timestamp is invalid")
        if not verify_domain(
            DOMAIN_TAINT_STATE,
            _payload(raw),
            str(raw.get("signature", "")),
            self.issuer_public,
        ):
            raise TaintStoreError("shared taint state signature is invalid")
        return bits

    def _fsync_parent(self) -> None:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            handle = os.open(self.path.parent, flags)
        except OSError:
            return
        try:
            with contextlib.suppress(OSError):
                os.fsync(handle)
        finally:
            os.close(handle)

    def _write_locked(self, bits: int) -> None:
        record: dict[str, Any] = {
            "version": STORE_VERSION,
            "session_id": self.session_id,
            "subject": self.subject,
            "bits": bits,
            "issuer": self.issuer_public_hex,
            "updated_at_ms": now_ms(),
        }
        record["signature"] = sign_domain(DOMAIN_TAINT_STATE, _payload(record), self.issuer_key)
        text = dumps_pretty(record) + "\n"
        temp_name: str | None = None
        try:
            fd, temp_name = tempfile.mkstemp(
                prefix=self.path.name + ".", suffix=".tmp", dir=str(self.path.parent)
            )
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temp_name, 0o600)
            os.replace(temp_name, self.path)
            temp_name = None
            self._fsync_parent()
        except OSError as exc:
            raise TaintStoreError(f"cannot write shared taint state: {exc}") from exc
        finally:
            if temp_name is not None:
                with contextlib.suppress(OSError):
                    os.unlink(temp_name)

    def ensure_initialized(self) -> int:
        """Create a signed zero-bit record if absent, then require the file.

        A guard calls this at startup. If the configured store is missing, it is
        initialized to zero and remembered as expected; a later deletion or
        replacement is then an error instead of a silent taint reset.
        """

        with self._thread_lock, self._file_lock():
            current = self._read_locked(allow_missing=True)
            if current is None:
                self._write_locked(0)
                self._initialized = True
                return 0
            self._initialized = True
            return current

    def read_bits(self) -> int:
        """Return the shared taint bits.

        A store that has never been initialized reads as 0. After
        ``ensure_initialized`` (or any successful read or write), a missing
        store is an error.
        """

        with self._thread_lock, self._file_lock():
            current = self._read_locked(allow_missing=not self._initialized)
            if current is None:
                return 0
            self._initialized = True
            return current

    def add_bits(self, bits: int) -> int:
        """Monotonically OR ``bits`` into the store and return the new total."""

        if isinstance(bits, bool) or not isinstance(bits, int) or bits < 0 or bits & ~3:
            raise TaintStoreError("taint bits must be a subset of 0..3")
        with self._thread_lock, self._file_lock():
            current = self._read_locked(allow_missing=not self._initialized)
            existed = current is not None
            base = 0 if current is None else current
            merged = base | bits
            if existed and merged == base:
                self._initialized = True
                return merged
            self._write_locked(merged)
            self._initialized = True
            return merged
