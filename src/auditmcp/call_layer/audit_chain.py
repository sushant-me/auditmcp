"""Append-only hash-chained call audit log with Ed25519-signed head snapshots."""

from __future__ import annotations

import contextlib
import os
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ..sarif import ensure_keypair
from ..strict_json import canonical_bytes, canonical_sha256, dumps_pretty, loads_strict
from .common import (
    DOMAIN_AUDIT_HEAD,
    load_private_key,
    now_ms,
    sign_domain,
    verify_domain,
)
from .errors import AuditChainError

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64
CHAIN_FILENAME = "calls.jsonl"
HEAD_FILENAME = "head.json"
ENTRY_FIELDS = frozenset(
    {
        "version",
        "seq",
        "timestamp_ms",
        "session_id",
        "event",
        "subject",
        "token_id",
        "tool",
        "arguments_sha256",
        "context_taint",
        "decision",
        "reason",
        "policy_sha256",
        "latency_us",
        "prev_hash",
        "hash",
    }
)
HEAD_FIELDS = frozenset({"version", "count", "last_hash", "updated_at_ms", "signature"})


@dataclass(frozen=True)
class ChainVerification:
    valid: bool
    errors: tuple[str, ...]
    count: int
    last_hash: str
    head: dict[str, Any] | None


def _head_payload(head: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": 1,
        "count": head["count"],
        "last_hash": head["last_hash"],
        "updated_at_ms": head["updated_at_ms"],
    }


def _entry_hash(entry: dict[str, Any]) -> str:
    body = {key: value for key, value in entry.items() if key != "hash"}
    return canonical_sha256(body)


def _read_chain_lines(path: Path) -> list[bytes]:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise AuditChainError(f"cannot read audit chain {path}: {exc}") from exc
    if not raw:
        return []
    return raw.splitlines()


def _parse_chain(
    chain_path: Path,
) -> tuple[list[dict[str, Any]], list[str]]:
    entries: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        lines = _read_chain_lines(chain_path)
    except AuditChainError as exc:
        return [], [str(exc)]
    previous = GENESIS_HASH
    for index, line in enumerate(lines, start=1):
        if not line.strip():
            errors.append(f"line {index}: blank line in audit chain")
            continue
        try:
            entry = loads_strict(line, max_bytes=1024 * 1024)
        except Exception as exc:
            errors.append(f"line {index}: invalid strict JSON: {exc}")
            continue
        if not isinstance(entry, dict):
            errors.append(f"line {index}: entry is not an object")
            continue
        if set(entry) != ENTRY_FIELDS:
            missing = sorted(ENTRY_FIELDS - set(entry))
            extra = sorted(set(entry) - ENTRY_FIELDS)
            errors.append(f"line {index}: fields mismatch missing={missing} extra={extra}")
            continue
        if entry.get("version") != 1:
            errors.append(f"line {index}: unsupported version")
            continue
        if entry.get("seq") != index:
            errors.append(f"line {index}: expected seq {index}, got {entry.get('seq')!r}")
        if entry.get("prev_hash") != previous:
            errors.append(f"line {index}: prev_hash does not match previous entry")
        expected_hash = _entry_hash(entry)
        if entry.get("hash") != expected_hash:
            errors.append(f"line {index}: entry hash mismatch")
        previous = str(entry.get("hash", ""))
        entries.append(entry)
    return entries, errors


def verify_chain(
    chain_path: str | Path,
    head_path: str | Path,
    public_key: Ed25519PublicKey | str | Path,
) -> ChainVerification:
    chain = Path(chain_path)
    head_file = Path(head_path)
    if isinstance(public_key, (str, Path)):
        try:
            from .common import load_public_key

            key = load_public_key(public_key)
        except Exception as exc:
            return ChainVerification(False, (f"cannot load public key: {exc}",), 0, "", None)
    else:
        key = public_key
    errors: list[str] = []
    entries, parse_errors = _parse_chain(chain)
    errors.extend(parse_errors)
    head: dict[str, Any] | None = None
    if not head_file.is_file():
        errors.append(f"head snapshot not found: {head_file}")
    else:
        try:
            raw_head = loads_strict(head_file.read_bytes(), max_bytes=1024 * 1024)
        except Exception as exc:
            errors.append(f"invalid head snapshot: {exc}")
        else:
            if not isinstance(raw_head, dict):
                errors.append("head snapshot is not an object")
            elif set(raw_head) != HEAD_FIELDS:
                errors.append("head snapshot fields mismatch")
            else:
                head = raw_head
                if raw_head.get("version") != 1:
                    errors.append("head snapshot version is not 1")
                count = raw_head.get("count")
                last_hash = raw_head.get("last_hash")
                updated = raw_head.get("updated_at_ms")
                if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                    errors.append("head count is not a non-negative integer")
                if not isinstance(last_hash, str) or len(last_hash) != 64:
                    errors.append("head last_hash is not a 64-char hash")
                if isinstance(updated, bool) or not isinstance(updated, int) or updated < 0:
                    errors.append("head updated_at_ms is not a non-negative integer")
                if not errors:
                    if not verify_domain(
                        DOMAIN_AUDIT_HEAD,
                        _head_payload(raw_head),
                        str(raw_head.get("signature", "")),
                        key,
                    ):
                        errors.append("head snapshot signature is invalid")
                    if count != len(entries):
                        errors.append(f"head count {count} does not match {len(entries)} entries")
                    last_actual = entries[-1].get("hash") if entries else GENESIS_HASH
                    if last_hash != last_actual:
                        errors.append("head last_hash does not match the last entry")
    last_hash = entries[-1].get("hash", "") if entries else GENESIS_HASH
    return ChainVerification(
        valid=not errors,
        errors=tuple(errors),
        count=len(entries),
        last_hash=str(last_hash),
        head=head,
    )


def verify_chain_dir(
    audit_dir: str | Path,
    public_key: Ed25519PublicKey | str | Path,
) -> ChainVerification:
    root = Path(audit_dir)
    return verify_chain(root / CHAIN_FILENAME, root / HEAD_FILENAME, public_key)


class AuditChain:
    """Thread-safe append-only audit chain writer."""

    def __init__(
        self,
        audit_dir: str | Path,
        *,
        private_key_path: str | Path | None = None,
        fsync: bool = False,
    ) -> None:
        self.directory = Path(audit_dir).expanduser().resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.chain_path = self.directory / CHAIN_FILENAME
        self.head_path = self.directory / HEAD_FILENAME
        self.public_key_path = self.directory / "call_audit_public.pem"
        self._fsync = fsync
        self._lock = threading.Lock()
        if private_key_path is None:
            pair = ensure_keypair(self.directory / "keys")
            self.private_key = load_private_key(pair.private_key_path)
            public_pem = pair.public_key_pem()
        else:
            self.private_key = load_private_key(private_key_path)
            public_pem = self.private_key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        self.public_key = self.private_key.public_key()
        self.public_key_path.write_bytes(public_pem)
        self._count = 0
        self._last_hash = GENESIS_HASH
        with self._file_lock():
            self.public_key_path.write_bytes(public_pem)
            if self.chain_path.exists() or self.head_path.exists():
                if not self.chain_path.exists() and self.head_path.is_file():
                    self._recover_empty_head_only()
                if not self.chain_path.is_file() or not self.head_path.is_file():
                    raise AuditChainError(
                        "audit directory must contain both calls.jsonl and head.json"
                    )
                result = verify_chain_dir(self.directory, self.public_key)
                if not result.valid:
                    raise AuditChainError(
                        "existing audit chain failed verification: " + "; ".join(result.errors)
                    )
                self._count = result.count
                self._last_hash = result.last_hash
            else:
                self._write_head()

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
        if fcntl is None:
            yield
            return
        lock_path = self.directory / ".audit.lock"
        with lock_path.open("a+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _read_head_under_lock(self) -> dict[str, Any]:
        try:
            raw = loads_strict(self.head_path.read_bytes(), max_bytes=1024 * 1024)
        except Exception as exc:
            raise AuditChainError(f"invalid head snapshot: {exc}") from exc
        if not isinstance(raw, dict) or set(raw) != HEAD_FIELDS:
            raise AuditChainError("head snapshot fields mismatch")
        if raw.get("version") != 1:
            raise AuditChainError("head snapshot version is not 1")
        count = raw.get("count")
        last_hash = raw.get("last_hash")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
            or not isinstance(last_hash, str)
            or len(last_hash) != 64
        ):
            raise AuditChainError("head snapshot count or last_hash is invalid")
        if not verify_domain(
            DOMAIN_AUDIT_HEAD,
            _head_payload(raw),
            str(raw.get("signature", "")),
            self.public_key,
        ):
            raise AuditChainError("head snapshot signature is invalid")
        return raw

    def _recover_empty_head_only(self) -> None:
        head = self._read_head_under_lock()
        if head["count"] != 0 or head["last_hash"] != GENESIS_HASH:
            raise AuditChainError("audit directory has a non-empty signed head but no calls.jsonl")
        self.chain_path.touch()

    def _refresh_state_under_lock(self) -> None:
        head = self._read_head_under_lock()
        count = int(head["count"])
        last_hash = str(head["last_hash"])
        if count == 0:
            if self.chain_path.exists() and self.chain_path.stat().st_size > 0:
                raise AuditChainError("signed head says zero entries but calls.jsonl is not empty")
            self._count = 0
            self._last_hash = GENESIS_HASH
            return
        if not self.chain_path.is_file():
            raise AuditChainError("signed head has entries but calls.jsonl is missing")
        lines = [line for line in self.chain_path.read_bytes().splitlines() if line.strip()]
        if len(lines) != count:
            raise AuditChainError(
                f"signed head count {count} does not match {len(lines)} chain entries"
            )
        try:
            last = loads_strict(lines[-1], max_bytes=1024 * 1024)
        except Exception as exc:
            raise AuditChainError(f"last audit entry is invalid: {exc}") from exc
        if not isinstance(last, dict) or set(last) != ENTRY_FIELDS:
            raise AuditChainError("last audit entry fields mismatch")
        if last.get("seq") != count or last.get("hash") != last_hash:
            raise AuditChainError("last audit entry does not match the signed head")
        if last.get("hash") != _entry_hash(last):
            raise AuditChainError("last audit entry hash mismatch")
        if count == 1:
            expected_prev = GENESIS_HASH
        else:
            try:
                previous = loads_strict(lines[-2], max_bytes=1024 * 1024)
            except Exception as exc:
                raise AuditChainError(f"previous audit entry is invalid: {exc}") from exc
            if not isinstance(previous, dict):
                raise AuditChainError("previous audit entry is not an object")
            expected_prev = str(previous.get("hash", ""))
        if last.get("prev_hash") != expected_prev:
            raise AuditChainError("last audit entry prev_hash does not match its predecessor")
        self._count = count
        self._last_hash = last_hash

    def _head_mapping(self, now: int) -> dict[str, Any]:
        payload = {
            "version": 1,
            "count": self._count,
            "last_hash": self._last_hash,
            "updated_at_ms": now,
        }
        return {
            "version": 1,
            "count": self._count,
            "last_hash": self._last_hash,
            "updated_at_ms": now,
            "signature": sign_domain(DOMAIN_AUDIT_HEAD, payload, self.private_key),
        }

    def _write_head(self) -> None:
        head = self._head_mapping(now_ms())
        temp = self.head_path.with_name(f".{self.head_path.name}.tmp.{os.getpid()}")
        temp.write_text(dumps_pretty(head) + "\n", encoding="utf-8")
        os.replace(temp, self.head_path)

    def append(
        self,
        *,
        event: str,
        decision: str,
        reason: str,
        session_id: str,
        subject: str = "",
        token_id: str | None = None,
        tool: str | None = None,
        arguments_sha256: str | None = None,
        context_taint: int | None = None,
        policy_sha256: str | None = None,
        latency_us: int | None = None,
        timestamp_ms: int | None = None,
    ) -> dict[str, Any]:
        if not session_id or not event or not decision:
            raise AuditChainError("event, decision, and session_id are required")
        with self._lock, self._file_lock():
            self._refresh_state_under_lock()
            seq = self._count + 1
            entry: dict[str, Any] = {
                "version": 1,
                "seq": seq,
                "timestamp_ms": timestamp_ms if timestamp_ms is not None else now_ms(),
                "session_id": session_id,
                "event": event,
                "subject": subject,
                "token_id": token_id,
                "tool": tool,
                "arguments_sha256": arguments_sha256,
                "context_taint": context_taint,
                "decision": decision,
                "reason": reason,
                "policy_sha256": policy_sha256,
                "latency_us": latency_us,
                "prev_hash": self._last_hash,
            }
            entry["hash"] = _entry_hash(entry)
            line = canonical_bytes(entry) + b"\n"
            try:
                with self.chain_path.open("ab") as handle:
                    handle.write(line)
                    handle.flush()
                    if self._fsync:
                        os.fsync(handle.fileno())
                self._count = seq
                self._last_hash = entry["hash"]
                self._write_head()
                if self._fsync:
                    with self.head_path.open("rb") as handle:
                        os.fsync(handle.fileno())
            except OSError as exc:
                raise AuditChainError(f"cannot append audit entry: {exc}") from exc
            return entry
