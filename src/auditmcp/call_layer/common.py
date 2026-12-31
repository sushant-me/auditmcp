"""Shared canonical signing, key, and time helpers for the call layer."""

from __future__ import annotations

import base64
import binascii
import hashlib
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..strict_json import canonical_bytes, canonical_sha256, dumps_canonical, loads_strict
from .errors import CallLayerError

DOMAIN_POLICY = "auditmcp-call-policy-v1"
DOMAIN_TOKEN_ROOT = "auditmcp-capability-root-v1"
DOMAIN_TOKEN_ATTENUATION = "auditmcp-capability-attenuation-v1"
DOMAIN_AUDIT_HEAD = "auditmcp-call-chain-head-v1"
DOMAIN_TAINT_STATE = "auditmcp-call-taint-state-v1"

MAX_TOKEN_BYTES = 256 * 1024


def now_ms() -> int:
    return int(time.time() * 1000)


def _invalid(message: str, exc: Exception | None = None) -> CallLayerError:
    error = CallLayerError(message)
    if exc is not None:
        error.__cause__ = exc
    return error


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    try:
        raw = Path(path).expanduser().read_bytes()
        key = serialization.load_pem_private_key(raw, password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise CallLayerError(f"cannot load Ed25519 private key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise CallLayerError(f"{path} is not an Ed25519 private key")
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    try:
        raw = Path(path).expanduser().read_bytes()
        key = serialization.load_pem_public_key(raw)
    except (OSError, ValueError, TypeError) as exc:
        raise CallLayerError(f"cannot load Ed25519 public key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise CallLayerError(f"{path} is not an Ed25519 public key")
    return key


def raw_public_hex(key: Ed25519PublicKey | Ed25519PrivateKey) -> str:
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def public_key_from_raw_hex(value: str) -> Ed25519PublicKey:
    if not isinstance(value, str) or len(value) != 64:
        raise CallLayerError("Ed25519 public key must be 64 hex characters")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise CallLayerError("Ed25519 public key is not valid hex") from exc
    try:
        key = serialization.load_der_public_key(
            b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" + raw
        )
    except (ValueError, TypeError) as exc:
        raise CallLayerError("invalid raw Ed25519 public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise CallLayerError("public key is not Ed25519")
    return key


def key_fingerprint(key: Ed25519PublicKey | Ed25519PrivateKey) -> str:
    return hashlib.sha256(bytes.fromhex(raw_public_hex(key))).hexdigest()


def domain_bytes(domain: str, value: Any) -> bytes:
    return domain.encode("ascii") + b"\n" + canonical_bytes(value)


def sign_domain(domain: str, value: Any, private_key: Ed25519PrivateKey) -> str:
    return private_key.sign(domain_bytes(domain, value)).hex()


def verify_domain(
    domain: str,
    value: Any,
    signature_hex: str,
    public_key: Ed25519PublicKey,
) -> bool:
    if not isinstance(signature_hex, str) or len(signature_hex) != 128:
        return False
    try:
        signature = bytes.fromhex(signature_hex)
    except ValueError:
        return False
    try:
        public_key.verify(signature, domain_bytes(domain, value))
    except InvalidSignature:
        return False
    return True


def canonical_json_text(value: Any) -> str:
    return dumps_canonical(value)


def load_json_file(path: str | Path, *, max_bytes: int = 16 * 1024 * 1024) -> Any:
    try:
        raw = Path(path).expanduser().read_bytes()
    except OSError as exc:
        raise CallLayerError(f"cannot read {path}: {exc}") from exc
    if len(raw) > max_bytes:
        raise CallLayerError(f"{path} exceeds {max_bytes} bytes")
    try:
        return loads_strict(raw, max_bytes=max_bytes)
    except Exception as exc:
        raise CallLayerError(f"invalid strict JSON in {path}: {exc}") from exc


def strict_hex(value: Any, length: int, label: str) -> str:
    if not isinstance(value, str) or len(value) != length:
        raise CallLayerError(f"{label} must be {length} hex characters")
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise CallLayerError(f"{label} is not valid hex") from exc
    if value.lower() != value:
        raise CallLayerError(f"{label} must be lowercase hex")
    return value


def b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64d(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise CallLayerError("invalid base64") from exc


def policy_digest(policy_payload: Mapping[str, Any]) -> str:
    return canonical_sha256(policy_payload)
