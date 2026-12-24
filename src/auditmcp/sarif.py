"""SARIF 2.1.0 output and Ed25519-signed audit attestations.

SARIF output is deterministic: rules and results are sorted, no wall-clock
timestamps are embedded, and every result carries a stable partial fingerprint.
Attestations wrap the canonical report digest in a detached Ed25519 signature
that can be verified offline with only the published public key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .errors import SARIF_LEVEL, AttestationError, Finding, Severity, sort_findings
from .strict_json import canonical_bytes, dumps_pretty, load_file_strict

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
ATTESTATION_VERSION = 1
TOOL_NAME = "auditmcp"
TOOL_VERSION = "3.1.1"


def _artifact_uri(path: str) -> str:
    if path.startswith("sandbox://"):
        return "sandbox://" + quote(path[len("sandbox://") :], safe="/")
    return quote(path.replace("\\", "/"), safe="/:@-._~")


def _rule_descriptor(rule_id: str, finding: Finding) -> dict[str, Any]:
    return {
        "id": rule_id,
        "name": finding.title.replace(" ", "")[:120] or rule_id,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.remediation or finding.title},
        "defaultConfiguration": {"level": SARIF_LEVEL[finding.severity]},
        "help": {"text": finding.remediation or finding.title},
        "properties": {
            "category": finding.category,
            "severity": finding.severity.value,
            "tags": [finding.category],
        },
    }


def build_sarif(
    findings: Sequence[Finding],
    *,
    target_label: str,
    tool_version: str = TOOL_VERSION,
) -> dict[str, Any]:
    """Build a deterministic SARIF 2.1.0 document."""

    ordered = sort_findings(list(findings))
    rule_findings: dict[str, Finding] = {}
    for finding in ordered:
        rule_findings.setdefault(finding.rule_id, finding)
    rules = [_rule_descriptor(rule_id, rule_findings[rule_id]) for rule_id in sorted(rule_findings)]
    rule_index = {rule["id"]: index for index, rule in enumerate(rules)}
    results: list[dict[str, Any]] = []
    for finding in ordered:
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "ruleIndex": rule_index[finding.rule_id],
            "level": SARIF_LEVEL[finding.severity],
            "message": {"text": f"{finding.title}: {finding.message}"},
            "partialFingerprints": {"auditmcp/v1": finding.fingerprint},
            "properties": {
                "severity": finding.severity.value,
                "category": finding.category,
                "confidence": finding.confidence,
                "tool": finding.tool,
                "remediation": finding.remediation,
                "fingerprint": finding.fingerprint,
            },
        }
        if finding.path:
            location: dict[str, Any] = {
                "artifactLocation": {"uri": _artifact_uri(finding.path)},
                "region": {
                    "startLine": finding.line or 1,
                    "startColumn": finding.column or 1,
                },
            }
            result["locations"] = [location]
        if finding.tool:
            result["properties"]["tool"] = finding.tool
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "semanticVersion": tool_version,
                        "rules": rules,
                        "properties": {
                            "deterministic": True,
                            "target": target_label,
                        },
                    }
                },
                "results": results,
            }
        ],
    }


def sarif_json(findings: Sequence[Finding], *, target_label: str) -> str:
    """Serialize SARIF deterministically with a trailing newline."""

    return dumps_pretty(build_sarif(findings, target_label=target_label))


@dataclass(frozen=True)
class KeyPair:
    private_key_path: Path
    public_key_path: Path
    public_key_sha256: str

    def public_key_pem(self) -> bytes:
        return self.public_key_path.read_bytes()


def key_id_from_public_pem(public_key_pem: bytes) -> str:
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
    except Exception as exc:
        raise AttestationError(f"invalid Ed25519 public key PEM: {exc}") from exc
    if not isinstance(public_key, Ed25519PublicKey):
        raise AttestationError("public key is not Ed25519")
    return hashlib.sha256(public_key_pem).hexdigest()


def generate_keypair(out_dir: str | Path, *, force: bool = False) -> KeyPair:
    """Create an Ed25519 keypair with restrictive permissions on the private key."""

    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    private_path = directory / "ed25519_private.pem"
    public_path = directory / "ed25519_public.pem"
    if (private_path.exists() or public_path.exists()) and not force:
        if private_path.is_file() and public_path.is_file():
            return _existing_keypair(private_path, public_path)
        raise AttestationError(
            f"incomplete keypair exists in {directory}; pass --force to regenerate"
        )
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    temp_private = private_path.with_name(f".{private_path.name}.tmp.{os.getpid()}")
    temp_public = public_path.with_name(f".{public_path.name}.tmp.{os.getpid()}")
    try:
        fd = os.open(temp_private, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(private_pem)
        os.replace(temp_private, private_path)
        os.chmod(private_path, 0o600)
        temp_public.write_bytes(public_pem)
        os.chmod(temp_public, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
        os.replace(temp_public, public_path)
    except OSError as exc:
        raise AttestationError(f"cannot write keypair in {directory}: {exc}") from exc
    return KeyPair(
        private_key_path=private_path,
        public_key_path=public_path,
        public_key_sha256=key_id_from_public_pem(public_pem),
    )


def ensure_keypair(
    directory: str | Path, *, private_key_path: Path | None = None, force: bool = False
) -> KeyPair:
    """Load a supplied private key or create/reuse a keypair in ``directory``."""

    if private_key_path is not None:
        key_path = private_key_path
        public_path = key_path.with_name("ed25519_public.pem")
        if key_path.name != "ed25519_private.pem":
            public_path = key_path.with_suffix(".public.pem")
        if not key_path.is_file() or not public_path.is_file():
            raise AttestationError(
                f"signing key {key_path} and adjacent public key {public_path} must both exist; "
                "run `auditmcp keygen --out DIR` first"
            )
        return _existing_keypair(key_path, public_path)
    return generate_keypair(directory, force=force)


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    except Exception as exc:
        raise AttestationError(f"cannot load Ed25519 private key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise AttestationError("signing key is not Ed25519")
    return key


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
    except Exception as exc:
        raise AttestationError(f"cannot load Ed25519 public key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise AttestationError("public key is not Ed25519")
    return key


def _existing_keypair(private_path: Path, public_path: Path) -> KeyPair:
    """Load an existing pair and prove the public file matches the private key."""

    private_key = load_private_key(private_path)
    derived_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    try:
        actual_public = public_path.read_bytes()
    except OSError as exc:
        raise AttestationError(f"cannot read public key {public_path}: {exc}") from exc
    if actual_public != derived_public:
        raise AttestationError(
            f"key pair mismatch: {public_path} is not the public key for {private_path}"
        )
    return KeyPair(
        private_key_path=private_path,
        public_key_path=public_path,
        public_key_sha256=hashlib.sha256(actual_public).hexdigest(),
    )


def create_attestation(payload: Mapping[str, Any], private_key_path: str | Path) -> dict[str, Any]:
    """Sign a canonical JSON payload and return the attestation envelope."""

    private_key = load_private_key(private_key_path)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    payload_digest = hashlib.sha256(canonical_bytes(dict(payload))).hexdigest()
    signature = private_key.sign(canonical_bytes(dict(payload)))
    return {
        "attestation_version": ATTESTATION_VERSION,
        "algorithm": "Ed25519",
        "payload_sha256": payload_digest,
        "public_key_sha256": hashlib.sha256(public_pem).hexdigest(),
        "payload": dict(payload),
        "signature_b64": base64.b64encode(signature).decode("ascii"),
    }


def write_attestation(path: str | Path, envelope: Mapping[str, Any]) -> None:
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(dumps_pretty(dict(envelope)), encoding="utf-8")
    except OSError as exc:
        raise AttestationError(f"cannot write attestation {path}: {exc}") from exc


@dataclass(frozen=True)
class AttestationVerification:
    valid: bool
    errors: tuple[str, ...]
    payload: dict[str, Any] | None = None
    payload_sha256: str | None = None
    public_key_sha256: str | None = None


def verify_attestation(envelope: Any, public_key_pem: bytes | str) -> AttestationVerification:
    """Verify the envelope structure, canonical digest, and Ed25519 signature."""

    errors: list[str] = []
    if isinstance(public_key_pem, str):
        public_key_pem = public_key_pem.encode("utf-8")
    try:
        public_key = serialization.load_pem_public_key(public_key_pem)
    except Exception as exc:
        return AttestationVerification(False, (f"invalid public key PEM: {exc}",))
    if not isinstance(public_key, Ed25519PublicKey):
        return AttestationVerification(False, ("public key is not Ed25519",))
    if not isinstance(envelope, Mapping):
        return AttestationVerification(False, ("attestation must be a JSON object",))
    if envelope.get("attestation_version") != ATTESTATION_VERSION:
        errors.append(f"unsupported attestation_version {envelope.get('attestation_version')!r}")
    if envelope.get("algorithm") != "Ed25519":
        errors.append("algorithm must be Ed25519")
    payload = envelope.get("payload")
    if not isinstance(payload, Mapping):
        errors.append("payload must be a JSON object")
        return AttestationVerification(False, tuple(errors))
    try:
        canonical = canonical_bytes(dict(payload))
    except Exception as exc:
        errors.append(f"payload is not canonicalizable: {exc}")
        return AttestationVerification(False, tuple(errors))
    computed_payload_digest = hashlib.sha256(canonical).hexdigest()
    stated_payload_digest = envelope.get("payload_sha256")
    if stated_payload_digest != computed_payload_digest:
        errors.append("payload_sha256 does not match the canonical payload")
    key_digest = hashlib.sha256(public_key_pem).hexdigest()
    stated_key_digest = envelope.get("public_key_sha256")
    if stated_key_digest is not None and stated_key_digest != key_digest:
        errors.append("attestation was signed by a different public key")
    signature_b64 = envelope.get("signature_b64")
    if not isinstance(signature_b64, str):
        errors.append("signature_b64 must be a base64 string")
    else:
        try:
            signature = base64.b64decode(signature_b64, validate=True)
            public_key.verify(signature, canonical)
        except (ValueError, binascii.Error, InvalidSignature) as exc:
            errors.append(f"Ed25519 signature verification failed: {type(exc).__name__}")
    return AttestationVerification(
        valid=not errors,
        errors=tuple(errors),
        payload=dict(payload),
        payload_sha256=computed_payload_digest,
        public_key_sha256=key_digest,
    )


def verify_attestation_file(
    attestation_path: str | Path, public_key_path: str | Path
) -> AttestationVerification:
    try:
        envelope = load_file_strict(attestation_path)
    except Exception as exc:
        return AttestationVerification(False, (f"cannot load attestation: {exc}",))
    try:
        public_key_pem = Path(public_key_path).read_bytes()
    except OSError as exc:
        return AttestationVerification(False, (f"cannot read public key: {exc}",))
    return verify_attestation(envelope, public_key_pem)


def severity_counts(findings: Sequence[Finding]) -> dict[str, int]:
    counts = {severity.value: 0 for severity in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts


def findings_digest(findings: Sequence[Finding]) -> str:
    """Stable hash of the complete finding set, independent of timestamps."""

    ordered = sort_findings(list(findings))
    return hashlib.sha256(canonical_bytes([finding.to_dict() for finding in ordered])).hexdigest()
