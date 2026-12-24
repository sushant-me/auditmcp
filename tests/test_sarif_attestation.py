from __future__ import annotations

import base64
import json
import stat
from pathlib import Path

import pytest

from auditmcp.errors import AttestationError, Severity
from auditmcp.sarif import (
    build_sarif,
    create_attestation,
    findings_digest,
    generate_keypair,
    key_id_from_public_pem,
    sarif_json,
    severity_counts,
    verify_attestation,
    verify_attestation_file,
    write_attestation,
)

from .conftest import finding


def test_sarif_shape_and_levels() -> None:
    findings = [
        finding("AMCP105", Severity.CRITICAL, tool="read_file"),
        finding("AMCP110", Severity.LOW, path="tools.json", line=2),
    ]
    document = build_sarif(findings, target_label="repo")
    assert document["$schema"].endswith("sarif-2.1.0.json")
    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == "auditmcp"
    assert run["tool"]["driver"]["semanticVersion"] == "3.1.1"
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["AMCP105", "AMCP110"]
    levels = {result["ruleId"]: result["level"] for result in run["results"]}
    assert levels == {"AMCP105": "error", "AMCP110": "note"}
    for result in run["results"]:
        expected_uri = "tools.json" if result["ruleId"] == "AMCP110" else "repo/tool.json"
        assert result["locations"][0]["artifactLocation"]["uri"] == expected_uri
        assert result["partialFingerprints"]["auditmcp/v1"]


def test_sarif_critical_and_high_map_to_error() -> None:
    document = build_sarif(
        [
            finding("AMCP105", Severity.CRITICAL),
            finding("AMCP202", Severity.HIGH),
            finding("AMCP201", Severity.MEDIUM),
            finding("AMCP110", Severity.LOW),
            finding("AMCP105", Severity.INFO),
        ],
        target_label="repo",
    )
    levels = {result["level"] for result in document["runs"][0]["results"]}
    assert levels == {"error", "warning", "note"}


def test_sarif_is_deterministic_and_sorted() -> None:
    findings = [
        finding("AMCP999", Severity.LOW, path="b.json", line=9, message="b"),
        finding("AMCP101", Severity.CRITICAL, path="a.json", line=3, message="a"),
        finding("AMCP101", Severity.CRITICAL, path="a.json", line=3, message="a"),
    ]
    first = sarif_json(findings, target_label="repo")
    second = sarif_json(list(reversed(findings)), target_label="repo")
    assert first == second
    document = json.loads(first)
    ids = [result["ruleId"] for result in document["runs"][0]["results"]]
    assert ids == ["AMCP101", "AMCP999"]
    assert len(document["runs"][0]["results"]) == 2


def test_sarif_no_wall_clock_or_volatile_fields() -> None:
    rendered = sarif_json([finding()], target_label="repo")
    lowered = rendered.lower()
    assert "generated_at" not in lowered
    assert "timestamp" not in lowered
    assert "hostname" not in lowered


def test_sarif_sandbox_uri_preserved() -> None:
    document = build_sarif(
        [finding("AMCP701", Severity.CRITICAL, path="sandbox://canary/.env", line=None)],
        target_label="repo",
    )
    uri = document["runs"][0]["results"][0]["locations"][0]["artifactLocation"]["uri"]
    assert uri == "sandbox://canary/.env"


def test_sarif_result_without_path_has_no_locations() -> None:
    document = build_sarif(
        [finding("AMCP801", Severity.HIGH, path=None, line=None)],
        target_label="repo",
    )
    assert "locations" not in document["runs"][0]["results"][0]


def test_keypair_permissions_and_public_key(tmp_path: Path) -> None:
    keys = generate_keypair(tmp_path / "keys")
    mode = stat.S_IMODE(keys.private_key_path.stat().st_mode)
    assert mode == 0o600
    assert keys.public_key_path.is_file()
    assert keys.public_key_sha256 == key_id_from_public_pem(keys.public_key_pem())
    assert "BEGIN PRIVATE KEY" in keys.private_key_path.read_text(encoding="utf-8")
    assert "BEGIN PUBLIC KEY" in keys.public_key_path.read_text(encoding="utf-8")


def test_keygen_is_reused_without_force(tmp_path: Path) -> None:
    first = generate_keypair(tmp_path)
    second = generate_keypair(tmp_path)
    assert first.public_key_sha256 == second.public_key_sha256


def test_keygen_force_replaces_keypair(tmp_path: Path) -> None:
    first = generate_keypair(tmp_path)
    second = generate_keypair(tmp_path, force=True)
    assert first.public_key_sha256 != second.public_key_sha256


def test_attestation_sign_and_verify(tmp_path: Path) -> None:
    keys = generate_keypair(tmp_path / "keys")
    payload = {"schema": "test/1", "findings_digest": "abc", "count": 3}
    envelope = create_attestation(payload, keys.private_key_path)
    assert envelope["algorithm"] == "Ed25519"
    assert envelope["payload"] == payload
    result = verify_attestation(envelope, keys.public_key_pem())
    assert result.valid
    assert result.errors == ()
    assert result.payload == payload
    assert result.payload_sha256 == envelope["payload_sha256"]


def test_attestation_tampered_payload_fails(tmp_path: Path) -> None:
    keys = generate_keypair(tmp_path / "keys")
    envelope = create_attestation({"count": 3}, keys.private_key_path)
    envelope["payload"]["count"] = 4
    result = verify_attestation(envelope, keys.public_key_pem())
    assert not result.valid
    assert any("payload_sha256" in error for error in result.errors)
    assert any("signature" in error for error in result.errors)


def test_attestation_wrong_public_key_fails(tmp_path: Path) -> None:
    keys = generate_keypair(tmp_path / "keys")
    other = generate_keypair(tmp_path / "other")
    envelope = create_attestation({"x": 1}, keys.private_key_path)
    result = verify_attestation(envelope, other.public_key_pem())
    assert not result.valid
    assert any("different public key" in error for error in result.errors)


def test_attestation_bad_signature_fails(tmp_path: Path) -> None:
    keys = generate_keypair(tmp_path / "keys")
    envelope = create_attestation({"x": 1}, keys.private_key_path)
    raw = bytearray(base64.b64decode(envelope["signature_b64"]))
    raw[0] ^= 1
    envelope["signature_b64"] = base64.b64encode(bytes(raw)).decode()
    result = verify_attestation(envelope, keys.public_key_pem())
    assert not result.valid


@pytest.mark.parametrize(
    "mutator,expected",
    [
        (lambda e: e.update(attestation_version=2), "unsupported"),
        (lambda e: e.update(algorithm="RSA"), "algorithm"),
        (lambda e: e.update(payload="nope"), "payload must"),
        (lambda e: e.update(signature_b64="***"), "signature"),
    ],
)
def test_attestation_structure_checks(tmp_path: Path, mutator, expected: str) -> None:
    keys = generate_keypair(tmp_path / "keys")
    envelope = create_attestation({"x": 1}, keys.private_key_path)
    mutator(envelope)
    result = verify_attestation(envelope, keys.public_key_pem())
    assert not result.valid
    assert any(expected.lower() in error.lower() for error in result.errors)


def test_attestation_invalid_public_key() -> None:
    result = verify_attestation({"payload": {}}, b"not a key")
    assert not result.valid
    assert "invalid public key" in result.errors[0]


def test_attestation_file_roundtrip(tmp_path: Path) -> None:
    keys = generate_keypair(tmp_path / "keys")
    envelope = create_attestation({"x": 1}, keys.private_key_path)
    path = tmp_path / "attestation.json"
    write_attestation(path, envelope)
    result = verify_attestation_file(path, keys.public_key_path)
    assert result.valid
    path.write_text(path.read_text(encoding="utf-8").replace('"x": 1', '"x": 2'), encoding="utf-8")
    assert not verify_attestation_file(path, keys.public_key_path).valid


def test_attestation_failure_is_typed(tmp_path: Path) -> None:
    with pytest.raises(AttestationError, match="both exist"):
        from auditmcp.sarif import ensure_keypair

        ensure_keypair(tmp_path / "keys", private_key_path=tmp_path / "missing.pem")


def test_existing_mismatched_keypair_is_rejected(tmp_path: Path) -> None:
    first = generate_keypair(tmp_path / "first")
    second = generate_keypair(tmp_path / "second")
    # Replace the first public key with a different key's public key.
    first.public_key_path.write_bytes(second.public_key_pem())
    with pytest.raises(AttestationError, match="key pair mismatch"):
        generate_keypair(tmp_path / "first")


def test_findings_digest_order_and_duplicate_invariant() -> None:
    a = finding("AMCP105", Severity.HIGH, path="a")
    b = finding("AMCP202", Severity.CRITICAL, path="b")
    assert findings_digest([a, b]) == findings_digest([b, a])
    assert findings_digest([a, a]) == findings_digest([a])
    changed = finding("AMCP105", Severity.HIGH, path="a", message="different")
    assert findings_digest([a]) != findings_digest([changed])


def test_severity_counts_include_zeroes() -> None:
    counts = severity_counts([finding("AMCP105", Severity.HIGH)])
    assert counts == {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}
