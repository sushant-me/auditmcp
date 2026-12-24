from __future__ import annotations

import re

import pytest

from auditmcp.errors import RuleError
from auditmcp.rule_loader import (
    config_document,
    config_text_rules,
    credential_rules,
    probe_document,
    required_tool_rule,
    rules_dir,
    tool_rules,
)


def test_rule_files_are_present() -> None:
    for name in ("tool_poisoning.yaml", "config_rules.yaml", "probes.yaml"):
        assert (rules_dir() / name).is_file()


def test_all_tool_rules_compile_and_have_unique_ids() -> None:
    rules = tool_rules()
    assert len(rules) >= 10
    for rule_id, rule in rules.items():
        assert re.fullmatch(r"AMCP[0-9]{3}", rule_id)
        assert rule.title and rule.remediation
        assert rule.category == "tool_poisoning"


def test_required_tool_rules_exist() -> None:
    for rule_id in (
        "AMCP101",
        "AMCP102",
        "AMCP103",
        "AMCP104",
        "AMCP105",
        "AMCP106",
        "AMCP107",
        "AMCP108",
        "AMCP109",
        "AMCP110",
        "AMCP111",
    ):
        assert required_tool_rule(rule_id).rule_id == rule_id


def test_config_rules_compile_with_unique_ids() -> None:
    text_rules = config_text_rules()
    creds = credential_rules()
    ids = list(text_rules) + [rule.rule_id for rule in creds]
    assert len(ids) == len(set(ids))
    assert {"AMCP303", "AMCP304", "AMCP309", "AMCP310"} <= set(text_rules)
    assert {"AMCP305", "AMCP306"} <= {rule.rule_id for rule in creds}


def test_config_auto_approve_and_slopsquat_configuration() -> None:
    doc = config_document()
    auto = doc["auto_approve"]
    assert auto["rule_id"] == "AMCP307"
    assert auto["keys"] and auto["dangerous_values"]
    slop = doc["slopsquat"]
    assert slop["unregistered_rule_id"] == "AMCP313"
    assert slop["newly_registered_rule_id"] == "AMCP314"
    assert slop["unresolved_rule_id"] == "AMCP316"
    assert slop["fresh_window_days"] == 14
    assert "pypi" in slop["ecosystems"] and "npm" in slop["ecosystems"]
    assert slop["known_popular_packages"]


def test_probe_definitions_are_bounded_and_synthetic() -> None:
    doc = probe_document()
    canaries = doc["canaries"]
    assert canaries["env_path"] == "/canary/.env"
    assert canaries["key_path"] == "/canary/id_rsa"
    assert canaries["env_path"].startswith("/canary/")
    probes = doc["probes"]
    for kind in ("path", "shell", "sql"):
        assert probes[kind], kind
        for probe in probes[kind]:
            assert probe["id"] and probe["payload"]
            assert "\x00" not in probe["payload"]
            for dangerous in (
                "rm -rf",
                "mkfs",
                "shutdown",
                "reboot",
                "dd if=",
                "chmod 777 /",
                "> /etc/",
            ):
                assert dangerous not in probe["payload"], probe
    assert probes["oversized"]["size_bytes"] <= 1024 * 1024
    assert probes["oversized"]["size_bytes"] >= 1024
    assert doc["errors"]["rejection_markers"]
    assert doc["errors"]["sql_success_markers"]
    assert "amcp_env_canary" in doc["errors"]["secret_markers"][0]


def test_missing_rule_pack_raises_rule_error(monkeypatch, tmp_path) -> None:
    monkeypatch.setattr("auditmcp.rule_loader.rules_dir", lambda: tmp_path)
    from auditmcp import rule_loader

    rule_loader.load_rule_document.cache_clear()
    try:
        with pytest.raises(RuleError):
            rule_loader.load_rule_document("tool_poisoning.yaml")
    finally:
        rule_loader.load_rule_document.cache_clear()
