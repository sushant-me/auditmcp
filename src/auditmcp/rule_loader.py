"""Load and compile the bundled deterministic rule packs.

Rules are data, not model judgments.  They are parsed with a strict YAML loader
that rejects duplicate mapping keys and every regex is compiled at load time so
a malformed rule fails the engine before any target is scanned.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from .errors import RuleError, Severity

_NEGATION_PREFIX = re.compile(
    r"(?i)(?:\b(?:never|not|no|cannot|can't|won't|don't|doesn't|didn't|"
    r"must not|should not|shall not)\s+(?:\w+[\s,]+){0,2})$"
)


def has_negation_prefix(text: str, start: int) -> bool:
    """Return whether a regex match begins in a negated clause window."""

    window = text[max(0, start - 48) : start]
    return bool(_NEGATION_PREFIX.search(window))


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that fails on duplicate keys instead of silently overwriting."""


def _construct_mapping(loader: _UniqueKeyLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    loader.flatten_mapping(node)
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in mapping:
            raise RuleError(f"duplicate YAML key {key!r} in rule pack")
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def parse_yaml_strict(text: str) -> Any:
    """Parse YAML while rejecting duplicate mapping keys."""

    return yaml.load(text, Loader=_UniqueKeyLoader)


def rules_dir() -> Path:
    """Locate the rule pack in a source checkout or an installed wheel."""

    packaged = Path(__file__).resolve().parent / "rules"
    if packaged.is_dir():
        return packaged
    checkout = Path(__file__).resolve().parents[2] / "rules"
    if checkout.is_dir():
        return checkout
    raise RuleError(f"bundled rule directory not found next to {__file__}")


@cache
def load_rule_document(name: str) -> dict[str, Any]:
    path = rules_dir() / name
    try:
        raw = yaml.load(path.read_text(encoding="utf-8"), Loader=_UniqueKeyLoader)
    except RuleError:
        raise
    except (OSError, yaml.YAMLError) as exc:
        raise RuleError(f"cannot load rule pack {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise RuleError(f"rule pack {name} must be a YAML mapping")
    if raw.get("version") != 1:
        raise RuleError(f"rule pack {name} has unsupported version {raw.get('version')!r}")
    return raw


def _require_list(container: dict[str, Any], key: str, context: str) -> list[Any]:
    value = container.get(key)
    if not isinstance(value, list):
        raise RuleError(f"{context}.{key} must be a list")
    return value


@dataclass(frozen=True)
class RuleDef:
    """One compiled text-detection rule."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]


def compile_patterns(values: Any, context: str) -> tuple[re.Pattern[str], ...]:
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise RuleError(f"{context} must be a list of regex strings")
    compiled: list[re.Pattern[str]] = []
    for pattern in values:
        try:
            compiled.append(re.compile(pattern))
        except re.error as exc:
            raise RuleError(f"invalid regex in {context}: {exc}: {pattern!r}") from exc
    return tuple(compiled)


def _compile_rule(raw: Any, context: str) -> RuleDef:
    if not isinstance(raw, dict):
        raise RuleError(f"{context} must be a mapping")
    try:
        rule_id = str(raw["id"])
        title = str(raw["title"])
        severity = Severity(str(raw["severity"]))
        category = str(raw["category"])
        remediation = str(raw.get("remediation", ""))
    except (KeyError, ValueError) as exc:
        raise RuleError(f"invalid rule metadata in {context}: {exc}") from exc
    if not re.fullmatch(r"[A-Z][A-Z0-9]{1,7}[0-9]{3}", rule_id):
        raise RuleError(f"rule id {rule_id!r} does not match the auditmcp catalog format")
    patterns = compile_patterns(raw.get("patterns", []), f"{context}.{rule_id}")
    return RuleDef(
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=category,
        remediation=remediation,
        patterns=patterns,
    )


@cache
def tool_rules() -> dict[str, RuleDef]:
    raw = load_rule_document("tool_poisoning.yaml")
    rules: dict[str, RuleDef] = {}
    for index, entry in enumerate(_require_list(raw, "rules", "tool_poisoning")):
        rule = _compile_rule(entry, f"tool_poisoning.rules[{index}]")
        if rule.rule_id in rules:
            raise RuleError(f"duplicate rule id {rule.rule_id}")
        rules[rule.rule_id] = rule
    return rules


def required_tool_rule(rule_id: str) -> RuleDef:
    try:
        return tool_rules()[rule_id]
    except KeyError as exc:
        raise RuleError(f"required tool-poisoning rule {rule_id} is missing") from exc


@cache
def config_document() -> dict[str, Any]:
    return load_rule_document("config_rules.yaml")


@cache
def config_text_rules() -> dict[str, RuleDef]:
    raw = config_document()
    rules: dict[str, RuleDef] = {}
    for index, entry in enumerate(_require_list(raw, "rules", "config_rules")):
        rule = _compile_rule(entry, f"config_rules.rules[{index}]")
        if rule.rule_id in rules:
            raise RuleError(f"duplicate config rule id {rule.rule_id}")
        rules[rule.rule_id] = rule
    return rules


@cache
def credential_rules() -> tuple[RuleDef, ...]:
    raw = config_document()
    rules = []
    for index, entry in enumerate(_require_list(raw, "credentials", "config_rules")):
        rules.append(_compile_rule(entry, f"config_rules.credentials[{index}]"))
    return tuple(rules)


@cache
def probe_document() -> dict[str, Any]:
    return load_rule_document("probes.yaml")
