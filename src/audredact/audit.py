"""Sensitive-field redaction, leak scanning and residual-leak verification."""

from __future__ import annotations

import base64
import hashlib
import re
from collections.abc import Mapping

_ACTIONS = frozenset({"salt", "hash", "truncate", "mask", "drop"})
_MARK_NULL = "<null>"
_MARK_EMPTY = "<empty>"
_MASK = "[redacted]"
_PATTERNS = (
    ("phone", re.compile(r"\b\d{3}-\d{3}-\d{4}\b")),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("card", re.compile(r"\b\d{13,16}\b")),
)
_HEX_RE = re.compile(r"^[0-9a-f]+$")


def _names(value):
    if value is None:
        return []
    if not isinstance(value, (list, tuple)):
        raise ValueError("policy name lists must be lists")
    names = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("policy name lists must hold non-empty strings")
        names.append(item.strip().lower())
    return names


def _policy(policy):
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    for key in policy:
        if key not in _ACTIONS:
            raise ValueError("unsupported policy action")
    salt = policy.get("salt")
    if not isinstance(salt, str) or not salt:
        raise ValueError("policy salt must be a non-empty string")
    truncate = {}
    raw_truncate = policy.get("truncate")
    if raw_truncate is not None:
        if not isinstance(raw_truncate, Mapping):
            raise ValueError("truncate policy must be a mapping")
        for name, width in raw_truncate.items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError("truncate policy needs a field name")
            if not isinstance(width, int) or isinstance(width, bool) or width < 1:
                raise ValueError("truncate policy needs a positive width")
            truncate[name.strip().lower()] = width
    return {
        "salt": salt,
        "hash": _names(policy.get("hash")),
        "mask": _names(policy.get("mask")),
        "drop": _names(policy.get("drop")),
        "truncate": truncate,
    }


def _action(name, policy):
    if name in policy["drop"]:
        return "drop", None
    if name in policy["hash"]:
        return "hash", None
    if name in policy["truncate"]:
        return "truncate", policy["truncate"][name]
    if name in policy["mask"]:
        return "mask", None
    return None, None


def _known(name, policy):
    names = (
        set(policy["drop"])
        | set(policy["hash"])
        | set(policy["mask"])
        | set(policy["truncate"])
    )
    return any(item in name for item in names)


def _seal(policy, text):
    payload = policy["salt"] + ":" + text
    return base64.b64encode(payload.encode("utf-8")).decode("ascii")


def redact(record, policy):
    """Return a copy of the record with every sensitive field replaced."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    normalized = _policy(policy)
    return _redact_mapping(record, normalized)


def _redact_mapping(node, policy):
    result = {}
    for name, value in node.items():
        if not isinstance(name, str):
            raise ValueError("field names must be strings")
        action, width = _action(name, policy)
        if action == "drop":
            continue
        if action is None:
            result[name] = value
            continue
        if isinstance(value, (Mapping, list, tuple)):
            raise ValueError("bad value for " + name + ": " + repr(value))
        if action == "mask":
            result[name] = _MASK
            continue
        text = value if isinstance(value, str) else str(value)
        if action == "hash":
            result[name] = _seal(policy, text)
            continue
        result[name] = text[:width]
    return result


def check_fields(record, policy):
    """Return the paths of fields that the policy does not classify."""
    normalized = _policy(policy)
    problems = []
    _walk_fields(record, "", normalized, problems)
    return problems


def _walk_fields(node, prefix, policy, problems):
    if isinstance(node, Mapping):
        for name, value in node.items():
            path = name if not prefix else prefix + "." + name
            if not isinstance(name, str) or not _known(name, policy):
                problems.append(path)
            _walk_fields(value, path, policy, problems)


def deep_scan(value, policy):
    """Return the paths that hold a sensitive key or a sensitive value."""
    normalized = _policy(policy)
    problems = []
    _scan(value, "", normalized, problems)
    return problems


def _scan(node, prefix, policy, problems):
    if isinstance(node, Mapping):
        for name, item in node.items():
            path = name if not prefix else prefix + "." + name
            if isinstance(name, str) and _known(name, policy):
                problems.append(path)
            _scan(item, path, policy, problems)
    elif isinstance(node, str):
        if prefix and prefix not in problems and _matches_value(node):
            problems.append(prefix)


def _matches_value(text):
    for _code, pattern in _PATTERNS:
        if pattern.search(text):
            return True
    return False


def verify_no_leak(record, policy):
    """Return the paths that still expose sensitive content."""
    normalized = _policy(policy)
    problems = []
    _verify(record, "", normalized, problems)
    return problems


def _verify(node, prefix, policy, problems):
    if isinstance(node, Mapping):
        for name, value in node.items():
            path = name if not prefix else prefix + "." + name
            action, width = _action(name, policy)
            if action == "drop":
                problems.append(path)
                continue
            if action is not None:
                if not _redacted_form(value, action, width):
                    problems.append(path)
                continue
            if isinstance(value, str) and _matches_value(value):
                problems.append(path)
            _verify(value, path, policy, problems)


def _redacted_form(value, action, width):
    if value in (_MARK_NULL, _MARK_EMPTY):
        return True
    if not isinstance(value, str):
        return False
    if action == "mask":
        return value == _MASK
    if action == "hash":
        return len(value) == 64 and _HEX_RE.match(value) is not None
    if action == "truncate":
        return len(value) == width and _HEX_RE.match(value) is not None
    return False


def batch_redact(items):
    """Redact independent records, each with its own policy."""
    if not isinstance(items, (list, tuple)):
        raise ValueError("items must be a list")
    first = items[0] if items else {}
    policy = first.get("policy")
    results = {}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError("item must be a mapping")
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id:
            raise ValueError("item id must be a non-empty string")
        results[item_id] = redact(item.get("record", {}), policy)
    return results