"""Sensitive-field redaction, leak scanning and residual-leak verification."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping

_ACTIONS = frozenset({"salt", "hash", "truncate", "mask", "drop"})
_MARK_NULL = "<null>"
_MARK_EMPTY = "<empty>"
_MASK = "[redacted]"
# ``email`` precedes the numeric patterns so a bare address is reported as a
# single hit rather than a stray phone/card fragment inside it.
_PATTERNS = (
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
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
    # ``name`` is already lower-cased.  Matching is exact equality, never
    # containment, so "notes_email_optout" is not mistaken for "email".
    if name in policy["drop"]:
        return "drop", None
    if name in policy["hash"]:
        return "hash", None
    if name in policy["truncate"]:
        return "truncate", policy["truncate"][name]
    if name in policy["mask"]:
        return "mask", None
    return None, None


def _classified(name, policy):
    return bool(
        name in policy["drop"]
        or name in policy["hash"]
        or name in policy["mask"]
        or name in policy["truncate"]
    )


def _join(prefix, name):
    return str(name) if not prefix else prefix + "." + str(name)


def _digest(policy, value):
    return hashlib.sha256((policy["salt"] + ":" + value).encode("utf-8")).hexdigest()


def redact(record, policy):
    """Return a copy of the record with every sensitive field replaced."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    normalized = _policy(policy)
    return _redact(record, normalized)


def _redact(node, policy):
    if isinstance(node, Mapping):
        result = {}
        for name, value in node.items():
            if not isinstance(name, str):
                raise ValueError("field names must be strings")
            action, width = _action(name.lower(), policy)
            if action == "drop":
                continue
            if action is None:
                # Not a sensitive field: still recurse so sensitive fields
                # buried in objects and arrays receive the same treatment.
                result[name] = _redact(value, policy)
                continue
            result[name] = _redact_field(name, value, action, width, policy)
        return result
    if isinstance(node, (list, tuple)):
        # Arrays keep their order and length.
        return [_redact(element, policy) for element in node]
    return node


def _redact_field(name, value, action, width, policy):
    if isinstance(value, (Mapping, list, tuple)):
        # A sensitive field carrying a structure has no unambiguous single
        # representation.  Refuse it, and never echo the contents.
        raise ValueError("sensitive field must hold a scalar value")
    if value is None:
        return _MARK_NULL
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, (int, float)):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        raise ValueError("sensitive field must hold a scalar value")
    if text == "":
        return _MARK_EMPTY
    if action == "mask":
        return _MASK
    if action == "hash":
        return _digest(policy, text)
    return _digest(policy, text)[:width]


def check_fields(record, policy):
    """Return the paths of fields that the policy does not classify."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    normalized = _policy(policy)
    problems = []
    _walk_fields(record, "", normalized, problems)
    return problems


def _walk_fields(node, prefix, policy, problems):
    if isinstance(node, Mapping):
        for name, value in node.items():
            path = _join(prefix, name)
            if not isinstance(name, str) or not _classified(name.lower(), policy):
                problems.append(path)
            _walk_fields(value, path, policy, problems)
    elif isinstance(node, (list, tuple)):
        for index, element in enumerate(node):
            _walk_fields(element, prefix + "[" + str(index) + "]", policy, problems)


def deep_scan(value, policy):
    """Return the paths that hold a sensitive key or a sensitive value."""
    normalized = _policy(policy)
    problems = []
    _scan(value, "", normalized, problems)
    return problems


def _scan(node, prefix, policy, problems):
    if isinstance(node, Mapping):
        for name, item in node.items():
            path = _join(prefix, name)
            if isinstance(name, str) and _classified(name.lower(), policy):
                if path not in problems:
                    problems.append(path)
            _scan(item, path, policy, problems)
    elif isinstance(node, (list, tuple)):
        for index, element in enumerate(node):
            _scan(element, prefix + "[" + str(index) + "]", policy, problems)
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
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    normalized = _policy(policy)
    problems = []
    _verify(record, "", normalized, problems)
    return problems


def _verify(node, prefix, policy, problems):
    if isinstance(node, Mapping):
        for name, value in node.items():
            path = _join(prefix, name)
            action, width = _action(
                name.lower() if isinstance(name, str) else "", policy
            )
            if action == "drop":
                # A dropped key that is still present was not removed.
                problems.append(path)
                continue
            if action is not None:
                if not _redacted_form(value, action, width):
                    problems.append(path)
                continue
            _verify(value, path, policy, problems)
    elif isinstance(node, (list, tuple)):
        for index, element in enumerate(node):
            _verify(element, prefix + "[" + str(index) + "]", policy, problems)
    elif isinstance(node, str):
        # Any readable plaintext left in an unclassified field is a leak too:
        # the check is about what can still be read, not only about names.
        if prefix and prefix not in problems and _matches_value(node):
            problems.append(prefix)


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
        return len(value) == min(width, 64) and _HEX_RE.match(value) is not None
    return False


def batch_redact(items):
    """Redact independent records, each with its own policy."""
    if not isinstance(items, (list, tuple)):
        raise ValueError("items must be a list")
    results = {}
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError("item must be a mapping")
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id:
            raise ValueError("item id must be a non-empty string")
        if item_id in results:
            raise ValueError("item id must be unique")
        if "policy" not in item:
            raise ValueError("item must carry a policy")
        results[item_id] = redact(item.get("record", {}), item["policy"])
    return results
