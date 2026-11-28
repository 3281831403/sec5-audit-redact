"""Public smoke tests for audit-log redaction."""

from __future__ import annotations

import hashlib

from audredact import batch_redact, check_fields, deep_scan, redact

POLICY = {
    "salt": "unit-salt",
    "hash": ["email", "password"],
    "truncate": {"card": 8},
    "mask": ["phone"],
    "drop": ["ssn"],
}


def _digest(value: str, salt: str = "unit-salt") -> str:
    return hashlib.sha256((salt + ":" + value).encode("utf-8")).hexdigest()


def test_hashed_field_is_a_one_way_digest() -> None:
    redacted = redact({"email": "a@b.co"}, POLICY)
    assert redacted == {"email": _digest("a@b.co")}
    assert "a@b.co" not in redacted["email"]


def test_nested_objects_are_redacted_too() -> None:
    redacted = redact({"user": {"email": "a@b.co"}}, POLICY)
    assert redacted == {"user": {"email": _digest("a@b.co")}}


def test_value_patterns_are_detected_by_the_scan() -> None:
    assert deep_scan({"note": "write to a@b.co now"}, POLICY) == ["note"]


def test_unclassified_fields_are_reported() -> None:
    assert check_fields({"notes_email_optout": "keep"}, POLICY) == [
        "notes_email_optout"
    ]


def test_batch_uses_each_items_own_policy() -> None:
    items = [
        {"id": "one", "record": {"email": "a@b.co", "ssn": "078-05-1120"}, "policy": POLICY},
        {
            "id": "two",
            "record": {"email": "a@b.co", "ssn": "078-05-1120"},
            "policy": {"salt": "unit-salt", "hash": ["ssn"]},
        },
    ]
    results = batch_redact(items)
    assert results["two"] == {"email": "a@b.co", "ssn": _digest("078-05-1120")}