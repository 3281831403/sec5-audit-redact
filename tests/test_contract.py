"""Contract-level regression tests for the redaction pipeline."""

from __future__ import annotations

import hashlib

import pytest

from audredact import batch_redact, check_fields, deep_scan, redact, verify_no_leak

POLICY = {
    "salt": "unit-salt",
    "hash": ["email", "password"],
    "truncate": {"card": 8},
    "mask": ["phone"],
    "drop": ["ssn"],
}


def _digest(value: str, salt: str = "unit-salt") -> str:
    return hashlib.sha256((salt + ":" + value).encode("utf-8")).hexdigest()


# --- incident chain 1: values hidden in nested objects and arrays -----------


def test_redact_reaches_objects_nested_in_arrays_in_objects() -> None:
    record = {"outer": {"rows": [{"email": "a@b.co"}, {"email": "c@d.co"}]}}
    assert redact(record, POLICY) == {
        "outer": {"rows": [{"email": _digest("a@b.co")}, {"email": _digest("c@d.co")}]}
    }


def test_arrays_keep_order_and_length() -> None:
    record = {"rows": [{"email": "a@b.co"}, {"note": "plain"}, {"email": "c@d.co"}]}
    result = redact(record, POLICY)["rows"]
    assert len(result) == 3
    assert result[0]["email"] == _digest("a@b.co")
    assert result[1] == {"note": "plain"}
    assert result[2]["email"] == _digest("c@d.co")


def test_top_level_array_field_of_objects_is_redacted() -> None:
    assert redact({"rows": [{"email": "a@b.co"}]}, POLICY) == {
        "rows": [{"email": _digest("a@b.co")}]
    }


# --- incident chain 2: truncated card must not retain the raw prefix --------


def test_truncate_is_a_prefix_of_the_digest_not_the_value() -> None:
    result = redact({"card": "4111111111111111"}, POLICY)
    assert result == {"card": _digest("4111111111111111")[:8]}
    assert "4111" not in result["card"]
    assert result["card"] not in "4111111111111111"


# --- incident chain 3: redacted output must not be reversible ---------------


def test_hash_is_sha256_of_salt_plus_value_and_is_not_reversible() -> None:
    value = "a@b.co"
    out = redact({"email": value}, POLICY)["email"]
    assert out == _digest(value)
    assert value not in out
    # Same salt + same value -> same digest (stable alias), different salt ->
    # different digest.
    assert redact({"email": value}, POLICY)["email"] == out
    assert redact({"email": value}, dict(POLICY, salt="other"))["email"] != out


# --- policy validation ------------------------------------------------------


def test_unknown_policy_entry_is_rejected() -> None:
    with pytest.raises(ValueError):
        redact({"email": "a@b.co"}, {**POLICY, "encrypt": ["email"]})


def test_salt_is_required() -> None:
    with pytest.raises(ValueError):
        redact({"email": "a@b.co"}, {"hash": ["email"]})


# --- name matching is exact and case-insensitive ----------------------------


def test_matching_is_case_insensitive_exact_equality() -> None:
    assert redact({"EMAIL": "a@b.co"}, POLICY) == {"EMAIL": _digest("a@b.co")}
    # A field merely containing a sensitive name is not sensitive.
    assert redact({"notes_email_optout": "keep"}, POLICY) == {
        "notes_email_optout": "keep"
    }


def test_similar_named_field_is_not_swept_up() -> None:
    assert redact({"cardholder": "keep"}, POLICY) == {"cardholder": "keep"}


# --- empty / null / structure handling --------------------------------------


def test_null_empty_and_scalar_coercion() -> None:
    record = {"email": None, "password": "", "phone": None, "card": ""}
    assert redact(record, POLICY) == {
        "email": "<null>",
        "password": "<empty>",
        "phone": "<null>",
        "card": "<empty>",
    }


@pytest.mark.parametrize("bad", [{"a": "secret@x.com"}, ["secret@x.com"]])
def test_sensitive_field_holding_structure_errors_without_echoing(bad) -> None:
    with pytest.raises(ValueError) as exc:
        redact({"email": bad}, POLICY)
    assert "secret" not in str(exc.value)


# --- drop -------------------------------------------------------------------


def test_drop_removes_the_key_entirely_even_inside_arrays() -> None:
    result = redact({"user": {"ssn": "078-05-1120", "name": "x"}, "rows": [{"ssn": "1"}]}, POLICY)
    assert "ssn" not in result["user"]
    assert result["rows"] == [{}]


# --- field inventory --------------------------------------------------------


def test_check_fields_reports_unclassified_paths_with_array_indices() -> None:
    record = {"user": {"email": "a@b.co", "rows": [{"note": "n", "phone": "1"}]}}
    assert check_fields(record, POLICY) == [
        "user",
        "user.rows",
        "user.rows[0].note",
    ]


# --- deep scan --------------------------------------------------------------


def test_deep_scan_reports_key_hits_and_value_patterns_with_paths() -> None:
    record = {
        "user": {
            "email": "a@b.co",
            "note": "call 555-123-4567",
            "rows": [{"id": "4111111111111111"}, {"id": "078-05-1120"}],
        }
    }
    assert deep_scan(record, POLICY) == [
        "user.email",
        "user.note",
        "user.rows[0].id",
        "user.rows[1].id",
    ]


# --- residual verification --------------------------------------------------


def test_verify_no_leak_accepts_redacted_output_and_rejects_plaintext() -> None:
    record = {"email": "a@b.co", "card": "4111111111111111", "ssn": "078-05-1120"}
    assert verify_no_leak(redact(record, POLICY), POLICY) == []
    assert verify_no_leak(record, POLICY)


def test_verify_no_leak_catches_hidden_plaintext_in_unclassified_field() -> None:
    assert verify_no_leak({"note": "write a@b.co"}, POLICY) == ["note"]
    assert verify_no_leak({"rows": [{"note": "call 555-123-4567"}]}, POLICY) == [
        "rows[0].note"
    ]


def test_verify_no_leak_flags_a_dropped_key_that_remains() -> None:
    assert verify_no_leak({"ssn": "x"}, POLICY) == ["ssn"]


# --- invariants -------------------------------------------------------------


def test_redaction_is_deterministic() -> None:
    record = {"user": {"email": "a@b.co", "rows": [{"card": "4111111111111111"}]}}
    assert redact(record, POLICY) == redact(record, POLICY)


def test_no_original_fragment_survives_anywhere() -> None:
    record = {
        "user": {
            "email": "alice@example.com",
            "phone": "555-123-4567",
            "card": "4111111111111111",
            "rows": [{"password": "hunter2", "ssn": "078-05-1120"}],
        }
    }
    rendered = repr(redact(record, POLICY))
    for secret in ("alice@example.com", "555-123-4567", "4111111111111111", "hunter2", "078-05-1120"):
        assert secret not in rendered


def test_batch_matches_per_item_calls() -> None:
    items = [
        {"id": "a", "record": {"email": "a@b.co"}, "policy": POLICY},
        {
            "id": "b",
            "record": {"ssn": "078-05-1120"},
            "policy": {"salt": "unit-salt", "hash": ["ssn"]},
        },
    ]
    results = batch_redact(items)
    for item in items:
        assert results[item["id"]] == redact(item["record"], item["policy"])
