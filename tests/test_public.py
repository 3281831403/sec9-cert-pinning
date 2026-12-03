"""Public contract tests for the certificate pinning engine."""

from __future__ import annotations

import pytest

from pinning import (
    advance_pin_check,
    check_pin,
    evaluate,
    match_host,
    open_pin_check,
    parse_chain,
    parse_pin,
    parse_policy,
)

PIN_LEAF = "sha256:" + "a" * 64
PIN_MID = "sha256:" + "b" * 64
PIN_ROOT = "sha256:" + "c" * 64
PIN_BACKUP = "sha256:" + "e" * 64
NOW = 1767225600
EXPIRES = 1798761600

POLICY = {
    "name": "example.com",
    "pins": [PIN_LEAF, PIN_ROOT],
    "backup_pins": [PIN_BACKUP],
    "include_subdomains": True,
    "report_only": False,
    "max_age": 86400,
    "expires": EXPIRES,
}
CHAIN = [
    {"subject": "api.example.com", "issuer": "Example CA", "spki": PIN_LEAF, "ca": False},
    {"subject": "Example CA", "issuer": "Example Root", "spki": PIN_MID, "ca": True},
    {"subject": "Example Root", "issuer": "Example Root", "spki": PIN_ROOT, "ca": True},
]


def test_pins_and_policy() -> None:
    assert parse_pin(PIN_LEAF) == PIN_LEAF
    assert parse_policy(POLICY)["pins"] == [PIN_LEAF, PIN_ROOT]
    with pytest.raises(ValueError):
        parse_pin(PIN_LEAF + "0")
    with pytest.raises(ValueError):
        parse_pin("sha256:" + "A" * 64)
    with pytest.raises(ValueError):
        parse_pin("sha1:" + "a" * 64)
    with pytest.raises(ValueError):
        parse_policy(dict(POLICY, pins=[PIN_LEAF]))
    with pytest.raises(ValueError):
        parse_policy(dict(POLICY, backup_pins=[PIN_LEAF]))
    with pytest.raises(ValueError):
        parse_policy(dict(POLICY, include_subdomains=1))
    with pytest.raises(ValueError):
        parse_policy(dict(POLICY, max_age=0))


def test_host_coverage() -> None:
    policy = parse_policy(POLICY)
    assert match_host(policy, "example.com") is True
    assert match_host(policy, "api.example.com") is True
    assert match_host(policy, "notexample.com") is False
    assert match_host(policy, "example.com.evil.com") is False
    strict = parse_policy(dict(POLICY, include_subdomains=False))
    assert match_host(strict, "api.example.com") is False
    assert match_host(strict, "example.com") is True


def test_chain_shape() -> None:
    chain = parse_chain(CHAIN)
    assert chain[0]["spki"] == PIN_LEAF
    assert chain[-1]["subject"] == "Example Root"
    with pytest.raises(ValueError):
        parse_chain([CHAIN[0], CHAIN[2]])
    with pytest.raises(ValueError):
        parse_chain([])
    with pytest.raises(ValueError):
        parse_chain([dict(CHAIN[0], ca=1)])
    with pytest.raises(ValueError):
        parse_chain([dict(CHAIN[0], spki="sha256:" + "z" * 64)])


def test_pin_verdicts() -> None:
    policy = parse_policy(POLICY)
    assert evaluate(policy, "api.example.com", CHAIN, NOW) == {
        "verdict": "pass",
        "reason": "pinned",
        "pin": PIN_LEAF,
    }
    assert evaluate(policy, "example.com", CHAIN, NOW)["verdict"] == "pass"
    assert evaluate(policy, "other.example.org", CHAIN, NOW)["reason"] == "host outside the policy"
    expired = parse_policy(dict(POLICY, expires=NOW))
    assert evaluate(expired, "api.example.com", CHAIN, NOW)["reason"] == "expired"
    no_root = [CHAIN[0], CHAIN[1], dict(CHAIN[2], ca=False)]
    assert evaluate(policy, "api.example.com", no_root, NOW)["reason"] == "incomplete chain"
    mid = parse_policy(dict(POLICY, pins=[PIN_MID, PIN_BACKUP], backup_pins=[]))
    assert evaluate(mid, "api.example.com", CHAIN, NOW)["reason"] == "pinned"
    other = ["sha256:" + "d" * 64, "sha256:" + "f" * 64]
    report = parse_policy(dict(POLICY, report_only=True, pins=other, backup_pins=[]))
    assert evaluate(report, "api.example.com", CHAIN, NOW) == {
        "verdict": "report",
        "reason": "pin mismatch",
        "pin": None,
    }
    enforce = parse_policy(dict(POLICY, pins=other, backup_pins=[]))
    assert evaluate(enforce, "api.example.com", CHAIN, NOW)["verdict"] == "block"


def test_pin_pipeline() -> None:
    spec = {"policy": POLICY, "host": "api.example.com", "chain": CHAIN, "now": NOW}
    session = open_pin_check(spec)
    assert session["stage"] == "received"
    with pytest.raises(ValueError):
        advance_pin_check(session, "chain")
    parsed = advance_pin_check(session, "parsed")
    assert parsed["stage"] == "parsed"
    assert session["policy"] is None
    with pytest.raises(ValueError):
        advance_pin_check(parsed, "parsed")
    with pytest.raises(ValueError):
        advance_pin_check(parsed, "pins")
    chain = advance_pin_check(parsed, "chain")
    pinned = advance_pin_check(chain, "pins")
    verdict = advance_pin_check(pinned, "verdict")
    expected = {"verdict": "pass", "reason": "pinned", "pin": PIN_LEAF}
    assert verdict["result"] == expected
    assert check_pin(spec) == expected
    assert check_pin(dict(spec, host="other.example.org"))["reason"] == "host outside the policy"