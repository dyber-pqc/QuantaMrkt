"""Tests for the install policy (quantumshield.registry.policy)."""

from __future__ import annotations

from pathlib import Path

import pytest

from quantumshield.registry import policy as pol
from quantumshield.registry.local_verify import IndependentCheck, PublisherCheck


def record(files: dict[str, dict], **summary) -> IndependentCheck:
    """A usable independent-verification result with these per-file facts."""
    return IndependentCheck(
        "verified",
        present=True,
        signature_valid=True,
        bound=True,
        summary=summary,
        files={
            name: {"filename": name, "status": "done", "scan_status": "clean", **facts}
            for name, facts in files.items()
        },
    )


def entries(*names: str) -> list[dict]:
    return [{"filename": n} for n in names]


# ---------------------------------------------------------------------------
# Parsing and loading
# ---------------------------------------------------------------------------


def test_file_defaults() -> None:
    p = pol.parse_policy({}, "p.toml")
    assert p.allowed_scan_status == ["clean", "not_applicable"]
    assert p.block_unsafe is True and p.max_hf_mismatches == 0
    assert p.require_independent_verification is False and p.allowed_publishers == []


def test_no_file_defaults() -> None:
    p = pol.Policy()
    assert p.block_unsafe and p.allowed_scan_status is None and p.max_hf_mismatches is None
    assert "built-in default" in p.describe()


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ({"require_independant_verification": True}, "unknown policy key"),
        ({"block_unsafe": "yes"}, "true or false"),
        ({"allowed_scan_status": "clean"}, "list of strings"),
        ({"allowed_scan_status": ["clean", "safe"]}, "unknown scan status safe"),
        ({"allowed_publishers": [""]}, "list of namespaces"),
        ({"max_hf_mismatches": -1}, ">= 0"),
        ({"max_hf_mismatches": True}, ">= 0"),
    ],
)
def test_invalid_policies(doc, message) -> None:
    with pytest.raises(pol.PolicyError, match=message):
        pol.parse_policy(doc, "p.toml")


def test_load_policy_precedence(tmp_path: Path, monkeypatch) -> None:
    default = tmp_path / "default.toml"
    env = tmp_path / "env.toml"
    explicit = tmp_path / "explicit.toml"
    default.write_text("block_custom_code = true\n")
    env.write_text("require_publisher_signature = true\n")
    explicit.write_text("max_hf_mismatches = 2\n")
    monkeypatch.setattr(pol, "DEFAULT_POLICY_PATH", default)
    monkeypatch.delenv(pol.ENV_VAR, raising=False)

    assert pol.load_policy().block_custom_code
    monkeypatch.setenv(pol.ENV_VAR, str(env))
    assert pol.load_policy().require_publisher_signature
    assert pol.load_policy(str(explicit)).max_hf_mismatches == 2


def test_load_policy_missing_and_broken(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(pol, "DEFAULT_POLICY_PATH", tmp_path / "absent.toml")
    monkeypatch.delenv(pol.ENV_VAR, raising=False)
    assert pol.load_policy().source is None  # no file: built-in default
    with pytest.raises(pol.PolicyError, match="not found"):
        pol.load_policy(str(tmp_path / "missing.toml"))
    broken = tmp_path / "broken.toml"
    broken.write_text("block_unsafe = \n")
    with pytest.raises(pol.PolicyError, match="cannot read"):
        pol.load_policy(str(broken))


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


def test_clean_model_passes_strict_policy() -> None:
    p = pol.parse_policy({"require_independent_verification": True, "block_custom_code": True}, "p")
    ind = record({"a.safetensors": {}, "README.md": {"scan_status": "not_applicable"}})
    assert pol.evaluate_policy(p, entries("a.safetensors", "README.md"), ind, []) == []


def test_require_independent_verification() -> None:
    p = pol.parse_policy({"require_independent_verification": True}, "p")
    missing = IndependentCheck("queued")
    reasons = pol.evaluate_policy(p, entries("a"), missing, [])
    assert any("status: queued" in r for r in reasons)

    gated = record({"a": {"status": "gated", "scan_status": "not_applicable"}})
    (reason,) = pol.evaluate_policy(p, entries("a"), gated, [])
    assert "a (gated)" in reason


def test_unsafe_and_scan_status() -> None:
    ind = record({"a.pt": {"scan_status": "unsafe"}, "b.bin": {"scan_status": "not_scanned"}})
    reasons = pol.evaluate_policy(pol.parse_policy({}, "p"), entries("a.pt", "b.bin"), ind, [])
    assert any(r.startswith("block_unsafe") and "a.pt" in r for r in reasons)
    assert any(r.startswith("allowed_scan_status") and "b.bin" in r for r in reasons)
    # Only the selected files count.
    assert pol.evaluate_policy(pol.Policy(), entries("b.bin"), ind, []) == []


def test_unsigned_unsafe_claim_still_blocks() -> None:
    ind = IndependentCheck("pending")
    files = [{"filename": "a.pt", "verification": {"scan_status": "unsafe"}}]
    (reason,) = pol.evaluate_policy(pol.Policy(), files, ind, [])
    assert reason.startswith("block_unsafe")
    # ...but an unsigned "clean" claim does not satisfy allowed_scan_status.
    files = [{"filename": "a.pt", "verification": {"scan_status": "clean"}}]
    (reason,) = pol.evaluate_policy(pol.parse_policy({}, "p"), files, ind, [])
    assert "not_scanned" in reason


def test_block_custom_code() -> None:
    p = pol.parse_policy({"block_custom_code": True, "allowed_scan_status": []}, "p")
    p.allowed_scan_status = None
    assert pol.evaluate_policy(p, entries("a"), record({"a": {}}, custom_code=False), []) == []
    (reason,) = pol.evaluate_policy(p, entries("a"), record({"a": {}}, custom_code=True), [])
    assert "ships custom code" in reason
    (reason,) = pol.evaluate_policy(p, entries("a"), IndependentCheck("pending"), [])
    assert "cannot rule out" in reason


def test_publisher_rules() -> None:
    ind = record({"a": {}})
    good = PublisherCheck("Acme", "now", True)
    bad = PublisherCheck("Acme", "now", False, detail="stale")
    require = pol.parse_policy({"require_publisher_signature": True}, "p")
    assert pol.evaluate_policy(require, entries("a"), ind, [good]) == []
    (reason,) = pol.evaluate_policy(require, entries("a"), ind, [bad])
    assert reason.startswith("require_publisher_signature")

    allowed = pol.parse_policy({"allowed_publishers": ["ACME", "other"]}, "p")
    assert pol.evaluate_policy(allowed, entries("a"), ind, [good]) == []
    (reason,) = pol.evaluate_policy(allowed, entries("a"), ind, [])
    assert reason.startswith("allowed_publishers")
    elsewhere = pol.parse_policy({"allowed_publishers": ["other"]}, "p")
    (reason,) = pol.evaluate_policy(elsewhere, entries("a"), ind, [good])
    assert "signed by Acme" in reason


def test_max_hf_mismatches() -> None:
    ind = record({"a": {"hf_match": False}, "b": {"hf_match": False}, "c": {"hf_match": True}})
    files = entries("a", "b", "c")
    (reason,) = pol.evaluate_policy(pol.parse_policy({}, "p"), files, ind, [])
    assert reason.startswith("max_hf_mismatches: 2 file(s)")
    relaxed = pol.parse_policy({"max_hf_mismatches": 2}, "p")
    assert pol.evaluate_policy(relaxed, files, ind, []) == []
