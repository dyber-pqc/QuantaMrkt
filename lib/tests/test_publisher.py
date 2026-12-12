"""Tests for publisher keys, `publisher keygen/register` and `sign`."""

from __future__ import annotations

import json
import stat
import sys
from pathlib import Path

import pytest

from quantumshield.registry import local_verify as lv
from quantumshield.registry import publisher as pub
from tests.test_trust_layer import make_record, platform_keys


def run(*args):
    from click.testing import CliRunner

    from quantumshield.cli.main import cli

    return CliRunner().invoke(cli, list(args))


@pytest.fixture(scope="module")
def publisher_keys(ml_dsa):
    return pub.generate_keypair()


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


def test_key_roundtrip_and_sign(tmp_path: Path, publisher_keys) -> None:
    pk, sk = publisher_keys
    path = pub.save_key(tmp_path / "k" / "key.json", pk, sk, "Acme")
    assert pub.load_key(path) == (pk, sk, "Acme")
    digest = bytes(range(32))
    assert lv.ml_dsa_87_verify(pk, digest, pub.sign_digest(pk, sk, digest))


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_key_file_is_owner_only(tmp_path: Path, publisher_keys) -> None:
    path = pub.save_key(tmp_path / "key.json", *publisher_keys, None)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert not pub.key_file_too_open(path)
    path.chmod(0o644)
    assert pub.key_file_too_open(path)


def test_key_file_not_overwritten(tmp_path: Path, publisher_keys) -> None:
    path = pub.save_key(tmp_path / "key.json", *publisher_keys, None)
    with pytest.raises(FileExistsError):
        pub.save_key(path, *publisher_keys, None)
    pub.save_key(path, *publisher_keys, "new", force=True)
    assert pub.load_key(path)[2] == "new"


def test_mismatched_keys_refuse_to_sign(ml_dsa, publisher_keys) -> None:
    other_pk, _ = ml_dsa.keygen()
    with pytest.raises(lv.VerifyError, match="do not match"):
        pub.sign_digest(other_pk, publisher_keys[1], bytes(32))


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        json.dumps({"type": "other"}),
        json.dumps({"type": pub.KEY_TYPE, "algorithm": "ML-DSA-87"}),
    ],
)
def test_load_bad_key_file(tmp_path: Path, content: str) -> None:
    path = tmp_path / "key.json"
    path.write_text(content)
    with pytest.raises(lv.VerifyError):
        pub.load_key(path)


def test_proof_document() -> None:
    assert pub.proof_document("Acme", ["ab"]) == {
        "quantamrkt_publisher": 1,
        "namespace": "Acme",
        "ml_dsa_87_public_keys": ["ab"],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def test_cli_keygen(tmp_path: Path) -> None:
    out = tmp_path / "key.json"
    result = run("publisher", "keygen", "--out", str(out), "--namespace", "Acme")
    assert result.exit_code == 0, result.output
    pk, sk, ns = pub.load_key(out)
    assert ns == "Acme"
    assert sk.hex() not in result.output  # the private key is never printed
    start = result.output.index("{")
    proof = json.loads(result.output[start : result.output.index("}", start) + 1])
    assert lv.parse_publisher_proof(proof, "Acme") == [pk.hex()]
    assert "quantumshield publisher register Acme" in result.output

    again = run("publisher", "keygen", "--out", str(out))
    assert again.exit_code == 2 and "already exists" in again.output


@pytest.fixture
def api(monkeypatch):
    """Capture POSTs made by the publisher module."""
    calls = []
    replies = []

    def fake_post(url, body):
        calls.append((url, body))
        return replies.pop(0)

    monkeypatch.setattr(pub, "_post", fake_post)
    return calls, replies


def test_cli_register(api) -> None:
    calls, replies = api
    replies.append((200, {"ok": True, "namespace": "Acme", "active_keys": ["ab" * 32]}))
    result = run("publisher", "register", "Acme")
    assert result.exit_code == 0, result.output
    assert calls[0][0].endswith("/api/publishers/verify") and calls[0][1] == {"namespace": "Acme"}
    assert "verified publisher" in result.output

    replies.append((422, {"ok": False, "error": "repository Acme/quantamrkt-publisher not found"}))
    result = run("publisher", "register", "Acme")
    assert result.exit_code == 1 and "not found" in result.output


@pytest.fixture
def signable(monkeypatch, tmp_path, ml_dsa, keypairs, publisher_keys):
    record = make_record(ml_dsa, keypairs)
    monkeypatch.setattr(lv, "fetch_signed_record", lambda api, slug: record)
    monkeypatch.setattr(lv, "fetch_platform_keys", lambda api: platform_keys(keypairs))
    key = pub.save_key(tmp_path / "key.json", *publisher_keys, "Acme")
    return record, key


def test_cli_sign_submits_verifiable_attestation(api, signable, publisher_keys) -> None:
    calls, replies = api
    record, key = signable
    replies.append((201, {"ok": True, "signer_did": "did:web:quantamrkt.com:publisher:acme"}))
    result = run("sign", "Acme/model", "--key", str(key))
    assert result.exit_code == 0, result.output
    assert "attestation recorded" in result.output

    url, body = calls[0]
    assert url.endswith("/api/models/acme--model/sign")
    digest = lv.model_message_digest("acme--model", "v1.0.0", record["files"])
    assert body["message_hash"] == digest.hex()
    assert body["attestation_type"] == "publisher" and body["algorithm"] == "ML-DSA-87"
    assert body["public_key_hex"] == publisher_keys[0].hex()
    assert lv.ml_dsa_87_verify(publisher_keys[0], digest, bytes.fromhex(body["signature_hex"]))


def test_cli_sign_duplicate_and_rejected(api, signable) -> None:
    _, replies = api
    _, key = signable
    replies.append((200, {"ok": True, "duplicate": True, "signer_did": "did:x"}))
    assert "already recorded" in run("sign", "Acme/model", "--key", str(key)).output
    replies.append((403, {"error": "not an active key", "how_to": "/publishers"}))
    result = run("sign", "Acme/model", "--key", str(key))
    assert result.exit_code == 1 and "not an active key" in result.output


def test_cli_sign_dry_run_and_bad_registry_signature(api, signable) -> None:
    calls, _ = api
    record, key = signable
    result = run("sign", "Acme/model", "--key", str(key), "--dry-run")
    assert result.exit_code == 0 and "not submitted" in result.output
    record["files"][0]["size"] = 1  # list no longer matches the platform signature
    result = run("sign", "Acme/model", "--key", str(key))
    assert result.exit_code == 1 and "refusing to sign" in result.output
    assert calls == []


def test_cli_sign_warns_on_other_namespace(api, signable, tmp_path, publisher_keys) -> None:
    _, replies = api
    replies.append((201, {"ok": True}))
    key = pub.save_key(tmp_path / "other.json", *publisher_keys, "SomeoneElse")
    result = run("sign", "Acme/model", "--key", str(key))
    assert "made for SomeoneElse" in result.output
