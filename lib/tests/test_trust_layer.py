"""Independent-verification records, SHA3-256 file checks, publisher
attestations, and policy enforcement in `pull` / `verify`."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import httpx
import pytest

from quantumshield.registry import local_verify as lv

SLUG = "acme--model"
REV = "ebe41f70d5b6dfa9166e2c581c45c9c0cfc57b66"
DATA = {"model.safetensors": b"tensor bytes", "config.json": b'{"a": 1}'}


def sha3(b: bytes) -> str:
    return hashlib.sha3_256(b).hexdigest()


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def platform_keys(keypairs) -> list[lv.PlatformKey]:
    return lv.parse_platform_keys(
        {
            "key_id": 2,
            "public_key_hex": keypairs["active"][0].hex(),
            "retired_keys": [{"key_id": 1, "public_key_hex": keypairs["retired"][0].hex()}],
        }
    )


def make_record(
    ml_dsa,
    keypairs,
    data: dict[str, bytes] = DATA,
    *,
    independent: bool = True,
    scan: dict[str, str] | None = None,
    hf_match: dict[str, bool] | None = None,
    custom_code: bool = False,
    record_key: str = "active",
    registry_hash: str | None = None,
) -> dict:
    """A /api/v1/verify response signed with the test platform keys."""
    scan = scan or {}
    hf_match = hf_match or {}
    files, rec_files = [], []
    for name, body in data.items():
        if independent:
            files.append(
                {
                    "filename": name,
                    "sha3_256": sha3(body),
                    "size": len(body),
                    "hash_algorithm": "SHA3-256",
                    "sha256": sha256(body),
                    "verification": {
                        "status": "done",
                        "independently_hashed": True,
                        "hf_revision": REV,
                        "hf_match": hf_match.get(name),
                        "scan_status": scan.get(name, "clean"),
                        "scan_findings": [],
                    },
                }
            )
            rec_files.append(
                {
                    "filename": name,
                    "status": "done",
                    "size": len(body),
                    "sha3_256": sha3(body),
                    "sha256": sha256(body),
                    "hf_match": hf_match.get(name),
                    "scan_status": scan.get(name, "clean"),
                    "findings": [],
                }
            )
        else:
            files.append(
                {
                    "filename": name,
                    "sha3_256": sha256(body),
                    "size": len(body),
                    "hash_algorithm": "SHA-256 (reported by Hugging Face)",
                    "sha256": sha256(body),
                    "verification": {"status": "pending", "independently_hashed": False},
                }
            )
    digest = lv.model_message_digest(SLUG, "v1.0.0", files)
    pk, sk = keypairs["active"]
    record = {
        "slug": SLUG,
        "name": "model",
        "author": "Acme",
        "source": {"platform": "huggingface", "hf_repo_id": "Acme/model"},
        "version": {"label": "v1.0.0"},
        "files": files,
        "signatures": [
            {
                "attestation_type": "pqc_registry",
                "algorithm": "ML-DSA-87",
                "signer_did": lv.PLATFORM_DID,
                "signature_hex": ml_dsa.sign(sk, digest).hex(),
                "message_hash": digest.hex(),
                "public_key_hex": pk.hex(),
                "signed_at": "2026-12-11 11:03:30",
            }
        ],
    }
    if not independent:
        record["independent_verification"] = {"status": "queued"}
        return record
    summary = {
        "files": len(files),
        "verified": len(files),
        "hf_mismatches": sum(v is False for v in hf_match.values()),
        "unsafe": sum(v == "unsafe" for v in scan.values()),
        "scan_status": "clean",
        "custom_code": custom_code,
    }
    doc = {
        "type": "quantamrkt.files_verified",
        "record_version": 1,
        "slug": SLUG,
        "model_version": "v1.0.0",
        "source": {"platform": "huggingface", "repo": "Acme/model", "revisions": [REV]},
        "registry_message_hash": registry_hash or digest.hex(),
        "summary": summary,
        "files": rec_files,
    }
    text = json.dumps(doc, separators=(",", ":"))
    rdigest = hashlib.sha3_256(text.encode()).digest()
    rpk, rsk = keypairs[record_key]
    record["independent_verification"] = {
        "status": "verified",
        "summary": summary,
        "record": {
            "json": text,
            "message_hash": rdigest.hex(),
            "signature_hex": ml_dsa.sign(rsk, rdigest).hex(),
            "public_key_hex": rpk.hex(),
            "key_id": 2,
        },
    }
    return record


def add_publisher_sig(ml_dsa, record, keypair, *, did_ns="acme", message_hash=None) -> None:
    pk, sk = keypair
    digest = lv.model_message_digest(SLUG, "v1.0.0", record["files"])
    record["signatures"].append(
        {
            "attestation_type": "publisher",
            "algorithm": "ML-DSA-87",
            "signer_did": f"did:web:quantamrkt.com:publisher:{did_ns}",
            "signature_hex": ml_dsa.sign(sk, digest).hex(),
            "message_hash": message_hash or digest.hex(),
            "public_key_hex": pk.hex(),
            "signed_at": "2026-12-11 12:00:00",
        }
    )


def check(record, keypairs):
    rc = lv.check_record_signatures(record, platform_keys(keypairs))
    return rc, lv.check_independent_record(record, platform_keys(keypairs), rc.digest_hex)


# ---------------------------------------------------------------------------
# Independent verification record
# ---------------------------------------------------------------------------


def test_record_valid(ml_dsa, keypairs) -> None:
    rc, ind = check(make_record(ml_dsa, keypairs), keypairs)
    assert rc.ok and ind.usable and not ind.forged
    assert ind.key.status == "active"
    assert ind.revisions == [REV]
    assert set(ind.files) == set(DATA)


def test_record_tampered_json_is_forged(ml_dsa, keypairs) -> None:
    record = make_record(ml_dsa, keypairs)
    rec = record["independent_verification"]["record"]
    rec["json"] = rec["json"].replace('"custom_code":false', '"custom_code":true')
    assert check(record, keypairs)[1].forged
    rec["message_hash"] = None  # without the hash hint the signature itself must fail
    _, ind = check(record, keypairs)
    assert ind.forged and "does not verify" in ind.detail


def test_record_signed_by_unpublished_key_is_forged(ml_dsa, keypairs) -> None:
    _, ind = check(make_record(ml_dsa, keypairs, record_key="other"), keypairs)
    assert ind.forged


def test_record_by_retired_key_is_accepted(ml_dsa, keypairs) -> None:
    _, ind = check(make_record(ml_dsa, keypairs, record_key="retired"), keypairs)
    assert ind.usable and ind.key.status == "retired"


def test_stale_record_is_ignored_not_forged(ml_dsa, keypairs) -> None:
    _, ind = check(make_record(ml_dsa, keypairs, registry_hash="0" * 64), keypairs)
    assert ind.present and ind.signature_valid and not ind.bound
    assert not ind.usable and not ind.forged
    assert "stale" in ind.detail


def test_no_record(ml_dsa, keypairs) -> None:
    record = make_record(ml_dsa, keypairs, independent=False)
    _, ind = check(record, keypairs)
    assert ind.status == "queued" and not ind.present and not ind.forged
    del record["independent_verification"]
    assert check(record, keypairs)[1].status == "unavailable"


# ---------------------------------------------------------------------------
# File expectations and SHA3-256 checks
# ---------------------------------------------------------------------------


def test_expectation_sha3_uses_signed_record_sha256(ml_dsa, keypairs) -> None:
    record = make_record(ml_dsa, keypairs)
    _, ind = check(record, keypairs)
    entry = dict(record["files"][0], sha256="f" * 64)  # unsigned API value is wrong
    exp = lv.file_expectation(entry, ind)
    assert exp.method == lv.METHOD_SHA3
    assert exp.sha3_256 == sha3(DATA["model.safetensors"])
    assert exp.sha256 == sha256(DATA["model.safetensors"])
    assert exp.revision == REV


def test_expectation_hf_and_none() -> None:
    hf = lv.file_expectation({"filename": "a", "sha3_256": "A" * 64, "size": 1})
    assert hf.method == lv.METHOD_HF and hf.sha256 == "a" * 64 and hf.revision == "main"
    none = lv.file_expectation({"filename": "b", "sha3_256": "pending-verification"})
    assert none.method == lv.METHOD_NONE


def test_check_file_sha3(tmp_path: Path, ml_dsa, keypairs) -> None:
    record = make_record(ml_dsa, keypairs)
    _, ind = check(record, keypairs)
    entry = record["files"][0]
    path = tmp_path / "model.safetensors"

    path.write_bytes(DATA["model.safetensors"])
    result = lv.check_file(path, entry, ind)
    assert result.status == "ok" and result.method == lv.METHOD_SHA3

    path.write_bytes(b"tensor bytez")  # same size, different bytes
    result = lv.check_file(path, entry, ind)
    assert result.status == "mismatch" and result.expected.startswith("SHA3-256")


def test_check_file_sha256_cross_check(tmp_path: Path) -> None:
    body = b"weights"
    entry = {
        "filename": "w.bin",
        "sha3_256": sha3(body),
        "size": len(body),
        "hash_algorithm": "SHA3-256",
        "sha256": "0" * 64,
    }
    (tmp_path / "w.bin").write_bytes(body)
    result = lv.check_file(tmp_path / "w.bin", entry)
    assert result.status == "mismatch" and result.expected.startswith("SHA-256")


# ---------------------------------------------------------------------------
# Publisher attestations
# ---------------------------------------------------------------------------


def test_publisher_signature_valid(ml_dsa, keypairs) -> None:
    pub = ml_dsa.keygen()
    record = make_record(ml_dsa, keypairs)
    add_publisher_sig(ml_dsa, record, pub)
    rc, _ = check(record, keypairs)
    calls = []

    def loader(ns):
        calls.append(ns)
        return [pub[0].hex()], "huggingface.co"

    (result,) = lv.check_publisher_signatures(record, rc.digest_hex, loader)
    assert result.valid and result.namespace == "Acme" and calls == ["Acme"]


@pytest.mark.parametrize(
    ("change", "detail"),
    [
        ("unlisted", "not listed"),
        ("did", "is not the publisher"),
        ("stale", "stale"),
        ("bad_sig", "does not verify"),
    ],
)
def test_publisher_signature_invalid(ml_dsa, keypairs, change, detail) -> None:
    pub = ml_dsa.keygen()
    record = make_record(ml_dsa, keypairs)
    add_publisher_sig(
        ml_dsa,
        record,
        pub,
        did_ns="evil" if change == "did" else "acme",
        message_hash="1" * 64 if change == "stale" else None,
    )
    if change == "bad_sig":
        record["signatures"][-1]["signature_hex"] = "00" * lv.ML_DSA_87_SIG_LEN
    listed = [] if change == "unlisted" else [pub[0].hex()]
    rc, _ = check(record, keypairs)
    (result,) = lv.check_publisher_signatures(record, rc.digest_hex, lambda ns: (listed, "hf"))
    assert not result.valid and detail in result.detail


def test_publisher_keys_not_fetched_without_attestation(ml_dsa, keypairs) -> None:
    record = make_record(ml_dsa, keypairs)
    rc, _ = check(record, keypairs)

    def loader(ns):
        raise AssertionError("should not fetch")

    assert lv.check_publisher_signatures(record, rc.digest_hex, loader) == []


def test_parse_publisher_proof(keypairs) -> None:
    key = keypairs["active"][0].hex()
    doc = {"quantamrkt_publisher": 1, "namespace": "Acme", "ml_dsa_87_public_keys": [key.upper()]}
    assert lv.parse_publisher_proof(doc, "acme") == [key]
    for bad in (
        {**doc, "namespace": "other"},
        {**doc, "quantamrkt_publisher": 2},
        {**doc, "ml_dsa_87_public_keys": []},
        {**doc, "ml_dsa_87_public_keys": ["abcd"]},
    ):
        with pytest.raises(lv.VerifyError):
            lv.parse_publisher_proof(bad, "acme")


@pytest.fixture
def mock_http(monkeypatch):
    """Route every httpx.Client in local_verify through a handler."""
    routes = {}
    real_client = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        for prefix, respond in routes.items():
            if str(request.url).startswith(prefix):
                return respond(request)
        raise httpx.ConnectError("no route", request=request)

    monkeypatch.setattr(
        lv.httpx, "Client", lambda **kw: real_client(transport=httpx.MockTransport(handler), **kw)
    )
    return routes


def test_fetch_publisher_keys_from_hf(mock_http, keypairs) -> None:
    key = keypairs["active"][0].hex()
    proof = {"quantamrkt_publisher": 1, "namespace": "Acme", "ml_dsa_87_public_keys": [key]}
    mock_http["https://huggingface.co/Acme/quantamrkt-publisher/resolve/main/"] = lambda r: (
        httpx.Response(200, json=proof)
    )
    assert lv.fetch_publisher_keys("Acme", "https://qm.test") == ([key], "huggingface.co")


def test_fetch_publisher_keys_missing_proof(mock_http) -> None:
    mock_http["https://huggingface.co/"] = lambda r: httpx.Response(404)
    keys, source = lv.fetch_publisher_keys("Acme", "https://qm.test")
    assert keys == [] and "no public proof repo" in source


def test_fetch_publisher_keys_falls_back_to_registry(mock_http, keypairs) -> None:
    key = keypairs["active"][0].hex()
    mock_http["https://qm.test/api/publishers/Acme"] = lambda r: httpx.Response(
        200,
        json={"keys": [{"public_key_hex": key, "active": True}, {"public_key_hex": "ab"}]},
    )
    keys, source = lv.fetch_publisher_keys("Acme", "https://qm.test")
    assert keys == [key] and "registry" in source


# ---------------------------------------------------------------------------
# CLI: pull / verify with the trust layer
# ---------------------------------------------------------------------------


@pytest.fixture
def world(monkeypatch, tmp_path, ml_dsa, keypairs):
    """Serve a record; downloads write DATA and record the revision asked for."""
    from quantumshield.registry import policy as policy_mod
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    state = {"record": make_record(ml_dsa, keypairs), "downloads": [], "publisher_keys": []}

    def fake_download(repo_id, filename, directory, revision="main", **_):
        state["downloads"].append((filename, revision))
        path = directory / filename
        path.write_bytes(DATA.get(filename, b"?"))
        return path

    def no_server(self, slug):
        raise RegistryError("offline")

    monkeypatch.setattr(lv, "fetch_signed_record", lambda api, slug: state["record"])
    monkeypatch.setattr(lv, "fetch_platform_keys", lambda api: platform_keys(keypairs))
    monkeypatch.setattr(
        lv, "fetch_publisher_keys", lambda ns, api: (state["publisher_keys"], "huggingface.co")
    )
    monkeypatch.setattr(lv, "download_from_hf", fake_download)
    monkeypatch.setattr(ShieldRegistry, "verify", no_server)
    monkeypatch.setattr(policy_mod, "DEFAULT_POLICY_PATH", tmp_path / "no-policy.toml")
    monkeypatch.delenv("QUANTUMSHIELD_POLICY", raising=False)
    return state


def run(*args):
    from click.testing import CliRunner

    from quantumshield.cli.main import cli

    return CliRunner().invoke(cli, list(args))


def write_policy(tmp_path: Path, text: str) -> str:
    path = tmp_path / "policy.toml"
    path.write_text(text)
    return str(path)


def test_cli_pull_sha3_pinned_revision(world, tmp_path) -> None:
    result = run("pull", "acme/model", "--dir", str(tmp_path / "dl"))
    assert result.exit_code == 0, result.output
    assert "SHA3-256 + SHA-256" in result.output
    assert sorted(world["downloads"]) == sorted((n, REV) for n in DATA)


def test_cli_pull_policy_refuses_before_download(world, tmp_path, ml_dsa, keypairs) -> None:
    world["record"] = make_record(ml_dsa, keypairs, scan={"model.safetensors": "suspicious"})
    policy = write_policy(tmp_path, "require_independent_verification = true\n")
    result = run("pull", "acme/model", "--dir", str(tmp_path / "dl"), "--policy", policy)
    assert result.exit_code == 3
    assert "allowed_scan_status" in result.output and "model.safetensors" in result.output
    assert world["downloads"] == []
    # --include narrows the files the policy looks at
    result = run(
        "pull", "acme/model", "-d", str(tmp_path / "dl"), "--policy", policy, "-i", "config.json"
    )
    assert result.exit_code == 0, result.output


def test_cli_unsafe_blocked_without_policy_file(world, tmp_path, ml_dsa, keypairs) -> None:
    world["record"] = make_record(ml_dsa, keypairs, scan={"model.safetensors": "unsafe"})
    result = run("pull", "acme/model", "--dir", str(tmp_path / "dl"))
    assert result.exit_code == 3 and "block_unsafe" in result.output
    assert world["downloads"] == []


def test_cli_policy_env_var_and_missing_file(
    world, tmp_path, monkeypatch, ml_dsa, keypairs
) -> None:
    world["record"] = make_record(ml_dsa, keypairs, independent=False)
    policy = write_policy(tmp_path, "require_independent_verification = true\n")
    monkeypatch.setenv("QUANTUMSHIELD_POLICY", policy)
    result = run("verify", "acme/model")
    assert result.exit_code == 3 and "require_independent_verification" in result.output
    result = run("verify", "acme/model", "--policy", str(tmp_path / "missing.toml"))
    assert result.exit_code == 2 and "not found" in result.output


def test_cli_verify_forged_record_exits_1(world, ml_dsa, keypairs) -> None:
    world["record"] = make_record(ml_dsa, keypairs, record_key="other")
    result = run("verify", "acme/model")
    assert result.exit_code == 1
    assert "FAIL" in result.output and "verification record" in result.output


def test_cli_publisher_policy(world, tmp_path, ml_dsa, keypairs) -> None:
    policy = write_policy(tmp_path, 'allowed_publishers = ["acme"]\n')
    result = run("verify", "acme/model", "--policy", policy)
    assert result.exit_code == 3 and "no valid publisher signature" in result.output

    pub = ml_dsa.keygen()
    add_publisher_sig(ml_dsa, world["record"], pub)
    world["publisher_keys"] = [pub[0].hex()]
    result = run("verify", "acme/model", "--policy", policy)
    assert result.exit_code == 0, result.output
    assert "PASS Acme signed" in result.output

    other = write_policy(tmp_path, 'allowed_publishers = ["someone-else"]\n')
    result = run("verify", "acme/model", "--policy", other)
    assert result.exit_code == 3 and "not in someone-else" in result.output


def test_cli_custom_code_and_hf_mismatch(world, tmp_path, ml_dsa, keypairs) -> None:
    world["record"] = make_record(
        ml_dsa, keypairs, custom_code=True, hf_match={"model.safetensors": False}
    )
    policy = write_policy(tmp_path, "block_custom_code = true\n")
    result = run("verify", "acme/model", "--policy", policy)
    assert result.exit_code == 3
    assert "block_custom_code" in result.output and "max_hf_mismatches" in result.output
