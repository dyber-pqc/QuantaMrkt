"""Tests for local verification used by `quantumshield pull` and `verify`."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from quantumshield.registry import local_verify as lv

# ---------------------------------------------------------------------------
# Canonical message
# ---------------------------------------------------------------------------

# A real record from https://quantamrkt.com/api/v1/verify/handy-computer--parakeet-unified-en-0.6b-gguf
# (2026-12-11). Its pqc_registry signatures carry this message_hash.
PARAKEET_SLUG = "handy-computer--parakeet-unified-en-0.6b-gguf"
PARAKEET_FILES = [
    {"filename": ".gitattributes", "sha3_256": "pending-verification", "size": 1947},
    {"filename": "README.md", "sha3_256": "pending-verification", "size": 15715},
    {
        "filename": "parakeet-unified-en-0.6b-F16.gguf",
        "sha3_256": "4a284b229bff9dc66aa00666fdcc2419c0f82a5adb5a36f7a48a4e0713c35492",
        "size": 1239114240,
    },
    {
        "filename": "parakeet-unified-en-0.6b-F32.gguf",
        "sha3_256": "81d3a8c7676324a4dae977dac0f5900dc1468755fdf3b5369261bb759f17fdf3",
        "size": 2473323520,
    },
    {
        "filename": "parakeet-unified-en-0.6b-Q4_K_M.gguf",
        "sha3_256": "a8bf3de2b393bd14ead5a858c3748d5e3b07a20fdeabdd3b498fba4f463fa929",
        "size": 477274496,
    },
    {
        "filename": "parakeet-unified-en-0.6b-Q5_K_M.gguf",
        "sha3_256": "f9def6f9b4e83ab7d006df3e1b676dfa1f973a3b6da232a9c99fcaa66bcd2836",
        "size": 540795264,
    },
    {
        "filename": "parakeet-unified-en-0.6b-Q6_K.gguf",
        "sha3_256": "912c42ec3fd1afa31b7eda45684577feadf413249ca767fa912a89c4810e38d0",
        "size": 602191232,
    },
    {
        "filename": "parakeet-unified-en-0.6b-Q8_0.gguf",
        "sha3_256": "4b50b6dd862bf6e346929aaf4f5eaacec003bfa3f56462d6c874b41ef2f38795",
        "size": 731357568,
    },
]
PARAKEET_MESSAGE_HASH = "2c3e270f358aa70665b99d146a3e608b19c96e7f69454be8e79a1c0dd1490596"


def test_digest_matches_live_platform_signature() -> None:
    digest = lv.model_message_digest(PARAKEET_SLUG, "v1.0.0", reversed(PARAKEET_FILES))
    assert digest.hex() == PARAKEET_MESSAGE_HASH


def test_canonical_message_format() -> None:
    msg = lv.canonical_model_message(
        "org--m",
        "v1.0.0",
        [
            {"filename": "b.bin", "sha3_256_hash": "x", "size": 2},
            {"filename": "a.bin", "hash": "y", "size": None},
        ],
    )
    assert msg == (
        '{"files": [{"filename": "a.bin", "hash": "y", "size": 0}, '
        '{"filename": "b.bin", "hash": "x", "size": 2}], '
        '"slug": "org--m", "version": "v1.0.0"}'
    )


def test_hash_field_precedence_matches_js() -> None:
    # JS: f.sha3_256_hash ?? f.hash ?? ''  -> null falls through, '' does not
    files = lv.normalize_files(
        [
            {"filename": "a", "sha3_256_hash": None, "hash": "h"},
            {"filename": "b", "sha3_256_hash": "", "hash": "h"},
            {"filename": "c"},
        ]
    )
    assert [f["hash"] for f in files] == ["h", "", ""]


# Reference output of canonicalModelMessage in site/src/lib/pqc-signer.ts for
# these inputs (node 26, 2026-12-11).
UNICODE_FILES = [
    {"filename": "zé/modèle.gguf", "sha3_256_hash": "AB" * 32, "size": 10},
    {"filename": "\U0001f600.bin", "sha3_256_hash": None, "size": None},
    {"filename": "\uff21.txt", "hash": "pending-verification", "size": 3},
    {"filename": 'a"b\\c\n\x7f.txt', "sha3_256_hash": "", "size": 0},
    {"filename": "README.md", "sha3_256_hash": "pending-verification", "size": 1947},
]
UNICODE_MESSAGE = (
    '{"files": [{"filename": "README.md", "hash": "pending-verification", "size": 1947}, '
    '{"filename": "a\\"b\\\\c\\n\\u007f.txt", "hash": "", "size": 0}, '
    '{"filename": "z\\u00e9/mod\\u00e8le.gguf", "hash": "' + "AB" * 32 + '", "size": 10}, '
    '{"filename": "\\ud83d\\ude00.bin", "hash": "", "size": 0}, '
    '{"filename": "\\uff21.txt", "hash": "pending-verification", "size": 3}], '
    '"slug": "org--m\\u00fc", "version": "v1.0.0"}'
)
UNICODE_DIGEST = "3bf474f4d5f32894cd8ef1ce97845583e2ed6f9597f5cad22b2dd6d5b2c42fdb"


def test_unicode_filenames_match_js_signer() -> None:
    msg = lv.canonical_model_message("org--m\u00fc", "v1.0.0", UNICODE_FILES)
    assert msg == UNICODE_MESSAGE
    assert msg.isascii()
    assert hashlib.sha3_256(msg.encode()).hexdigest() == UNICODE_DIGEST


def test_unicode_sort_uses_utf16_order() -> None:
    # Code-point order puts U+FF21 before U+1F600; JS (UTF-16) order does not.
    names = [f["filename"] for f in lv.normalize_files(UNICODE_FILES)]
    assert names.index("\U0001f600.bin") < names.index("\uff21.txt")


# ---------------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------------


def _keys(keypairs) -> list[lv.PlatformKey]:
    return lv.parse_platform_keys(
        {
            "key_id": 2,
            "public_key_hex": keypairs["active"][0].hex(),
            "retired_keys": [
                {
                    "key_id": 1,
                    "public_key_hex": keypairs["retired"][0].hex(),
                    "retired_at": "2026-12-11 09:55:18",
                    "reason": "rotated",
                }
            ],
        }
    )


def _record(ml_dsa, keypair, files=PARAKEET_FILES, attestation="pqc_registry"):
    pk, sk = keypair
    digest = lv.model_message_digest(PARAKEET_SLUG, "v1.0.0", files)
    return {
        "slug": PARAKEET_SLUG,
        "version": {"label": "v1.0.0"},
        "files": [dict(f) for f in files],
        "signatures": [
            {
                "attestation_type": "registry",
                "algorithm": "ML-DSA-65",
                "signature_hex": "00" * 32,
            },
            {
                "attestation_type": attestation,
                "algorithm": "ML-DSA-87",
                "signer_did": lv.PLATFORM_DID,
                "signature_hex": ml_dsa.sign(sk, digest).hex(),
                "message_hash": digest.hex(),
                "public_key_hex": pk.hex(),
                "signed_at": "2026-12-11 10:01:03",
            },
        ],
    }


def test_signature_by_active_key(ml_dsa, keypairs) -> None:
    check = lv.check_record_signatures(_record(ml_dsa, keypairs["active"]), _keys(keypairs))
    assert check.ok and check.by_active_key
    assert len(check.signatures) == 1  # the legacy "registry" row is not a platform signature
    assert check.valid[0].key.key_id == 2


def test_signature_by_retired_key(ml_dsa, keypairs) -> None:
    record = _record(ml_dsa, keypairs["retired"], attestation="pqc_registry_retired")
    check = lv.check_record_signatures(record, _keys(keypairs))
    assert check.ok and not check.by_active_key
    assert check.valid[0].key.status == "retired"


def test_signature_ignores_the_rows_public_key(ml_dsa, keypairs) -> None:
    # A row that names its own (unpublished) key must not verify.
    record = _record(ml_dsa, keypairs["other"])
    check = lv.check_record_signatures(record, _keys(keypairs))
    assert not check.ok
    assert "any published platform key" in check.signatures[0].detail


def test_tampered_file_list_fails(ml_dsa, keypairs) -> None:
    record = _record(ml_dsa, keypairs["active"])
    record["files"][4]["sha3_256"] = "0" * 64
    check = lv.check_record_signatures(record, _keys(keypairs))
    assert not check.ok
    assert check.signatures[0].outdated
    assert "earlier file list" in check.signatures[0].detail

    # Without the server's message_hash, the signature itself must fail.
    record["signatures"][1]["message_hash"] = None
    check = lv.check_record_signatures(record, _keys(keypairs))
    assert not check.ok


def test_no_platform_signature_fails(ml_dsa, keypairs) -> None:
    record = _record(ml_dsa, keypairs["active"])
    record["signatures"] = record["signatures"][:1]
    assert not lv.check_record_signatures(record, _keys(keypairs)).ok


def test_ml_dsa_verify_rejects_malformed_input() -> None:
    assert lv.ml_dsa_87_verify(b"short", b"m", b"s") is False


def test_parse_platform_keys_rejects_empty() -> None:
    with pytest.raises(lv.VerifyError):
        lv.parse_platform_keys({"public_key_hex": "abcd"})


# ---------------------------------------------------------------------------
# File hashes
# ---------------------------------------------------------------------------


def _entry(name: str, data: bytes, **override) -> dict:
    entry = {"filename": name, "sha3_256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    entry.update(override)
    return entry


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("A" * 64, "a" * 64),
        ("pending-verification", None),
        ("", None),
        (None, None),
        ("a" * 63, None),
        ("g" * 64, None),
    ],
)
def test_expected_sha256(value, expected) -> None:
    assert lv.expected_sha256({"filename": "f", "sha3_256": value}) == expected


def test_check_file_pass(tmp_path: Path) -> None:
    data = b"GGUF" + bytes(range(256)) * 10
    (tmp_path / "m.gguf").write_bytes(data)
    result = lv.check_file(tmp_path / "m.gguf", _entry("m.gguf", data))
    assert result.status == "ok" and not result.failed


def test_check_file_compares_sha256_not_sha3(tmp_path: Path) -> None:
    data = b"weights"
    (tmp_path / "m.gguf").write_bytes(data)
    entry = _entry("m.gguf", data, sha3_256=hashlib.sha3_256(data).hexdigest())
    assert lv.check_file(tmp_path / "m.gguf", entry).status == "mismatch"


def test_check_file_hash_mismatch(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(b"tampered")
    result = lv.check_file(tmp_path / "m.gguf", _entry("m.gguf", b"original"))
    assert result.status == "mismatch" and result.failed
    assert result.actual == hashlib.sha256(b"tampered").hexdigest()


def test_check_file_size_mismatch(tmp_path: Path) -> None:
    (tmp_path / "m.gguf").write_bytes(b"short")
    result = lv.check_file(tmp_path / "m.gguf", _entry("m.gguf", b"longer data"))
    assert result.status == "size-mismatch" and result.failed


def test_check_file_unverified(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("hi")
    entry = {"filename": "README.md", "sha3_256": "pending-verification", "size": 2}
    result = lv.check_file(tmp_path / "README.md", entry)
    assert result.status == "unverified" and not result.failed


def test_check_file_missing(tmp_path: Path) -> None:
    result = lv.check_file(tmp_path / "nope.gguf", _entry("nope.gguf", b"x"))
    assert result.status == "missing" and result.failed


# ---------------------------------------------------------------------------
# Paths, names, Ollama
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["../x", "a/../../x", "/etc/passwd", "C:/x", "C:x", "a\\b", "", "a//b", "./a", "a/b:c"],
)
def test_safe_relative_path_rejects(name: str) -> None:
    with pytest.raises(ValueError):
        lv.safe_relative_path(name)


def test_safe_relative_path_accepts_subdirs() -> None:
    assert lv.safe_relative_path("sub/dir/m.gguf").parts == ("sub", "dir", "m.gguf")


def test_slug_for() -> None:
    assert lv.slug_for("Handy-Computer/Parakeet-GGUF") == "handy-computer--parakeet-gguf"
    assert lv.slug_for("org--model") == "org--model"


def test_pick_gguf() -> None:
    assert lv.pick_gguf(["README.md", "m-Q4_K_M.gguf", "mmproj-F16.gguf"]) == "m-Q4_K_M.gguf"
    shards = ["big-00002-of-00002.gguf", "big-00001-of-00002.gguf"]
    assert lv.pick_gguf(shards) == "big-00001-of-00002.gguf"
    with pytest.raises(ValueError, match="more than one"):
        lv.pick_gguf(["m-Q4_K_M.gguf", "m-Q8_0.gguf"])
    with pytest.raises(ValueError, match="no GGUF"):
        lv.pick_gguf(["model.safetensors"])


def test_write_modelfile(tmp_path: Path) -> None:
    path = lv.write_modelfile(tmp_path, "m-Q4_K_M.gguf")
    assert path.read_text() == "FROM ./m-Q4_K_M.gguf\n"
    assert lv.ollama_model_name("Parakeet Unified/EN 0.6b") == "parakeet-unified-en-0.6b"


# ---------------------------------------------------------------------------
# CLI: pull and verify with the network replaced
# ---------------------------------------------------------------------------

GOOD = b"GGUF good weights"
CLI_FILES = [
    _entry("m-Q4_K_M.gguf", GOOD),
    {"filename": "README.md", "sha3_256": "pending-verification", "size": 5},
]


@pytest.fixture
def fake_registry(monkeypatch, tmp_path, ml_dsa, keypairs):
    """Serve a signed record and keys; downloads write state['payload']."""
    from quantumshield.registry import policy as policy_mod
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    # Never pick up the developer's own policy file.
    monkeypatch.setattr(policy_mod, "DEFAULT_POLICY_PATH", tmp_path / "no-policy.toml")
    monkeypatch.delenv("QUANTUMSHIELD_POLICY", raising=False)

    record = _record(ml_dsa, keypairs["active"], files=CLI_FILES)
    record["source"] = {"platform": "huggingface", "hf_repo_id": "org/m"}
    record["name"] = "m"
    state = {"record": record, "payload": GOOD, "downloads": []}

    def fake_download(repo_id, filename, directory, **_):
        state["downloads"].append(filename)
        path = directory / filename
        path.write_bytes(state["payload"] if filename.endswith(".gguf") else b"hello")
        return path

    def no_server(self, slug):
        raise RegistryError("offline")

    monkeypatch.setattr(lv, "fetch_signed_record", lambda api, slug: state["record"])
    monkeypatch.setattr(lv, "fetch_platform_keys", lambda api: _keys(keypairs))
    monkeypatch.setattr(lv, "download_from_hf", fake_download)
    monkeypatch.setattr(ShieldRegistry, "verify", no_server)
    return state


def _run(*args):
    from click.testing import CliRunner

    from quantumshield.cli.main import cli

    return CliRunner().invoke(cli, list(args))


def test_cli_pull_passes_and_writes_modelfile(fake_registry, tmp_path: Path) -> None:
    result = _run("pull", "handy-computer/x", "--dir", str(tmp_path), "--to-ollama")
    assert result.exit_code == 0, result.output
    assert "PASS" in result.output and "UNVERIFIED" in result.output
    assert (tmp_path / "Modelfile").read_text() == "FROM ./m-Q4_K_M.gguf\n"
    assert "ollama create m " in result.output


def test_cli_pull_hash_mismatch_exits_nonzero(fake_registry, tmp_path: Path) -> None:
    fake_registry["payload"] = b"GGUF evil weights"  # same length, different bytes
    result = _run("pull", "handy-computer/x", "--dir", str(tmp_path), "--to-ollama")
    assert result.exit_code == 1
    assert "hash mismatch" in result.output
    assert not (tmp_path / "Modelfile").exists()


def test_cli_pull_strict_fails_on_unverified(fake_registry, tmp_path: Path) -> None:
    result = _run("pull", "handy-computer/x", "--dir", str(tmp_path), "--strict")
    assert result.exit_code == 1
    result = _run(
        "pull", "handy-computer/x", "--dir", str(tmp_path), "--strict", "--include", "*.gguf"
    )
    assert result.exit_code == 0, result.output


def test_cli_pull_bad_signature_downloads_nothing(fake_registry, tmp_path: Path) -> None:
    fake_registry["record"]["files"][0]["size"] = 999  # file list no longer matches signature
    result = _run("pull", "handy-computer/x", "--dir", str(tmp_path))
    assert result.exit_code == 1
    assert fake_registry["downloads"] == []


def test_cli_verify(fake_registry) -> None:
    result = _run("verify", "handy-computer/x")
    assert result.exit_code == 0, result.output
    assert "active key #2" in result.output
    fake_registry["record"]["signatures"][1]["signature_hex"] = "00" * lv.ML_DSA_87_SIG_LEN
    assert _run("verify", "handy-computer/x").exit_code == 1
