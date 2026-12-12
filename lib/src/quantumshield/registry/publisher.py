"""Publisher keys and attestations for QuantaMrkt.

A Hugging Face namespace proves its ML-DSA-87 keys with a public model repo
``<namespace>/quantamrkt-publisher`` containing ``quantamrkt-publisher.json``
(see https://quantamrkt.com/publishers). A key listed there can sign a
model's canonical file list (the same digest the platform signs, see
:mod:`quantumshield.registry.local_verify`) and submit it as a ``publisher``
attestation; no login is needed.

Key file (JSON, written with mode 0600)::

    {"type": "quantamrkt.publisher_key", "algorithm": "ML-DSA-87",
     "namespace": "<ns or null>", "public_key_hex": "...", "secret_key_hex": "...",
     "created_at": "..."}
"""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from quantumshield.registry.local_verify import (
    ML_DSA_87_PK_LEN,
    PUBLISHER_PROOF_REPO,
    VerifyError,
    ml_dsa_87_verify,
)

KEY_TYPE = "quantamrkt.publisher_key"
ML_DSA_87_SK_LEN = 4896
DEFAULT_KEY_PATH = Path.home() / ".quantumshield" / "keys" / "publisher-ml-dsa-87.json"


def _backend() -> tuple[Callable[[], tuple[bytes, bytes]], Callable[[bytes, bytes], bytes]]:
    """(keygen, sign) for ML-DSA-87: liboqs if present, else dilithium-py."""
    try:
        import oqs  # type: ignore[import-untyped]

        has_oqs = "ML-DSA-87" in oqs.get_enabled_sig_mechanisms()
    except Exception:  # noqa: BLE001 - missing or broken liboqs: fall back
        has_oqs = False

    if has_oqs:

        def oqs_keygen() -> tuple[bytes, bytes]:
            with oqs.Signature("ML-DSA-87") as signer:
                pk = signer.generate_keypair()
                return bytes(pk), bytes(signer.export_secret_key())

        def oqs_sign(sk: bytes, msg: bytes) -> bytes:
            with oqs.Signature("ML-DSA-87", sk) as signer:
                return bytes(signer.sign(msg))

        return oqs_keygen, oqs_sign

    try:
        from dilithium_py.ml_dsa import ML_DSA_87  # type: ignore[import-untyped]
    except ImportError as exc:
        raise VerifyError(
            "No ML-DSA-87 backend. Install one with: pip install dilithium-py"
        ) from exc

    def py_keygen() -> tuple[bytes, bytes]:
        pk, sk = ML_DSA_87.keygen()
        return bytes(pk), bytes(sk)

    def py_sign(sk: bytes, msg: bytes) -> bytes:
        return bytes(ML_DSA_87.sign(sk, msg))

    return py_keygen, py_sign


def generate_keypair() -> tuple[bytes, bytes]:
    """A fresh ML-DSA-87 (public key, secret key)."""
    return _backend()[0]()


def sign_digest(public_key: bytes, secret_key: bytes, digest: bytes) -> bytes:
    """Sign a 32-byte digest and check the signature with the public key."""
    signature = _backend()[1](secret_key, digest)
    if not ml_dsa_87_verify(public_key, digest, signature):
        raise VerifyError("the signature does not verify: the key file's keys do not match")
    return signature


# ---------------------------------------------------------------------------
# Key files
# ---------------------------------------------------------------------------


def save_key(
    path: Path, public_key: bytes, secret_key: bytes, namespace: str | None, force: bool = False
) -> Path:
    """Write a key file readable only by its owner (mode 0600)."""
    path = path.expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not force:
        raise FileExistsError(f"{path} already exists (use --force to replace it)")
    doc = {
        "type": KEY_TYPE,
        "algorithm": "ML-DSA-87",
        "namespace": namespace,
        "public_key_hex": public_key.hex(),
        "secret_key_hex": secret_key.hex(),
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    if path.exists():
        path.unlink()
    # Create with 0600 from the start so the secret is never readable by others.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")
    os.chmod(path, 0o600)
    return path


def key_file_too_open(path: Path) -> bool:
    """True when group or others can read the key file (POSIX only)."""
    if sys.platform == "win32":
        return False
    return bool(path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO))


def load_key(path: Path) -> tuple[bytes, bytes, str | None]:
    """(public key, secret key, namespace) from a key file."""
    path = path.expanduser()
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise VerifyError(f"cannot read key file {path}: {exc}") from exc
    if (
        not isinstance(doc, dict)
        or doc.get("type") != KEY_TYPE
        or doc.get("algorithm") != "ML-DSA-87"
    ):
        raise VerifyError(f"{path} is not a QuantaMrkt ML-DSA-87 publisher key file")
    try:
        pk = bytes.fromhex(doc["public_key_hex"])
        sk = bytes.fromhex(doc["secret_key_hex"])
    except (KeyError, TypeError, ValueError) as exc:
        raise VerifyError(f"{path} has malformed keys") from exc
    if len(pk) != ML_DSA_87_PK_LEN or len(sk) != ML_DSA_87_SK_LEN:
        raise VerifyError(f"{path} does not hold ML-DSA-87 keys")
    return pk, sk, doc.get("namespace")


def proof_document(namespace: str, public_keys_hex: list[str]) -> dict[str, Any]:
    """The quantamrkt-publisher.json that lists these keys."""
    return {
        "quantamrkt_publisher": 1,
        "namespace": namespace,
        "ml_dsa_87_public_keys": public_keys_hex,
    }


def proof_repo(namespace: str) -> str:
    return f"{namespace}/{PUBLISHER_PROOF_REPO}"


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


def _post(url: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    try:
        resp = httpx.post(url, json=body, timeout=60, headers={"User-Agent": "quantumshield-cli"})
    except httpx.HTTPError as exc:
        raise VerifyError(f"could not reach {url}: {exc}") from exc
    try:
        data = resp.json()
    except ValueError:
        data = {"error": resp.text[:300]}
    return resp.status_code, data if isinstance(data, dict) else {"result": data}


def register_publisher(api_url: str, namespace: str) -> tuple[int, dict[str, Any]]:
    """Ask QuantaMrkt to check <namespace>/quantamrkt-publisher (POST /api/publishers/verify)."""
    return _post(f"{api_url.rstrip('/')}/api/publishers/verify", {"namespace": namespace})


def submit_publisher_attestation(
    api_url: str, slug: str, public_key: bytes, signature: bytes, message_hash_hex: str
) -> tuple[int, dict[str, Any]]:
    """POST a publisher attestation to /api/models/<slug>/sign."""
    return _post(
        f"{api_url.rstrip('/')}/api/models/{quote(slug, safe='')}/sign",
        {
            "algorithm": "ML-DSA-87",
            "attestation_type": "publisher",
            "public_key_hex": public_key.hex(),
            "signature_hex": signature.hex(),
            "message_hash": message_hash_hex,
        },
    )
