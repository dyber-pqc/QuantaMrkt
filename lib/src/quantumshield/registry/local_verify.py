"""Local verification of QuantaMrkt registry records.

QuantaMrkt mirrors model metadata from Hugging Face and signs each model
version's file list with the platform's ML-DSA-87 key. This module checks
that signature on the client and checks downloaded files against the signed
list, so ``quantumshield pull`` and ``quantumshield verify`` do not have to
trust the server's own verdict.

Signed message (must match ``canonicalModelMessage`` in
``site/src/lib/pqc-signer.ts``)::

    json.dumps({"files": [{"filename", "hash", "size"}, ...sorted by filename],
                "slug": slug, "version": version}, sort_keys=True)

hashed with SHA3-256. The 32-byte digest is what is signed.

File hashes: for models synced from Hugging Face the registry's
``sha3_256_hash`` column actually holds Hugging Face's LFS SHA-256. Files
without an LFS pointer (README.md, .gitattributes, ...) are stored as
``pending-verification`` and cannot be checked byte for byte.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

PLATFORM_DID = "did:web:quantamrkt.com:chain:authority"
PLATFORM_ATTESTATIONS = ("pqc_registry", "pqc_registry_retired")
ML_DSA_87_SIG_LEN = 4627
ML_DSA_87_PK_LEN = 2592

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_SHARD = re.compile(r"-(\d{5})-of-(\d{5})\.gguf$", re.IGNORECASE)


class VerifyError(Exception):
    """A record or key could not be fetched or is malformed."""


# ---------------------------------------------------------------------------
# Names
# ---------------------------------------------------------------------------


def slug_for(name: str) -> str:
    """Registry slug for ``author/name`` (or an existing ``author--name`` slug)."""
    name = name.strip().strip("/")
    if not name:
        raise ValueError("model name is empty")
    return name.replace("/", "--").lower()


# ---------------------------------------------------------------------------
# Canonical message
# ---------------------------------------------------------------------------


def _file_hash(f: Mapping[str, Any]) -> str:
    # JS: f.sha3_256_hash ?? f.hash ?? ''  (null/undefined fall through, '' does not).
    # The public API calls the column "sha3_256".
    for key in ("sha3_256_hash", "sha3_256", "hash"):
        value = f.get(key)
        if value is not None:
            return str(value)
    return ""


def normalize_files(files: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The file entries exactly as they appear in the signed message."""
    out = [
        {
            "filename": f["filename"],
            "hash": _file_hash(f),
            "size": int(f.get("size") or 0),
        }
        for f in files
    ]
    # JS sorts by UTF-16 code units; Python compares code points. They only
    # differ for astral characters vs. U+E000..U+FFFF, so sort the same way JS does.
    out.sort(key=lambda f: f["filename"].encode("utf-16-be"))
    return out


def canonical_model_message(slug: str, version: str, files: Iterable[Mapping[str, Any]]) -> str:
    """The exact string the platform signs for a model version."""
    return json.dumps(
        {"files": normalize_files(files), "slug": slug, "version": version},
        sort_keys=True,
    )


def model_message_digest(slug: str, version: str, files: Iterable[Mapping[str, Any]]) -> bytes:
    """SHA3-256 of the canonical message: the bytes the platform key signs."""
    message = canonical_model_message(slug, version, files)
    return hashlib.sha3_256(message.encode("utf-8")).digest()


# ---------------------------------------------------------------------------
# ML-DSA-87
# ---------------------------------------------------------------------------


def _load_ml_dsa_87_verifier() -> tuple[str, Callable[[bytes, bytes, bytes], bool]]:
    """Pick a FIPS 204 ML-DSA-87 backend: liboqs if present, else dilithium-py."""
    try:
        import oqs  # type: ignore[import-untyped]

        has_oqs = "ML-DSA-87" in oqs.get_enabled_sig_mechanisms()
    except Exception:  # noqa: BLE001 - missing or broken liboqs: fall back
        has_oqs = False

    if has_oqs:

        def _oqs_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
            with oqs.Signature("ML-DSA-87") as verifier:
                return bool(verifier.verify(msg, sig, pk))

        return "liboqs", _oqs_verify

    try:
        from dilithium_py.ml_dsa import ML_DSA_87  # type: ignore[import-untyped]
    except ImportError as exc:
        raise VerifyError(
            "No ML-DSA-87 backend. Install one with: pip install dilithium-py "
            "(or pip install quantumshield[pqc] for liboqs)"
        ) from exc

    def _py_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
        return bool(ML_DSA_87.verify(pk, msg, sig))

    return "dilithium-py", _py_verify


_verifier: tuple[str, Callable[[bytes, bytes, bytes], bool]] | None = None


def ml_dsa_87_backend() -> str:
    """Name of the backend that verifies signatures."""
    global _verifier
    if _verifier is None:
        _verifier = _load_ml_dsa_87_verifier()
    return _verifier[0]


def ml_dsa_87_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a pure ML-DSA-87 signature (empty context). Never raises on bad input."""
    global _verifier
    if len(public_key) != ML_DSA_87_PK_LEN or len(signature) != ML_DSA_87_SIG_LEN:
        return False
    if _verifier is None:
        _verifier = _load_ml_dsa_87_verifier()
    try:
        return _verifier[1](public_key, message, signature)
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------------
# Platform keys and records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PlatformKey:
    key_id: int | None
    public_key_hex: str
    status: str  # "active" | "retired"
    retired_at: str | None = None
    reason: str | None = None

    @property
    def public_key(self) -> bytes:
        return bytes.fromhex(self.public_key_hex)

    @property
    def fingerprint(self) -> str:
        return hashlib.sha3_256(self.public_key).hexdigest()


def parse_platform_keys(doc: Mapping[str, Any]) -> list[PlatformKey]:
    """Keys from a ``/.well-known/pqc-public-key`` document, active first."""
    keys: list[PlatformKey] = []
    active = (doc.get("public_key_hex") or "").strip().lower()
    if active:
        keys.append(PlatformKey(doc.get("key_id"), active, "active"))
    for r in doc.get("retired_keys") or []:
        pk = (r.get("public_key_hex") or "").strip().lower()
        if pk:
            keys.append(
                PlatformKey(r.get("key_id"), pk, "retired", r.get("retired_at"), r.get("reason"))
            )
    valid = []
    for k in keys:
        try:
            if len(k.public_key) == ML_DSA_87_PK_LEN:
                valid.append(k)
        except ValueError:
            continue
    if not valid:
        raise VerifyError("the platform key document has no valid ML-DSA-87 key")
    return valid


def _get_json(client: httpx.Client, url: str) -> Any:
    try:
        resp = client.get(url)
    except httpx.HTTPError as exc:
        raise VerifyError(f"could not reach {url}: {exc}") from exc
    if resp.status_code == 404:
        raise VerifyError(f"not found: {url}")
    if resp.status_code != 200:
        raise VerifyError(f"{url} returned HTTP {resp.status_code}")
    try:
        return resp.json()
    except ValueError as exc:
        raise VerifyError(f"{url} did not return JSON") from exc


def fetch_platform_keys(api_url: str) -> list[PlatformKey]:
    """Active and retired platform keys from ``/.well-known/pqc-public-key``."""
    with httpx.Client(timeout=30, follow_redirects=True) as c:
        return parse_platform_keys(
            _get_json(c, f"{api_url.rstrip('/')}/.well-known/pqc-public-key")
        )


def fetch_signed_record(api_url: str, slug: str) -> dict[str, Any]:
    """A model's latest version, files and signatures from ``/api/v1/verify/<slug>``."""
    with httpx.Client(timeout=30, follow_redirects=True) as c:
        record = _get_json(c, f"{api_url.rstrip('/')}/api/v1/verify/{slug}")
    if not isinstance(record, dict) or "files" not in record or "version" not in record:
        raise VerifyError(f"unexpected record format for {slug}")
    return record


# ---------------------------------------------------------------------------
# Signature check
# ---------------------------------------------------------------------------


@dataclass
class SignatureCheck:
    attestation_type: str
    signed_at: str | None
    valid: bool
    key: PlatformKey | None = None
    detail: str = ""
    # Signs an earlier file list (e.g. before QuantaMrkt replaced HF's hashes
    # with its own): not evidence against the current list.
    outdated: bool = False


@dataclass
class RecordCheck:
    slug: str
    version: str
    digest_hex: str
    signatures: list[SignatureCheck] = field(default_factory=list)

    @property
    def valid(self) -> list[SignatureCheck]:
        return [s for s in self.signatures if s.valid]

    @property
    def ok(self) -> bool:
        """At least one platform signature verifies over the locally built message."""
        return bool(self.valid)

    @property
    def by_active_key(self) -> bool:
        return any(s.key is not None and s.key.status == "active" for s in self.valid)


def check_record_signatures(record: Mapping[str, Any], keys: list[PlatformKey]) -> RecordCheck:
    """Rebuild the signed message from the record's file list and verify every
    platform ML-DSA-87 signature against the published keys (active or retired).

    The server's ``message_hash`` and ``public_key_hex`` are not trusted: the
    digest is computed locally and each signature is tried against every key
    from ``/.well-known/pqc-public-key``.
    """
    slug = record["slug"]
    version_info = record["version"]
    version = version_info.get("label") if isinstance(version_info, Mapping) else version_info
    digest = model_message_digest(slug, str(version), record.get("files") or [])
    result = RecordCheck(slug=slug, version=str(version), digest_hex=digest.hex())

    for sig in record.get("signatures") or []:
        attestation = sig.get("attestation_type") or ""
        if attestation not in PLATFORM_ATTESTATIONS:
            continue
        check = SignatureCheck(attestation, sig.get("signed_at"), False)
        result.signatures.append(check)

        if sig.get("algorithm") != "ML-DSA-87":
            check.detail = f"unexpected algorithm {sig.get('algorithm')!r}"
            continue
        server_hash = (sig.get("message_hash") or "").lower()
        if server_hash and server_hash != digest.hex():
            check.detail = "signs an earlier file list (message hash differs)"
            check.outdated = True
            continue
        try:
            signature = bytes.fromhex(sig.get("signature_hex") or "")
        except ValueError:
            check.detail = "signature is not hex"
            continue
        if len(signature) != ML_DSA_87_SIG_LEN:
            check.detail = f"signature is {len(signature)} bytes, expected {ML_DSA_87_SIG_LEN}"
            continue

        # Try the key the row names first, then every other published key.
        hinted = (sig.get("public_key_hex") or "").strip().lower()
        ordered = sorted(keys, key=lambda k: k.public_key_hex != hinted)
        for key in ordered:
            if ml_dsa_87_verify(key.public_key, digest, signature):
                check.valid = True
                check.key = key
                break
        if not check.valid:
            check.detail = "does not verify with any published platform key"

    return result


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------


def expected_sha256(entry: Mapping[str, Any]) -> str | None:
    """The HF-reported SHA-256 of a file not yet hashed by QuantaMrkt, or None.

    Before independent verification the registry column ``sha3_256`` holds
    Hugging Face's LFS SHA-256; ``pending-verification`` and empty values mean
    no hash is recorded. Use :func:`file_expectation` for the full picture.
    """
    value = _file_hash(entry).strip()
    return value.lower() if _HEX64.match(value) else None


def safe_relative_path(filename: str) -> PurePosixPath:
    """Reject filenames that would escape the download directory."""
    if not filename or "\\" in filename or "\x00" in filename:
        raise ValueError(f"unsafe filename: {filename!r}")
    path = PurePosixPath(filename)
    if path.is_absolute() or any(p in ("", ".", "..") for p in filename.split("/")):
        raise ValueError(f"unsafe filename: {filename!r}")
    if re.match(r"^[A-Za-z]:", filename) or any(":" in p for p in path.parts):
        raise ValueError(f"unsafe filename: {filename!r}")
    return path


def hash_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> tuple[str, str]:
    """(SHA3-256, SHA-256) of a file, in one pass."""
    h3 = hashlib.sha3_256()
    h2 = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            h3.update(chunk)
            h2.update(chunk)
    return h3.hexdigest(), h2.hexdigest()


def sha256_file(path: Path, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Independent verification record
# ---------------------------------------------------------------------------


@dataclass
class IndependentCheck:
    """QuantaMrkt's own hashing and scanning of a version's files.

    ``status`` is the server's (verified, queued, pending), or ``unavailable``
    for servers that do not report it. The record is ML-DSA-87 signed over
    SHA3-256(record.json); it is only used when the signature verifies with a
    published platform key (``signature_valid``) and it refers to the same
    signed file list as the registry signature (``bound``).
    """

    status: str
    present: bool = False
    signature_valid: bool = False
    bound: bool = False
    key: PlatformKey | None = None
    detail: str = ""
    summary: dict[str, Any] = field(default_factory=dict)
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    revisions: list[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return self.present and self.signature_valid and self.bound

    @property
    def forged(self) -> bool:
        """A record is attached but its signature does not verify."""
        return self.present and not self.signature_valid


def check_independent_record(
    record: Mapping[str, Any], keys: list[PlatformKey], registry_digest_hex: str
) -> IndependentCheck:
    """Verify the signed independent-verification record, if there is one."""
    iv = record.get("independent_verification")
    if not isinstance(iv, Mapping):
        return IndependentCheck("unavailable")
    result = IndependentCheck(str(iv.get("status") or "pending"))
    rec = iv.get("record")
    if not isinstance(rec, Mapping) or not isinstance(rec.get("json"), str):
        return result
    result.present = True

    digest = hashlib.sha3_256(rec["json"].encode("utf-8")).digest()
    server_hash = str(rec.get("message_hash") or "").lower()
    if server_hash and server_hash != digest.hex():
        result.detail = "record hash does not match record.json"
        return result
    try:
        signature = bytes.fromhex(str(rec.get("signature_hex") or ""))
    except ValueError:
        result.detail = "record signature is not hex"
        return result
    hinted = str(rec.get("public_key_hex") or "").strip().lower()
    for key in sorted(keys, key=lambda k: k.public_key_hex != hinted):
        if ml_dsa_87_verify(key.public_key, digest, signature):
            result.signature_valid = True
            result.key = key
            break
    if not result.signature_valid:
        result.detail = "record signature does not verify with any published platform key"
        return result

    try:
        doc = json.loads(rec["json"])
    except ValueError:
        result.signature_valid = False
        result.detail = "record.json is not JSON"
        return result
    version_info = record.get("version")
    version = version_info.get("label") if isinstance(version_info, Mapping) else version_info
    if doc.get("type") != "quantamrkt.files_verified":
        result.detail = f"unexpected record type {doc.get('type')!r}"
    elif doc.get("slug") != record.get("slug") or doc.get("model_version") != version:
        result.detail = "record is for a different model or version"
    elif str(doc.get("registry_message_hash") or "").lower() != registry_digest_hex:
        result.detail = "record covers a different file list than the registry signature (stale)"
    else:
        result.bound = True
    result.summary = dict(doc.get("summary") or {})
    result.files = {
        str(f.get("filename")): dict(f) for f in doc.get("files") or [] if isinstance(f, Mapping)
    }
    source = doc.get("source") or {}
    result.revisions = [str(r) for r in source.get("revisions") or []]
    return result


# ---------------------------------------------------------------------------
# Per-file expectations and checks
# ---------------------------------------------------------------------------

_HEX40 = re.compile(r"^[0-9a-f]{40}$")
METHOD_SHA3 = "SHA3-256 + SHA-256 (hashed by QuantaMrkt)"
METHOD_HF = "SHA-256 (reported by Hugging Face)"
METHOD_NONE = "none"


@dataclass
class FileExpectation:
    filename: str
    method: str
    sha3_256: str | None = None
    sha256: str | None = None
    size: int | None = None
    revision: str = "main"


def file_expectation(
    entry: Mapping[str, Any], independent: IndependentCheck | None = None
) -> FileExpectation:
    """What a downloaded file must hash to, and which HF revision to fetch.

    ``sha3_256`` is the value the registry signature covers. When QuantaMrkt
    hashed the file itself it is a real SHA3-256 and the signed record adds
    the SHA-256; otherwise it is HF's reported SHA-256 (or a placeholder).
    """
    name = str(entry["filename"])
    signed = _file_hash(entry).strip().lower()
    size = int(entry["size"]) if entry.get("size") else None
    if not _HEX64.match(signed):
        return FileExpectation(name, METHOD_NONE, size=size)

    rec = independent.files.get(name) if independent and independent.usable else None
    rec_matches = bool(
        rec and rec.get("status") == "done" and str(rec.get("sha3_256") or "").lower() == signed
    )
    if entry.get("hash_algorithm") == "SHA3-256" or rec_matches:
        # SHA-256 from the signed record when available, else the API's value.
        sha256 = str((rec or {}).get("sha256") or "") if rec_matches else ""
        if not _HEX64.match(sha256):
            sha256 = str(entry.get("sha256") or "")
        verification = entry.get("verification") or {}
        revision = str(verification.get("hf_revision") or "")
        if not _HEX40.match(revision) and independent and len(independent.revisions) == 1:
            revision = independent.revisions[0]
        return FileExpectation(
            name,
            METHOD_SHA3,
            sha3_256=signed,
            sha256=sha256.lower() if _HEX64.match(sha256) else None,
            size=size,
            revision=revision if _HEX40.match(revision) else "main",
        )
    return FileExpectation(name, METHOD_HF, sha256=signed, size=size)


@dataclass
class FileCheck:
    filename: str
    status: str  # "ok" | "mismatch" | "size-mismatch" | "unverified" | "missing"
    expected: str | None = None
    actual: str | None = None
    method: str = METHOD_NONE

    @property
    def failed(self) -> bool:
        return self.status in ("mismatch", "size-mismatch", "missing")


def check_file(
    path: Path, entry: Mapping[str, Any], independent: IndependentCheck | None = None
) -> FileCheck:
    """Compare a downloaded file with its signed registry entry."""
    exp = file_expectation(entry, independent)
    name = exp.filename
    if not path.is_file():
        return FileCheck(name, "missing", method=exp.method)
    actual_size = path.stat().st_size
    if exp.method == METHOD_NONE:
        if exp.size and actual_size != exp.size:
            # Not a failure (nothing was signed to compare bytes with), but worth saying.
            return FileCheck(name, "unverified", None, "size differs from the signed list")
        return FileCheck(name, "unverified")
    if exp.size and actual_size != exp.size:
        return FileCheck(
            name, "size-mismatch", f"{exp.size} bytes", f"{actual_size} bytes", exp.method
        )
    sha3, sha2 = hash_file(path)
    if exp.method == METHOD_SHA3:
        if sha3 != exp.sha3_256:
            return FileCheck(name, "mismatch", f"SHA3-256 {exp.sha3_256}", sha3, exp.method)
        if exp.sha256 and sha2 != exp.sha256:
            return FileCheck(name, "mismatch", f"SHA-256 {exp.sha256}", sha2, exp.method)
        return FileCheck(name, "ok", exp.sha3_256, sha3, exp.method)
    ok = sha2 == exp.sha256
    return FileCheck(name, "ok" if ok else "mismatch", exp.sha256, sha2, exp.method)


# ---------------------------------------------------------------------------
# Publisher attestations
# ---------------------------------------------------------------------------

PUBLISHER_PROOF_REPO = "quantamrkt-publisher"
PUBLISHER_PROOF_FILE = "quantamrkt-publisher.json"


def publisher_did(namespace: str) -> str:
    return f"did:web:quantamrkt.com:publisher:{namespace.lower()}"


def model_namespace(record: Mapping[str, Any]) -> str:
    """The Hugging Face namespace that owns the model (its publisher)."""
    repo = str((record.get("source") or {}).get("hf_repo_id") or "")
    return repo.split("/")[0] if "/" in repo else str(record.get("author") or "")


def parse_publisher_proof(doc: Any, namespace: str) -> list[str]:
    """Public keys listed in a quantamrkt-publisher.json for ``namespace``."""
    if not isinstance(doc, Mapping) or doc.get("quantamrkt_publisher") != 1:
        raise VerifyError("not a quantamrkt-publisher.json (quantamrkt_publisher must be 1)")
    if str(doc.get("namespace") or "").lower() != namespace.lower():
        raise VerifyError("the proof file names a different namespace")
    keys = doc.get("ml_dsa_87_public_keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 10:
        raise VerifyError("ml_dsa_87_public_keys must list 1-10 keys")
    out = []
    for k in keys:
        hex_key = str(k).strip().lower()
        try:
            if len(bytes.fromhex(hex_key)) != ML_DSA_87_PK_LEN:
                raise ValueError
        except ValueError as exc:
            raise VerifyError("proof file lists a key that is not ML-DSA-87") from exc
        out.append(hex_key)
    return out


def fetch_publisher_keys(namespace: str, api_url: str) -> tuple[list[str], str]:
    """A publisher's keys, read from its Hugging Face proof repo.

    Falls back to the registry's copy (GET /api/publishers/<ns>) when Hugging
    Face cannot be reached. Returns (keys, source).
    """
    import os
    from urllib.parse import quote

    headers = {"User-Agent": "quantumshield-cli"}
    if os.environ.get("HF_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['HF_TOKEN']}"
    url = (
        f"https://huggingface.co/{quote(namespace, safe='')}/{PUBLISHER_PROOF_REPO}"
        f"/resolve/main/{PUBLISHER_PROOF_FILE}"
    )
    try:
        with httpx.Client(timeout=30, follow_redirects=True, headers=headers) as c:
            resp = c.get(url)
        if resp.status_code == 200:
            return parse_publisher_proof(resp.json(), namespace), "huggingface.co"
        if resp.status_code in (401, 403, 404):
            return [], "huggingface.co (no public proof repo)"
    except (httpx.HTTPError, ValueError):
        pass
    try:
        with httpx.Client(timeout=30, follow_redirects=True) as c:
            doc = _get_json(c, f"{api_url.rstrip('/')}/api/publishers/{quote(namespace, safe='')}")
        keys = [
            str(k.get("public_key_hex") or "").lower()
            for k in doc.get("keys") or []
            if k.get("active")
        ]
        return keys, "QuantaMrkt registry (Hugging Face unreachable)"
    except VerifyError:
        return [], "unavailable"


@dataclass
class PublisherCheck:
    namespace: str
    signed_at: str | None
    valid: bool
    fingerprint: str = ""
    detail: str = ""
    key_source: str = ""


def check_publisher_signatures(
    record: Mapping[str, Any],
    registry_digest_hex: str,
    key_loader: Callable[[str], tuple[list[str], str]],
) -> list[PublisherCheck]:
    """Verify publisher attestations over the current file list.

    A valid attestation is signed by the namespace that owns the model, over
    the locally computed registry digest, with a key listed in that
    namespace's proof file. ``key_loader(namespace)`` is only called when
    there is an attestation to check.
    """
    namespace = model_namespace(record)
    results: list[PublisherCheck] = []
    loaded: tuple[list[str], str] | None = None
    digest = bytes.fromhex(registry_digest_hex)
    for sig in record.get("signatures") or []:
        if sig.get("attestation_type") != "publisher":
            continue
        check = PublisherCheck(namespace, sig.get("signed_at"), False)
        results.append(check)
        pk_hex = str(sig.get("public_key_hex") or "").strip().lower()
        try:
            pk = bytes.fromhex(pk_hex)
            signature = bytes.fromhex(str(sig.get("signature_hex") or ""))
        except ValueError:
            check.detail = "key or signature is not hex"
            continue
        check.fingerprint = hashlib.sha3_256(pk).hexdigest()
        if str(sig.get("signer_did") or "").lower() != publisher_did(namespace):
            check.detail = f"signer {sig.get('signer_did')} is not the publisher of {namespace}"
            continue
        if str(sig.get("message_hash") or registry_digest_hex).lower() != registry_digest_hex:
            check.detail = "signs an earlier file list (stale)"
            continue
        if not ml_dsa_87_verify(pk, digest, signature):
            check.detail = "signature does not verify over the current file list"
            continue
        if loaded is None:
            loaded = key_loader(namespace)
        keys, check.key_source = loaded
        if pk_hex not in keys:
            check.detail = f"key is not listed by {namespace} ({check.key_source})"
            continue
        check.valid = True
    return results


def download_from_hf(
    repo_id: str,
    filename: str,
    directory: Path,
    revision: str = "main",
    on_progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    """Download one file of a Hugging Face repo into ``directory``.

    Uses ``huggingface_hub`` when installed (resume, Xet, gated repos via
    HF_TOKEN); otherwise streams the resolve URL with httpx. The caller checks
    the hash: nothing here trusts the download.
    """
    rel = safe_relative_path(filename)
    target = directory.joinpath(*rel.parts)
    target.parent.mkdir(parents=True, exist_ok=True)

    try:
        from huggingface_hub import hf_hub_download
    except ImportError:
        pass
    else:
        return Path(
            hf_hub_download(
                repo_id=repo_id, filename=filename, revision=revision, local_dir=str(directory)
            )
        )

    import os
    from urllib.parse import quote

    url = f"https://huggingface.co/{quote(repo_id)}/resolve/{quote(revision, safe='')}/{quote(filename)}"
    headers = {"User-Agent": "quantumshield-cli"}
    token = os.environ.get("HF_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    part = target.with_name(target.name + ".part")
    with httpx.stream("GET", url, headers=headers, follow_redirects=True, timeout=60) as resp:
        if resp.status_code != 200:
            raise VerifyError(f"download of {filename} failed: HTTP {resp.status_code}")
        total = int(resp.headers.get("content-length") or 0) or None
        done = 0
        with part.open("wb") as fh:
            for chunk in resp.iter_bytes(1024 * 1024):
                fh.write(chunk)
                done += len(chunk)
                if on_progress:
                    on_progress(done, total)
    part.replace(target)
    return target


# ---------------------------------------------------------------------------
# Ollama hand-off
# ---------------------------------------------------------------------------


def pick_gguf(filenames: Iterable[str]) -> str:
    """The one GGUF model file to hand to Ollama.

    Projector files (mmproj) are ignored; a split model resolves to its first
    shard. Raises ValueError when there is no GGUF or more than one candidate.
    """
    groups: dict[str, list[str]] = {}
    for name in filenames:
        base = PurePosixPath(name).name.lower()
        if not base.endswith(".gguf") or "mmproj" in base:
            continue
        groups.setdefault(_SHARD.sub(".gguf", name), []).append(name)
    if not groups:
        raise ValueError("no GGUF model file among the downloaded files")
    if len(groups) > 1:
        raise ValueError(
            "more than one GGUF model; pick one with --include, e.g. --include '*Q4_K_M*'. "
            "Candidates: " + ", ".join(sorted(groups))
        )
    return min(next(iter(groups.values())))


def ollama_model_name(name: str) -> str:
    """A valid Ollama model name from a registry model name."""
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", name.lower()).strip("-._")
    return cleaned or "model"


def write_modelfile(directory: Path, gguf_filename: str) -> Path:
    """Write ``Modelfile`` next to the downloaded files, pointing at the GGUF."""
    path = directory / "Modelfile"
    path.write_text(f"FROM ./{gguf_filename}\n", encoding="utf-8")
    return path
