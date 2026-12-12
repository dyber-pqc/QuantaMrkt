"""Install policy for ``quantumshield pull`` and ``quantumshield verify``.

A policy is a TOML file. It is found, in order, from ``--policy``, the
``QUANTUMSHIELD_POLICY`` environment variable, or
``~/.quantumshield/policy.toml``. Example::

    require_independent_verification = true
    allowed_scan_status = ["clean", "not_applicable"]
    block_unsafe = true
    block_custom_code = true
    require_publisher_signature = false
    allowed_publishers = ["meta-llama", "mistralai"]
    max_hf_mismatches = 0

Rules are checked against the files being pulled (all files for ``verify``
unless ``--include`` narrows them). Facts come from QuantaMrkt's signed
independent-verification record; without a valid record, scan results are
treated as ``not_scanned`` (an unsigned "unsafe" claim still blocks).

With no policy file, only ``block_unsafe`` applies.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from quantumshield.registry.local_verify import IndependentCheck, PublisherCheck

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

SCAN_STATUSES = ("clean", "suspicious", "unsafe", "not_scanned", "not_applicable")
DEFAULT_POLICY_PATH = Path.home() / ".quantumshield" / "policy.toml"
ENV_VAR = "QUANTUMSHIELD_POLICY"


class PolicyError(Exception):
    """The policy file is missing or invalid."""


@dataclass
class Policy:
    source: str | None = None
    require_independent_verification: bool = False
    allowed_scan_status: list[str] | None = None
    block_unsafe: bool = True
    block_custom_code: bool = False
    require_publisher_signature: bool = False
    allowed_publishers: list[str] = field(default_factory=list)
    max_hf_mismatches: int | None = None

    def describe(self) -> str:
        if self.source is None:
            return "none (built-in default: block files scanned as unsafe)"
        return self.source


_BOOL_KEYS = (
    "require_independent_verification",
    "block_unsafe",
    "block_custom_code",
    "require_publisher_signature",
)


def parse_policy(doc: Mapping[str, Any], source: str) -> Policy:
    """Build a Policy from parsed TOML. Unknown keys are errors: a typo in a
    policy must not silently weaken it."""
    known = set(_BOOL_KEYS) | {"allowed_scan_status", "allowed_publishers", "max_hf_mismatches"}
    unknown = sorted(set(doc) - known)
    if unknown:
        raise PolicyError(f"{source}: unknown policy key(s): {', '.join(unknown)}")

    # Defaults when a policy file exists.
    policy = Policy(source=source, allowed_scan_status=["clean", "not_applicable"])
    policy.max_hf_mismatches = 0
    for key in _BOOL_KEYS:
        if key in doc:
            if not isinstance(doc[key], bool):
                raise PolicyError(f"{source}: {key} must be true or false")
            setattr(policy, key, doc[key])
    if "allowed_scan_status" in doc:
        values = doc["allowed_scan_status"]
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise PolicyError(f"{source}: allowed_scan_status must be a list of strings")
        bad = [v for v in values if v not in SCAN_STATUSES]
        if bad:
            raise PolicyError(
                f"{source}: unknown scan status {', '.join(bad)} (use {', '.join(SCAN_STATUSES)})"
            )
        policy.allowed_scan_status = list(values)
    if "allowed_publishers" in doc:
        values = doc["allowed_publishers"]
        if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
            raise PolicyError(f"{source}: allowed_publishers must be a list of namespaces")
        policy.allowed_publishers = list(values)
    if "max_hf_mismatches" in doc:
        value = doc["max_hf_mismatches"]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise PolicyError(f"{source}: max_hf_mismatches must be a whole number >= 0")
        policy.max_hf_mismatches = value
    return policy


def load_policy(explicit: str | None = None) -> Policy:
    """The policy in force: --policy, then $QUANTUMSHIELD_POLICY, then the
    default path. A path that was named explicitly must exist."""
    named = explicit or os.environ.get(ENV_VAR) or None
    path = Path(named).expanduser() if named else DEFAULT_POLICY_PATH
    if not path.is_file():
        if named:
            raise PolicyError(f"policy file not found: {path}")
        return Policy()
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    return parse_policy(doc, str(path))


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------


@dataclass
class FileFacts:
    filename: str
    status: str  # done | gated | too_large | missing | error | pending
    scan_status: str
    hf_match: bool | None
    findings: list[str]


def file_facts(entry: Mapping[str, Any], independent: IndependentCheck) -> FileFacts:
    """What is known about a file, preferring the signed record."""
    name = str(entry["filename"])
    rec = independent.files.get(name) if independent.usable else None
    if rec is not None:
        return FileFacts(
            name,
            str(rec.get("status") or "pending"),
            str(rec.get("scan_status") or "not_scanned"),
            rec.get("hf_match"),
            [str(f) for f in rec.get("findings") or []],
        )
    # Unsigned data: only negative signals count.
    v = entry.get("verification") or {}
    scan = v.get("scan_status")
    return FileFacts(
        name,
        "pending",
        scan if scan in ("unsafe", "suspicious") else "not_scanned",
        False if v.get("hf_match") is False else None,
        [str(f) for f in v.get("scan_findings") or []],
    )


def _names(facts: Iterable[FileFacts], limit: int = 5) -> str:
    items = list(facts)
    shown = ", ".join(f.filename for f in items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


def evaluate_policy(
    policy: Policy,
    files: Iterable[Mapping[str, Any]],
    independent: IndependentCheck,
    publishers: list[PublisherCheck],
) -> list[str]:
    """Reasons the policy refuses these files; empty when it allows them."""
    facts = [file_facts(f, independent) for f in files]
    reasons: list[str] = []

    if policy.require_independent_verification:
        if not independent.usable:
            why = independent.detail or f"status: {independent.status}"
            reasons.append(
                f"require_independent_verification: no valid QuantaMrkt verification record ({why})"
            )
        else:
            unhashed = [f for f in facts if f.status != "done"]
            if unhashed:
                reasons.append(
                    "require_independent_verification: not hashed by QuantaMrkt: "
                    + ", ".join(f"{f.filename} ({f.status})" for f in unhashed[:5])
                )

    if policy.block_unsafe:
        unsafe = [f for f in facts if f.scan_status == "unsafe"]
        if unsafe:
            reasons.append(f"block_unsafe: scanned as unsafe: {_names(unsafe)}")

    if policy.allowed_scan_status is not None:
        allowed = set(policy.allowed_scan_status)
        bad = [f for f in facts if f.scan_status not in allowed]
        if bad:
            statuses = sorted({f.scan_status for f in bad})
            reasons.append(
                f"allowed_scan_status: {_names(bad)} scanned as {'/'.join(statuses)}; "
                f"allowed: {', '.join(policy.allowed_scan_status) or 'none'}"
            )

    if policy.block_custom_code:
        if independent.usable:
            if independent.summary.get("custom_code"):
                reasons.append("block_custom_code: the model ships custom code (trust_remote_code)")
        elif any("trust_remote_code" in x for f in facts for x in f.findings):
            reasons.append("block_custom_code: the model ships custom code (trust_remote_code)")
        else:
            reasons.append(
                "block_custom_code: cannot rule out custom code without a valid "
                "QuantaMrkt verification record"
            )

    if policy.require_publisher_signature or policy.allowed_publishers:
        valid = [p for p in publishers if p.valid]
        if not valid:
            rule = (
                "require_publisher_signature"
                if policy.require_publisher_signature
                else "allowed_publishers"
            )
            reasons.append(f"{rule}: no valid publisher signature on the current file list")
        elif policy.allowed_publishers:
            allowed_ns = {p.lower() for p in policy.allowed_publishers}
            if not any(p.namespace.lower() in allowed_ns for p in valid):
                reasons.append(
                    f"allowed_publishers: signed by {valid[0].namespace}, which is not in "
                    f"{', '.join(policy.allowed_publishers)}"
                )

    if policy.max_hf_mismatches is not None:
        mismatched = [f for f in facts if f.hf_match is False]
        if len(mismatched) > policy.max_hf_mismatches:
            reasons.append(
                f"max_hf_mismatches: {len(mismatched)} file(s) differ from Hugging Face's "
                f"reported hash (max {policy.max_hf_mismatches}): {_names(mismatched)}"
            )

    return reasons
