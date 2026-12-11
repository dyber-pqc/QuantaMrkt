"""QuantumShield CLI - Post-quantum cryptography toolkit for AI systems.

Provides both grouped sub-commands (``agent``, ``migrate``, ``registry``)
and top-level Ollama-style commands (``login``, ``push``, ``pull``,
``verify``, ``models``, ``search``).
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import click
import httpx
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

if TYPE_CHECKING:
    from quantumshield.registry.local_verify import (
        IndependentCheck,
        PlatformKey,
        PublisherCheck,
        RecordCheck,
    )
    from quantumshield.registry.policy import Policy

console = Console()

# GitHub OAuth Device Flow client ID (public, safe to embed)
# This is the OAuth App's public client ID, not a secret.
_GITHUB_CLIENT_ID = "Ov23liuaDLn9Xtgh2uCO"


# =====================================================================
# Root group
# =====================================================================

@click.group()
@click.version_option(version="0.1.0", prog_name="quantumshield")
def cli() -> None:
    """QuantumShield - Post-quantum cryptography toolkit for AI systems."""


# =====================================================================
# Top-level Ollama-style commands
# =====================================================================

@cli.command("login")
def login_cmd() -> None:
    """Authenticate with GitHub (Device Flow)."""
    from quantumshield.cli.config import set_auth_token

    console.print("[bold]Authenticating with GitHub...[/bold]\n")

    # Step 1 - request device + user codes
    resp = httpx.post(
        "https://github.com/login/device/code",
        data={"client_id": _GITHUB_CLIENT_ID, "scope": "read:user"},
        headers={"Accept": "application/json"},
        timeout=15,
    )
    if resp.status_code != 200:
        console.print(f"[red]Failed to start device flow: {resp.text}[/red]")
        sys.exit(1)

    payload = resp.json()
    device_code = payload["device_code"]
    user_code = payload["user_code"]
    verification_uri = payload["verification_uri"]
    interval = payload.get("interval", 5)
    expires_in = payload.get("expires_in", 900)

    console.print(Panel.fit(
        f"Go to [bold cyan]{verification_uri}[/bold cyan]\n\n"
        f"and enter code: [bold yellow]{user_code}[/bold yellow]",
        title="GitHub Device Activation",
        border_style="cyan",
    ))

    # Step 2 - poll for the access token
    deadline = time.time() + expires_in
    with console.status("[bold blue]Waiting for authorization..."):
        while time.time() < deadline:
            time.sleep(interval)
            token_resp = httpx.post(
                "https://github.com/login/oauth/access_token",
                data={
                    "client_id": _GITHUB_CLIENT_ID,
                    "device_code": device_code,
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                },
                headers={"Accept": "application/json"},
                timeout=15,
            )
            data = token_resp.json()
            error = data.get("error")
            if error == "authorization_pending":
                continue
            if error == "slow_down":
                interval += 5
                continue
            if error:
                console.print(f"[red]Auth error: {error} - {data.get('error_description', '')}[/red]")
                sys.exit(1)
            # Success
            access_token = data["access_token"]
            set_auth_token(access_token)
            console.print("\n[bold green]Successfully logged in![/bold green]")

            # Fetch username for friendly display
            try:
                user_resp = httpx.get(
                    "https://api.github.com/user",
                    headers={"Authorization": f"Bearer {access_token}"},
                    timeout=10,
                )
                if user_resp.status_code == 200:
                    username = user_resp.json().get("login", "unknown")
                    console.print(f"Welcome, [bold]{username}[/bold]!")
            except Exception:
                pass
            return

    console.print("[red]Authentication timed out. Please try again.[/red]")
    sys.exit(1)


@cli.command("push")
@click.argument("path")
@click.option("--name", "-n", required=True, help="Model slug (org/model-name).")
def push_cmd(path: str, name: str) -> None:
    """Push a model directory to the registry."""
    from quantumshield.cli.config import is_logged_in
    from quantumshield.core.keystore import (
        get_default_identity,
        save_identity,
        set_default_identity,
    )
    from quantumshield.identity.agent import AgentIdentity
    from quantumshield.registry.manifest import ModelManifest
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    # 1. Auth check
    if not is_logged_in():
        console.print("[red]Not logged in. Run [bold]quantumshield login[/bold] first.[/red]")
        sys.exit(1)

    # 2. Ensure default identity exists
    identity_info = get_default_identity()
    if identity_info is None:
        console.print("[yellow]No default identity found. Creating one...[/yellow]")
        agent = AgentIdentity.create("default")
        save_identity("default", agent.signing_keypair, agent.did)
        set_default_identity("default")
        keypair, did = agent.signing_keypair, agent.did
        console.print(f"[green]Created identity:[/green] {did}")
    else:
        keypair, did = identity_info

    # 3. Build manifest
    with console.status("[bold blue]Hashing model files..."):
        manifest = ModelManifest.from_model(path)

    console.print(f"[green]Found {len(manifest.files)} files.[/green]")

    # 4. Sign manifest
    manifest_hash = hashlib.sha3_256(manifest._canonical_bytes()).hexdigest()
    manifest.sign(keypair, signer_did=did)
    console.print(f"[green]Manifest signed by {did}[/green]")

    # 5. Push
    reg = ShieldRegistry()
    with console.status("[bold blue]Pushing to registry..."):
        try:
            # Try to create the model first (idempotent)
            try:
                reg.create_model(name)
            except RegistryError:
                pass  # model may already exist
            reg.push(manifest, name)
        except RegistryError as exc:
            console.print(f"[red]Push failed: {exc}[/red]")
            sys.exit(1)

    console.print(Panel.fit(
        f"[bold green]Model pushed successfully![/bold green]\n\n"
        f"[bold]Name:[/bold]   {name}\n"
        f"[bold]Files:[/bold]  {len(manifest.files)}\n"
        f"[bold]Hash:[/bold]   {manifest_hash[:16]}...\n"
        f"[bold]Signer:[/bold] {did}\n"
        f"[bold]URL:[/bold]    https://quantamrkt.com/{name}",
        title="Push Complete",
        border_style="green",
    ))


EXIT_VERIFY_FAILED = 1
EXIT_USAGE = 2
EXIT_POLICY_REFUSED = 3


@dataclass
class _Trust:
    """Everything checked locally about a model before anything is downloaded."""

    api_url: str
    slug: str
    record: dict[str, Any]
    check: RecordCheck
    independent: IndependentCheck
    publishers: list[PublisherCheck]
    policy: Policy

    @property
    def hard_failure(self) -> bool:
        return not self.check.ok or self.independent.forged


def _select_files(files: list[dict[str, Any]], patterns: tuple[str, ...]) -> list[dict[str, Any]]:
    import fnmatch

    if not patterns:
        return files
    return [f for f in files if any(fnmatch.fnmatch(f["filename"], p) for p in patterns)]


def _gather_trust(name: str, policy_path: str | None) -> _Trust:
    """Load the policy, fetch the record and keys, verify every signature
    locally and print the result. Exits on fetch or policy-file errors."""
    from quantumshield.cli.config import get_api_url
    from quantumshield.registry import local_verify as lv
    from quantumshield.registry.policy import PolicyError, load_policy

    try:
        policy = load_policy(policy_path)
    except PolicyError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_USAGE)

    api_url = get_api_url()
    try:
        slug = lv.slug_for(name)
        with console.status(f"[bold blue]Fetching signed record for {slug}..."):
            record = lv.fetch_signed_record(api_url, slug)
            keys = lv.fetch_platform_keys(api_url)
        with console.status("[bold blue]Verifying ML-DSA-87 signatures..."):
            check = lv.check_record_signatures(record, keys)
            independent = lv.check_independent_record(record, keys, check.digest_hex)
            publishers = lv.check_publisher_signatures(
                record, check.digest_hex, lambda ns: lv.fetch_publisher_keys(ns, api_url)
            )
            backend = lv.ml_dsa_87_backend()
    except (ValueError, lv.VerifyError) as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_VERIFY_FAILED)

    trust = _Trust(api_url, slug, record, check, independent, publishers, policy)
    _print_trust(trust, backend)
    return trust


def _key_label(key: PlatformKey) -> str:
    color = "green" if key.status == "active" else "yellow"
    return f"[{color}]{key.status} key #{key.key_id}[/{color}] (fingerprint {key.fingerprint[:16]}...)"


def _print_trust(t: _Trust, backend: str) -> None:
    check, ind = t.check, t.independent
    title = f"{t.record.get('author', '')}/{t.record.get('name', t.slug)}  {check.version}"
    lines = [f"[bold]{title}[/bold]", f"Signed file list SHA3-256: [dim]{check.digest_hex}[/dim]", ""]

    lines.append("[bold]Platform signature[/bold]")
    if not check.signatures:
        lines.append("[bold red]FAIL[/bold red] no platform ML-DSA-87 signature on record")
    for s in check.signatures:
        if s.valid and s.key is not None:
            lines.append(
                f"[bold green]PASS[/bold green] {s.attestation_type} signed {s.signed_at}: "
                f"{_key_label(s.key)}"
            )
            if s.key.status == "retired":
                lines.append(f"     [yellow]key retired {s.key.retired_at}: {s.key.reason}[/yellow]")
        elif s.outdated:
            lines.append(f"[dim]OUTDATED {s.attestation_type} signed {s.signed_at}: {s.detail}[/dim]")
        else:
            lines.append(
                f"[bold red]FAIL[/bold red] {s.attestation_type} signed {s.signed_at}: {s.detail}"
            )
    if check.ok and not check.by_active_key:
        lines.append("[yellow]Only a retired key signed this file list.[/yellow]")

    lines.append("")
    lines.append("[bold]Independent verification by QuantaMrkt[/bold]")
    if ind.usable and ind.key is not None:
        sm = ind.summary
        lines.append(
            f"[bold green]PASS[/bold green] signed record, {_key_label(ind.key)}: "
            f"{sm.get('verified', '?')}/{sm.get('files', '?')} files hashed, "
            f"scan {sm.get('scan_status', '?')}, {sm.get('hf_mismatches', 0)} HF mismatches, "
            f"custom code: {'yes' if sm.get('custom_code') else 'no'}"
        )
    elif ind.forged:
        lines.append(f"[bold red]FAIL[/bold red] verification record: {ind.detail}")
    elif ind.present:
        lines.append(f"[yellow]IGNORED[/yellow] verification record: {ind.detail}")
    elif ind.status == "unavailable":
        lines.append("[dim]not reported by this server[/dim]")
    else:
        lines.append(
            f"[yellow]{ind.status.upper()}[/yellow] files are checked against Hugging Face's "
            f"reported SHA-256 until QuantaMrkt hashes them"
        )

    lines.append("")
    lines.append("[bold]Publisher signature[/bold]")
    if not t.publishers:
        lines.append("[dim]none[/dim]")
    for p in t.publishers:
        if p.valid:
            lines.append(
                f"[bold green]PASS[/bold green] {p.namespace} signed {p.signed_at}: key "
                f"{p.fingerprint[:16]}... listed on {p.key_source}"
            )
        else:
            lines.append(f"[yellow]INVALID[/yellow] {p.namespace} signed {p.signed_at}: {p.detail}")

    lines.append("")
    lines.append(f"Policy: {t.policy.describe()}")
    lines.append(
        f"[dim]Verified locally with {backend} against {t.api_url}/.well-known/pqc-public-key[/dim]"
    )
    ok = not t.hard_failure
    console.print(Panel.fit(
        "\n".join(lines),
        title="Signatures " + ("VERIFIED" if ok else "FAILED"),
        border_style="green" if ok else "red",
    ))


def _enforce_policy(t: _Trust, files: list[dict[str, Any]]) -> None:
    from quantumshield.registry.policy import evaluate_policy

    reasons = evaluate_policy(t.policy, files, t.independent, t.publishers)
    if reasons:
        console.print(f"[bold red]Refused by policy[/bold red] ({t.policy.describe()}):")
        for r in reasons:
            console.print(f"  [red]- {r}[/red]", soft_wrap=True)
        sys.exit(EXIT_POLICY_REFUSED)


_POLICY_OPTION = click.option(
    "--policy", "policy_path", type=click.Path(dir_okay=False), default=None,
    help="Policy file (default: $QUANTUMSHIELD_POLICY or ~/.quantumshield/policy.toml).",
)
_INCLUDE_OPTION = click.option(
    "--include", "-i", "patterns", multiple=True, metavar="GLOB",
    help="Only these files, matched by glob (repeatable), e.g. '*Q4_K_M*'.",
)


@cli.command("pull")
@click.argument("name")
@_INCLUDE_OPTION
@click.option(
    "--dir", "-d", "target_dir", type=click.Path(file_okay=False), default=None,
    help="Download directory (default: ~/.quantumshield/models/<slug>).",
)
@click.option("--to-ollama", is_flag=True, help="Write an Ollama Modelfile for the GGUF file.")
@click.option("--ollama-name", default=None, help="Model name for 'ollama create'.")
@click.option(
    "--strict", is_flag=True,
    help="Also fail on files with no recorded hash and on signatures by a retired key only.",
)
@_POLICY_OPTION
def pull_cmd(
    name: str,
    patterns: tuple[str, ...],
    target_dir: str | None,
    to_ollama: bool,
    ollama_name: str | None,
    strict: bool,
    policy_path: str | None,
) -> None:
    """Download a model from Hugging Face and verify it against QuantaMrkt's signatures.

    NAME is author/model, e.g. Systran/faster-whisper-base. Signatures and the
    install policy are checked before anything is downloaded; each file is
    then hashed and compared with the signed list (SHA3-256 and SHA-256 when
    QuantaMrkt hashed it, otherwise Hugging Face's reported SHA-256).

    Exit codes: 0 ok, 1 verification failed, 2 bad usage or policy file,
    3 refused by policy.
    """
    from pathlib import Path

    from quantumshield.registry import local_verify as lv

    t = _gather_trust(name, policy_path)
    if t.hard_failure:
        console.print("[bold red]Signature check failed: nothing downloaded.[/bold red]")
        sys.exit(EXIT_VERIFY_FAILED)

    source = t.record.get("source") or {}
    repo_id = source.get("hf_repo_id")
    if not repo_id or (source.get("platform") or "huggingface") != "huggingface":
        console.print(
            "[red]This model is not mirrored from Hugging Face, so there is nothing to "
            "download. The signature above is still valid for its file list.[/red]"
        )
        sys.exit(EXIT_VERIFY_FAILED)

    files = _select_files(list(t.record.get("files") or []), patterns)
    if not files:
        console.print("[red]No files match --include.[/red]" if patterns else "[red]The record lists no files.[/red]")
        sys.exit(EXIT_VERIFY_FAILED)
    for f in files:
        try:
            lv.safe_relative_path(f["filename"])
        except ValueError as exc:
            console.print(f"[red]Refusing to download: {exc}[/red]")
            sys.exit(EXIT_VERIFY_FAILED)

    _enforce_policy(t, files)

    gguf = None
    if to_ollama:
        try:
            gguf = lv.pick_gguf(f["filename"] for f in files)
        except ValueError as exc:
            console.print(f"[red]--to-ollama: {exc}[/red]")
            sys.exit(EXIT_USAGE)

    directory = (
        Path(target_dir) if target_dir else Path.home() / ".quantumshield" / "models" / t.slug
    ).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    total = sum(int(f.get("size") or 0) for f in files)
    console.print(
        f"\nDownloading [bold]{len(files)}[/bold] file(s), {_human_size(total)}, "
        f"from huggingface.co/{repo_id} to [cyan]{directory}[/cyan]\n"
    )

    results: list[lv.FileCheck] = []
    for f in files:
        path = directory.joinpath(*lv.safe_relative_path(f["filename"]).parts)
        if path.is_file() and lv.check_file(path, f, t.independent).status == "ok":
            console.print(f"[dim]{f['filename']}: already downloaded[/dim]")
        else:
            revision = lv.file_expectation(f, t.independent).revision
            try:
                path = lv.download_from_hf(repo_id, f["filename"], directory, revision=revision)
            except Exception as exc:  # noqa: BLE001 - report and keep going
                console.print(f"[red]{f['filename']}: download failed: {exc}[/red]")
                results.append(lv.FileCheck(f["filename"], "missing"))
                continue
        with console.status(f"Hashing {f['filename']}..."):
            results.append(lv.check_file(path, f, t.independent))

    table = Table(title="File integrity (vs. the signed file list)")
    table.add_column("File", style="cyan")
    table.add_column("Size", justify="right")
    table.add_column("Checked with", style="dim")
    table.add_column("Result")
    sizes = {f["filename"]: int(f.get("size") or 0) for f in files}
    labels = {
        "ok": "[green]PASS[/green]",
        "mismatch": "[bold red]FAIL hash mismatch[/bold red]",
        "size-mismatch": "[bold red]FAIL size mismatch[/bold red]",
        "missing": "[bold red]FAIL not downloaded[/bold red]",
        "unverified": "[yellow]UNVERIFIED no recorded hash[/yellow]",
    }
    methods = {lv.METHOD_SHA3: "SHA3-256 + SHA-256", lv.METHOD_HF: "SHA-256 (HF)"}
    for r in results:
        label = labels[r.status]
        if r.status == "unverified" and r.actual:
            label += f"[yellow]; {r.actual}[/yellow]"
        table.add_row(
            r.filename, _human_size(sizes.get(r.filename, 0)), methods.get(r.method, "-"), label
        )
    console.print(table)
    for r in results:
        if r.status in ("mismatch", "size-mismatch"):
            console.print(f"  [red]{r.filename}: expected {r.expected}, got {r.actual}[/red]")

    passed = sum(r.status == "ok" for r in results)
    failed = [r for r in results if r.failed]
    unverified = [r for r in results if r.status == "unverified"]
    console.print(
        f"\n{passed} passed, {len(failed)} failed, {len(unverified)} unverified "
        f"(no hash recorded, e.g. README or config files)"
    )

    strict_fail = strict and (unverified or not t.check.by_active_key)
    if strict and not t.check.by_active_key:
        console.print("[red]--strict: the file list is signed by a retired key only.[/red]")
    if strict and unverified:
        console.print("[red]--strict: some files have no recorded hash.[/red]")

    if failed or strict_fail:
        console.print("[bold red]Pull failed verification.[/bold red]")
        if to_ollama:
            console.print("[red]No Modelfile written.[/red]")
        sys.exit(EXIT_VERIFY_FAILED)

    console.print("[bold green]All downloaded files with a recorded hash match the signed list.[/bold green]")

    if to_ollama and gguf:
        modelfile = lv.write_modelfile(directory, gguf)
        tag = lv.ollama_model_name(ollama_name or t.record.get("name") or t.slug)
        # soft_wrap keeps each command on one line so it can be copied.
        console.print(f"\n[bold]Ollama:[/bold] wrote {modelfile} (FROM ./{gguf})", soft_wrap=True)
        console.print("Create and run the model with:\n", soft_wrap=True)
        console.print(f'  ollama create {tag} -f "{modelfile}"', soft_wrap=True, markup=False)
        console.print(f"  ollama run {tag}", soft_wrap=True, markup=False)


@cli.command("verify")
@click.argument("name")
@_INCLUDE_OPTION
@_POLICY_OPTION
@click.option(
    "--request-verification", is_flag=True,
    help="If QuantaMrkt has not hashed and scanned this model yet, ask it to.",
)
def verify_cmd(
    name: str, patterns: tuple[str, ...], policy_path: str | None, request_verification: bool
) -> None:
    """Verify a model's signatures locally and check it against the policy (no download).

    Rebuilds the signed file list, checks the platform signature, QuantaMrkt's
    independent-verification record and any publisher signature against keys
    published at /.well-known/pqc-public-key and on Hugging Face. The server's
    own verdict is shown afterwards for reference.

    Exit codes: 0 ok, 1 verification failed, 2 bad usage or policy file,
    3 refused by policy.
    """
    from collections import Counter

    from quantumshield.registry import local_verify as lv
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    t = _gather_trust(name, policy_path)
    files = _select_files(list(t.record.get("files") or []), patterns)
    if patterns and not files:
        console.print("[red]No files match --include.[/red]")
        sys.exit(EXIT_USAGE)

    methods = Counter(lv.file_expectation(f, t.independent).method for f in files)
    console.print(
        f"{len(files)} file(s): {methods[lv.METHOD_SHA3]} hashed by QuantaMrkt (SHA3-256), "
        f"{methods[lv.METHOD_HF]} with Hugging Face's SHA-256 only, "
        f"{methods[lv.METHOD_NONE]} without a recorded hash."
    )

    if request_verification and not t.independent.usable:
        try:
            resp = httpx.post(
                f"{t.api_url.rstrip('/')}/api/models/{t.slug}/request-verification", timeout=30
            )
            body = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            console.print(
                f"Verification request: HTTP {resp.status_code} "
                f"{body.get('status') or body.get('error') or ''}"
            )
        except httpx.HTTPError as exc:
            console.print(f"[red]Verification request failed: {exc}[/red]")

    # Secondary: what the server itself reports.
    try:
        server = ShieldRegistry().verify(t.slug)
        verdict = "verified" if server.get("verified") else "not verified"
        integrity = server.get("file_integrity") or {}
        extra = ""
        if integrity.get("total_files"):
            extra = f", {integrity.get('matched', 0)}/{integrity['total_files']} files matched source"
        console.print(f"[dim]Server reports: {verdict}{extra}[/dim]")
    except RegistryError as exc:
        console.print(f"[dim]Server verdict unavailable: {exc}[/dim]")

    if t.hard_failure:
        sys.exit(EXIT_VERIFY_FAILED)
    _enforce_policy(t, files)


# =====================================================================
# Publisher keys and attestations
# =====================================================================

@cli.group()
def publisher() -> None:
    """Publisher keys: prove a Hugging Face namespace's ML-DSA-87 keys to QuantaMrkt."""


@publisher.command("keygen")
@click.option(
    "--out", "-o", type=click.Path(dir_okay=False), default=None,
    help="Key file (default: ~/.quantumshield/keys/publisher-ml-dsa-87.json).",
)
@click.option("--namespace", "-n", default=None, help="Your Hugging Face org or user name.")
@click.option("--force", is_flag=True, help="Replace an existing key file.")
def publisher_keygen(out: str | None, namespace: str | None, force: bool) -> None:
    """Create an ML-DSA-87 publisher key pair.

    The private key is written to the key file (mode 0600) and never printed.
    Publish the printed quantamrkt-publisher.json in a public Hugging Face
    model repo <namespace>/quantamrkt-publisher, then run
    'quantumshield publisher register <namespace>'.
    """
    import hashlib as _hashlib
    from pathlib import Path

    from quantumshield.registry import publisher as pub
    from quantumshield.registry.local_verify import PUBLISHER_PROOF_FILE, VerifyError

    path = Path(out) if out else pub.DEFAULT_KEY_PATH
    try:
        with console.status("Generating ML-DSA-87 key pair..."):
            pk, sk = pub.generate_keypair()
        saved = pub.save_key(path, pk, sk, namespace, force=force)
    except (FileExistsError, VerifyError, OSError) as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_USAGE)

    ns = namespace or "<your-namespace>"
    proof = json.dumps(pub.proof_document(ns, [pk.hex()]), indent=2)
    console.print(f"[green]Wrote private key to {saved} (keep it secret, mode 0600)[/green]", soft_wrap=True)
    console.print(f"Public key fingerprint (SHA3-256): {_hashlib.sha3_256(pk).hexdigest()}\n", soft_wrap=True)
    console.print(
        f"Create a public Hugging Face model repo [bold]{pub.proof_repo(ns)}[/bold] containing "
        f"[bold]{PUBLISHER_PROOF_FILE}[/bold]:\n",
        soft_wrap=True,
    )
    console.print(proof, soft_wrap=True, markup=False, highlight=False)
    console.print(f"\nThen run: quantumshield publisher register {ns}", soft_wrap=True, markup=False)


@publisher.command("register")
@click.argument("namespace")
def publisher_register(namespace: str) -> None:
    """Ask QuantaMrkt to check NAMESPACE/quantamrkt-publisher and record its keys."""
    from quantumshield.cli.config import get_api_url
    from quantumshield.registry import publisher as pub
    from quantumshield.registry.local_verify import VerifyError

    api_url = get_api_url()
    try:
        status, body = pub.register_publisher(api_url, namespace)
    except VerifyError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_VERIFY_FAILED)

    if status == 200 and body.get("ok"):
        console.print(f"[bold green]{body.get('namespace', namespace)} is a verified publisher.[/bold green]")
        for label, key in (("Active keys", "active_keys"), ("Added", "added"), ("Revoked", "revoked")):
            if body.get(key):
                console.print(f"{label}: " + ", ".join(f"{fp[:16]}..." for fp in body[key]))
        console.print(f"[dim]Status: {api_url}/api/publishers/{body.get('namespace', namespace)}[/dim]")
        return
    console.print(
        f"[red]Publisher check failed (HTTP {status}): "
        f"{body.get('error') or body.get('result') or body}[/red]",
        soft_wrap=True,
    )
    console.print(f"[dim]See {api_url}/publishers[/dim]")
    sys.exit(EXIT_VERIFY_FAILED)


@cli.command("sign")
@click.argument("name")
@click.option(
    "--key", "-k", "key_path", type=click.Path(dir_okay=False), default=None,
    help="Publisher key file (default: ~/.quantumshield/keys/publisher-ml-dsa-87.json).",
)
@click.option("--dry-run", is_flag=True, help="Sign and check locally, but do not submit.")
def sign_cmd(name: str, key_path: str | None, dry_run: bool) -> None:
    """Sign a model's file list as its publisher and submit the attestation.

    NAME is author/model. The file list is fetched from QuantaMrkt, its
    platform signature is checked, and the same SHA3-256 digest the platform
    signs is signed with your ML-DSA-87 publisher key.
    """
    from pathlib import Path

    from quantumshield.cli.config import get_api_url
    from quantumshield.registry import local_verify as lv
    from quantumshield.registry import publisher as pub

    path = Path(key_path) if key_path else pub.DEFAULT_KEY_PATH
    try:
        pk, sk, key_ns = pub.load_key(path)
    except lv.VerifyError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_USAGE)
    if pub.key_file_too_open(path.expanduser()):
        console.print(f"[yellow]Warning: {path} is readable by other users; run chmod 600 on it.[/yellow]")

    api_url = get_api_url()
    try:
        slug = lv.slug_for(name)
        record = lv.fetch_signed_record(api_url, slug)
        check = lv.check_record_signatures(record, lv.fetch_platform_keys(api_url))
    except (ValueError, lv.VerifyError) as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_VERIFY_FAILED)
    if not check.ok:
        console.print(
            "[red]The registry's file list does not carry a valid platform signature; "
            "refusing to sign it.[/red]",
            soft_wrap=True,
        )
        sys.exit(EXIT_VERIFY_FAILED)

    namespace = lv.model_namespace(record)
    if key_ns and key_ns.lower() != namespace.lower():
        console.print(
            f"[yellow]Warning: this key was made for {key_ns}, but {slug} belongs to "
            f"{namespace}; the registry only accepts keys of {namespace}.[/yellow]"
        )

    files = record.get("files") or []
    try:
        signature = pub.sign_digest(pk, sk, bytes.fromhex(check.digest_hex))
    except lv.VerifyError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_VERIFY_FAILED)
    console.print(
        f"Signed {record.get('author', '')}/{record.get('name', slug)} {check.version}: "
        f"{len(files)} files, message hash {check.digest_hex}",
        soft_wrap=True,
    )
    if dry_run:
        console.print("[yellow]--dry-run: not submitted.[/yellow]")
        return

    try:
        status, body = pub.submit_publisher_attestation(api_url, slug, pk, signature, check.digest_hex)
    except lv.VerifyError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(EXIT_VERIFY_FAILED)
    if status in (200, 201) and body.get("ok"):
        what = "already recorded" if body.get("duplicate") else "recorded"
        console.print(
            f"[bold green]Publisher attestation {what}[/bold green] as {body.get('signer_did')} "
            f"({body.get('signed_at')})",
            soft_wrap=True,
        )
        return
    console.print(
        f"[red]Attestation rejected (HTTP {status}): {body.get('error') or body}[/red]",
        soft_wrap=True,
    )
    if body.get("how_to"):
        console.print(f"[dim]See {api_url}{body['how_to']}[/dim]")
    sys.exit(EXIT_VERIFY_FAILED)


@cli.command("models")
def models_cmd() -> None:
    """List your models on the registry."""
    from quantumshield.cli.config import is_logged_in
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    if not is_logged_in():
        console.print("[red]Not logged in. Run [bold]quantumshield login[/bold] first.[/red]")
        sys.exit(1)

    reg = ShieldRegistry()
    with console.status("[bold blue]Fetching your models..."):
        try:
            models = reg.list_user_models()
        except RegistryError as exc:
            console.print(f"[red]Failed: {exc}[/red]")
            sys.exit(1)

    if not models:
        console.print("[yellow]No models found. Push one with [bold]quantumshield push[/bold].[/yellow]")
        return

    table = Table(title="Your Models")
    table.add_column("Name", style="bold cyan")
    table.add_column("Version")
    table.add_column("Files", justify="right")
    table.add_column("Signatures", justify="right")
    table.add_column("Updated")
    for m in models:
        table.add_row(
            m.get("slug", m.get("name", "?")),
            m.get("version", "?"),
            str(m.get("file_count", m.get("files", "?"))),
            str(m.get("signature_count", m.get("signatures", "?"))),
            m.get("updated_at", m.get("created_at", "?")),
        )
    console.print(table)


@cli.command("search")
@click.argument("query")
def search_cmd(query: str) -> None:
    """Search for models on the registry."""
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    reg = ShieldRegistry()
    with console.status(f"[bold blue]Searching for '{query}'..."):
        try:
            results = reg.search(query)
        except RegistryError as exc:
            console.print(f"[red]Search failed: {exc}[/red]")
            sys.exit(1)

    if not results:
        console.print(f"[yellow]No models found matching '{query}'.[/yellow]")
        return

    table = Table(title=f"Search Results: {query}")
    table.add_column("Name", style="bold cyan")
    table.add_column("Description", max_width=50)
    table.add_column("Author")
    table.add_column("Signatures", justify="right")
    for m in results:
        table.add_row(
            m.get("slug", m.get("name", "?")),
            m.get("description", "")[:50],
            m.get("author", "?"),
            str(m.get("signature_count", m.get("signatures", "?"))),
        )
    console.print(table)


# =====================================================================
# Agent sub-group
# =====================================================================

@cli.group()
def agent() -> None:
    """Manage agent identities."""


@agent.command("create")
@click.argument("name")
@click.option(
    "--algorithm", "-a",
    type=click.Choice(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]),
    default="ML-DSA-65",
    help="Signature algorithm to use.",
)
@click.option(
    "--capabilities", "-c",
    multiple=True,
    help="Agent capabilities (can specify multiple times).",
)
@click.option("--set-default", is_flag=True, help="Set this identity as the default.")
def agent_create(name: str, algorithm: str, capabilities: tuple[str, ...], set_default: bool) -> None:
    """Create a new agent identity and save it to the local keystore."""
    from quantumshield.core.algorithms import SignatureAlgorithm
    from quantumshield.core.keystore import save_identity, set_default_identity
    from quantumshield.identity.agent import AgentIdentity

    algo = SignatureAlgorithm(algorithm)
    caps = list(capabilities) if capabilities else ["sign", "verify"]
    identity = AgentIdentity.create(name, capabilities=caps, algorithm=algo)

    # Persist
    path = save_identity(name, identity.signing_keypair, identity.did)
    if set_default:
        set_default_identity(name)

    console.print(Panel.fit(
        f"[bold green]Agent created successfully[/bold green]\n\n"
        f"[bold]Name:[/bold]      {identity.name}\n"
        f"[bold]DID:[/bold]       {identity.did}\n"
        f"[bold]Algorithm:[/bold] {identity.signing_keypair.algorithm.value}\n"
        f"[bold]Capabilities:[/bold] {', '.join(identity.capabilities)}\n"
        f"[bold]Stored at:[/bold] {path}\n"
        f"[bold]Default:[/bold]   {'yes' if set_default else 'no'}",
        title="QuantumShield Agent",
        border_style="green",
    ))

    console.print("\n[dim]Public identity JSON:[/dim]")
    console.print(identity.export())


@agent.command("list")
def agent_list() -> None:
    """List all saved agent identities."""
    from quantumshield.core.keystore import list_identities, load_config

    identities = list_identities()
    default_name = load_config("default_identity")

    if not identities:
        console.print("[yellow]No identities found. Create one with [bold]quantumshield agent create[/bold].[/yellow]")
        return

    table = Table(title="Saved Identities")
    table.add_column("Name", style="bold cyan")
    table.add_column("DID", style="dim")
    table.add_column("Algorithm")
    table.add_column("Default", justify="center")
    for ident in identities:
        is_default = "(*)" if ident["name"] == default_name else ""
        table.add_row(
            ident["name"],
            ident["did"][:40] + "...",
            ident["algorithm"],
            is_default,
        )
    console.print(table)


@agent.command("sign")
@click.option("--action", "-a", required=True, help="Action to sign.")
@click.option("--target", "-t", required=True, help="Target of the action.")
@click.option("--identity", "-i", default=None, help="Identity name to use (default: default identity).")
def agent_sign(action: str, target: str, identity: str | None) -> None:
    """Sign an action credential."""
    from quantumshield.core.keystore import get_default_identity, load_identity
    from quantumshield.identity.agent import AgentIdentity

    if identity:
        try:
            keypair, did = load_identity(identity)
        except FileNotFoundError:
            console.print(f"[red]Identity '{identity}' not found.[/red]")
            sys.exit(1)
    else:
        result = get_default_identity()
        if result is None:
            console.print(
                "[yellow]No default identity. Creating ephemeral agent...[/yellow]"
            )
            agent = AgentIdentity.create("ephemeral-signer")
            keypair, did = agent.signing_keypair, agent.did
        else:
            keypair, did = result

    # Build a minimal AgentIdentity to call sign_action
    agent_obj = AgentIdentity(
        did=did,
        name=identity or "default",
        signing_keypair=keypair,
    )
    credential = agent_obj.sign_action(action, target)

    console.print(Panel.fit(
        f"[bold green]Action signed[/bold green]\n\n"
        f"[bold]Signer:[/bold]    {credential.signer_did}\n"
        f"[bold]Action:[/bold]    {credential.action}\n"
        f"[bold]Target:[/bold]    {credential.target}\n"
        f"[bold]Signed at:[/bold] {credential.signed_at.isoformat()}\n"
        f"[bold]Algorithm:[/bold] {credential.algorithm.value}\n"
        f"[bold]Signature:[/bold] {credential.signature.hex()[:32]}...",
        title="Action Credential",
        border_style="blue",
    ))


# =====================================================================
# Migrate sub-group
# =====================================================================

@cli.group()
def migrate() -> None:
    """Analyze and migrate cryptographic code."""


@migrate.command("analyze")
@click.argument("path")
def migrate_analyze(path: str) -> None:
    """Analyze a codebase for quantum-vulnerable cryptography."""
    from quantumshield.migrator.analyzer import MigrationAgent

    with console.status("[bold blue]Scanning for quantum-vulnerable cryptography..."):
        migration_agent = MigrationAgent()
        report = migration_agent.analyze(path)

    console.print(Panel.fit(
        f"[bold]Files scanned:[/bold] {report.files_scanned}\n"
        f"[bold]Files with crypto:[/bold] {report.files_with_crypto}\n"
        f"[bold]Total vulnerabilities:[/bold] {len(report.vulnerabilities)}\n"
        f"[bold]Effort estimate:[/bold] {report.effort_estimate}",
        title="Migration Analysis Report",
        border_style="blue",
    ))

    if not report.vulnerabilities:
        console.print("[green]No quantum-vulnerable cryptography detected.[/green]")
        return

    risk_table = Table(title="Risk Summary")
    risk_table.add_column("Level", style="bold")
    risk_table.add_column("Count", justify="right")
    risk_table.add_row("[red]CRITICAL[/red]", str(report.critical_count))
    risk_table.add_row("[yellow]HIGH[/yellow]", str(report.high_count))
    risk_table.add_row("[blue]MEDIUM[/blue]", str(report.medium_count))
    risk_table.add_row("[dim]LOW[/dim]", str(report.low_count))
    console.print(risk_table)

    findings_table = Table(title="Vulnerability Findings", show_lines=True)
    findings_table.add_column("File", style="cyan", max_width=40)
    findings_table.add_column("Line", justify="right")
    findings_table.add_column("Pattern", style="bold")
    findings_table.add_column("Risk", justify="center")
    findings_table.add_column("Description", max_width=50)

    risk_styles = {
        "CRITICAL": "[bold red]CRITICAL[/bold red]",
        "HIGH": "[yellow]HIGH[/yellow]",
        "MEDIUM": "[blue]MEDIUM[/blue]",
        "LOW": "[dim]LOW[/dim]",
    }

    for finding in report.vulnerabilities:
        findings_table.add_row(
            finding.file_path,
            str(finding.line_number),
            finding.pattern_name,
            risk_styles.get(finding.risk_level, finding.risk_level),
            finding.description[:80],
        )
    console.print(findings_table)


@migrate.command("run")
@click.argument("path")
@click.option("--validate-kat", is_flag=True, help="Run Known Answer Tests after migration.")
@click.option("--dry-run", is_flag=True, default=True, help="Only report, don't modify files.")
def migrate_run(path: str, validate_kat: bool, dry_run: bool) -> None:
    """Run migration on a codebase."""
    from quantumshield.migrator.analyzer import MigrationAgent

    with console.status("[bold blue]Running migration analysis..."):
        migration_agent = MigrationAgent()
        report = migration_agent.migrate(path, dry_run=dry_run)

    console.print(Panel.fit(
        f"[bold]Mode:[/bold] {'Dry run' if dry_run else 'Live migration'}\n"
        f"[bold]Files scanned:[/bold] {report.files_scanned}\n"
        f"[bold]Vulnerabilities:[/bold] {len(report.vulnerabilities)}\n"
        f"[bold]Effort:[/bold] {report.effort_estimate}",
        title="Migration Run",
        border_style="yellow" if dry_run else "green",
    ))

    if validate_kat:
        console.print("[yellow]KAT validation requested (not yet implemented).[/yellow]")


# =====================================================================
# Registry sub-group (kept for backwards-compat)
# =====================================================================

@cli.group()
def registry() -> None:
    """Sign, push, and verify model manifests."""


@registry.command("sign")
@click.argument("path")
@click.option("--output", "-o", default=None, help="Output manifest path.")
@click.option("--identity", "-i", default=None, help="Identity name to use.")
def registry_sign(path: str, output: str | None, identity: str | None) -> None:
    """Create and sign a model manifest."""
    from quantumshield.core.keystore import get_default_identity, load_identity
    from quantumshield.identity.agent import AgentIdentity
    from quantumshield.registry.manifest import ModelManifest

    with console.status("[bold blue]Hashing model files..."):
        manifest = ModelManifest.from_model(path)

    console.print(f"[green]Found {len(manifest.files)} files to include in manifest.[/green]")

    # Resolve signing identity
    if identity:
        try:
            keypair, did = load_identity(identity)
        except FileNotFoundError:
            console.print(f"[red]Identity '{identity}' not found.[/red]")
            sys.exit(1)
    else:
        result = get_default_identity()
        if result is not None:
            keypair, did = result
        else:
            console.print("[yellow]No stored identity. Creating ephemeral signer...[/yellow]")
            agent = AgentIdentity.create("manifest-signer")
            keypair, did = agent.signing_keypair, agent.did

    manifest.sign(keypair, signer_did=did)

    output_path = output or "manifest.json"
    manifest.save(output_path)
    console.print(Panel.fit(
        f"[bold green]Manifest signed and saved[/bold green]\n\n"
        f"[bold]Files:[/bold]  {len(manifest.files)}\n"
        f"[bold]Signer:[/bold] {did}\n"
        f"[bold]Output:[/bold] {output_path}",
        title="Model Manifest",
        border_style="green",
    ))


@registry.command("push")
@click.argument("namespace")
@click.option("--manifest", "-m", default="manifest.json", help="Path to manifest file.")
def registry_push(namespace: str, manifest: str) -> None:
    """Push a signed manifest to the registry."""
    from quantumshield.registry.manifest import ModelManifest
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    with open(manifest, "r") as f:
        data = json.load(f)
    m = ModelManifest.model_validate(data)

    reg = ShieldRegistry()
    try:
        reg.push(m, namespace)
        console.print(f"[green]Manifest pushed to {namespace}.[/green]")
    except RegistryError as exc:
        console.print(f"[red]Push failed: {exc}[/red]")
        sys.exit(1)


@registry.command("verify")
@click.argument("namespace")
def registry_verify(namespace: str) -> None:
    """Verify a manifest's signatures in the registry."""
    from quantumshield.registry.signing import RegistryError, ShieldRegistry

    reg = ShieldRegistry()
    try:
        result = reg.verify(namespace)
        verified = result.get("verified", False)
        if verified:
            console.print(f"[green]Manifest {namespace} verified successfully.[/green]")
        else:
            console.print(f"[red]Manifest {namespace} verification failed.[/red]")
            sys.exit(1)
    except RegistryError as exc:
        console.print(f"[red]Verification error: {exc}[/red]")
        sys.exit(1)


# =====================================================================
# Utilities
# =====================================================================

def _human_size(nbytes: int) -> str:
    """Format bytes as a human-readable string."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(nbytes) < 1024:
            return f"{nbytes:.1f} {unit}"
        nbytes //= 1024  # type: ignore[assignment]
    return f"{nbytes:.1f} PB"


if __name__ == "__main__":
    cli()
