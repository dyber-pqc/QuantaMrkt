# QuantumShield

Post-quantum cryptography toolkit for AI systems. Part of the QuantaMrkt marketplace.

## Installation

```bash
pip install quantumshield
```

For development:

```bash
pip install quantumshield[dev]
```

## Usage

### Create an Agent Identity

```python
from quantumshield.identity import AgentIdentity

agent = AgentIdentity.create("my-agent", capabilities=["sign", "verify"])
print(agent.did)
```

### Sign a Model

```python
from quantumshield.registry import ModelManifest

manifest = ModelManifest.from_model("./my-model/")
manifest.sign(agent.signing_keypair)
manifest.save("manifest.json")
```

### Analyze a Codebase for PQC Migration

```python
from quantumshield.migrator import MigrationAgent

migrator = MigrationAgent()
report = migrator.analyze("./src/")
print(f"Found {len(report.vulnerabilities)} vulnerabilities in {report.files_scanned} files")
```

## CLI

```bash
# Create an agent identity
quantumshield agent create my-agent

# Analyze code for quantum-vulnerable crypto
quantumshield migrate analyze ./src/

# Sign a model directory
quantumshield registry sign ./my-model/
```

### Verified downloads from QuantaMrkt

QuantaMrkt signs each model's file list with ML-DSA-87 and, once it has
hashed and scanned the files itself, adds a signed verification record.
`pull` checks both on your machine before downloading from Hugging Face,
then hashes every file against the signed list.

```bash
# Check signatures and policy only
quantumshield verify Systran/faster-whisper-base

# Download, verify every file, and prepare an Ollama Modelfile
quantumshield pull unsloth/gemma-4-12b-it-GGUF --include '*Q4_K_M*' --to-ollama
```

Exit codes: `0` ok, `1` verification failed, `2` bad usage or policy file,
`3` refused by policy.

### Install policy

Put a TOML policy at `~/.quantumshield/policy.toml`, point
`QUANTUMSHIELD_POLICY` at one, or pass `--policy`:

```toml
require_independent_verification = true          # QuantaMrkt hashed every file
allowed_scan_status = ["clean", "not_applicable"] # default when a policy file exists
block_unsafe = true                               # also applies with no policy file
block_custom_code = true                          # no trust_remote_code models
require_publisher_signature = false
allowed_publishers = ["Systran"]                  # signed by one of these namespaces
max_hf_mismatches = 0                             # default when a policy file exists
```

Unknown keys are errors, so a typo cannot silently weaken a policy.

### Publishing as a Hugging Face namespace

```bash
quantumshield publisher keygen --namespace my-org   # key file is mode 0600
# publish the printed quantamrkt-publisher.json in my-org/quantamrkt-publisher
quantumshield publisher register my-org
quantumshield sign my-org/my-model                  # publisher attestation
```

## License

Apache-2.0
