# DevSecOps, Security & Linting Toolchain Blueprint

> **Owner:** `@skills-researcher`  
> **Companion Docs:** [INDEX.md](./INDEX.md) · [SKILLS_SYNTHESIS.md](./SKILLS_SYNTHESIS.md) · [RUST_STANDARDS.md](./RUST_STANDARDS.md) · [PRIOR_ART_REVIEW.md](./PRIOR_ART_REVIEW.md)  
> **Host Audited:** Linux (`x86_64` / `/vol/md1/hcl-position-manager`) on 2026-11-28

This blueprint inventories the exact local host toolchain, provides **reproducible multi-method installation scripts** (`Brewfile`, `mise.toml`, `flake.nix`, Docker), defines fast pre-commit hooks, authors custom HCL-PM **Opengrep** rules, and specifies complete **GitHub Actions CI / Security / Formal Verification gates**.

---

## 1. Local Host Audit (Installed vs Missing — Verified 2026-11-28)

Every entry below was directly executed and verified on this host (`command -v` + `brew info`):

### Installed & Ready on Host

| Tool | Verified Local Version | Role in HCL Position Manager |
| :--- | :--- | :--- |
| **`rustc` / `cargo`** | `1.100.0` (`2026-11-09` / `2026-11-05`) | Core Rust workspace compiler (Edition 2024, resolver 3) |
| **`cargo-nextest`** | `0.9.143` (latest `0.9.152`) | Fast isolated per-process Rust test runner + JUnit CI export |
| **`forge` / `anvil` / `cast`** | `1.10.0-Homebrew` | Ephemeral Mainnet/Base fork E2E proofs (no `vm.prank`), `cast codehash` verification |
| **`node` / `npm`** | `v24.10.0` / `11.6.1` | Next.js UI workspace, OpenSpec CLI, `oxlint`, Chrome DevTools MCP |
| **`docker`** | `29.8.2` | Local `erpc` proxy (`ghcr.io/erpc/erpc:latest`), Minikube container runtime, containerized `gungraun`/Creusot runners |
| **`minikube` / `helm`** | `minikube v1.37.0` (`/usr/bin/minikube`) / `helm v3.19.4` | **Local Minikube full-stack final deployment tests** (`minikube kubectl --` ready out of the box!) |
| **`python3` / `uv`** | `3.14.4` / `0.8.9` | Scientific benchmark & ABI verification scripts, pre-commit runner |
| **`gh`** | `2.105.0` (authenticated) | PR/CI automation, release verification |
| **`brew`** | `7.0.15` (Linuxbrew active!) | Instant bottled install for 10+ missing DevSecOps tools |

### Missing From `PATH` & Verified Reproducible Install Paths

| Tool | Category | Homebrew Core (Verified) | Alternative Reproducible Path |
| :--- | :--- | :--- | :--- |
| **`opengrep`** | Primary SAST (LGPL-2.1, zero telemetry) | Not in core | Signed GitHub release binary (`opengrep/opengrep` `v2.1.0`, verify `.sig`/`.cert` via cosign) OR Docker |
| **`gitleaks`** | Secrets detection | `brew install gitleaks` (`8.30.1`) | `mise use gitleaks`, GitHub Action `gitleaks/gitleaks-action` |
| **`semgrep`** (CE) | Secondary SAST cross-check | `brew install semgrep` (`1.187.0`) | `uv tool install semgrep` (offline OSS rules only, `--metrics=off`) |
| **`trivy`** | FS / IaC / Container SCA & Misconfig | `brew install trivy` (`0.76.2`) | `aquasecurity/trivy-action`, Docker `aquasec/trivy` |
| **`oxlint`** (OXC) | 50–100x faster Rust JS/TS linter | `brew install oxlint` (`1.95.0`) | `npx oxlint` / `npm i -D oxlint` |
| **`cargo-deny`** | Rust license, advisory, ban & source gate | `brew install cargo-deny` (`0.22.2`) | `cargo install --locked cargo-deny` |
| **`cargo-audit`** | RustSec CVE scanner | `brew install cargo-audit` (`0.23.0`) | `cargo install --locked cargo-audit` |
| **`cargo-llvm-cov`** | Source-based Rust coverage -> Codecov | `brew install cargo-llvm-cov` (`0.9.2`) | `cargo install --locked cargo-llvm-cov` (+ `rustup component add llvm-tools-preview`) |
| **`osv-scanner`** (+ Sonatype OSS Index) | Polyglot lockfile SCA (`Cargo.lock`, `package-lock.json`, Docker) | `brew install osv-scanner` (`2.7.1`) | `google/osv-scanner-action`; pair with `cargo-cyclonedx` + Sonatype OSS Index API / `bom` SBOM check |
| **`terraform` / `opentofu`** | IaC formatting & validation | `brew install opentofu` (`1.13.10`) or `brew tap hashicorp/tap && brew install hashicorp/tap/terraform` | `mise use terraform@1.10` / `opentofu@1.13.10` |
| **`kubeconform`** | Strict Kubernetes manifest schema check | `brew install kubeconform` (`0.8.0`) | `mise use kubeconform@0.8.0` |
| **`mise`** | Polyglot tool version manager | `brew install mise` (`2026.11.14`) | `curl https://mise.run \| sh` |
| **`erpc`** | Fault-tolerant RPC-only EVM proxy | Docker (recommended) | `docker run ghcr.io/erpc/erpc:latest` (~30MB distroless) or Go binary release |
| **`creusot`** (`cargo-creusot`) | Deductive Rust formal verifier (Pearlite/Why3/SMT) | Isolated installer / Nix | `git clone https://github.com/creusot-rs/creusot && ./INSTALL` (isolated `~/.local/share/creusot/_opam`, Why3, Z3, CVC5, Alt-Ergo) OR `nix shell github:creusot-rs/creusot` |
| **`nix`** | Hermetic reproducible devShells (optional) | Not in core | Determinate Nix Installer (`curl -sSfL https://install.determinate.systems/nix \| sh -s -- install`) |

---

## 2. Reproducible Setup Configs (Drop-In Ready for Phase 2)

### 2.1 Fast Local Host Bootstrap (`Brewfile` + Opengrep Signed Binary)

Since **Homebrew `7.0.15`** is already installed on this host, a single `brew bundle` installs 11 of the missing tools cleanly in <60 seconds:

```ruby
# Brewfile — root of /vol/md1/hcl-position-manager
brew "mise"
brew "gitleaks"
brew "trivy"
brew "oxlint"
brew "opentofu"       # Drop-in OSS Terraform (or tap "hashicorp/tap" + brew "hashicorp/tap/terraform")
brew "kubeconform"
brew "osv-scanner"
brew "cargo-deny"
brew "cargo-audit"
brew "cargo-llvm-cov"
# Optional secondary SAST comparison (Opengrep is primary):
# brew "semgrep"
```

Install **Opengrep `v2.1.0`** (verified Linux release binary with pinned SHA-256 digest + Cosign signature verification):
```bash
# scripts/install-opengrep.sh
set -euo pipefail
VERSION="v2.1.0"
BASE_URL="https://github.com/opengrep/opengrep/releases/download/${VERSION}"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64)
    ASSET="opengrep_linux_x86"
    EXPECTED_SHA256="d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"
    ;;
  aarch64)
    ASSET="opengrep_linux_aarch64"
    EXPECTED_SHA256="3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092"
    ;;
  *) echo "Unsupported arch: $ARCH" >&2; exit 1 ;;
esac

TMPDIR="$(mktemp -d)"
trap 'rm -rf "${TMPDIR}"' EXIT

curl -fsSL "${BASE_URL}/${ASSET}"      -o "${TMPDIR}/${ASSET}"
curl -fsSL "${BASE_URL}/${ASSET}.sig"  -o "${TMPDIR}/${ASSET}.sig"
curl -fsSL "${BASE_URL}/${ASSET}.cert" -o "${TMPDIR}/${ASSET}.cert"

# 1. Mandatory fail-closed SHA-256 verification (pinned directly from GitHub release v2.1.0)
echo "${EXPECTED_SHA256}  ${TMPDIR}/${ASSET}" | sha256sum -c -

# 2. Sigstore Cosign bundle verification (enforced whenever cosign is available)
if command -v cosign >/dev/null 2>&1; then
  cosign verify-blob \
    --certificate "${TMPDIR}/${ASSET}.cert" \
    --signature "${TMPDIR}/${ASSET}.sig" \
    --certificate-identity-regexp '^https://github\.com/opengrep/opengrep/' \
    --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
    "${TMPDIR}/${ASSET}"
else
  echo "Note: cosign not installed; verified via pinned SHA-256 digest only." >&2
fi

DEST="${HOME}/.local/bin/opengrep"
mkdir -p "${HOME}/.local/bin"
install -m 0755 "${TMPDIR}/${ASSET}" "${DEST}"
"${DEST}" --version
```

### 2.2 Polyglot Version Pinning (`mise.toml`)

```toml
# mise.toml — reproducible tool pins across Linux/macOS developer machines & CI
[tools]
rust = "1.100.0"
node = "24.10.0"
python = "3.14.4"
uv = "0.8.9"
gitleaks = "8.30.1"
trivy = "0.76.2"
kubeconform = "0.8.0"
opentofu = "1.13.10"
osv-scanner = "2.7.1"
"cargo:cargo-nextest" = "0.9.152"
"cargo:cargo-deny" = "0.22.2"
"cargo:cargo-audit" = "0.23.0"
"cargo:cargo-llvm-cov" = "0.9.2"
"npm:oxlint" = "1.95.0"
```

### 2.3 Hermetic Nix DevShell (`flake.nix`) — Including Isolated Creusot Shell

```nix
{
  description = "HCL Position Manager — hermetic dev, DevSecOps & Creusot shells";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    creusot.url = "github:creusot-rs/creusot";
  };

  outputs = { self, nixpkgs, creusot }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (sys: f nixpkgs.legacyPackages.${sys} sys);
    in {
      devShells = forAll (pkgs: sys: {
        # Default shell: stable Rust + full DevSecOps scanner suite
        default = pkgs.mkShell {
          buildInputs = with pkgs; [
            gitleaks trivy oxlint opentofu kubeconform osv-scanner
            cargo-nextest cargo-deny cargo-audit cargo-llvm-cov
            nodejs_24 uv pre-commit
          ];
        };
        # Isolated Creusot proof shell (pinned nightly + Why3 + Z3/CVC5/Alt-Ergo)
        creusot = pkgs.mkShell {
          inputsFrom = [ creusot.devShells.${sys}.default ];
        };
      });
    };
}
```

### 2.4 Isolated Creusot Local Setup (Without Nix)
```bash
# Installs isolated opam switch under ~/.local/share/creusot/_opam + Why3 + Z3/CVC5/Alt-Ergo
# Does NOT alter the main repo's rust-toolchain.toml (1.100.0 stable)!
git clone https://github.com/creusot-rs/creusot ~/.local/src/creusot
cd ~/.local/src/creusot
./INSTALL
# Verify the 3 production kernels via the excluded verification/ workspace
# (pointing directly at crates/hpm-kernel source files):
cd /vol/md1/hcl-position-manager/verification
cargo creusot
```

### 2.5 eRPC Local Docker Service (`docker-compose.erpc.yml` — Reference)
```yaml
services:
  erpc:
    image: ghcr.io/erpc/erpc:latest
    container_name: hcl-pm-erpc
    restart: unless-stopped
    ports:
      - "127.0.0.1:4000:4000"   # Bind loopback ONLY — never expose RPC proxy publicly
      - "127.0.0.1:4001:4001"   # Prometheus metrics
    volumes:
      - ./infra/erpc/erpc.yaml:/erpc.yaml:ro
    command: ["--config", "/erpc.yaml"]
```

---

## 3. Policy & Custom SAST Rules (`deny.toml` + `.opengrep/hcl-pm-rules.yaml`)

### 3.1 Workspace `deny.toml` (Hardened Per `ADR-009` / `ADR-017`)

```toml
[graph]
all-features = false

[advisories]
version = 2
yanked = "deny"
# Re-evaluate paste (RUSTSEC-2024-0436) once alloy-primitives drops compile-time paste proc-macro
ignore = [
  { id = "RUSTSEC-2024-0436", reason = "paste: unmaintained compile-time proc-macro via alloy-primitives 1.7.3" },
]

[licenses]
version = 2
confidence-threshold = 0.9
private = { ignore = true }
# Explicitly REJECTS BUSL-1.1, GPL-2.0/3.0, AGPL-3.0, LGPL-3.0, Fynd-1.0, and unknown licenses
allow = [
  "MIT",
  "Apache-2.0",
  "Apache-2.0 WITH LLVM-exception",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "Unicode-3.0",
  "Zlib",
  "MPL-2.0",
  "CC0-1.0",
  "0BSD",
]

[bans]
multiple-versions = "warn"
wildcards = "deny"
allow-wildcard-paths = true
deny = [
  # Permanent crypto/signer/legacy bans
  { crate = "secp256k1", reason = "Use pure-Rust k256; avoid C libsecp256k1" },
  { crate = "coins-bip32", reason = "Key custody boundary" },
  { crate = "coins-bip39", reason = "Key custody boundary" },
  { crate = "yubihsm", reason = "Key custody boundary" },
  { crate = "alloy-signer-ledger", reason = "Key custody boundary" },
  { crate = "alloy-signer-trezor", reason = "Key custody boundary" },
  { crate = "alloy-signer-aws", reason = "Key custody boundary" },
  { crate = "alloy-signer-gcp", reason = "Key custody boundary" },
  { crate = "alloy", reason = "Ban alloy meta-crate; depend on explicit individual alloy-* crates" },
  { crate = "ethers", reason = "Legacy; replaced by alloy" },
  { crate = "op-revm", reason = "Rejected for Base; use base-common-evm" },
  { crate = "rhai", reason = "Banned in core workspace; use static Stage-0 HCL expressions" },
  # Key-holding crates isolated strictly to crates/hpm-exec (wrappers enforced + xtask audited):
  { crate = "alloy-signer-local", wrappers = ["hpm-exec"] },
  { crate = "eth-keystore", wrappers = ["hpm-exec"] },
]

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-git = ["https://github.com/base/base"]
```

### 3.2 Custom Opengrep Rules (`.opengrep/hcl-pm-rules.yaml`)

Opengrep (`v2.1.0`, LGPL-2.1, zero telemetry) enforces **project-specific invariants that Clippy alone cannot express**:

```yaml
rules:
  - id: hcl-pm-no-dyn-trait-objects
    languages: [rust]
    severity: ERROR
    message: "Zero first-party dyn law violated: replace `dyn` with closed enum dispatch or static generics."
    pattern-regex: '\bdyn\s+[A-Za-z_][A-Za-z0-9_:]*'
    paths:
      include: ["crates/**/*.rs", "bins/**/*.rs"]
      exclude: ["**/tests/**", "**/benches/**", "bins/hpm-cli/src/miette_bridge.rs", "crates/hpm-api/src/miette_bridge.rs"]

  - id: hcl-pm-no-vm-prank-in-e2e
    languages: [solidity, rust]
    severity: ERROR
    message: "E2E fork proofs MUST NOT use vm.prank / anvil_impersonateAccount; fund & sign with a real local EOA."
    pattern-regex: '(vm\.prank|vm\.startPrank|anvil_impersonateAccount|hardhat_impersonateAccount)'
    paths:
      include: ["crates/hpm-fork-proofs/**", "tests/e2e/**", "contracts/test/e2e/**"]

  - id: hcl-pm-rpc-only-no-third-party-indexers
    languages: [rust, typescript]
    severity: ERROR
    message: "RPC-only guard violated: runtime data MUST flow through local eRPC, never DefiLlama/Subgraph/Dune/Alchemy/Etherscan/Tenderly APIs."
    pattern-regex: '(api\.llama\.fi|coins\.llama\.fi|api\.thegraph\.com|gateway\.thegraph\.com|api\.dune\.com|api\.etherscan\.io|api\.tenderly\.co|alchemy\.com/nft|api\.tycho\.propellerheads)'
    paths:
      include: ["crates/**", "bins/**", "apps/web/src/**"]

  - id: hcl-pm-no-hardcoded-heldout-benchmark-addresses
    languages: [rust, typescript, tsx]
    severity: ERROR
    message: "Held-out historical analytics benchmark addresses MUST NOT be hardcoded or special-cased in runtime/UI code."
    pattern-regex: '(?i)(28e05904f9508eada06207dab8841420e6aa6e45|a7c03283e48e1bcd70f7c648ea8781fe0f343ae4|583fd6d3006cb29031b728c7737eefd7d1cde2e9)'
    paths:
      include: ["crates/**", "bins/**", "apps/web/src/**"]

  - id: hcl-pm-no-arbitrary-tailwind-font
    languages: [typescript, tsx]
    severity: WARNING
    message: "Elaya/Impeccable guard: use Tailwind type scale tokens, never arbitrary text-[Npx] font sizes."
    pattern-regex: 'text-\[\d+(\.\d+)?(px|rem)\]'
    paths:
      include: ["apps/web/src/**"]

  - id: hcl-pm-no-console-logs
    languages: [typescript, tsx]
    severity: ERROR
    message: "Zero-console-output guard: remove console.* calls from production Next.js UI code."
    pattern-regex: '\bconsole\.(log|debug|info|warn|error)\s*\('
    paths:
      include: ["apps/web/src/**"]
      exclude: ["**/*.test.ts", "**/*.test.tsx", "**/*.spec.ts"]
```

> **Opengrep vs Semgrep-CE Policy:** Use **Opengrep (`v2.1.0`)** as the **mandatory blocking SAST gate** (true LGPL-2.1 open-source fork, zero phone-home telemetry, runs offline on community + custom rules). Keep **`semgrep-ce`** (`semgrep --config p/rust --config p/typescript --metrics=off`) ONLY as an optional scheduled nightly/cross-check audit if desired — never block PRs on Semgrep cloud auth.

---

## 4. Fast Pre-Commit Pipeline (`.pre-commit-config.yaml`)

Designed to finish in **< 5 seconds locally** on staged diffs so developers never bypass hooks (`--no-verify` discouraged and caught by CI):

```yaml
repos:
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.30.1
    hooks:
      - id: gitleaks
        args: ["protect", "--staged", "--redact", "--verbose"]

  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v5.0.0
    hooks:
      - id: check-yaml
      - id: check-toml
      - id: check-json
      - id: check-merge-conflict
      - id: detect-private-key

  - repo: local
    hooks:
      - id: rustfmt
        name: cargo fmt --check
        entry: cargo fmt --all -- --check
        language: system
        types: [rust]
        pass_filenames: false

      - id: oxlint
        name: oxlint (OXC fast TS/JS lint)
        entry: oxlint --deny-warnings
        language: system
        files: ^apps/web/.*\.(ts|tsx|js|jsx)$

      - id: opengrep-custom
        name: opengrep (HCL-PM architecture & security rules)
        entry: opengrep scan --config .opengrep/hcl-pm-rules.yaml --error --quiet
        language: system
        types_or: [rust, ts, tsx, solidity]

      - id: opentofu-fmt
        name: terraform/tofu fmt
        entry: tofu fmt -check -recursive infra/terraform
        language: system
        files: ^infra/terraform/.*\.tf$
        pass_filenames: false

      - id: kubeconform
        name: kubeconform strict K8s schema check
        entry: kubeconform -strict -summary -ignore-missing-schemas
        language: system
        files: ^infra/k8s/.*\.ya?ml$
```

---

## 5. Local Minikube Full-Stack Deployment & Manifest-Validation Blueprint

> **Mandatory Final Deployment Gate (Host Verified):** `minikube v1.37.0` (`/usr/bin/minikube`), `helm v3.19.4`, and `docker 29.8.2` are already installed locally (`minikube kubectl --` works out of the box). Every release milestone MUST deploy the complete HCL Position Manager stack onto a clean local Minikube cluster and pass end-to-end health, RPC-only, simulation, API, and Web UI smoke tests.

### 5.1 Repository Infrastructure Layout (`infra/`)
```text
infra/
├── erpc/
│   ├── erpc.yaml                 # RPC-only upstream failover config (Mainnet + Base public RPCs; private swap-in)
│   └── docker-compose.erpc.yml   # Fast local single-service dev runner
├── helm/
│   └── hpm-stack/
│       ├── Chart.yaml            # Umbrella chart for local Minikube & production parity
│       ├── values.yaml           # Production-hardened defaults (non-root, readOnlyRootFilesystem, NetworkPolicy)
│       ├── values-minikube.yaml  # Local Minikube overrides (imagePullPolicy: Never, loopback public RPCs, small PVCs)
│       └── templates/
│           ├── erpc-deployment.yaml        # ghcr.io/erpc/erpc:latest + ConfigMap + /healthz + Prometheus :4001
│           ├── storage-statefulset.yaml    # PostgreSQL/Timescale (optional API/cache) + Redis (eRPC shared cache) + PVC for redb/rkyv snapshots
│           ├── otel-collector.yaml         # OpenTelemetry Collector (OTLP gRPC 4317 / HTTP 4318)
│           ├── hpm-api-deployment.yaml     # Rust Axum+Utoipa API + pool indexer/router workers (/healthz, /readyz, /metrics)
│           ├── hpm-web-deployment.yaml     # Next.js Web UI (runtime HPM_API_URL -> http://hpm-api:8787)
│           ├── networkpolicy-rpc-only.yaml # Egress guard: hpm-api/indexer may ONLY reach erpc + storage + otel (blocks third-party APIs!)
│           └── anvil-e2e-job.yaml          # Opt-in Helm test hook running ephemeral Mainnet/Base signed-EOA fork smoke Job
├── k8s/                          # Rendered / standalone static Kustomize manifests for CI validation
└── terraform/                    # Optional declarative Minikube/Helm/namespace IaC module (OpenTofu/Terraform)
    ├── main.tf                   # helm_release + kubernetes_namespace_v1 + secret/config wiring
    ├── variables.tf
    └── outputs.tf
```

### 5.2 Manifest Validation Pipeline (Static Shift-Left Before `minikube` Deploy)
Run these exact commands locally (via `cargo xtask verify-infra`) AND in CI before touching any cluster:

```bash
# 1. Helm lint + render with Minikube & default values, piped directly into strict kubeconform
helm lint infra/helm/hpm-stack --strict
helm template hpm infra/helm/hpm-stack -f infra/helm/hpm-stack/values-minikube.yaml \
  | kubeconform -strict -summary -kubernetes-version 1.32.0 -ignore-missing-schemas

# 2. Static K8s manifests validation
find infra/k8s -type f \( -name '*.yaml' -o -name '*.yml' \) -print0 \
  | xargs -0 kubeconform -strict -summary -kubernetes-version 1.32.0 -ignore-missing-schemas

# 3. Trivy IaC & Kubernetes security misconfiguration scan (fails on HIGH/CRITICAL: root containers, hostPath, missing limits)
helm template hpm infra/helm/hpm-stack -f infra/helm/hpm-stack/values-minikube.yaml > /tmp/hpm-rendered.yaml
trivy config --severity CRITICAL,HIGH --exit-code 1 /tmp/hpm-rendered.yaml infra/terraform infra/k8s
rm -f /tmp/hpm-rendered.yaml

# 4. Terraform / OpenTofu formatting & validation
tofu -chdir=infra/terraform fmt -check -recursive
tofu -chdir=infra/terraform init -backend=false
tofu -chdir=infra/terraform validate
```

### 5.3 Local Minikube Full-Stack Execution & Verification Loop
```bash
# 1. Boot isolated local Minikube profile (Docker driver, sufficient RAM/CPU for REVM + router + DBs)
minikube start -p hpm-e2e --driver=docker --cpus=4 --memory=8192 --addons=ingress,metrics-server

# 2. Build local images directly into Minikube's Docker daemon (zero external registry required!)
eval "$(minikube -p hpm-e2e docker-env)"
docker build -t hpm-api:local -f docker/Dockerfile.api .
docker build -t hpm-web:local -f docker/Dockerfile.web .

# 3. Deploy full stack via Helm (or `tofu apply` against kube-context `hpm-e2e`)
helm upgrade --install hpm infra/helm/hpm-stack \
  --namespace hpm --create-namespace \
  -f infra/helm/hpm-stack/values-minikube.yaml \
  --wait --timeout 5m

# 4. Verify rollout, pods, probes, and zero crashloops
minikube -p hpm-e2e kubectl -- -n hpm get pods,svc,pvc
minikube -p hpm-e2e kubectl -- -n hpm rollout status deploy/erpc deploy/hpm-api deploy/hpm-web deploy/otel-collector --timeout=180s

# 5. Run end-to-end smoke checks:
#    (a) eRPC JSON-RPC health (Mainnet chainId=1 & Base chainId=8453)
#    (b) hpm-api /healthz, /readyz, /openapi.json, /metrics, and live plan+simulate against eRPC
#    (c) Next.js Web UI SSR render + Chrome DevTools MCP / Playwright zero-console-error check
#    (d) Helm test hook: ephemeral Anvil Mainnet/Base signed-EOA fork proof Job (NO vm.prank!)
helm test hpm --namespace hpm --logs

# 6. Tear down cleanly after gate passes
minikube delete -p hpm-e2e
```

> **NetworkPolicy Security Bonus:** Including `networkpolicy-rpc-only.yaml` (enforced with `--cni=calico` or `--cni=cilium` in Minikube) proves at the **kernel network layer** that `hpm-api` and `hpm-indexer` can talk ONLY to `erpc`, local storage, and `otel-collector` — making unauthorized DefiLlama/Subgraph/Tenderly egress physically impossible!

---

## 6. CI Pipeline & Security Gates Blueprint (GitHub Actions)

Split into **three clean workflows** so fast PR feedback finishes in ~2–4 minutes while heavy formal verification and nightly deep audits never bottleneck normal merges.

### 6.1 `.github/workflows/ci.yml` (Every PR & Push to `main`)

| Job | Tools & Exact Commands | Blocking Gate Criteria |
| :--- | :--- | :--- |
| **`rust-quality`** | `cargo fmt --all -- --check`<br>`cargo clippy --workspace --all-targets --all-features -- -D warnings`<br>`cargo doc --workspace --no-deps` (`RUSTDOCFLAGS="-D warnings"`) | Zero formatting drift, zero clippy warnings/errors, zero broken rustdoc links |
| **`rust-test-cov`** | `cargo llvm-cov nextest --workspace --locked --lcov --output-path lcov.info`<br>`codecov/codecov-action@v5` | 100% tests pass via `cargo-nextest`; coverage delta uploaded to **Codecov** (target >=85% core domain/accounting/router) |
| **`stack-invariants`** | Duplicate EVM crate check (`alloy-primitives\|ruint\|revm.*\|alloy-evm`)<br>Zero `secp256k1` check (`cargo tree -e all --locked --target all`)<br>`cargo xtask no-dyn` (AST check across all first-party `hpm-*` crates)<br>`cargo xtask check-signer-isolation` (`hpm-exec` custody boundary)<br>`cargo xtask verify-contracts-manifest` (SHA-256 ABI + codehash integrity) | Zero duplicate EVM families, zero `secp256k1`, zero first-party `dyn`, signer strictly isolated in `hpm-exec`, 100% contract manifest hashes match disk |
| **`web-quality`** | `oxlint --deny-warnings apps/web/src`<br>`npm --prefix apps/web run typecheck` (`tsc --noEmit`)<br>UI design-lint / WCAG / Playwright+CDP smoke suite (see `11-ux-validation-framework.md`) | Zero oxlint/TS errors, zero console errors, WCAG AA contrast pass |
| **`e2e-fork-proofs`** | Ephemeral `anvil --fork-url` (via local `erpc` service container) for Ethereum Mainnet + Base; signed-EOA E2E tests (NO `vm.prank`) + GPT-6.2-sol's 10 mandatory failure-case tests | Real signed tx execution matches local REVM simulation deltas to the exact wei; all 10 failure cases blocked deterministically |
| **`minikube-deploy-gate`** | `helm lint --strict` + `helm template \| kubeconform -strict` + `trivy config` + Minikube full-stack deploy (`erpc` + DB/PVC + OTEL + `hpm-api` + Web UI) + `helm test` | Validated K8s/Helm manifests, zero HIGH/CRITICAL IaC findings, full-stack Minikube smoke test passes |

### 6.2 `.github/workflows/security.yml` (Every PR + Daily Scheduled Cron)

```yaml
name: DevSecOps Security & Compliance Gates

on:
  pull_request:
  push:
    branches: [main]
  schedule:
    - cron: "0 4 * * *"   # Nightly CVE & full-history secret scan

permissions:
  contents: read
  security-events: write

jobs:
  secrets-gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Gitleaks Secret Scan
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}

  sast-opengrep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: sigstore/cosign-installer@v3.7.0
      - name: Install (SHA-256 + Cosign Verified) & Run Opengrep (Primary LGPL-2.1 SAST)
        run: |
          BASE_URL="https://github.com/opengrep/opengrep/releases/download/v2.1.0"
          curl -fsSL "${BASE_URL}/opengrep_linux_x86"      -o /tmp/opengrep
          curl -fsSL "${BASE_URL}/opengrep_linux_x86.sig"  -o /tmp/opengrep.sig
          curl -fsSL "${BASE_URL}/opengrep_linux_x86.cert" -o /tmp/opengrep.cert
          echo "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974  /tmp/opengrep" | sha256sum -c -
          cosign verify-blob \
            --certificate /tmp/opengrep.cert \
            --signature /tmp/opengrep.sig \
            --certificate-identity-regexp '^https://github\.com/opengrep/opengrep/' \
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
            /tmp/opengrep
          sudo install -m 0755 /tmp/opengrep /usr/local/bin/opengrep
          opengrep scan --config .opengrep/hcl-pm-rules.yaml --sarif --output opengrep.sarif --error .
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: opengrep.sarif

  rust-supply-chain:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@1.100.0
      - name: cargo-deny (licenses, bans, advisories, sources)
        uses: EmbarkStudios/cargo-deny-action@v2
        with:
          command: check
      - name: cargo-audit (RustSec CVEs)
        uses: rustsec/audit-check@v2
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
      - name: CycloneDX SBOM & Sonatype OSS Index / OSV Cross-Check
        run: |
          cargo install --locked cargo-cyclonedx
          cargo cyclonedx --format json --spec-version 1.5
          # Submit SBOM to OSV-Scanner (and optionally Sonatype OSS Index / Dependency-Track)

  sca-osv-and-trivy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Google OSV-Scanner (Cargo.lock + package-lock.json + SBOM)
        uses: google/osv-scanner-action@v1
        with:
          scan-args: |-
            --recursive
            --call-analysis=all
            .
      - name: Trivy Filesystem & IaC Misconfiguration Scan
        uses: aquasecurity/trivy-action@0.28.0
        with:
          scan-type: fs
          scanners: vuln,misconfig,secret
          severity: CRITICAL,HIGH
          exit-code: "1"

  iac-terraform-kubeconform:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: OpenTofu / Terraform fmt & validate
        if: hashFiles('infra/terraform/**/*.tf') != ''
        uses: opentofu/setup-opentofu@v1
        with:
          tofu_version: 1.13.10
      - run: |
          if [ -d infra/terraform ]; then
            tofu -chdir=infra/terraform fmt -check -recursive
            tofu -chdir=infra/terraform init -backend=false
            tofu -chdir=infra/terraform validate
          fi
      - name: Kubeconform Strict Schema Validation
        if: hashFiles('infra/k8s/**/*.yaml', 'infra/k8s/**/*.yml') != ''
        uses: yokawasa/action-setup-kubeconform@v3
        with:
          version: v0.8.0
      - run: |
          if [ -d infra/k8s ]; then
            find infra/k8s -type f \( -name '*.yaml' -o -name '*.yml' \) -print0 \
              | xargs -0 kubeconform -strict -summary -ignore-missing-schemas
          fi
```

### 6.3 `.github/workflows/formal-verification.yml` (Path-Triggered on `crates/hpm-kernel/**` + Nightly)

| Job | Verification Tool | Exact Command & Caching |
| :--- | :--- | :--- |
| **`creusot-proofs`** | **Creusot** (excluded `verification/` workspace with pinned `nightly-2026-10-26` + Why3 + Z3/CVC5/Alt-Ergo via Nix flake or prebuilt Docker image) | `cd verification && cargo creusot` — discharges 100% of Pearlite VCs for the 3 production kernels in `crates/hpm-kernel` (checked `mul_div`/slippage bounds, allocation & flow rewrite validation, schedule & approval validators) |
| **`tlaplus-saga`** | **TLA+ / TLC** (`tlaplus/tlaplus` jar in Docker/CI) | `java -XX:+UseParallelGC -cp tla2tools.jar tlc2.TLC verification/tla/CrossChainSaga.tla` — exhaustively checks at-most-once settlement reservation, duplicate events, reorgs, and crash recovery |
| **`kani-bounded`** | **Kani** (`kani-verifier 0.68.0`) | `cargo kani --workspace --harness verify_*` — bit-precise proofs for Weiroll 32-byte packing/unpacking & Makina MSB-first bitmap/Merkle proof verification |
| **`miri-ub`** | **Miri** (`rustup +nightly component add miri`) | `cargo +nightly miri nextest run -p hpm-kernel -p hpm-domain -p hpm-pool-state` — zero UB on `rkyv` archived reads & slice operations |
| **`gungraun-perf`** | **Gungraun** (`0.20.1` in Valgrind Docker container) | Deterministic instruction-count regression check on `hpm-hcl` compiler & `hpm-routing` convex solver hot loops |

---

## 7. Codecov Configuration (`codecov.yml`)

```yaml
codecov:
  require_ci_to_pass: true

coverage:
  precision: 2
  round: down
  status:
    project:
      default:
        target: 85%
        threshold: 1%
    patch:
      default:
        target: 90%
        threshold: 2%

flags:
  rust-core:
    paths: ["crates/"]
    carryforward: true
  web-ui:
    paths: ["apps/web/src/"]
    carryforward: true
```
