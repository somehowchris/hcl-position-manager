# Content-Addressed Contract Registry (`contracts/`)

Verified, content-addressed smart contract registry for the HCL Position Manager (`crates/hpm-registry`).

## Contents

- [`manifest.toml`](manifest.toml) — Primary human-readable TOML registry manifest loaded by `crates/hpm-registry`.
- [`manifest.json`](manifest.json) — Synchronized JSON mirror (`schema_version = "1.0.0"`) for tooling, API, and CI verification.
- [`abis/`](abis/) — Compiler-verified JSON ABIs grouped by protocol (`standards/`, `weth/`, `aerodrome/`, `velodrome/`, `aave/`, `moonwell/`, `beefy/`, `pendle/`, `spectra/`, `makina/`, `uniswap/`, `bridges/`, `tier2/`).
- [`interfaces/IHpmCoreInterfaces.sol`](interfaces/IHpmCoreInterfaces.sol) — Clean-room minimal Solidity interfaces (Weiroll VM, Merkle Executor, ERC-7683, ERC-7802).

## Verification Policy (Zero Runtime External APIs)

1. **Development-Time ABI Provenance**: ABIs are acquired from Sourcify v2 (`exact_match` / `match`, resolving EIP-1967, EIP-1967 Beacon, EIP-1167 Minimal Proxy Clones, EIP-2535 Diamond Facets, and Compound/Moonwell Unitroller implementations) or canonical EIP standards. Zero BUSL-1.1 source code is vendored.
2. **Live RPC Bytecode Pinning**: Every deployment entry is verified via `cast codehash` over PublicNode RPCs, recording exact EIP-55 checksummed address, `codehash` (`keccak256` of runtime bytecode), `proxy_kind`, resolved `implementation`, `implementation_codehash`, and `verified_at_block`.
3. **Runtime Fail-Closed Check**: At runtime, `hpm-registry` fetches `eth_getCode` exclusively via `erpc` (`hpm-rpc`) and verifies `keccak256(code) == manifest.codehash` (and for proxies, resolves the active implementation slot and checks `implementation_codehash`). Any unapproved runtime bytecode drift halts execution with `E3031`, and proxy implementation codehash drift halts with `E3032` (per `SPEC-01 §8.3`).

## Local Integrity Verification

```bash
python3 - <<'PY'
import hashlib, json, tomllib
from pathlib import Path
root = Path("contracts")
t = tomllib.loads((root / "manifest.toml").read_text())
j = json.loads((root / "manifest.json").read_text())
assert len(t["contracts"]) == len(j["contracts"])
for c in t["contracts"]:
    p = root / c["abi_path"]
    assert hashlib.sha256(p.read_bytes()).hexdigest() == c["abi_sha256"], c["id"]
    assert isinstance(json.loads(p.read_text()), list)
print(f"OK: {len(t['contracts'])} contracts verified")
PY
```
