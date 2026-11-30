# base-anvil: a local Base fork that executes B20 tokens

Base's B20 tokens, such as Coinbase's tokenized stocks, are native precompiles: the token address holds the single byte `0xef` and the logic lives in the node. Stock anvil has no code for them, so a local fork fails on any call that touches one (`EVM error OpcodeNotFound`). That blocks fork proofs for every position that receives, swaps or deposits these tokens.

This folder installs a pinned, Base-aware Foundry build and checks that it behaves like mainnet.

## What was chosen, and why not a fork of our own

| Option | Finding | Verdict |
|---|---|---|
| Stock Foundry (Homebrew `1.10.0`) | Built without Base support. Fails with `OpcodeNotFound`. | Cannot be used |
| Upstream Foundry release built with the `base` feature | Open issue [foundry-rs/foundry#17950](https://github.com/foundry-rs/foundry/issues/17950): a forked Base mainnet still runs the rules from before the Cobalt upgrade of 2026-09-30, because the pinned Base snapshot is stale. B20 gas differs from mainnet. | Not correct yet |
| [`base/base-anvil`](https://github.com/base/base-anvil) `v1.5.1` | Base's official Foundry build, Apache-2.0. The precompiles are not reimplemented: they are compiled in from the Base node (`base/base`, MIT) at commit `990694f`, which schedules the Denim upgrade live on mainnet since 2026-11-05. No later upgrade is scheduled. | **Chosen** |
| Writing our own precompiles or fork | Would drift from the chain with every Base upgrade. | Rejected |

## Safety

- **Pinned:** release tag `v1.5.1`, source commit `571865d16650580623d69a1eba4840badbaa1843`.
- **Checksum:** `install.sh` checks the archive against a SHA-256 written in the script, per platform.
- **Provenance:** it then verifies each binary's GitHub build attestation: built by `base/base-anvil`'s release workflow, from that tag and that commit. A binary from any other tag fails.
- **No remote installer:** the upstream `curl | bash` installer is never run.
- **Isolated:** binaries go into their own directory. Stock `forge`, `cast` and `anvil` are untouched.
- **Re-checkable:** `install.sh` writes `SHA256SUMS` next to the binaries it verified, so you can re-check an install by hand (`sha256sum -c SHA256SUMS`). The fork-proof harness does not trust that file, which sits in a writable directory: it hashes `anvil` in process (no `sha256sum` on `PATH` is asked) and compares it with digests compiled into `crates/hpm-fork-proofs/src/pins.rs`.

## Use

```bash
scripts/base-anvil/install.sh            # into ~/.local/share/hpm/base-anvil/v1.5.1
scripts/base-anvil/verify.sh             # conformance, reads, e2e; replay too when BASE_LOGS_RPC_URL is set
BASE_LOGS_RPC_URL=<archive rpc> scripts/base-anvil/verify.sh replay   # replay alone
~/.local/share/hpm/base-anvil/v1.5.1/base-anvil --fork-url <base rpc>
```

`base-anvil` is `anvil --base`. Talk to the node with the `cast` from the same directory: stock `cast` refuses a node that advertises the Base network family.

## What was verified

Run on 2026-11-30 against Base mainnet around block 64.05 M.

| Check | What it does | Result |
|---|---|---|
| Conformance | Base's own `base-std` suite at tag `v2.0.0-Denim`, run against the real precompiles | 784 passed, 0 failed, 14 skipped |
| Read parity | Forked node versus the chain at the same block: metadata, supply, balances, allowances for the seven stock tokens, and a Makina vault price that depends on them | 50 of 50 equal |
| End to end | A local dev key buys USDC, buys NVDAc through the aero.xyz router, transfers it, approves and deposits into the Makina yNVDAc vault | Pass; shares received equal the quoted amount |
| Mainnet replay | 88 real transactions touching the stock tokens re-executed locally; status and exact `gasUsed` compared with the receipts | 88 of 88 equal |

- **The 14 skipped tests** are marked mock-only by Base: they need states no live chain can reach.
- **The replay sample** held 56 router and aggregator calls, 29 direct `approve` calls, 1 direct `transfer` and 2 revenue claims through the Aero voter. Three router calls matched only after the earlier transactions of their block were applied first, which `replay_diff.py --full-on-mismatch` does.
- **No impersonation** and no balance cheats are used anywhere (`ADR-003`). The dev key is funded by the local node's genesis, as in the existing fork proofs. It acts as itself here; the repo's fork proofs use genesis account #0 only to fund fresh keys (`ADR-003`, revision 2), because the genesis accounts carry EIP-7702 delegations on a Base mainnet fork.

## Limits

- **Replay runs in-process.** It uses `cast run`, which shares the node's EVM and precompile code but is not the anvil node itself. State changes through the node are covered by the end-to-end check only.
- **Older Foundry base.** The build is Foundry `1.6.0`, older than stock `1.10`. Use it only for Base forks that touch precompiles; keep stock anvil elsewhere.
- **Re-pin on every Base upgrade.** When Base schedules a new upgrade, bump the version, commit and checksums in `install.sh` and the `base-std` tag in `verify.sh`, then re-run `verify.sh`. Then derive the new `anvil` SHA-256 of every platform from the archives the script pins and update `BASE_ANVIL_BUILD` in `crates/hpm-fork-proofs/src/pins.rs`; a unit test fails until its archive digests match the script.
- **Public endpoints rate-limit and differ.** One refuses older state, one caps log ranges at 50 blocks, one rejects batches. `BASE_RPC_URL` defaults to `https://mainnet.base.org`; point it at your own RPC where possible. Replay's 1,500-block `eth_getLogs` scan needs a log-capable archive RPC, which `mainnet.base.org` is not, so `BASE_LOGS_RPC_URL` has no default: `verify.sh replay` refuses to run without it, and `verify.sh` with no argument leaves replay out. Replay is therefore not a gate.
- **The in-process simulator lagged one upgrade.** `hpm-sim` already executed these precompiles: it linked `base-common-precompiles` through `base-common-evm` 1.4.2. What it lacked was the Denim schedule: its Base pin (`5034ef8`, `revm 42`) knew no Denim, so it simulated blocks since 2026-11-05 under the Cobalt rules. The bump to `revm 43.0.3` and `base/base@990694f`, the commit this build's precompiles come from, fixed that (design D4). `xtask check-base-rev` keeps the two pins on one commit, and the daily `base-upgrade-watch` reports a Base upgrade the pin does not schedule.
- **The fork-proof harness runs base-anvil on pinned Base forks only.** `crates/hpm-fork-proofs` finds the build as `verify.sh` does (`BASE_ANVIL_BIN_DIR`, else `${BASE_ANVIL_HOME:-~/.local/share/hpm/base-anvil}/v1.5.1`), copies its `anvil` into a private read-only run directory, checks the copy's SHA-256 (computed in process, through the open file) against the digest compiled in for the platform and then its reported version and commit, and runs the node from that same open file with `--base denim --optimism`, in an environment cleared down to `HOME`, `TMPDIR`, `RUST_LOG`, the proxy variables and `SSL_CERT_FILE`/`SSL_CERT_DIR`.
- **Each spawn copies 38 MB into `TMPDIR`.** The copy lives in `$TMPDIR/hpm-fork-proofs-<uid>/hpm-anvil-<pid>-<random>/anvil`, read-only like its directory, and is removed when the node stops.
  - The private root `hpm-fork-proofs-<uid>` is created with mode 0700. A root that is not a directory of this user with exactly mode 0700 is refused, never repaired, so no other user can list, replace or add anything in it.
  - The copy is opened once; the harness hashes that open file and runs the node from it (on Linux through `/proc/<pid>/fd/<n>`; elsewhere the copy's path must still name the hashed file and hash to the pin right before the spawn).
  - Each run directory holds a `lock` file that its process keeps locked (`flock`) while the copy exists. A test process killed before it removed its copy (a nextest timeout, Ctrl-C) leaves the directory behind with the lock released. The next qualification by the same user removes that directory's `anvil` and `lock`, one file at a time, and then the directory if it is empty. Nothing outside the private root is touched, and run directories of the older forms (`$TMPDIR/hpm-anvil-*`) are not swept.
  - To remove left copies by hand on Linux (util-linux `flock`), with the same rule and safe while proofs run:

    ```bash
    root="${TMPDIR:-/tmp}/hpm-fork-proofs-$(id -u)"
    for dir in "$root"/hpm-anvil-*/; do
      [ -f "$dir/lock" ] && flock -n "$dir/lock" \
        sh -c 'chmod u+w "$1" && rm -f "$1/anvil" "$1/lock" && rmdir "$1"' sh "$dir"
    done
    ```

  - A binary swapped into the install directory later is never run. Another process of the same user can still change a copy it reaches (chmod it and write in place); the harness does not defend against such a process, which could as well edit the harness itself.
  - A Base-aware node needs a fork pinned to a block; the legacy unpinned live proofs stay on stock anvil.

## Files

| File | Purpose |
|---|---|
| `install.sh` | Download, checksum, provenance check, install |
| `verify.sh` | Runs the four checks |
| `e2e_fork.sh` | The end-to-end check on a fork |
| `collect_b20_txs.py` | Lists recent mainnet transactions that touch the given tokens |
| `replay_diff.py` | Replays them locally and compares with mainnet |
| `aero_stake_spike.sh` | Runs the life cycle of an aero.xyz AERO stake on a fork; see below |

## The staking spike

`aero_stake_spike.sh <bin dir> <base rpc>` is not part of `verify.sh`. It answers how an aero.xyz stake behaves, for the `aero.stake` provider in `openspec/changes/declarative-desired-state/IMPLEMENTATION_PLAN.md` (§11.2).

Two test keys create a stake, allocate it to gauges, run into the 47-hour cooldown, add to the stake, re-allocate, earn fees from real trades, claim them, swap through the router with balance checks, and extend the term. 27 checks passed on 2026-11-30 (fork block 64,250,565).

It advances the fork's clock by 47 hours and by a week, with `evm_increaseTime` then `evm_mine`. `ADR-003` Amendment 1 (D7) permits that: forward only, and each advance crosses a named protocol time gate that the script shows failing at the head just before the advance and passing after it (the allocation cooldown, the term-extension week). As C5 asks, each advance prints the gate, the seconds advanced, and the block number and timestamp before and after.

Its holder and trader were anvil dev accounts #0 and #1, which carry EIP-7702 delegations on a Base mainnet fork. `ADR-003` (revision 2) allows a genesis account only as the funder of fresh keys, so the script stays spike evidence: the DS-0 fact proofs (PR-10) re-prove its checks from fresh keys funded by signed transactions.
