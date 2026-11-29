### Deterministic Synthetic-Corpus Router vs. Single-Venue vs. Local Mock-Router REVM 42 Verification

- **Synthetic Benchmark Corpus:** `10000` generated pools · `1024` tokens · `Base (8453)` synthetic block `#63500000` (`0x4242424242424242424242424242424242424242424242424242424242424242`) (live Mainnet/Base Anvil fork proofs live in `crates/hpm-fork-proofs/`)
- **Gas Model (Base L2):** `50000000 wei` L2 execution + `2000000000 wei` L1 DA · **Mainnet Ref:** `30000000000 wei`
- **1inch Equivalent Model:** 10-part discrete multi-DEX split on the identical synthetic corpus + `+42000` `AggregationRouterV6` wrapper gas (NOT a live 1inch API quote)
- **Documented External API RTT Envelope:** `120–350 ms` HTTPS RTT (strictly separated from local 2-vCPU timings)
- **Local Mock-Router REVM 42 Verification (All 5 Trade Sizes):** `0-wei` debit/credit delta · `0-gas` independent raw-REVM vs. `hpm-sim` gas equality · receipt field binding `PASS` · `E4021` opt-in gate `PASS` (real Base 1inch v6 ABI NOT invoked offline)

| Trade Size | Local Convex Net (WETH) | Legs | Best Single-Venue Net (WETH) | Single Venue | Uplift vs. Single (bps) | Synth 1inch Net (WETH) | Local vs. Synth 1inch (bps) | Local Gas | Mock-Router REVM vs. Raw REVM |
| :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: | ---: | :--- |
| `$1000` | `0.333118` | 1 | `0.333118` | `AeroCl#0` | `+0` | `0.333094` | `+0` | `160000` | `0-wei / 0-gas` (`hpm-sim`=54663 vs. raw=54663) |
| `$25000` | `8.324563` | 5 | `8.316173` | `UniV3#1` | `+10` | `8.324551` | `+0` | `670000` | `0-wei / 0-gas` (`hpm-sim`=54675 vs. raw=54675) |
| `$100000` | `33.258326` | 8 | `33.123286` | `UniV3#1` | `+40` | `33.256315` | `+0` | `1145000` | `0-wei / 0-gas` (`hpm-sim`=54687 vs. raw=54687) |
| `$500000` | `165.250180` | 8 | `160.811205` | `UniV3#1` | `+276` | `165.168707` | `+4` | `1100000` | `0-wei / 0-gas` (`hpm-sim`=54687 vs. raw=54687) |
| `$2000000` | `640.461347` | 8 | `539.120229` | `UniV3#1` | `+1879` | `636.963444` | `+54` | `1213000` | `0-wei / 0-gas` (`hpm-sim`=54687 vs. raw=54687) |

#### Gas Break-Even Threshold Sweep (Base L2 `0.05 gwei` + `2 gwei` L1 DA vs. Ethereum Mainnet `30 gwei`)

| Trade Size (USD) | Base L2 Active Legs | Base L2 Uplift (bps) | Mainnet 30 gwei Active Legs | Mainnet 30 gwei Uplift (bps) |
| :--- | ---: | ---: | ---: | ---: |
| `$500` | 1 | `+0` | 1 | `+0` |
| `$1000` | 1 | `+0` | 1 | `+0` |
| `$2500` | 2 | `+0` | 1 | `+0` |
| `$5000` | 3 | `+1` | 1 | `+0` |
| `$10000` | 5 | `+3` | 1 | `+0` |
| `$25000` | 5 | `+10` | 2 | `+2` |
| `$50000` | 8 | `+20` | 3 | `+13` |
| `$100000` | 8 | `+40` | 5 | `+35` |
| `$250000` | 8 | `+102` | 7 | `+99` |
| `$500000` | 8 | `+276` | 7 | `+274` |

- **First Multi-Venue Split Threshold (Base L2):** `Some(2500)` USD
- **First Multi-Venue Split Threshold (Mainnet 30 gwei):** `Some(25000)` USD

