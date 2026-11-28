# eRPC Infrastructure (`infra/erpc/`)

Local fault-tolerant, finality-aware EVM JSON-RPC proxy enforcing the **RPC-only runtime data policy** for the HCL Position Manager.

## Endpoints

Once running (`docker compose -f infra/erpc/docker-compose.erpc.yml up -d`):

| Network | Chain ID | Local eRPC URL |
|---|---|---|
| Ethereum Mainnet | `1` | `http://127.0.0.1:4000/main/evm/1` |
| Base Mainnet | `8453` | `http://127.0.0.1:4000/main/evm/8453` |
| Optimism Mainnet | `10` | `http://127.0.0.1:4000/main/evm/10` |
| Arbitrum One | `42161` | `http://127.0.0.1:4000/main/evm/42161` |
| Prometheus Metrics | — | `http://127.0.0.1:4001/metrics` |

## Smoke Check

```bash
cast block-number --rpc-url http://127.0.0.1:4000/main/evm/1
cast block-number --rpc-url http://127.0.0.1:4000/main/evm/8453
```

## Swapping to Self-Hosted Reth / Base-Reth Nodes

1. Start local Reth (`:8545`) and/or Base-Reth (`:9545`).
2. Uncomment the `local-reth-mainnet` and `local-reth-base` upstreams in `erpc.yaml`.
3. Restart the `erpc` container. eRPC's rolling latency/error scoring automatically routes traffic to your local node first and falls back seamlessly to public upstreams if a local node lags or restarts.

See [`docs/specs/08-erpc-and-data-layer.md`](../../docs/specs/08-erpc-and-data-layer.md) for the full architecture, caching invariants, `Multicall3` batching rules, and Reth ExEx migration path.
