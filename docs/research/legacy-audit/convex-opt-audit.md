# Audit: `convex-opt-rust-cow` (Convex Swap Routing Prototypes)

**Audited Path:** `.reference/convex-opt-rust-cow/`  
**Contents (16 files):**
- Rust prototype: `Cargo.toml` (`clarabel = "0.9"`), `Cargo.lock`, `src/main.rs` (148 lines)
- Python CVXPY prototypes: `main_1.py` (140 lines), `main2.py` (232 lines), `main3.py` (216 lines), `main4.py` (156 lines), `api.py` (176 lines, FastAPI), `main copy.py` (195 lines), `main copy 2.py` (667 lines), `main.py` (725 lines), `request.json`
- Python REVM scratch script: `approximate.py` (86 lines, `pyrevm` + `web3`)
- Solver logs: `1.txt`, `2.txt` (CVXPY 1.6.0 + SCS 3.2.7 output logs)

**Verdict:** **REJECT 100% OF THE CODE AND 100% OF THE MATHEMATICAL FORMULATIONS.** Every single file in this archive contains fatal mathematical, physical-dimension, convexity, or API errors. The **only** salvageable takeaway is the choice of **`clarabel`** (pure Rust, MIT/Apache-2.0 interior-point conic solver) as a candidate solver library — paired with a completely new, mathematically rigorous CFMM routing formulation.

---

## 1. File-by-File Mathematical & Technical Autopsy

| File | Formulation Attempted | Fatal Defects Found |
|---|---|---|
| `src/main.rs` | Pure Rust Clarabel 0.9 QP over 6 hardcoded pools | **1. Does not compile:** Imports nonexistent `clarabel::formulations::qp::QpProblem` and `clarabel::solver::core::cones::CompositeCone` (Clarabel 0.9 uses `DefaultSolver::new(&P, &q, &A, &b, &cones, settings)`).<br>**2. Dimensional nonsense:** Sets `sum(*->WBTC) = s_eth` (`:83-89`) — equating ETH quantities directly to WBTC quantities as if `1 ETH == 1 WBTC`! Sets `inflow_DAI - outflow_DAI = 0` (`:99-109`) where `ETH->DAI` (in ETH units) and `USDT->DAI` (in USDT units) sum directly into DAI!<br>**3. No AMM curve:** Pure diagonal quadratic penalty `c_ij * x^2` with arbitrary constants (`0.0001`, `0.00005`). |
| `main_1.py`, `main2.py`, `main copy.py`, `main copy 2.py`, `main.py` | Multi-user multi-hop QP maximizing `sum(V[u]) - cost_expr` with static `price_map` or `exchange_rates` | **1. Infinite Money Printer (1:1 token-unit conservation bug):** Mass balance (`main.py:417`, `main_1.py:98`, `main2.py:92`, `main copy.py:149`, `main copy 2.py:414`) writes `init + sum(x[u, m, t, pid]) == sum(x[u, t, n, pid]) + h[u, t]` using **one scalar flow variable `x`** for BOTH the input token `m` AND the output token `t`! Thus `1 DAI` sent along edge `DAI -> WBTC` arrives as **`1 WBTC`** (`$89,000` worth of value from `$1`!). The author's own scratch math at the bottom of `main2.py:217-232` literally records User 1 turning `$45,000` of deposits into **`$112,509,953.97`** (`1,875.47 WBTC`)!<br>**2. Multi-token `ConstantProductAMM` misuse (`main.py:612-621`):** Initializes a 4-token pool (`WBTC, tBTC, ETH, DAI`) and applies pairwise `x * y = k` to all 12 pairs independently without updating reserves across pairs.<br>**3. Naive quadratic slippage (`main.py:94`):** Arbitrary `alpha = 1e-7 * (1e6 / reserve)` completely disconnected from `Δy = y Δx / (x + Δx)`.<br>**4. Exponential unmemoized DFS (`main.py:330-368`):** Recursively searches all simple paths for `conversion_to_reference`, overwriting duplicate-pair rates arbitrarily (`:317`).<br>**5. `strict_holdings` & silent `None`:** Returns `None` if disconnected, causing `TypeError` during constraint build. |
| `main3.py` | Aggregate piecewise-linear AMM curve (`X_in`, `X_out`) + proportional per-user split | **1. Violates DCP (Non-Convex):** Line 179 adds `cp.multiply(x_out, X_in) == cp.multiply(x_in, X_out)` — a bilinear product of two decision variables, immediately rejected by CVXPY/Clarabel (`DCPError`).<br>**2. Missing aggregation constraint:** Never constrains `X_in == sum_u x_in` or `X_out == sum_u x_out`! Aggregate flows `X_in`/`X_out` are completely decoupled from user flows except via the invalid bilinear constraint!<br>**3. Raw token-count portfolio weights (`:151-156`):** Enforces `h[u, tk] ≈ r * sum(h[u, t])` on raw token quantities (`1 WBTC == 1 USDC`), with arbitrary asymmetric tolerance `[-tol, +3*tol]`.<br>**4. Identical fake curve for every pair (`:101-106`):** `[(0,0), (1000,940), (5000,4500), (10000,8500)]` applied to `DAI -> WBTC` (`10000 DAI` yields `8500 WBTC`!) and `WBTC -> DAI`. |
| `main4.py` | Per-user piecewise-linear price curve + piecewise-linear gas curve | **1. Ignores shared pool liquidity:** Each user gets an independent copy of `add_price_constraints`, so 3 users trading the same pool experience zero cross-user price impact and zero netting.<br>**2. Double-counts slippage:** Applies BOTH a concave piecewise-linear output loss (`10000 -> 8500`) AND a separate quadratic objective penalty `c_ij * flow + alpha_ij * flow^2` (`:130`).<br>**3. Smooth zero-intercept gas fallacy (`:79-84`):** Models gas as piecewise linear through `(0, 0.0) -> (1000, 0.02) -> (5000, 0.10) -> (10000, 0.40)`. On EVM, swap gas has a **fixed step cost** (`~100k–250k` gas per activated pool/hop, discontinuous at `flow = 0`). A smooth zero-intercept curve lets the solver split a trade into microscopic dust across dozens of pools with near-zero gas cost!<br>**4. Same token-count ratios & universal fake curve bugs as `main3.py`.** |
| `api.py` | FastAPI endpoint wrapping per-user piecewise-linear model | Combines `main4.py`'s per-user independent AMM curves, identical hardcoded `[(0,0), (1000,995), (5000,4700), (10000,9500)]` across all pairs (ignoring `request.edges[i].price_adj` and `AMMConfig` which is defined at `:64` and never used!), double-counted quadratic cost, asymmetric `+3 * tolerance`, and zero input validation (unbounded variables/DoS risk). |
| `approximate.py` | `pyrevm` prototype attempting to sample Uniswap V2 swap curves | **1. Wrong ERC-20 storage slot computation (`:52`):** `keccak(Web3.to_bytes(hexstr=fake_address) + Web3.to_bytes(slot_index))` concatenates a 20-byte address and 1-byte `0x02` instead of ABI-encoding two 32-byte words (`abi.encode(address, uint256(2))`). Writes to a garbage storage slot!<br>**2. ETH/DAI confusion (`:58`):** Comment says `1000 DAI` while calling `evm.set_balance(fake_address, 1000e18)` (setting 1000 native ETH).<br>**3. Hardcoded public RPC (`https://eth.merkle.io`)** and wall-clock `int(time.time())` instead of pinned block hash. |

---

## 2. Specific Technical Anti-Patterns to Ban in Our Router

1. **Never equate input and output variables across a token-converting edge.** Every pool `p` must have distinct input vector `Δ_p ∈ R_+^{n_p}` (in pool input token units) and output vector `Λ_p ∈ R_+^{n_p}` (in pool output token units), linked by the pool's physical trading invariant.
2. **Never use continuous smooth curves starting at `(0, 0)` to model EVM gas.** EVM execution cost per pool hop is `g_p · z_p + g_tick · (# crossed ticks)` where `z_p ∈ {0, 1}` is a binary activation indicator. Ignoring the fixed cost `g_p · z_p` guarantees economically irrational dust splits.
3. **Never double-count price impact.** If the AMM invariant or piecewise-linear curve already determines exact output `Λ_p(Δ_p)` (including LP fees and curvature), adding a second quadratic penalty `alpha * Δ^2` distorts optimal splits away from the true KKT marginal-price equalization condition.
4. **Never optimize per-user pools independently when routing a portfolio or batch.** Aggregate user flows `Δ_p = Σ_u Δ_{u,p}` first, net opposing internal user flows (CoW / portfolio netting at zero AMM fee!), and only route the net residual through onchain pools — then enforce each child position's minimum output constraint deterministically.
5. **Never rely on `f64` solver outputs as final execution calldata.** Continuous conic solvers run in IEEE-754 `f64` with tolerances `~1e-8`; their output is a **candidate split proposal** that must be quantized to exact checked `U256` base units and verified by **exact local REVM simulation** before approval (per `hcl-parser-inline` architecture invariants 3, 5, and 6).

---

## 3. Recommended Mathematical Architecture for Our Convex Multi-Hop Gas-Aware Router

What **should** `@defi-routing-lead` build instead, using **pure Rust `clarabel`** (zero Python, zero `dyn`, MIT/Apache-2.0)?

### 3.1 Exact CFMM Conic Formulation (Angeris, Agrawal, Evans, Chitra, Boyd 2022)

Given a token universe `T` (indexed by `AssetId`, never symbol), a set of indexed pools `P`, and net desired trade / portfolio objective:

1. **Variables (in normalized floating-point working scale during solve, quantized to `U256` afterwards):**
   - For each pool `p ∈ P` with token subset `T_p`: input vector `Δ_p ≥ 0` and output vector `Λ_p ≥ 0` (in native token units scaled by `10^{-decimals}` for numerical conditioning).
   - Net trade vector across all pools: `Ψ = Σ_p A_p (Λ_p - Δ_p)` where `A_p` maps local pool tokens to global token indices.
   - Internal portfolio netting happens **automatically and for free** when multiple positions share `Ψ`!
2. **Exact Convex Pool Constraints (native Clarabel cones):**
   - **Uniswap V2 / Constant Product (`x · y ≥ k`):** Exact rotated second-order cone (SOCP)!
     `(x_p + γ_p Δ_{p,0} - Λ_{p,0}) · (y_p + γ_p Δ_{p,1} - Λ_{p,1}) ≥ x_p y_p`
     Equivalently in standard SOCP form: `‖ [2√(x_p y_p), (x'_p - y'_p)] ‖_2 ≤ x'_p + y'_p`. **Exact, zero approximation error!**
   - **Balancer Weighted Pools (`Π_i R_i^{w_i} ≥ k`):** Exact **Power Cone** (`PowerConeT` — natively supported by Clarabel!).
   - **Uniswap V3 / Aerodrome CL / Velodrome CL (Concentrated Liquidity):** Within each initialized tick range `[√P_a, √P_b]`, virtual reserves behave as a bounded constant-product segment `(x_virt + γ Δx)(y_virt - Δy) ≥ L^2` with `Δy ≤ y_real_in_tick`. Either decompose active liquidity into exact bounded SOCP segments per tick range (convex because marginal price is monotonically decreasing across ticks!) or use exact upper-envelope piecewise-linear concave hypograph inequalities `Λ_p ≤ a_k Δ_p + b_k` sampled at initialized tick boundaries (zero SOS2 needed because the true CLMM output function is concave and objective maximizes output!).
   - **Curve StableSwap / CryptoSwap & ERC-4626 / Pendle SY/PT:** Exact tangent-plane hypograph cuts (`Λ_p ≤ f(x_k) + f'(x_k)(Δ_p - x_k)`) from the exact concave invariant (iteratively refined via cutting-plane / Frank-Wolfe if needed, bounded to 2–3 iterations).
3. **Gas-Aware Discrete Hop Selection (Solving the Non-Convex Fixed Gas Step):**
   - Step 1 (**Graph pruning & candidate route generation**): Given a pool index (e.g., Top-50 protocols on Mainnet/Base), prune to the top-`K` liquid pools touching the source/target/bridge-hub tokens (`WETH`, `USDC`, `USDT`, `DAI`, `wstETH`, `cbBTC`, etc.) — typically `|P_cand| ≤ 15–30`.
   - Step 2 (**Continuous relaxation + sparsity/gas outer loop**): Solve the fast Clarabel SOCP/LP relaxation (sub-millisecond for `< 100` variables) with linearized gas penalty; drop dust edges below minimum economical threshold; run bounded branch-and-bound / beam search over active hop count `k ∈ {1, 2, 3, 4}` (subtracting exact fixed gas `gas_price * Σ_{p ∈ S} g_p` converted to base asset for each active pool subset `S`).
   - Step 3 (**Exact Integer Quantization & REVM Verification**): Quantize the top-`M` candidate splits to exact checked `U256` amounts, lower into execution calldata (or Weiroll/Makina), and simulate the **exact lowered artifact** locally in REVM 42 (`EthEvmFactory` / `BaseEvmFactory`) to measure true gas, L1 data fee (on Base), and exact post-state token deltas.

### 3.2 Clarabel Crate Verification Note
- `clarabel` (current crates.io `0.9`–`0.11` series) is pure Rust, Apache-2.0 licensed (compatible with `hcl-parser-inline`'s `deny.toml` allow list!), supports LP, QP, SOCP, Exponential Cone, and Power Cone (`NonnegativeConeT`, `ZeroConeT`, `SecondOrderConeT`, `PowerConeT`), and requires **no C/Fortran BLAS** in default mode.
- Must be qualified inside `compat/` under our `deny.toml`, `cargo xtask no-dyn` (dependency inventory), and 1-vCPU benchmark envelope before integrating into the planner crate.
