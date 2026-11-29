# State-of-the-Art DeFi Auto-Compounding, Yield-Directed Rebalancing & Off-Chain Versioned Policy Economics

> **Status:** Research Synthesis & Quantitative Reference (2026-11-29)
>
> **Companion Implementation Specification:** [SPEC-12 — Versioned Off-Chain Policy & Auto-Compounding Protocol](../specs/12-versioned-policy-and-autocompounding.md) · [ADR-027](../adr/027-versioned-offchain-policy-protocol.md)
>
> **Scope:** Synthesizes four independent research tracks — (1) Quantitative Market Microstructure & Mathematical Foundations, (2) 2024–2026 Production DeFi Protocol & Keeper Survey, (3) Capital Efficiency, Dust/Gas, Tax-Lot & Adversarial Risk Economics, and (4) Off-Chain Versioned Protocol Architecture grounded in `hcl-position-manager` (`hpm`).

---

## Executive Synthesis: Core Mathematical & Architectural Laws

1. **Zero-Sell Cashflow-Directed Rebalancing Beats Naive Self-Compounding:** Routing pooled reward emissions (`AERO`, `WELL`, `MORPHO`) strictly into the top-$k$ underweight portfolio legs (`underweight_rebalance`) reduces $\ell_1$ portfolio drift by a multiplier of $1 + \frac{2 W^*_{\text{over}}}{L_1^{\text{pre}}}$ (often **$10\times\text{–}25\times$ faster** than proportional compounding), eliminates **100%** of avoidable forced-sale capital-gains tax (`24–77 bps/yr` pure after-tax alpha on a `$1M` Base portfolio under 2025+ IRS wallet-by-wallet rules), and avoids **13%–33%** CLMM ratio-mismatch stranded residuals whenever the underweight target is a single-sided lending vault (Morpho / Moonwell / Aave).
2. **Base L2 vs. Ethereum Mainnet Fee Chasm (`25×–1,250×`):** Under Base post-Fjord/Jovian pricing (`0.02 gwei` L2, `2 gwei` L1, `0.01 gwei` blob), a full `claim + swap + Morpho deposit` rebalance costs **`~$0.022`** (99.4% L2 execution, 0.6% FastLZ L1 DA) vs. **`$5.40–$27.00`** on Mainnet (`5–25 gwei`). Minimum viable compounding principal drops by **`~500×`** on Base (`$16.40` vs. `$8,200` at 5% APR).
3. **Optimal Harvest Laws Must Respect AMM Curvature, Hyper-APR Concavity & IRM Kinks:**
   - Pure fixed-gas steady-state threshold $R^*_{\text{gross}} = \frac{\sqrt{2 P c}}{1-\phi}$ is **invariant to APR $r$**; with constant-product/CLMM price impact (depth $D$), whale clips saturate at $R^*_{\text{gross, AMM}} \to \sqrt{c D / \eta}$ **independent of principal $P$**.
   - Above **$392.15\%$ APR** ($x_c = -\frac{2}{W_{-1}(-2 e^{-2})} - 1 \approx 3.92155$), discrete terminal wealth $W(N)$ loses global concavity (S-shaped); myopic $W(2) < W(1)$ checks falsely reject profitable high-frequency compounding.
   - On kinked lending IRMs (Aave v3, Moonwell, Morpho `AdaptiveCurveIRM`), marginal portfolio yield jumps **upward** across $S_{\text{kink}}$; per Baude–Danos–El Khalloufi (2026), pushing utilization exactly to $u_{\text{opt}}$ is **never lender-optimal**, and Morpho's `AdaptiveCurveIRM` decays `rateAtTarget` exponentially below `90%` utilization.
4. **Opportunistic `on_execution` Piggybacking Follows an Exact Lambert $W_0$ Law:** When operator transactions arrive at rate $\lambda_{\text{tx}}$ and piggybacking costs marginal gas $c_m < c_s$, the optimal piggyback threshold for rare transactions is $R^*_{\text{pb}} \approx \frac{c_m}{2 c_s} R^*_s \ll \sqrt{2 P c_m}$ (**`6.2×` lower** than naive $\sqrt{2 P c_m}$), because piggybacking delays the expensive future standalone harvest.
5. **Content-Addressed Off-Chain Versioned Policies Beat Pooled Vaults & Opaque Bots:** Extending `ADR-025` with SHA-256-pinned declarative HCL policies (`policies/manifest.toml` + `hpm.lock.toml`) gives deterministic replayability at any historical block, cross-position CoW netting, zero wrapper custody tax (`2%–10%` protocol fees eliminated), and optional least-privilege Safe `Zodiac Roles v2` / `ERC-7579 Smart Sessions` compilation without breaking zero-custody (`INV-CLI-06`).

---

## 1. Quantitative Market Microstructure & Mathematical Foundations

### 1.1 Exact On-Chain Friction Decomposition

All monetary quantities are expressed in the strategy's explicit `base_currency: AssetId` using deterministic zero-float `U256` integer arithmetic (`Rounding::Down` for rewards/yields, `Rounding::Up` for gas, fees, slippage, and stopping thresholds):

1. **Fixed Execution + L1 Data Availability + Operator Cost ($c > 0$):**
   - **Ethereum Mainnet (`chain_id = 1`, Osaka / BPO2, EIP-7825 `16,777,216` gas cap):**
     $$c_{\text{L1}} = \text{conv}_{\text{base}}^{\uparrow}\!\left(g_{\text{exec}} \cdot \min(\text{maxFee},\, b_{\text{L1}} + p_{\text{prio}})\right)$$
   - **Base / OP-Stack Post-Fjord, Isthmus & Jovian (`chain_id = 8453`, matching `crates/hpm-sim/src/chain_rules.rs`):**
     $$c_{\text{OP}} = \text{conv}_{\text{base}}^{\uparrow}\!\left(g_{\text{L2}} \cdot (b_{\text{L2}} + p_{\text{prio}}) + F_{\text{L1DA}}(\text{tx}) + F_{\text{op}}(g_{\text{L2}})\right)$$
     where the **Fjord FastLZ L1 DA Fee** is:
     $$F_{\text{L1DA}}(\text{tx}) = \left\lfloor \frac{\max\!\left(10^8,\; -42{,}585{,}600 + 836{,}500 \cdot \text{fastlzSize}(\text{signedTxBytes})\right) \cdot \left(16 \cdot \text{baseFeeScalar} \cdot b_{\text{L1}} + \text{blobBaseFeeScalar} \cdot b_{\text{blob}}\right)}{10^{12}} \right\rfloor$$
     and the **Jovian Operator Fee** is $F_{\text{op}}^{\text{Jovian}}(g_{\text{L2}}) = g_{\text{L2}} \cdot \text{operatorFeeScalar} \cdot 100 + \text{operatorFeeConstant}$.
2. **Proportional Friction ($\phi \in [0, 1)$, retention $\eta = 1 - \phi$):**
   $\eta = (1 - f_{\text{swap}})(1 - f_{\text{perf}})(1 - f_{\text{dep}})$. Distinguish baseline exit friction $\phi$ (paid on external reward tokens whether sold now or at exit) from **incremental compounding round-trip friction** $\phi_{\text{inc}}$ (paid *only* upon reinvestment).
3. **Nonlinear AMM Price Impact ($\Delta p(q) \propto q^\alpha$, cost $\kappa q^{1+\alpha}$, $\alpha \in (0, 1]$):**
   Constant-product and single-tick CLMM pools satisfy $\text{out}(q) = \frac{\eta q}{1 + q / D} \approx \eta q - \frac{\eta}{D} q^2$ ($\alpha = 1, \kappa = \eta / D$); fragmented multi-tick books scale empirically with $\alpha \in [1/2, 1]$.

### 1.2 Exact Discrete Compounding, Concavity & Hyper-APR Inflection

Let initial principal be $P_0 > 0$, post-proportional-fee APR be $\tilde{r} = \eta r$, horizon $T > 0$, and $x = \tilde{r} T$. For $N \ge 1$ equally spaced cycles ($N = 1$ means no intermediate compounding):

- **Self-Funded Gas (deducted from vault/rewards each cycle):**
  $$W_{\text{exact}}(N) = \left(P_0 - \frac{c N}{x}\right)\left(1 + \frac{x}{N}\right)^N + \frac{c N}{x}$$
- **External Gas Wallet:**
  $$W_{\text{ext}}(N) = P_0 \left(1 + \frac{x}{N}\right)^N - N c$$

**Theorem 1.1 (Exact Concavity & Hyper-APR Inflection):** Let $f(N) = (1 + x/N)^N$. Then $f''(N) < 0$ for all $N \ge 1$ if and only if $x \le x_c$, where:
$$\ln(1 + x_c) = \frac{2 x_c}{1 + x_c} \iff x_c = -\frac{2}{W_{-1}(-2 e^{-2})} - 1 \approx 3.9215536 \quad (392.15\% \text{ APR at } T = 1\text{ yr})$$
- For $x \le 3.92155$, $W(N)$ is **strictly concave** on $[1, \infty)$: binary search on $\Delta W(N) > 0$ finds the unique global integer optimum in $\le 14$ steps.
- For $x > 3.92155$ (early emission incentives), $W(N)$ is S-shaped (convex on $[1, N_{\text{infl}})$, strictly concave on $[N_{\text{infl}}, \infty)$ with $N_{\text{infl}} \le \lceil x / x_c \rceil$). Optimizers MUST maximize over $[N_{\text{infl}}, N_{\max}]$ and compare against $W(1)$.

### 1.3 Optimal Harvest Thresholds, AMM Duality & Strict Negative-EV Gates

Minimizing steady-state annualized drag $J_{\text{AMM}}(\tau) = \frac{c}{\tau} + \kappa(P r)^{1+\alpha}\tau^\alpha + \frac{1}{2} P \tilde{r}^2 \tau$:
- **Pure Fixed-Gas Limit ($\kappa = 0$):**
  $$\tau^* = \frac{1}{\tilde{r}}\sqrt{\frac{2 c}{P}}, \qquad n^* = \tilde{r}\sqrt{\frac{P}{2 c}}, \qquad R^*_{\text{net}} = \sqrt{2 P c}, \qquad R^*_{\text{gross}} = \frac{\sqrt{2 P c}}{1 - \phi}$$
  Total drag versus frictionless continuous compounding splits **50/50** between gas and discretization loss ($\Delta_{\text{total}}(N^*) \approx 2 N^* c$); missing $N^*$ by $2\times$ adds only $25\%$ relative drag.
- **Joint Fixed Gas + Constant-Product / Single-Tick AMM Impact ($\alpha = 1, \kappa = \eta / D$):**
  $$n^*_{\text{AMM}} = r \eta \sqrt{\frac{P}{2 c}\left(1 + \frac{2 P}{\eta D}\right)}, \qquad R^*_{\text{gross, AMM}} = \frac{1}{\eta}\sqrt{\frac{2 P c}{1 + \frac{2 P}{\eta D}}} \xrightarrow{P \gg D} \sqrt{\frac{c D}{\eta}}$$
  Thinner pool depth $D$ **increases** optimal harvest frequency $n^*$ (splitting clips reduces quadratic slippage by $1/n$ as arbitrageurs replenish depth between harvests).
- **Stochastic Volatile Emissions ($\mu_R < 0, \sigma_R > 0$):** Negative emission drift $-\mu_R$ lowers the threshold to $R^*_{\text{drift}} = \sqrt{\frac{2 P c}{\eta^2 + (-\mu_R)/r}}$, while variance adds a cubic-in-$\tau$ penalty $\frac{1}{6}\gamma\sigma_R^2 P r^2 \tau^2$ capping unhedged inventory.
- **Fail-Closed Negative-EV Stopping Gates (`should_compound = false`):**
  1. Incremental proportional friction gate: $\Delta T \le \frac{-\ln(1 - \phi_{\text{inc}})}{\tilde{r}} \implies \texttt{false}$ ($\forall R, c$).
  2. Finite-horizon reward break-even floor: $R \le \frac{c e^{\tilde{r}\Delta T}}{\eta_{\text{inc}} e^{\tilde{r}\Delta T} - 1} \implies \texttt{false}$.
  3. Global zero-compound principal floor ($x \le x_c$): $P_0 \le \frac{4 c (1 + \tilde{r}\Delta T / 2)}{(\tilde{r}\Delta T)^2} \implies N^* = 1$.
  4. Hard fee-drag guard: $R < \frac{C_{\text{tx}}}{\text{max\_fee\_drag\_bps} / 10{,}000} \implies \texttt{defer}$.

### 1.4 Cashflow-Directed Zero-Sell Rebalancing & Nonlinear IRM/CLMM Water-Filling

For an $m$-leg portfolio with values $v_i$, NAV $V = \sum v_i$, target weights $w_i^*$, and net harvest cashflow $Y > 0$, define post-inflow deficits $d_i = w_i^*(V + Y) - v_i$:

- **Zero-Drift Reachability:** Exact zero drift ($w' = w^*$) is achieved with **zero sells** iff $\frac{Y}{V} \ge \max_i\left(\frac{w_i}{w_i^*} - 1\right)$.
- **Exact $\ell_1$ Drift-Reduction Multiplier:** Letting $S_{\text{over}} = \{i : v_i > w_i^*(V+Y)\}$ and $W^*_{\text{over}} = \sum_{i \in S_{\text{over}}} w_i^*$:
  $$\frac{\Delta L_1^{\text{directed}}}{\Delta L_1^{\text{proportional}}} = 1 + \frac{2 W^*_{\text{over}}}{L_1^{\text{pre}}}$$
  At $5\%$ $\ell_1$ drift with $W^*_{\text{over}} = 0.50$, zero-sell cashflow routing shrinks drift **$21\times$ faster** than proportional compounding, keeping weights inside the Leland (1999) / Donohue–Yip (2003) no-trade region $\delta_{\text{NT}}^{\text{prop}} \propto \phi^{1/3}$ without triggering double-leg sell/buy slippage or taxable realization.
- **Exact $O(m \log m)$ Water-Filling (Zero-Float `U256`):** Minimizing weighted quadratic tracking error yields $u_i^*(\nu^*) = \max(0, d_i - \nu^*\omega_i)$ with $\sum u_i^* = Y$ (with full covariance $\Sigma$ solved in $< 1\text{ ms}$ via `hpm-routing`'s pure-Rust `clarabel` QP solver).
- **Nonlinear Lending IRM Dilution (Aave v3 / Moonwell / Morpho `AdaptiveCurveIRM`):**
  For piecewise-linear borrow curve $r_{\text{borrow}}(u) = \alpha_k + \beta_k u$, reserve factor $\rho$, utilization $u = B/S$, and our post-deposit pool share $\theta = (P_i + \Delta P_i)/S$:
  $$\text{MR}_i(S) = (1 - \rho)\left[\alpha_k u (1 - \theta) + \beta_k u^2 (1 - 2\theta)\right]$$
  1. When $\theta > 50\%$ and $\alpha_1 \approx 0$, **marginal yield turns strictly negative** (adding capital destroys total dollar yield).
  2. Across the utilization kink $S_{\text{kink}} = B/u_{\text{opt}}$, $\text{MR}_i(S)$ jumps **upward** by $\theta_{\text{kink}}(1-\rho)u_{\text{opt}}^2(\beta_2 - \beta_1) > 0$: pushing a lending pool exactly to $u_{\text{opt}}$ is **never lender-optimal** (Baude, Danos & El Khalloufi 2026). Enumerating above-kink regimes ($2^{m_{\text{above}}}$) + 1D KKT water-filling yields the exact global optimum in `< 1 ms`.
  3. On Morpho Blue's `AdaptiveCurveIRM` ($u_T = 90\%, k_p = 50/\text{yr}$), pushing utilization below $90\%$ triggers exponential decay of `rateAtTarget` ($85\%$ utilization halves yield in $\sim 91\text{ days}$).

### 1.5 CLMM LVR, Zero-Dust Asymmetric Swap Quadratic & Out-of-Range Dominance

- **LVR & Block-Time Attenuation:** On symmetric geometric range $[P/k, k P]$, instantaneous frictionless LVR is $\text{LVR}_{\text{rate}}(k) = \frac{\sigma^2}{8}\frac{\sqrt{k}}{\sqrt{k}-1}$ (Milionis et al. 2022). Faster Base block times (`2s` / `200ms` Flashblocks vs. Mainnet `12s`) raise $\xi = f/(\sigma\sqrt{\Delta t_{\text{block}}})$ by $2.45\times\text{–}7.75\times$, cutting realized arbitrage loss by $20\text{–}70\%$ (Milionis et al. 2023; Fritsch & Canidio 2024).
- **Aerodrome Slipstream Staked Gauge Asymmetry:** Staked Slipstream NFTs forfeit **100% of swap fees** to `veAERO` voters and earn strictly `AERO` emissions. Reinvesting into a staked gauge is positive-EV iff $\text{APR}_{\text{AERO}} > \overline{\text{ARB}} + r_{\text{lending, alt}}$.
- **Exact Zero-Dust Self-Pool Quadratic:** For active tick range $[s_a, s_b]$ around $s_0 = \sqrt{P}$ with pool liquidity $L_p$ and fee retention $\gamma = 1 - f$, parameterizing directly by post-swap $s = \sqrt{P'}$ solves an exact quadratic $a s^2 + b s + c = 0$ in `U256` (`isqrt_u256`) with zero leftover dust (falling back to $\le 40$-step integer bisection across tick boundaries).
- **Out-of-Range Dominance:** Compounding single-sided into an out-of-range CLMM tick earns `0%` carry (and with adverse drift has infinite expected re-entry time $\mathbb{E}[\tau_{\text{re-enter}}] = \infty$). Diverting rewards to an always-active lending vault dominates whenever $p_{\text{in}}\cdot\text{APR}_{\text{net}}^{\text{CLMM}} < \text{MR}_{\text{lend}}$.

### 1.6 Opportunistic `on_execution` Piggybacking (Lambert $W_0$ Law) & Top-$k$ Subset Selection

- **Exact Dual-Threshold Law:** With primary operator tx arrival rate $\lambda_{\text{tx}}$, standalone cost $c_s$, and marginal piggyback cost $c_m < c_s$ (typically $0.10\times\text{–}0.55\times c_s$ due to shared base tx gas, warm EIP-2929 slots, FastLZ address compression, and `hpm-flow` Pass 2 CoW netting), let $\Delta = \frac{\lambda_{\text{tx}}^2(c_s - c_m)}{P\tilde{r}^2}$ and $z^* = 1 + W_0(-e^{-(1+\Delta)}) \in [0, 1)$:
  $$R_{\text{eff}} = \sqrt{2 P c_m + \left(\frac{P\tilde{r} z^*}{\lambda_{\text{tx}}}\right)^2}, \qquad R^*_{\text{piggyback}} = R_{\text{eff}} - \frac{P\tilde{r} z^*}{\lambda_{\text{tx}}}, \qquad R^*_{\text{standalone}} = R_{\text{eff}} + \frac{\lambda_{\text{tx}}}{\tilde{r}}(c_s - c_m)$$
  In the rare-piggyback limit ($\lambda_{\text{tx}} \to 0^+$), $R^*_{\text{piggyback}} \to R^*_s\left(1 - \sqrt{1 - c_m/c_s}\right) \approx \frac{c_m}{2 c_s} R^*_s \ll \sqrt{2 P c_m}$ (`$45.90` vs. naive `$282.84` on `$100k` at `$4` standalone / `$0.40` piggyback).
- **Submodular Top-$k$ Recipient Selection:** Because separable concave benefit $G(S)$ over $\sum_{j \in S} u_j = Y$ is monotone submodular ($M^\natural$-concave), subtracting modular per-leg deposit costs $\sum_{j \in S} c_{\text{dep}, j}$ is solved cleanly via forward-greedy + backward dust-pruning (mirroring `hpm-routing/src/gas.rs`). For small/medium harvests ($Y \le d_{(1)} - d_{(2)}$), **$k^* = 1$ is strictly optimal**, routing 100% into the single highest-priority leg.

---

## 2. Production DeFi Protocol & Keeper Survey (2024–2026)

| Protocol / Stack | Custody Model | Trigger & Cadence | Profitability / Hysteresis Guard | Swap & MEV Defense | Safety Invariants | `hpm` Disposition |
|---|---|---|---|---|---|---|
| **Beefy v7 + CLM (`Cowllector`)** | Pooled ERC-20/CLM vaults | Off-chain bot + Gelato `moveTicks()` (~6h) | 24h liveness heartbeat; `gasThrottle`; `callFee` | `BeefySwapper`; **no-swap dual-position CLM** (`Main` 50/50 + `Alt` 1-tick single-sided) | `twapInterval` + `maxTickDeviation` (`onlyCalmPeriods`) | **ADOPT** calm-period TWAP + multi-reward loop; **ADAPT** dual-position no-swap |
| **Yearn v3 (`TokenizedStrategy` + `DebtAllocator`)** | Standalone ERC-4626 + multi-strategy vaults | Keepers polling `CommonReportTrigger`, `tendTrigger`, `shouldUpdateDebt` | `minimumChange`, `minimumWait`, `maxAcceptableBaseFee`, `maxDebtUpdateLoss` | `CowSwapper` / `TradeFactory` / permissionless `kickAuction` (`minAmountToSell`) | `BaseHealthCheck` (`profitLimitRatio`/`lossLimitRatio`); 10d profit unlock | **ADOPT** `report`/`tend` split, hysteresis gates, health bounds; **REJECT** pooled share streaming |
| **vfat `Sickle` (Aerodrome Slipstream Base)** | Self-custodial per-user minimal smart wallet | Approved keepers (`compoundFor`, `multiCompound`, `rebalance`, `dust`) | Per-NFT opt-in registry; **`bufferTicksBelow/Above`** (supports negative pre-emptive buffers) | Multi-DEX zap + explicit `dust` deposit/sweep paths | Dual-layer check (automator bitmask + owner opt-in); `ShiftMath` | **ADOPT** negative tick buffers, multi-position batching, explicit dust sweeps |
| **Revert (`Compoundor` / `Auto-Range`)** | NFT escrow (`Compoundor`) or non-custodial approval (`AutoRange`) | Permissionless bots / keepers | `compounderReward > gas`; `minSwapAmount` | Pool swap (`V3Utils`) / 0x (`AutoRange`); `accountBalances` leftover ledger | `twapSeconds` + `maxTwapDeviation`; `maxReward` cap | **ADOPT** TWAP tick guard + residual carry-over; **REJECT** NFT escrow & 2% tax |
| **Morpho MetaMorpho v1.1 / Vaults V2 + `PublicAllocator`** | ERC-4626 vaults + universal V2 `Adapter` | Curator bots + permissionless JIT `PublicAllocator.reallocateTo` | Marginal rate equalization; `AdaptiveCurveIRM` 90% kink; idle liquidity buffer | Single-asset; external `MORPHO`/`WELL`/`OP` via URD/Merkl | ID-based `absoluteCap`/`relativeCap`, `maxRate`, timelock-free `Sentinel` | **ADOPT** kink + `maxRate` guards, multi-dim caps, idle buffer |
| **Euler v2 (`EVK`/`EVC` + `EulerEarn`)** | Isolated ERC-4626 vaults linked by immutable `EVC` | `SupplyQueue`/`WithdrawQueue` + `FeeFlow` Dutch auctions | Queue caps + EVC end-of-batch solvency check | Continuous Dutch auction (no AMM dumping) | Atomic end-of-batch collateral/solvency verification | **ADOPT** end-of-batch solvency check & auction/CoW liquidation |
| **CoW (`Milkman` / `Hooks`) + `Zodiac Roles v2` / `ERC-7579`** | Safe multisig (`Zodiac Roles`) or Modular Smart Account / EIP-7702 (`Smart Sessions`) | Keepers via `execTransactionWithRole` or Session Keys $\to$ CoW solvers | **Milkman** dynamic `priceChecker` (no stale static `minOut` on delayed signing!) | Uniform clearing-price batch auctions (live on Mainnet, Arbitrum, **Base**) + `HooksTrampoline` | Target+selector+param allowlist, `c.avatar`, `c.withinAllowance` | **ADOPT** least-privilege policy compiler (`zodiac-roles-v2` / `erc7579`) + Milkman/CoW lowering |

---

## 3. Capital Efficiency, Dust/Gas, Tax-Lot & Adversarial Risk Economics

### 3.1 Trigger × Routing Scope Decision Matrix

Legend: **★ SOTA / Optimal** · **✓ Viable** · **△ Suboptimal** · **✗ Anti-Pattern**

| Trigger \ Scope | `per_position` | `protocol_pooled` | `portfolio_proportional` | `underweight_rebalance` *(Zero-Sell)* | `marginal_apy_waterfill` | `treasury_reserve_sink` |
|---|---|---|---|---|---|---|
| **`manual`** | △ High gas/tax | ✓ Single-protocol harvest | ✓ Large infrequent cycles | **★ Optimal** periodic maintenance | ✓ Tactical rotation | **★ Optimal** treasury/tax sweep |
| **`on_execution` piggyback** | ✓ Only if already touching that CLMM NFT | **★ Optimal** same-protocol free claim | △ Adds extra unrelated deposits | **★ Optimal** (Pass 2 CoW netting!) | ✓ Strong if routing via base | **★ Optimal** on withdrawal/de-risk |
| **`threshold_optimal`** | △ Only large single vaults / Base `>$50k` | ✓ Multi-gauge Aerodrome/Curve | △ Splits small harvests into dust | **★ Primary SOTA Default** (`10/50/40` & 500-pos fleets) | **★ SOTA Default** for yield vaults w/ risk caps | ✓ Cash-yield / tax withholding |
| **`epoch_window`** | ✗ Crowded `00:00 UTC` swaps + CLMM drift | ✓ Only w/ randomized jitter (`+15m..+4h`) | ✗ Over-trades at epoch peak vol | **★ Optimal** (jittered) for Thu `00:00 UTC` Aero flip + Merkl | ✓ Post-epoch new gauge APR leader | ✓ Weekly DAO revenue sweep |
| **`drift_triggered`** | ✗ Worsens drift on high-APR leg | ✗ Ignores cross-protocol drift | △ Dilutes drift cure across overweight | **★ Optimal** (apply emissions first, sell principal only for excess) | △ Can fight weight targets | ✓ De-risking excess volatile exposure |
| **`health_factor_triggered`** | ✗ Dangerous | ✗ Misallocates rescue funds | ✗ Wastes rescue funds | △ Coincidental only | ✗ Fatal during liquidation risk | **★ Hard Override** (`100%` to `repay` / collateral `supply`) |

### 3.2 Base L2 vs. Ethereum Mainnet Cost & Optimal Cadence Benchmarks (`ETH = $3,000`)

Reference `$100k` portfolio (`10%` Aero CL @ `25%` AERO, `50%` Morpho USDC @ `7%` native + `2%` Merkl, `40%` Moonwell/Aave @ `5%` native + `3%` WELL; total claimable $a = \$4{,}700/\text{yr}$, pool depth $D = \$5\text{M}$):

| Scenario | $C_{\text{tx}}$ | Optimal $H^*$ | Fee-Drag Floor (`50 bps`) | Cadence $\Delta t^*$ ($n^*$/yr) | Annual Gas | Net Compounding Alpha / yr |
|---|---:|---:|---:|---:|---:|---:|
| **Base Typical** (`0.02g` L2 / `2g` L1) — `$10k` Aero CL $\to$ Morpho | `$0.022` | `$34.86` | `$4.40` | `5.1 d` (`71.7×`) | `$1.58` | `$109.35` |
| **Base Typical** — `$100k` Pooled Portfolio Rebalance | **`$0.057`** | **`$76.76`** | `$11.40` | **`6.0 d` (`61.2×`)** | **`$3.49`** | **`$204.56`** |
| **Base Spike** (`0.20g` L2 / `25g` L1 / `10g` blob) — `$100k` Pooled | `$0.50` | `$227.34` | `$100.00` | `17.7 d` (`20.7×`) | `$10.34` | `$190.93` |
| **Mainnet 5 gwei** — `$100k` Pooled $\to$ Morpho | `$5.40` | `$747.11` | **`$1,080.00`** | `58.0 d` (`6.3×`) | `$33.97` | `$143.91` |
| **Mainnet 25 gwei** — `$100k` Pooled $\to$ Morpho | `$27.00` | `$1,670.58` | **`$5,400.00`** | `129.7 d` (`2.8×`) | `$75.96` | `$60.36` |
| **Base Typical** — `$10M` Institutional 50-Pos Batch | `$0.29` | `$1,217.18` | `$58.00` | `0.9 d` (`386×`) | `$111.98` | **`$20,983/yr`** |

**CLMM Ratio-Mismatch Residual Trap (`$1,000` `increaseLiquidity`, exact Q64.96 math):** A `±1%` (`2%` width) range strands **`13.13%`** (`$131`) on a `15 bps` price drift and **`23.21%`** (`$232`) on a `30 bps` drift — vs. **`0.00%`** when compounding via `underweight_rebalance` into Morpho/Moonwell/Aave USDC!

**500-Position Institutional Chunking:** Because `Weiroll` caps state at `127` slots (`E4008`) and Base Azul / Mainnet Osaka enforce EIP-7825 (`16,777,216` gas/tx), 500-position fleets partition cleanly into **Stage A** ($M$ claim-collection waves of `~25–35` positions each, skipping sub-dust gauges) $\to$ **Stage B** (`1` unified `hpm-routing` convex swap + `1–4` top-$k$ underweight deposits + `HpmPostConditionGuard`).

### 3.3 Tax-Lot Accounting (`IRS Rev. Rul. 2023-14` & `Rev. Proc. 2024-28`) & `hpm-accounting` Gap

- **Ordinary Income vs. Capital Gains:** Claiming `AERO`/`WELL`/`MORPHO` establishes dominion and control and realizes ordinary income at canonical claim-block FMV regardless of routing. However, on a `$1M` Base `10/50/40` portfolio where ETH rallies `+50%`, `per_position` self-compounding forces a `$35,027` principal sale of appreciated Aero CL LP — triggering **`$2,378–$7,669/yr`** in capital-gains tax under `FIFO` (`$681–$1,412/yr` even under contemporaneous `SpecificId`), whereas **`underweight_rebalance` realizes `$0` capital gains** (`24–77 bps/yr` pure after-tax alpha) and creates `0` micro-lots on the CLMM NFT.
- **Concrete Codebase Accounting Gap (`crates/hpm-accounting/src/ledger.rs:435–445`):** `LotLedger::verify_pnl_conservation()` currently omits `cumulative_ordinary_income_base`, causing conservation failure whenever `CashFlowKind::YieldOrIncentiveClaim` records FMV cost basis (`cost_base > 0`, `ext_cf = 0`). Fix specified in [SPEC-12 §5.1](../specs/12-versioned-policy-and-autocompounding.md):
  $$\text{NAV}_M - \text{NAV}_0 - \text{CF}_{\text{ext}} = \text{OrdinaryIncome}_{\text{claimed}} + \text{RealizedCapPnL} + \text{UnrealizedCapPnL}$$
  Plus wallet-by-wallet `(Chain, OwnerAddress, AssetId)` container indexing (`Rev. Proc. 2024-28`) and native ETH gas disposal tracking (`CashFlowKind::FeeOrGasPayment`).

### 3.4 Adversarial Risks, MEV & Mandatory Circuit Breakers

- **L1 vs. L2 MEV:** Ethereum Mainnet requires **Private RPC / Flashbots BuilderNet / MEV-Share / CoW Protocol** for swaps `> $500`. Base lacks a public mempool (private sequencer + `200ms` Flashblocks), eliminating naive sandwiches **but** remaining vulnerable to **epoch-boundary cron anticipation** (Aerodrome Thu `00:00 UTC`), PGA priority-fee ordering, and `sqrtPriceX96` spot manipulation before predictable compounders.
- **Six Mandatory Mitigations:** (1) Randomized schedule jitter (`+15m..+4h` post epoch flip) + `threshold_optimal`; (2) On-chain `ClmmTwapCheck` (`|spotTick - twapTick| <= maxTickDeviation`) & `ClmmLiquidityFloorCheck`; (3) Per-reward allowlist + REVM `HiddenTransferTax` check + `RoaringBitmap` liquidity-tier pool filter; (4) Dual oracle + TWAP verification + Base L2 Sequencer Uptime check (`Known::Stale` blocks fail-closed); (5) Post-epoch Aerodrome gauge vote audit (detecting dead gauges where staked NFTs earn `0%` fees and `0` `AERO`); (6) Strict `cooldown_secs` + exponential revert backoff + `Erc4626ShareRateCheck` + `MorphoHealthCheck` inside immutable `HpmPostConditionGuard.sol`.

---

## 4. Primary References & Codebase Anchors

### Peer-Reviewed & Preprint Literature
1. Milionis, Moallemi, Roughgarden & Zhang (2022–2026), *Automated Market Making and Loss-Versus-Rebalancing*, [arXiv:2208.06046](https://arxiv.org/abs/2208.06046).
2. Milionis, Moallemi & Roughgarden (2023–2025), *Automated Market Making and Arbitrage Profits in the Presence of Fees*, FC 2024, [arXiv:2305.14604](https://arxiv.org/abs/2305.14604).
3. Fritsch & Canidio (2024), *Measuring Arbitrage Losses and Profitability of AMM Liquidity*, WWW 2024, [arXiv:2404.05803](https://arxiv.org/abs/2404.05803).
4. Canidio & Fritsch (2023), *Arbitrageurs' profits, LVR, and sandwich attacks: batch trading as an AMM design response*, [arXiv:2307.02074](https://arxiv.org/abs/2307.02074).
5. Cartea, Drissi & Monga (2023), *Decentralised Finance and Automated Market Making: Predictable Loss and Optimal Liquidity Provision*, SIAM J. Fin. Math., [arXiv:2309.08431](https://arxiv.org/abs/2309.08431).
6. Heimbach, Schertenleib & Wattenhofer (2022), *Risks and Returns of Uniswap v3 Liquidity Providers*, ACM AFT 2022, [arXiv:2205.08904](https://arxiv.org/abs/2205.08904).
7. Fan et al. (2021–2022), *Strategic / Differential Liquidity Provision in Uniswap v3*, [arXiv:2106.12033](https://arxiv.org/abs/2106.12033).
8. Baude, Danos & El Khalloufi (2026), *Capital allocation on decentralized lending platforms*, [arXiv:2608.24206](https://arxiv.org/abs/2608.24206).
9. Angeris, Evans, Chitra & Boyd (2022), *Optimal Routing for Constant Function Market Makers*, [arXiv:2204.05238](https://arxiv.org/abs/2204.05238); Diamandis et al. (2023), [arXiv:2302.04938](https://arxiv.org/abs/2302.04938).
10. Li, Naik, Papanicolaou & Schönleber (2023), *Yield Farming for Liquidity Provision*, [SSRN:4422213](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=4422213).
11. Davis & Norman (1990), *Portfolio Selection with Transaction Costs*, Math. Oper. Res. 15(4); Leland (1999); Donohue & Yip (2003); Boyd et al. (2017), [arXiv:1705.00109](https://arxiv.org/abs/1705.00109).

### Production Protocol & Smart-Contract Specifications
12. OP Stack [Fjord L1 Data Fee](https://github.com/ethereum-optimism/specs/blob/main/specs/protocol/fjord/overview.md) & [Jovian Execution Engine / DA Footprint](https://github.com/ethereum-optimism/specs/blob/main/specs/protocol/jovian/exec-engine.md).
13. Beefy Finance: [cowcentrated-contracts](https://github.com/beefyfinance/cowcentrated-contracts), [beefy-cowllector-v2](https://github.com/beefyfinance/beefy-cowllector-v2), [docs.beefy.finance](https://docs.beefy.finance/).
14. Yearn v3: [tokenized-strategy](https://github.com/yearn/tokenized-strategy), [yearn-vaults-v3](https://github.com/yearn/yearn-vaults-v3), [tokenized-strategy-periphery](https://github.com/yearn/tokenized-strategy-periphery).
15. CLMM Managers: [vfat-io/sickle-public](https://github.com/vfat-io/sickle-public), [revert-finance/compoundor](https://github.com/revert-finance/compoundor), [Aperture-Finance/uniswap-v3-automan](https://github.com/Aperture-Finance/uniswap-v3-automan).
16. Lending Curators: [morpho-org/metamorpho-v1.1](https://github.com/morpho-org/metamorpho-v1.1), [morpho-org/vault-v2](https://github.com/morpho-org/vault-v2), [morpho-org/public-allocator](https://github.com/morpho-org/public-allocator), [morpho-org/morpho-blue-irm](https://github.com/morpho-org/morpho-blue-irm), [docs.euler.finance](https://docs.euler.finance/).
17. Execution, MEV & Scoped Custody: [docs.cow.fi](https://docs.cow.fi/), [charlesndalton/milkman](https://github.com/charlesndalton/milkman), [zodiaceco/zodiac-modifier-roles](https://github.com/zodiaceco/zodiac-modifier-roles), [rhinestonewtf/smart-sessions](https://github.com/rhinestonewtf/smart-sessions), [buildernet.org](https://buildernet.org/).
