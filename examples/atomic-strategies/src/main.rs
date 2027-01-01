use std::{borrow::Cow, env, fs, process::ExitCode};

use hcl_edit::{
    expr::{Expression, TraversalOperator},
    structure::{Block, Body, Structure},
};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asset {
    Weth,
    Usdc,
}

impl Asset {
    const fn label(self) -> &'static str {
        match self {
            Self::Weth => "weth",
            Self::Usdc => "usdc",
        }
    }

    const fn decimals(self) -> u32 {
        match self {
            Self::Weth => 18,
            Self::Usdc => 6,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CompiledPlan {
    mode: u8,
    equity: u128,
    flash_asset: Asset,
    open: [u128; 14],
    close: [u128; 5],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provider {
    AaveSimple,
    MorphoBlue,
}

#[derive(Clone, Copy)]
enum BorrowVal {
    Units(Asset, u128),
    SettleFlash(Asset, u128),
}

type AssetAmt = Option<(Asset, u128)>;

#[derive(Default)]
struct PositionRaw {
    collateral: AssetAmt,
    collateral_floor: AssetAmt,
    borrow: Option<BorrowVal>,
    debt_cap: AssetAmt,
    min_health: Option<u128>,
}

#[derive(Default)]
struct StrategyRaw {
    accounting_asset: Option<Asset>,
    equity: AssetAmt,
    atomic: Option<bool>,
    liquidity: Option<(Option<Provider>, AssetAmt)>,
    aave: Option<PositionRaw>,
    morpho: Option<PositionRaw>,
    yield_sleeve: Option<(AssetAmt, AssetAmt)>,
    cash_reserve: Option<(AssetAmt, AssetAmt)>,
    unwind: Option<[AssetAmt; 4]>,
}

fn compile_to_pretty_json(text: &str) -> Result<String> {
    let mut plans = compile_plans(text)?;
    if !plans.is_sorted_by(|a, b| a.0.as_ref() <= b.0.as_ref()) {
        plans.sort_unstable_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
    }
    format_pretty_json(&plans)
}

fn compile_plans(text: &str) -> Result<Vec<(Cow<'_, str>, CompiledPlan)>> {
    if let Some(plans) = try_compile_plans_fast(text) {
        return Ok(plans);
    }
    compile_plans_hcl_edit(text)
}

fn format_pretty_json(plans: &[(Cow<'_, str>, CompiledPlan)]) -> Result<String> {
    let mut out = String::with_capacity(plans.len().saturating_mul(620).saturating_add(4));
    out.push_str("{\n");
    for (idx, (name, plan)) in plans.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str("  ");
        if name.bytes().all(|b| b >= 0x20 && b != b'"' && b != b'\\') {
            out.push('"');
            out.push_str(name);
            out.push('"');
        } else {
            out.push_str(&serde_json::to_string(name.as_ref()).map_err(|e| e.to_string())?);
        }
        out.push_str(": {\n    \"close\": [\n");
        push_u128_array(&mut out, &plan.close);
        out.push_str("\n    ],\n    \"equity\": \"");
        push_u128(&mut out, plan.equity);
        out.push_str("\",\n    \"flash_asset\": \"");
        out.push_str(plan.flash_asset.label());
        out.push_str("\",\n    \"mode\": ");
        out.push(if plan.mode == 0 { '0' } else { '1' });
        out.push_str(",\n    \"open\": [\n");
        push_u128_array(&mut out, &plan.open);
        out.push_str("\n    ]\n  }");
    }
    out.push_str("\n}");
    Ok(out)
}

fn push_u128_array(out: &mut String, values: &[u128]) {
    for (idx, &val) in values.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str("      \"");
        push_u128(out, val);
        out.push('"');
    }
}

const DIGIT_PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

fn write_pair(buf: &mut [u8; 40], cur: &mut usize, val: u64) {
    let idx = usize::try_from(val).unwrap_or(0).saturating_mul(2);
    *cur = cur.saturating_sub(2);
    if let (Some(d), Some(s)) = (
        buf.get_mut(*cur..cur.saturating_add(2)),
        DIGIT_PAIRS.get(idx..idx.saturating_add(2)),
    ) {
        d.copy_from_slice(s);
    }
}

fn push_u128(out: &mut String, mut val: u128) {
    if val == 0 {
        out.push('0');
        return;
    }
    const CHUNK: u128 = 1_000_000_000_000_000_000;
    let mut buf = [0u8; 40];
    let mut cur = buf.len();
    while val >= CHUNK {
        let mut lo = u64::try_from(val % CHUNK).unwrap_or(0);
        val /= CHUNK;
        for _ in 0..9 {
            write_pair(&mut buf, &mut cur, lo % 100);
            lo /= 100;
        }
    }
    let mut small = u64::try_from(val).unwrap_or(0);
    while small >= 100 {
        write_pair(&mut buf, &mut cur, small % 100);
        small /= 100;
    }
    if small >= 10 {
        write_pair(&mut buf, &mut cur, small);
    } else {
        cur = cur.saturating_sub(1);
        if let Some(slot) = buf.get_mut(cur) {
            *slot = b'0'.saturating_add(u8::try_from(small).unwrap_or(0));
        }
    }
    if let Some(slice) = buf.get(cur..)
        && let Ok(text) = std::str::from_utf8(slice)
    {
        out.push_str(text);
    }
}

fn parse_decimal_opt(value: &str, places: u32) -> Option<u128> {
    let bytes = value.as_bytes();
    let (mut whole, mut frac) = (0u128, 0u128);
    let (mut w_len, mut f_len, mut dot) = (0usize, 0u32, false);
    for &b in bytes {
        if b == b'.' {
            if dot || w_len == 0 {
                return None;
            }
            dot = true;
            continue;
        }
        if !b.is_ascii_digit() {
            return None;
        }
        let d = u128::from(b.wrapping_sub(b'0'));
        if dot {
            f_len = f_len.saturating_add(1);
            if f_len > places {
                return None;
            }
            frac = frac.checked_mul(10)?.checked_add(d)?;
        } else {
            w_len = w_len.saturating_add(1);
            whole = whole.checked_mul(10)?.checked_add(d)?;
        }
    }
    if w_len == 0 || (dot && f_len == 0) {
        return None;
    }
    let scaled = whole.checked_mul(10_u128.pow(places))?;
    if f_len == 0 {
        return Some(scaled);
    }
    scaled.checked_add(frac.checked_mul(10_u128.pow(places.checked_sub(f_len)?))?)
}

struct Scanner<'a>(&'a [u8]);

impl<'a> Scanner<'a> {
    fn skip_ws(&mut self) -> Option<bool> {
        let mut nl = false;
        while let Some(&b) = self.0.first() {
            match b {
                b' ' | b'\t' | b'\r' => self.0 = self.0.get(1..)?,
                b'\n' => {
                    nl = true;
                    self.0 = self.0.get(1..)?;
                }
                b'#' => {
                    nl |= self.skip_line();
                }
                b'/' if self.0.get(1) == Some(&b'/') => {
                    nl |= self.skip_line();
                }
                b'/' if self.0.get(1) == Some(&b'*') => {
                    self.0 = self.0.get(2..)?;
                    let mut closed = false;
                    while let Some(&c) = self.0.first() {
                        if c == b'\n' {
                            nl = true;
                        } else if c == b'*' && self.0.get(1) == Some(&b'/') {
                            self.0 = self.0.get(2..)?;
                            closed = true;
                            break;
                        }
                        self.0 = self.0.get(1..)?;
                    }
                    if !closed {
                        return None;
                    }
                }
                _ => break,
            }
        }
        Some(nl)
    }

    fn skip_line(&mut self) -> bool {
        match self.0.iter().position(|&b| b == b'\n') {
            Some(i) => {
                self.0 = self.0.get(i.saturating_add(1)..).unwrap_or(&[]);
                true
            }
            None => {
                self.0 = &[];
                false
            }
        }
    }

    fn eat(&mut self, expected: u8) -> Option<()> {
        self.skip_ws()?;
        self.0 = self.0.strip_prefix(&[expected])?;
        Some(())
    }

    fn read_ident(&mut self) -> Option<&'a str> {
        self.skip_ws()?;
        let first = *self.0.first()?;
        if !(first.is_ascii_alphabetic() || first == b'_') {
            return None;
        }
        let end = self
            .0
            .iter()
            .position(|&b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
            .unwrap_or(self.0.len());
        if self.0.get(end).is_some_and(|&b| b >= 0x80) {
            return None;
        }
        let (head, tail) = self.0.split_at_checked(end)?;
        self.0 = tail;
        std::str::from_utf8(head).ok()
    }

    fn read_string(&mut self) -> Option<&'a str> {
        self.eat(b'"')?;
        for (i, &b) in self.0.iter().enumerate() {
            if b == b'"' {
                let (head, tail) = self.0.split_at_checked(i)?;
                self.0 = tail.get(1..)?;
                return std::str::from_utf8(head).ok();
            }
            if b < 0x20
                || b == b'\\'
                || ((b == b'$' || b == b'%') && self.0.get(i.saturating_add(1)) == Some(&b'{'))
            {
                return None;
            }
        }
        None
    }

    fn read_label(&mut self) -> Option<&'a str> {
        self.skip_ws()?;
        if self.0.first() == Some(&b'"') {
            self.read_string()
        } else {
            self.read_ident()
        }
    }

    fn read_ref(&mut self, ns: &str) -> Option<&'a str> {
        if self.read_ident()? != ns {
            return None;
        }
        self.eat(b'.')?;
        let attr = self.read_ident()?;
        (!matches!(self.0.trim_ascii_start().first(), Some(b'.' | b'[' | b'('))).then_some(attr)
    }

    fn read_asset(&mut self) -> Option<Asset> {
        match self.read_ref("asset")? {
            "weth" => Some(Asset::Weth),
            "usdc" => Some(Asset::Usdc),
            _ => None,
        }
    }

    fn eat_close_call(&mut self) -> Option<()> {
        self.skip_ws()?;
        if let Some(rest) = self.0.strip_prefix(b",") {
            self.0 = rest;
        }
        self.eat(b')')
    }

    fn read_units_args(&mut self) -> Option<(Asset, u128)> {
        self.eat(b'(')?;
        let amount = self.read_string()?;
        self.eat(b',')?;
        let asset = self.read_asset()?;
        self.eat_close_call()?;
        Some((asset, parse_decimal_opt(amount, asset.decimals())?))
    }

    fn read_units(&mut self) -> Option<(Asset, u128)> {
        (self.read_ident()? == "units")
            .then(|| self.read_units_args())
            .flatten()
    }

    fn read_borrow(&mut self) -> Option<BorrowVal> {
        match self.read_ident()? {
            "units" => {
                let (a, v) = self.read_units_args()?;
                Some(BorrowVal::Units(a, v))
            }
            "settle_flash" => {
                self.eat(b'(')?;
                let (a, v) = self.read_units()?;
                self.eat_close_call()?;
                Some(BorrowVal::SettleFlash(a, v))
            }
            _ => None,
        }
    }
}

fn set_once<T>(slot: &mut Option<T>, val: T) -> Option<()> {
    slot.is_none().then(|| *slot = Some(val))
}

macro_rules! parse_block_attrs {
    ($sc:expr, { $($key:literal => $slot:expr => $parse:expr),+ $(,)? }) => {{
        $sc.eat(b'{')?;
        loop {
            if !$sc.skip_ws()? {
                break None;
            }
            if let Some(rest) = $sc.0.strip_prefix(b"}") {
                $sc.0 = rest;
                break Some(());
            }
            let key = $sc.read_ident()?;
            $sc.eat(b'=')?;
            match key {
                $($key => set_once($slot, $parse)?,)+
                _ => break None,
            }
        }?;
    }};
}

fn parse_strategy_body_fast(sc: &mut Scanner<'_>) -> Option<StrategyRaw> {
    let mut raw = StrategyRaw::default();
    loop {
        if !sc.skip_ws()? {
            return None;
        }
        if let Some(rest) = sc.0.strip_prefix(b"}") {
            sc.0 = rest;
            return Some(raw);
        }
        let key = sc.read_ident()?;
        sc.skip_ws()?;
        if let Some(rest) = sc.0.strip_prefix(b"=") {
            sc.0 = rest;
            match key {
                "accounting_asset" => set_once(&mut raw.accounting_asset, sc.read_asset()?)?,
                "equity" => set_once(&mut raw.equity, sc.read_units()?)?,
                "atomic" => {
                    let b = match sc.read_ident()? {
                        "true" => true,
                        "false" => false,
                        _ => return None,
                    };
                    set_once(&mut raw.atomic, b)?;
                }
                _ => return None,
            }
            continue;
        }
        match key {
            "liquidity" => {
                let (mut prov, mut fee) = (None, None);
                parse_block_attrs!(sc, {
                    "provider" => &mut prov => match sc.read_ref("lender")? {
                        "aave_simple" => Provider::AaveSimple,
                        "morpho_blue" => Provider::MorphoBlue,
                        _ => return None,
                    },
                    "max_fee" => &mut fee => sc.read_units()?,
                });
                set_once(&mut raw.liquidity, (prov, fee))?;
            }
            "position" => {
                let venue = sc.read_label()?;
                let mut pos = PositionRaw::default();
                parse_block_attrs!(sc, {
                    "collateral" => &mut pos.collateral => sc.read_units()?,
                    "collateral_floor" => &mut pos.collateral_floor => sc.read_units()?,
                    "borrow" => &mut pos.borrow => sc.read_borrow()?,
                    "debt_cap" => &mut pos.debt_cap => sc.read_units()?,
                    "min_health" => &mut pos.min_health => parse_decimal_opt(sc.read_string()?, 18)?,
                });
                match venue {
                    "aave" => set_once(&mut raw.aave, pos)?,
                    "morpho" => set_once(&mut raw.morpho, pos)?,
                    _ => return None,
                }
            }
            "yield_sleeve" => {
                let (mut supply, mut floor) = (None, None);
                parse_block_attrs!(sc, {
                    "supply" => &mut supply => sc.read_units()?,
                    "floor" => &mut floor => sc.read_units()?,
                });
                set_once(&mut raw.yield_sleeve, (supply, floor))?;
            }
            "cash_reserve" => {
                let (mut input, mut min_out) = (None, None);
                parse_block_attrs!(sc, {
                    "input" => &mut input => sc.read_units()?,
                    "min_output" => &mut min_out => sc.read_units()?,
                });
                set_once(&mut raw.cash_reserve, (input, min_out))?;
            }
            "unwind" => {
                let mut vals = [None; 4];
                parse_block_attrs!(sc, {
                    "flash_cap" => &mut vals[0] => sc.read_units()?,
                    "weth_repay_cap" => &mut vals[1] => sc.read_units()?,
                    "usdc_repay_cap" => &mut vals[2] => sc.read_units()?,
                    "min_equity_out" => &mut vals[3] => sc.read_units()?,
                });
                set_once(&mut raw.unwind, vals)?;
            }
            _ => return None,
        }
    }
}

fn expect_asset(pair: AssetAmt, asset: Asset) -> Option<u128> {
    let (actual, val) = pair?;
    (actual == asset).then_some(val)
}

fn expect_floor(pair: AssetAmt, asset: Asset, target: u128) -> Option<u128> {
    expect_asset(pair, asset).filter(|&v| v != 0 && v <= target)
}

fn check_fee_and_cap(
    mode: u8,
    flash: u128,
    max_fee: u128,
    buffer: u128,
    max_weth_debt: u128,
    max_usdc_debt: u128,
) -> Result<()> {
    let repay_max = flash
        .checked_add(max_fee)
        .and_then(|amount| amount.checked_add(buffer))
        .ok_or("obligation overflow")?;
    let cap = if mode == 0 {
        max_weth_debt
    } else {
        max_usdc_debt
    };
    if flash == 0 || repay_max > cap || (mode == 1 && max_fee != 0) {
        return Err("flash obligation exceeds the debt cap or provider fee contract".into());
    }
    Ok(())
}

fn finish_plan(
    mode: u8,
    equity: u128,
    flash_asset: Asset,
    open: [u128; 14],
    close: [u128; 5],
) -> Result<CompiledPlan> {
    let [close_loan, _fee, weth_repay, usdc_repay, min_out] = close;
    let covered = if mode == 0 { weth_repay } else { usdc_repay };
    if close_loan < covered
        || weth_repay < open[5]
        || usdc_repay < open[6]
        || min_out == 0
        || (mode == 0 && usdc_repay != 0)
    {
        return Err("unwind cash and repayment bounds cannot cover the declared debt caps".into());
    }
    Ok(CompiledPlan {
        mode,
        equity,
        flash_asset,
        open,
        close,
    })
}

fn try_validate_strategy(raw: &StrategyRaw) -> Option<CompiledPlan> {
    if raw.accounting_asset != Some(Asset::Weth) || raw.atomic != Some(true) {
        return None;
    }
    let (provider, raw_max_fee) = raw.liquidity?;
    let equity = expect_asset(raw.equity, Asset::Weth).filter(|&v| v != 0)?;
    let aave = raw.aave.as_ref()?;
    let max_weth = expect_asset(aave.debt_cap, Asset::Weth)?;
    let min_aave_h = aave.min_health.filter(|&v| v > 1_000_000_000_000_000_000)?;
    let (mode, flash_asset, mut open) = match provider? {
        Provider::AaveSimple => {
            if raw.morpho.is_some() || raw.yield_sleeve.is_some() || raw.cash_reserve.is_some() {
                return None;
            }
            let coll = expect_asset(aave.collateral, Asset::Weth)?;
            let flash = coll.checked_sub(equity)?;
            if !matches!(aave.borrow, Some(BorrowVal::SettleFlash(Asset::Weth, 0))) {
                return None;
            }
            let fl = expect_floor(aave.collateral_floor, Asset::Weth, coll)?;
            (
                0u8,
                Asset::Weth,
                [
                    flash, 0, 0, 0, 0, max_weth, 0, min_aave_h, 0, 0, fl, 0, 0, 0,
                ],
            )
        }
        Provider::MorphoBlue => {
            let morpho = raw.morpho.as_ref()?;
            let (s_sup, s_fl) = raw.yield_sleeve?;
            let (r_in, r_out) = raw.cash_reserve?;
            let flash = expect_asset(s_sup, Asset::Usdc)?;
            let sleeve_fl = expect_floor(s_fl, Asset::Usdc, flash)?;
            let aave_weth = expect_asset(aave.collateral, Asset::Weth)?;
            let res_in = expect_asset(r_in, Asset::Weth).filter(|&v| v != 0)?;
            let res_out = expect_asset(r_out, Asset::Usdc).filter(|&v| v != 0)?;
            let BorrowVal::Units(Asset::Weth, aux) = aave.borrow? else {
                return None;
            };
            let coll = expect_asset(morpho.collateral, Asset::Weth)?;
            if aux == 0
                || aux > max_weth
                || equity
                    .checked_sub(res_in)?
                    .checked_sub(aave_weth)?
                    .checked_add(aux)?
                    != coll
            {
                return None;
            }
            let BorrowVal::SettleFlash(Asset::Usdc, buf) = morpho.borrow? else {
                return None;
            };
            let max_usdc = expect_asset(morpho.debt_cap, Asset::Usdc)?;
            let min_morpho_h = morpho
                .min_health
                .filter(|&v| v > 1_000_000_000_000_000_000)?;
            (
                1u8,
                Asset::Usdc,
                [
                    flash,
                    aux,
                    buf,
                    0,
                    expect_floor(morpho.collateral_floor, Asset::Weth, coll)?,
                    max_weth,
                    max_usdc,
                    min_aave_h,
                    min_morpho_h,
                    sleeve_fl,
                    aave_weth,
                    expect_floor(aave.collateral_floor, Asset::Weth, aave_weth)?,
                    res_in,
                    res_out,
                ],
            )
        }
    };
    let max_fee = expect_asset(raw_max_fee, flash_asset)?;
    open[3] = max_fee;
    check_fee_and_cap(mode, open[0], max_fee, open[2], open[5], open[6]).ok()?;
    let [u_flash, u_weth, u_usdc, u_min] = raw.unwind?;
    let close = [
        expect_asset(u_flash, flash_asset)?,
        max_fee,
        expect_asset(u_weth, Asset::Weth)?,
        expect_asset(u_usdc, Asset::Usdc)?,
        expect_asset(u_min, Asset::Weth)?,
    ];
    finish_plan(mode, equity, flash_asset, open, close).ok()
}

fn try_compile_plans_fast(text: &str) -> Option<Vec<(Cow<'_, str>, CompiledPlan)>> {
    let mut sc = Scanner(text.as_bytes());
    let mut out: Vec<(Cow<'_, str>, CompiledPlan)> = Vec::with_capacity(4);
    loop {
        let nl = sc.skip_ws()?;
        if sc.0.is_empty() {
            return (!out.is_empty()).then_some(out);
        }
        if !out.is_empty() && !nl {
            return None;
        }
        if sc.read_ident()? != "strategy" {
            return None;
        }
        let name = sc.read_label()?;
        sc.eat(b'{')?;
        let raw = parse_strategy_body_fast(&mut sc)?;
        let plan = try_validate_strategy(&raw)?;
        if out.iter().any(|(existing, _)| existing.as_ref() == name) {
            return None;
        }
        out.push((Cow::Borrowed(name), plan));
    }
}

#[cold]
#[inline(never)]
fn compile_plans_hcl_edit(text: &str) -> Result<Vec<(Cow<'static, str>, CompiledPlan)>> {
    let body = hcl_edit::parser::parse_body(text).map_err(|error| error.to_string())?;
    fields(&body, &[], &["strategy"])?;
    let mut plans: Vec<(Cow<'static, str>, CompiledPlan)> = Vec::new();
    for block in body.iter().filter_map(Structure::as_block) {
        let name = label(block)?;
        let plan =
            strategy_hcl_edit(&block.body).map_err(|error| format!("strategy {name}: {error}"))?;
        if plans.iter().any(|(existing, _)| existing.as_ref() == name) {
            return Err(format!("duplicate strategy {name}"));
        }
        plans.push((Cow::Owned(String::from(name)), plan));
    }
    if plans.is_empty() {
        return Err("declare at least one strategy".into());
    }
    Ok(plans)
}

fn strategy_hcl_edit(body: &Body) -> Result<CompiledPlan> {
    fields(
        body,
        &["accounting_asset", "equity", "atomic"],
        &[
            "liquidity",
            "position",
            "unwind",
            "yield_sleeve",
            "cash_reserve",
        ],
    )?;
    if reference(attr(body, "accounting_asset")?, "asset")? != "weth"
        || !matches!(attr(body, "atomic")?, Expression::Bool(value) if **value)
    {
        return Err("the proof requires atomic WETH-denominated settlement".into());
    }
    let equity = units(attr(body, "equity")?, Asset::Weth)?;
    if equity == 0 {
        return Err("equity must be positive".into());
    }
    let liquidity = singleton(body, "liquidity")?;
    fields(liquidity, &["provider", "max_fee"], &[])?;
    let provider = reference(attr(liquidity, "provider")?, "lender")?;
    let aave = position(body, "aave")?;
    let max_weth = units(attr(aave, "debt_cap")?, Asset::Weth)?;
    let min_aave_h = health(aave)?;
    let (mode, flash_asset, mut open) = match provider {
        "aave_simple"
            if count(body, "position") == 1
                && count(body, "yield_sleeve") == 0
                && count(body, "cash_reserve") == 0 =>
        {
            let coll = units(attr(aave, "collateral")?, Asset::Weth)?;
            let flash = coll.checked_sub(equity).ok_or("collateral below equity")?;
            if settlement(attr(aave, "borrow")?, Asset::Weth)? != 0 {
                return Err("the one-venue proof settles exact lender repayment".into());
            }
            let fl = floor(aave, Asset::Weth, coll)?;
            (
                0,
                Asset::Weth,
                [
                    flash, 0, 0, 0, 0, max_weth, 0, min_aave_h, 0, 0, fl, 0, 0, 0,
                ],
            )
        }
        "morpho_blue" if count(body, "position") == 2 => {
            let morpho = position(body, "morpho")?;
            let sleeve = singleton(body, "yield_sleeve")?;
            fields(sleeve, &["supply", "floor"], &[])?;
            let flash = units(attr(sleeve, "supply")?, Asset::Usdc)?;
            let sleeve_fl = units(attr(sleeve, "floor")?, Asset::Usdc)?;
            if sleeve_fl == 0 || sleeve_fl > flash {
                return Err("yield sleeve floor must be positive and no higher than supply".into());
            }
            let aave_weth = units(attr(aave, "collateral")?, Asset::Weth)?;
            let reserve = singleton(body, "cash_reserve")?;
            fields(reserve, &["input", "min_output"], &[])?;
            let res_in = units(attr(reserve, "input")?, Asset::Weth)?;
            let res_out = units(attr(reserve, "min_output")?, Asset::Usdc)?;
            if res_in == 0 || res_out == 0 {
                return Err(
                    "the unwind reserve must have funded input and a positive output floor".into(),
                );
            }
            let aux = units(attr(aave, "borrow")?, Asset::Weth)?;
            let coll = units(attr(morpho, "collateral")?, Asset::Weth)?;
            if aux == 0
                || aux > max_weth
                || equity
                    .checked_sub(res_in)
                    .ok_or("reserve exceeds equity")?
                    .checked_sub(aave_weth)
                    .and_then(|remainder| remainder.checked_add(aux))
                    != Some(coll)
            {
                return Err(
                    "Morpho collateral must be funded by equity and bounded Aave borrowing".into(),
                );
            }
            (
                1,
                Asset::Usdc,
                [
                    flash,
                    aux,
                    settlement(attr(morpho, "borrow")?, Asset::Usdc)?,
                    0,
                    floor(morpho, Asset::Weth, coll)?,
                    max_weth,
                    units(attr(morpho, "debt_cap")?, Asset::Usdc)?,
                    min_aave_h,
                    health(morpho)?,
                    sleeve_fl,
                    aave_weth,
                    floor(aave, Asset::Weth, aave_weth)?,
                    res_in,
                    res_out,
                ],
            )
        }
        _ => return Err("unsupported lender and position topology".into()),
    };
    let max_fee = units(attr(liquidity, "max_fee")?, flash_asset)?;
    open[3] = max_fee;
    check_fee_and_cap(mode, open[0], max_fee, open[2], open[5], open[6])?;
    let unwind = singleton(body, "unwind")?;
    fields(
        unwind,
        &[
            "flash_cap",
            "weth_repay_cap",
            "usdc_repay_cap",
            "min_equity_out",
        ],
        &[],
    )?;
    let close = [
        units(attr(unwind, "flash_cap")?, flash_asset)?,
        max_fee,
        units(attr(unwind, "weth_repay_cap")?, Asset::Weth)?,
        units(attr(unwind, "usdc_repay_cap")?, Asset::Usdc)?,
        units(attr(unwind, "min_equity_out")?, Asset::Weth)?,
    ];
    finish_plan(mode, equity, flash_asset, open, close)
}

fn position<'a>(body: &'a Body, venue: &str) -> Result<&'a Body> {
    let matches = body
        .iter()
        .filter_map(Structure::as_block)
        .filter(|block| block.ident.as_str() == "position")
        .filter(|block| label(block) == Ok(venue));
    let block = one(matches, venue)?;
    fields(
        &block.body,
        &[
            "collateral",
            "collateral_floor",
            "borrow",
            "debt_cap",
            "min_health",
        ],
        &[],
    )?;
    Ok(&block.body)
}

fn floor(body: &Body, asset: Asset, target: u128) -> Result<u128> {
    let floor = units(attr(body, "collateral_floor")?, asset)?;
    if floor == 0 || floor > target {
        return Err("collateral_floor must be positive and no higher than the target".into());
    }
    Ok(floor)
}

fn health(body: &Body) -> Result<u128> {
    let value = decimal(literal(attr(body, "min_health")?)?, 18)?;
    if value <= 1_000_000_000_000_000_000 {
        return Err("min_health must exceed one".into());
    }
    Ok(value)
}

fn settlement(expr: &Expression, asset: Asset) -> Result<u128> {
    let args = arguments(expr, "settle_flash")?;
    match args.as_slice() {
        [reserve] => units(reserve, asset),
        _ => Err("settle_flash takes a bounded cash reserve".into()),
    }
}

fn units(expr: &Expression, asset: Asset) -> Result<u128> {
    let args = arguments(expr, "units")?;
    match args.as_slice() {
        [amount, token] if reference(token, "asset")? == asset.label() => {
            decimal(literal(amount)?, asset.decimals())
        }
        _ => Err(format!(
            "expected units(\"amount\", asset.{})",
            asset.label()
        )),
    }
}

fn decimal(value: &str, places: u32) -> Result<u128> {
    let (whole, fraction) = match value.split_once('.') {
        Some((_, "")) => return Err("invalid decimal".into()),
        Some(parts) => parts,
        None => (value, ""),
    };
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|byte| byte.is_ascii_digit())
    {
        return Err("invalid decimal".into());
    }
    let digits = u32::try_from(fraction.len()).map_err(|error| error.to_string())?;
    let padding = places
        .checked_sub(digits)
        .ok_or("amount exceeds asset precision")?;
    let scaled = whole
        .parse::<u128>()
        .map_err(|error| error.to_string())?
        .checked_mul(10_u128.pow(places))
        .ok_or("amount overflow")?;
    let tail = if fraction.is_empty() {
        0
    } else {
        fraction
            .parse::<u128>()
            .map_err(|error| error.to_string())?
            * 10_u128.pow(padding)
    };
    scaled
        .checked_add(tail)
        .ok_or_else(|| "amount overflow".into())
}

fn arguments<'a>(expr: &'a Expression, name: &str) -> Result<Vec<&'a Expression>> {
    match expr {
        Expression::FuncCall(call)
            if call.name.name.as_str() == name
                && !call.name.is_namespaced()
                && !call.args.expand_final() =>
        {
            Ok(call.args.iter().collect())
        }
        _ => Err(format!("expected {name}(...)")),
    }
}

fn reference<'a>(expr: &'a Expression, namespace: &str) -> Result<&'a str> {
    if let Expression::Traversal(path) = expr
        && let Expression::Variable(root) = &path.expr
        && root.as_str() == namespace
        && let [operator] = path.operators.as_slice()
        && let TraversalOperator::GetAttr(name) = operator.value()
    {
        return Ok(name.as_str());
    }
    Err(format!("expected {namespace}.name"))
}

fn literal(expr: &Expression) -> Result<&str> {
    match expr {
        Expression::String(text) => Ok(text.as_str()),
        _ => Err("expected decimal string".into()),
    }
}

fn fields(body: &Body, attrs: &[&str], blocks: &[&str]) -> Result<()> {
    for field in body.iter() {
        match field {
            Structure::Attribute(item) if attrs.contains(&item.key.as_str()) => {}
            Structure::Block(block) if blocks.contains(&block.ident.as_str()) => {}
            _ => return Err("unexpected field".into()),
        }
    }
    Ok(())
}

fn attr<'a>(body: &'a Body, name: &str) -> Result<&'a Expression> {
    body.get_attribute(name)
        .map(|field| &field.value)
        .ok_or_else(|| format!("missing {name}"))
}

fn label(block: &Block) -> Result<&str> {
    match block.labels.as_slice() {
        [name] => Ok(name.as_str()),
        _ => Err(format!("{} requires one label", block.ident)),
    }
}

fn singleton<'a>(body: &'a Body, kind: &str) -> Result<&'a Body> {
    let block = one(
        body.iter()
            .filter_map(Structure::as_block)
            .filter(|block| block.ident.as_str() == kind),
        kind,
    )?;
    if !block.labels.is_empty() {
        return Err(format!("{kind} takes no labels"));
    }
    Ok(&block.body)
}

fn count(body: &Body, kind: &str) -> usize {
    body.iter()
        .filter_map(Structure::as_block)
        .filter(|block| block.ident.as_str() == kind)
        .count()
}

fn one<'a>(mut blocks: impl Iterator<Item = &'a Block>, name: &str) -> Result<&'a Block> {
    match (blocks.next(), blocks.next()) {
        (Some(block), None) => Ok(block),
        _ => Err(format!("expected exactly one {name}")),
    }
}

fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let file = args
        .next()
        .ok_or("usage: hpm-atomic-strategies-experiment STRATEGIES.hcl")?;
    if args.next().is_some() {
        return Err("expected one input file".into());
    }
    let source = fs::read_to_string(file).map_err(|error| error.to_string())?;
    let rendered = compile_to_pretty_json(&source)?;
    println!("{rendered}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;

    use super::*;
    const SAMPLE: &str = include_str!("../strategies.hcl");

    fn u128_to_string(val: u128) -> String {
        let mut s = String::with_capacity(24);
        push_u128(&mut s, val);
        s
    }

    fn plan_to_json_value(plan: CompiledPlan) -> Value {
        let arr = |vals: &[u128]| {
            Value::Array(
                vals.iter()
                    .map(|&v| Value::String(u128_to_string(v)))
                    .collect(),
            )
        };
        Value::Object(serde_json::Map::from_iter([
            (String::from("close"), arr(&plan.close)),
            (
                String::from("equity"),
                Value::String(u128_to_string(plan.equity)),
            ),
            (
                String::from("flash_asset"),
                Value::String(String::from(plan.flash_asset.label())),
            ),
            (String::from("mode"), Value::from(plan.mode)),
            (String::from("open"), arr(&plan.open)),
        ]))
    }

    fn compile(text: &str) -> Result<BTreeMap<String, Value>> {
        let mut out = BTreeMap::new();
        for (name, plan) in compile_plans(text)? {
            out.insert(name.into_owned(), plan_to_json_value(plan));
        }
        Ok(out)
    }

    #[test]
    fn derives_flash_and_unwind_from_targets() -> Result<()> {
        let plans = compile(SAMPLE)?;
        assert_eq!(plans.len(), 2);
        assert_eq!(plans["one_venue"]["open"][0], "500000000000000000");
        assert_eq!(plans["two_venues"]["open"][0], "500000000");
        assert_eq!(plans["two_venues"]["open"][1], "200000000000000000");
        Ok(())
    }

    #[test]
    fn rejects_cross_asset_and_unfunded_targets() {
        assert!(
            compile(&SAMPLE.replace("units(\"0.8\", asset.weth)", "units(\"1.3\", asset.weth)"))
                .is_err()
        );
        assert!(
            compile(&SAMPLE.replace("units(\"500\", asset.usdc)", "units(\"500\", asset.weth)"))
                .is_err()
        );
        assert!(
            compile(&SAMPLE.replace("units(\"502\", asset.usdc)", "units(\"499\", asset.usdc)"))
                .is_err()
        );
        assert!(compile(&SAMPLE.replace("atomic           = true", "atomic = false")).is_err());
        assert!(
            compile(&SAMPLE.replace("units(\"0.2\", asset.weth)", "units(\"0.2\", asset.usdc)"))
                .is_err()
        );
    }

    #[test]
    fn fast_path_matches_hcl_edit_and_serde_pretty_byte_for_byte() -> Result<()> {
        assert!(try_compile_plans_fast(SAMPLE).is_some());
        let fast_pretty = compile_to_pretty_json(SAMPLE)?;
        let fallback_plans = compile_plans_hcl_edit(SAMPLE)?;
        let mut dom = BTreeMap::new();
        for (name, plan) in fallback_plans {
            dom.insert(name.into_owned(), plan_to_json_value(plan));
        }
        let expected_pretty = serde_json::to_string_pretty(&dom).map_err(|e| e.to_string())?;
        assert_eq!(fast_pretty, expected_pretty);

        // Reversed order, comments (//, /* */), CRLF, bare labels, trailing commas.
        let crlf_with_comments = format!(
            "// lead comment\r\n/* block comment */\r\n{}",
            SAMPLE
                .replace("strategy \"one_venue\"", "strategy z_last")
                .replace("asset.weth)", "asset.weth, )")
                .replace('\n', "\r\n")
        );
        assert!(try_compile_plans_fast(&crlf_with_comments).is_some());
        let fast_crlf = compile_to_pretty_json(&crlf_with_comments)?;
        let ref_crlf = {
            let mut map = BTreeMap::new();
            for (name, plan) in compile_plans_hcl_edit(&crlf_with_comments)? {
                map.insert(name.into_owned(), plan_to_json_value(plan));
            }
            serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?
        };
        assert_eq!(fast_crlf, ref_crlf);

        // Escaped label & single-line blocks fall back cleanly to hcl_edit with exact parity.
        let escaped = SAMPLE.replace("strategy \"one_venue\"", "strategy \"one\\\\venue\"");
        assert!(try_compile_plans_fast(&escaped).is_none());
        let escaped_pretty = compile_to_pretty_json(&escaped)?;
        let escaped_dom = compile(&escaped)?;
        let expected_escaped =
            serde_json::to_string_pretty(&escaped_dom).map_err(|e| e.to_string())?;
        assert_eq!(escaped_pretty, expected_escaped);
        Ok(())
    }

    #[test]
    fn fast_path_error_messages_and_u128_formatting_match_reference() {
        for v in [
            0u128,
            1,
            9,
            10,
            99,
            100,
            u128::from(u64::MAX),
            1_000_000_000_000_000_000,
            1_000_000_000_000_000_001,
            u128::MAX,
        ] {
            assert_eq!(u128_to_string(v), v.to_string());
        }

        let cases = [
            SAMPLE.replace("units(\"0.8\", asset.weth)", "units(\"1.3\", asset.weth)"),
            SAMPLE.replace("units(\"500\", asset.usdc)", "units(\"500\", asset.weth)"),
            SAMPLE.replace("units(\"502\", asset.usdc)", "units(\"499\", asset.usdc)"),
            SAMPLE.replace("atomic           = true", "atomic = false"),
            SAMPLE.replace("units(\"0.2\", asset.weth)", "units(\"0.2\", asset.usdc)"),
            SAMPLE.replace("units(\"1\", asset.weth)", "units(\"0\", asset.weth)"),
            SAMPLE.replace("min_health = \"2\"", "min_health = \"1\""),
            SAMPLE.replace("units(\"1\", asset.weth)", "units(\"1.\", asset.weth)"),
            SAMPLE.replace("units(\"1\", asset.weth)", "units(\".5\", asset.weth)"),
            SAMPLE.replace(
                "units(\"500\", asset.usdc)",
                "units(\"1.1234567\", asset.usdc)",
            ),
            SAMPLE.replace(
                "units(\"1\", asset.weth)",
                "units(\"9999999999999999999999999999999999999999\", asset.weth)",
            ),
            SAMPLE.replace("strategy \"two_venues\"", "strategy \"one_venue\""),
            SAMPLE.replace("atomic           = true\n", "atomic = true "),
            "   # empty file\n".to_owned(),
            "strategy \"bad\" { unexpected = true }".to_owned(),
            "strategy \"bad\" { unclosed".to_owned(),
        ];
        for case in &cases {
            let fast = compile_to_pretty_json(case);
            let reference = compile_plans_hcl_edit(case).map(|_| ());
            assert_eq!(fast.err(), reference.err(), "mismatch on case: {case}");
        }
    }
}
