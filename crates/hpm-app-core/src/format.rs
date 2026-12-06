//! Pure integer/decimal monetary formatter (`0` floating-point math).
//!
//! Enforces Glacier Ledger typographic and privacy laws (`ADR-026`, `ADR-031`, `SPEC-16`, `SPEC-17`):
//! - Explicit `+` or Unicode minus `−` (`U+2212`) on signed values (never ASCII hyphen `-`)
//! - Authentic locale grouping: `en-US` comma (`,`) and `de-CH` right single quotation mark (`’`, `U+2019`)
//! - Basis-point (`bps`) formatting, tabular right-alignment, and `••••` privacy redaction
//! - Short 6-hex `approval_digest` tail extraction for Dynamic Island / status-bar anti-phishing.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::model::{Locale, PrivacyMode};

/// Unicode minus sign (`U+2212`) used instead of ASCII hyphen-minus (`-`).
pub const UNICODE_MINUS: char = '\u{2212}';

/// Swiss German (`de-CH`) thousands separator (`U+2019` right single quotation mark).
pub const DE_CH_GROUP_SEP: char = '\u{2019}';

/// Standard `en-US` thousands separator (ASCII comma `,`).
pub const EN_US_GROUP_SEP: char = ',';

/// Canonical privacy redaction glyph sequence replacing monetary values when redacted.
pub const REDACTED_MASK: &str = "\u{2022}\u{2022}\u{2022}\u{2022}";

/// Controls whether positive numbers emit an explicit leading `+`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed binary sign-display policy (no bool fn parameters per clippy.toml)"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignDisplay {
    /// Prefix negative numbers with `−` (`U+2212`); omit sign for zero and positive values.
    Standard,
    /// Prefix positive numbers with `+`, negative numbers with `−` (`U+2212`), and zero with no sign.
    ExplicitPlus,
}

/// Rounding direction when truncating sub-unit decimal digits beyond `display_decimals`.
#[expect(
    clippy::exhaustive_enums,
    reason = "closed rounding policy for integer base-10 formatting"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncateMode {
    /// Truncate toward zero (never overstates realizable exit proceeds).
    TowardZero,
    /// Half away from zero.
    HalfAwayFromZero,
}

/// Pre-formatted immutable monetary string bundle consumed directly by platform shells.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormattedAmount {
    /// Raw exact signed integer value in smallest units (`10^-decimals`).
    pub raw_signed: String,
    /// Formatted display string respecting locale, sign display, and `PrivacyMode`.
    pub display: String,
    /// Unit symbol suffix (e.g., `"USDC"`, `"ETH"`, `"cbBTC"`), if any.
    pub unit: String,
    /// Decimal precision of `raw_signed`.
    pub decimals: u8,
    /// Locale used to render `display`.
    pub locale: Locale,
    /// Active privacy mode when `display` was projected.
    pub privacy: PrivacyMode,
}

/// Configuration for formatting a fixed-point signed integer amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AmountFormatSpec<'a> {
    /// Decimal exponent of the raw smallest-unit integer (e.g., `6` for USDC, `18` for ETH).
    pub raw_decimals: u8,
    /// Number of fractional digits rendered in the output string (e.g., `2` for `"42,630.50"`).
    pub display_decimals: u8,
    /// Target display locale (`EnUs`, `DeCh`, `Pseudo`).
    pub locale: Locale,
    /// Whether positive numbers include an explicit `+`.
    pub sign: SignDisplay,
    /// Privacy redaction mode (`Visible` or `Redacted`).
    pub privacy: PrivacyMode,
    /// Rounding / truncation policy when `raw_decimals > display_decimals`.
    pub rounding: TruncateMode,
    /// Optional trailing unit symbol (e.g., `"USDC"`). Empty string omits suffix.
    pub unit: &'a str,
}

impl AmountFormatSpec<'_> {
    /// Standard USDC (`6` raw decimals, `2` displayed decimals) format specification.
    #[must_use]
    pub const fn usdc(locale: Locale, sign: SignDisplay, privacy: PrivacyMode) -> Self {
        Self {
            raw_decimals: 6,
            display_decimals: 2,
            locale,
            sign,
            privacy,
            rounding: TruncateMode::TowardZero,
            unit: "USDC",
        }
    }

    /// Standard ETH (`18` raw decimals, `4` displayed decimals) format specification.
    #[must_use]
    pub const fn eth(locale: Locale, sign: SignDisplay, privacy: PrivacyMode) -> Self {
        Self {
            raw_decimals: 18,
            display_decimals: 4,
            locale,
            sign,
            privacy,
            rounding: TruncateMode::TowardZero,
            unit: "ETH",
        }
    }
}

/// Formats a signed 128-bit integer smallest-unit amount into a [`FormattedAmount`] without any
/// floating-point operations.
#[must_use]
pub fn format_amount_i128(raw: i128, spec: AmountFormatSpec<'_>) -> FormattedAmount {
    let raw_signed = format!("{raw}");
    if spec.privacy == PrivacyMode::Redacted {
        let display = if spec.unit.is_empty() {
            String::from(REDACTED_MASK)
        } else {
            format!("{REDACTED_MASK} {}", spec.unit)
        };
        return FormattedAmount {
            raw_signed,
            display,
            unit: String::from(spec.unit),
            decimals: spec.raw_decimals,
            locale: spec.locale,
            privacy: spec.privacy,
        };
    }

    let mag: u128 = raw.unsigned_abs();
    let scaled_digits =
        scale_magnitude(mag, spec.raw_decimals, spec.display_decimals, spec.rounding);
    let num_sign = if raw == 0 || scaled_digits.bytes().all(|b| b == b'0') {
        NumberSign::Zero
    } else if raw < 0 {
        NumberSign::Negative
    } else {
        NumberSign::Positive
    };
    let formatted_num = format_scaled_digits(
        &scaled_digits,
        spec.display_decimals,
        group_separator(spec.locale),
        num_sign,
        spec.sign,
    );

    let mut display = if spec.unit.is_empty() {
        formatted_num
    } else {
        format!("{formatted_num} {}", spec.unit)
    };
    if spec.locale == Locale::Pseudo {
        display = format!("[{display}]");
    }

    FormattedAmount {
        raw_signed,
        display,
        unit: String::from(spec.unit),
        decimals: spec.raw_decimals,
        locale: spec.locale,
        privacy: spec.privacy,
    }
}

/// Formats an unsigned 128-bit integer with locale thousands grouping (e.g., block numbers or counts).
#[must_use]
pub fn format_grouped_u128(value: u128, locale: Locale) -> String {
    let digits = format!("{value}");
    insert_group_separators(&digits, group_separator(locale))
}

/// Formats a signed integer basis-point value (e.g. `41` -> `"+41 bps"`, `-1420` -> `"−1,420 bps"`
/// in `en-US` or `"−1’420 bps"` in `de-CH`).
#[must_use]
pub fn format_bps(bps: i64, locale: Locale, sign: SignDisplay, privacy: PrivacyMode) -> String {
    if privacy == PrivacyMode::Redacted {
        return format!("{REDACTED_MASK} bps");
    }
    let mag = bps.unsigned_abs();
    let grouped = insert_group_separators(&format!("{mag}"), group_separator(locale));
    let out = if bps < 0 {
        format!("{UNICODE_MINUS}{grouped} bps")
    } else if bps > 0 && sign == SignDisplay::ExplicitPlus {
        format!("+{grouped} bps")
    } else {
        format!("{grouped} bps")
    };
    if locale == Locale::Pseudo {
        format!("[{out}]")
    } else {
        out
    }
}

/// Formats an unsigned health-factor basis-point value (`10_000` = `1.00`, `21_400` = `2.14`).
#[must_use]
pub fn format_health_factor_bps(hf_bps: u32, locale: Locale) -> String {
    let whole = hf_bps / 10_000;
    let frac = (hf_bps % 10_000) / 100;
    let whole_grouped = insert_group_separators(&format!("{whole}"), group_separator(locale));
    format!("{whole_grouped}.{frac:02}")
}

/// Formats a countdown in seconds as `MM:SS` (or `HH:MM:SS` when `>= 3600 s`) with zero floats.
#[must_use]
pub fn format_ttl_clock(remaining_secs: u64) -> String {
    let hours = remaining_secs / 3_600;
    let minutes = (remaining_secs % 3_600) / 60;
    let seconds = remaining_secs % 60;
    if hours > 0 {
        format!("{hours:02}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes:02}:{seconds:02}")
    }
}

/// Right-aligns a pre-formatted tabular numeric string to at least `width` Unicode scalar values
/// using ASCII spaces for monospaced / CLI / inspector columns.
#[must_use]
pub fn align_tabular_right(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count >= width {
        return String::from(text);
    }
    let pad = width.saturating_sub(count);
    let mut out = String::with_capacity(text.len().saturating_add(pad));
    for _ in 0..pad {
        out.push(' ');
    }
    out.push_str(text);
    out
}

/// Redacts arbitrary sensitive display text to `••••` when `privacy == PrivacyMode::Redacted`.
#[must_use]
pub fn redact_if_needed(text: &str, privacy: PrivacyMode) -> String {
    match privacy {
        PrivacyMode::Visible => String::from(text),
        PrivacyMode::Redacted => String::from(REDACTED_MASK),
    }
}

/// Extracts the canonical lowercase 6-hex-character tail of an `approval_digest` (stripping any
/// leading `0x`/`0X` prefix) for Dynamic Island / Android status-bar anti-phishing verification.
///
/// Returns `None` if fewer than 6 valid ASCII hexadecimal characters are present.
#[must_use]
pub fn short_approval_digest_tail(digest: &str) -> Option<String> {
    let stripped = digest
        .trim()
        .strip_prefix("0x")
        .or_else(|| digest.trim().strip_prefix("0X"))
        .unwrap_or_else(|| digest.trim());
    if stripped.len() < 6 || !stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let start = stripped.len().saturating_sub(6);
    stripped.get(start..).map(str::to_ascii_lowercase)
}

/// Formats a canonical short EIP-55/hex identifier like `"0x1111…1111"` (4 hex after `0x` + 4 tail).
#[must_use]
pub fn abbreviate_hex_id(hex_str: &str) -> String {
    let trimmed = hex_str.trim();
    if trimmed.len() <= 12 {
        return String::from(trimmed);
    }
    let prefix = trimmed.get(..6).unwrap_or(trimmed);
    let tail_start = trimmed.len().saturating_sub(4);
    let suffix = trimmed.get(tail_start..).unwrap_or("");
    format!("{prefix}\u{2026}{suffix}")
}

/// Exact integer lookup table for `round(2500 * log10(k / 10))` across `k = 10..=100`
/// (`1.0` to `10.0` in steps of `0.1`). Zero floating-point arithmetic.
const LOG10_MANTISSA_2500: [u16; 91] = [
    0, 103, 198, 285, 365, 440, 510, 576, 638, 697, 753, 806, 856, 904, 951, 995, 1037, 1078, 1118,
    1156, 1193, 1228, 1263, 1296, 1329, 1360, 1391, 1421, 1449, 1478, 1505, 1532, 1558, 1584, 1609,
    1633, 1657, 1680, 1703, 1725, 1747, 1769, 1790, 1811, 1831, 1851, 1870, 1890, 1909, 1927, 1945,
    1963, 1981, 1998, 2015, 2032, 2049, 2065, 2081, 2097, 2113, 2128, 2143, 2158, 2173, 2188, 2202,
    2216, 2230, 2244, 2258, 2271, 2285, 2298, 2311, 2324, 2336, 2349, 2361, 2373, 2386, 2398, 2409,
    2421, 2433, 2444, 2456, 2467, 2478, 2489, 2500,
];

/// Maps an exit-friction gap in basis points onto the shared 4-decade logarithmic Exit-Gap Ruler
/// (`0..=10_000` bps of track width).
///
/// Uses pure integer piecewise-linear `log10` interpolation (zero floats, strictly monotonic,
/// `< 2 bps` max error vs exact `2500 * log10(gap_bps)`).
///
/// Exact landmark positions shared identically by Desktop, Apple, and Android shells:
/// - `<= 1 bp` -> `0`
/// - `10 bp` -> `2_500`
/// - `100 bp` (`1%`) -> `5_000`
/// - `1_000 bp` (`10%`) -> `7_500`
/// - `>= 10_000 bp` (`100%`) -> `10_000`
#[must_use]
pub fn log_exit_gap_position_bps(gap_bps: u32) -> u16 {
    if gap_bps <= 1 {
        return 0;
    }
    if gap_bps >= 10_000 {
        return 10_000;
    }
    let (decade, mantissa): (u32, u32) = if gap_bps < 10 {
        (0, gap_bps.saturating_mul(1_000))
    } else if gap_bps < 100 {
        (1, gap_bps.saturating_mul(100))
    } else if gap_bps < 1_000 {
        (2, gap_bps.saturating_mul(10))
    } else {
        (3, gap_bps)
    };
    let k = mantissa / 100; // 10..=99
    let rem = mantissa % 100;
    let idx = usize::try_from(k.saturating_sub(10)).unwrap_or(0);
    let lo = u32::from(LOG10_MANTISSA_2500.get(idx).copied().unwrap_or(0));
    let hi = u32::from(
        LOG10_MANTISSA_2500
            .get(idx.saturating_add(1))
            .copied()
            .unwrap_or(2_500),
    );
    let interp =
        lo.saturating_add(hi.saturating_sub(lo).saturating_mul(rem).saturating_add(50) / 100);
    let total = decade.saturating_mul(2_500).saturating_add(interp);
    u16::try_from(total.min(10_000)).unwrap_or(10_000)
}

/// Default minimum visible sliver threshold (`167 bps` = `2 px` on a `120 px` inline microbar).
pub const DEFAULT_MICROBAR_MIN_SLIVER_BPS: u16 = 167;

/// Simplified 3-segment fixed-zero Strata return microbar (`costs | earned | incentives`),
/// normalized to integer basis points (`0..=10_000`) with sub-threshold slivers omitted (`0`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StrataMicrobar {
    /// Execution, fee, and slippage cost share (`0..=10_000` bps; `0` when omitted).
    pub cost_bps: u16,
    /// Real earned protocol yield share (`0..=10_000` bps; `0` when omitted).
    pub earned_bps: u16,
    /// Hollow incentive / token emission share (`0..=10_000` bps; `0` when omitted).
    pub incentive_bps: u16,
}

impl StrataMicrobar {
    /// Computes the minimum sliver threshold in basis points for a target bar width and minimum
    /// drawable pixel/point width (e.g., `120 px` and `2 px` -> `167 bps`).
    #[must_use]
    pub fn min_sliver_bps_for_width(bar_width_px: u16, min_px: u16) -> u16 {
        if bar_width_px == 0 || min_px == 0 {
            return 0;
        }
        let num = u32::from(min_px).saturating_mul(10_000);
        let den = u32::from(bar_width_px);
        let ceil = num.div_ceil(den).min(10_000);
        u16::try_from(ceil).unwrap_or(10_000)
    }

    /// Builds a 3-segment [`StrataMicrobar`] from unsigned raw magnitude components, omitting any
    /// segment whose share is strictly below `min_sliver_bps` and re-normalizing the surviving
    /// segments to sum to `10_000` bps.
    #[must_use]
    pub fn from_raw_parts(
        cost_raw: u128,
        earned_raw: u128,
        incentive_raw: u128,
        min_sliver_bps: u16,
    ) -> Self {
        let total = cost_raw
            .saturating_add(earned_raw)
            .saturating_add(incentive_raw);
        if total == 0 {
            return Self::default();
        }
        let threshold = u128::from(min_sliver_bps.min(10_000));
        let keep_cost = if cost_raw.saturating_mul(10_000) / total >= threshold {
            cost_raw
        } else {
            0
        };
        let keep_earned = if earned_raw.saturating_mul(10_000) / total >= threshold {
            earned_raw
        } else {
            0
        };
        let keep_incentive = if incentive_raw.saturating_mul(10_000) / total >= threshold {
            incentive_raw
        } else {
            0
        };
        let kept_total = keep_cost
            .saturating_add(keep_earned)
            .saturating_add(keep_incentive);
        if kept_total == 0 {
            return Self::default();
        }

        let mut c = u16::try_from(keep_cost.saturating_mul(10_000) / kept_total).unwrap_or(0);
        let mut e = u16::try_from(keep_earned.saturating_mul(10_000) / kept_total).unwrap_or(0);
        let mut i = u16::try_from(keep_incentive.saturating_mul(10_000) / kept_total).unwrap_or(0);
        let sum = c.saturating_add(e).saturating_add(i);
        let remainder = 10_000u16.saturating_sub(sum);
        if remainder > 0 {
            // Assign rounding remainder deterministically to the largest surviving segment.
            if keep_earned >= keep_cost && keep_earned >= keep_incentive {
                e = e.saturating_add(remainder);
            } else if keep_cost >= keep_incentive {
                c = c.saturating_add(remainder);
            } else {
                i = i.saturating_add(remainder);
            }
        }
        Self {
            cost_bps: c,
            earned_bps: e,
            incentive_bps: i,
        }
    }

    /// Convenience constructor accepting unsigned basis-point component magnitudes.
    #[must_use]
    pub fn from_bps_parts(
        cost_bps: u32,
        earned_bps: u32,
        incentive_bps: u32,
        min_sliver_bps: u16,
    ) -> Self {
        Self::from_raw_parts(
            u128::from(cost_bps),
            u128::from(earned_bps),
            u128::from(incentive_bps),
            min_sliver_bps,
        )
    }

    /// Returns the number of visible (non-zero) segments (`0..=3`).
    #[must_use]
    pub const fn visible_segment_count(self) -> u8 {
        let mut count = 0u8;
        if self.cost_bps > 0 {
            count = count.saturating_add(1);
        }
        if self.earned_bps > 0 {
            count = count.saturating_add(1);
        }
        if self.incentive_bps > 0 {
            count = count.saturating_add(1);
        }
        count
    }
}

const fn group_separator(locale: Locale) -> char {
    match locale {
        Locale::EnUs | Locale::Pseudo => EN_US_GROUP_SEP,
        Locale::DeCh => DE_CH_GROUP_SEP,
    }
}

/// Scales `mag` from `10^-raw_decimals` to `10^-display_decimals` using pure base-10 string math
/// so even `raw_decimals = 36` or `u128::MAX` never overflows intermediate `10^k` multiplications.
fn scale_magnitude(
    mag: u128,
    raw_decimals: u8,
    display_decimals: u8,
    rounding: TruncateMode,
) -> String {
    let mut digits = format!("{mag}");
    if display_decimals == raw_decimals {
        return digits;
    }
    if display_decimals > raw_decimals {
        let extra = usize::from(display_decimals.saturating_sub(raw_decimals));
        digits.reserve(extra);
        for _ in 0..extra {
            digits.push('0');
        }
        return digits;
    }

    let drop_count = usize::from(raw_decimals.saturating_sub(display_decimals));
    if drop_count > digits.len() {
        return String::from("0");
    }
    if drop_count == digits.len() {
        let round_up = rounding == TruncateMode::HalfAwayFromZero
            && digits.as_bytes().first().is_some_and(|b| *b >= b'5');
        return if round_up {
            String::from("1")
        } else {
            String::from("0")
        };
    }

    let split_idx = digits.len().saturating_sub(drop_count);
    let first_dropped = digits.as_bytes().get(split_idx).copied().unwrap_or(b'0');
    let mut kept = String::from(digits.get(..split_idx).unwrap_or("0"));
    if rounding == TruncateMode::HalfAwayFromZero && first_dropped >= b'5' {
        increment_decimal_string(&mut kept);
    }
    kept
}

fn increment_decimal_string(digits: &mut String) {
    let mut bytes = std::mem::take(digits).into_bytes();
    let mut carry = true;
    for byte in bytes.iter_mut().rev() {
        if !carry {
            break;
        }
        if *byte == b'9' {
            *byte = b'0';
        } else {
            *byte = byte.saturating_add(1);
            carry = false;
        }
    }
    if carry {
        digits.push('1');
    }
    if let Ok(s) = String::from_utf8(bytes) {
        digits.push_str(&s);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberSign {
    Negative,
    Zero,
    Positive,
}

fn format_scaled_digits(
    scaled_digits: &str,
    display_decimals: u8,
    sep: char,
    num_sign: NumberSign,
    sign: SignDisplay,
) -> String {
    let dec = usize::from(display_decimals);
    let (whole_raw, frac_owned) = if dec == 0 {
        (scaled_digits, String::new())
    } else if scaled_digits.len() <= dec {
        let leading_zeros = dec.saturating_sub(scaled_digits.len());
        let mut frac = String::with_capacity(dec);
        for _ in 0..leading_zeros {
            frac.push('0');
        }
        frac.push_str(scaled_digits);
        ("0", frac)
    } else {
        let split = scaled_digits.len().saturating_sub(dec);
        let whole = scaled_digits.get(..split).unwrap_or("0");
        let frac = scaled_digits.get(split..).unwrap_or("");
        (whole, String::from(frac))
    };

    let whole_trimmed = whole_raw.trim_start_matches('0');
    let whole_clean = if whole_trimmed.is_empty() {
        "0"
    } else {
        whole_trimmed
    };
    let grouped_whole = insert_group_separators(whole_clean, sep);

    let mut out = String::with_capacity(grouped_whole.len().saturating_add(dec).saturating_add(6));
    match num_sign {
        NumberSign::Negative => out.push(UNICODE_MINUS),
        NumberSign::Positive if sign == SignDisplay::ExplicitPlus => out.push('+'),
        NumberSign::Zero | NumberSign::Positive => {}
    }
    out.push_str(&grouped_whole);
    if dec > 0 {
        let _ = write!(out, ".{frac_owned}");
    }
    out
}

fn insert_group_separators(digits: &str, sep: char) -> String {
    let len = digits.len();
    if len <= 3 {
        return String::from(digits);
    }
    let sep_count = len.saturating_sub(1) / 3;
    let mut out =
        String::with_capacity(len.saturating_add(sep_count.saturating_mul(sep.len_utf8())));
    let first_group = len % 3;
    let mut idx = 0usize;
    for ch in digits.chars() {
        if idx > 0
            && ((first_group == 0 && idx.is_multiple_of(3))
                || (first_group > 0 && idx >= first_group && (idx - first_group).is_multiple_of(3)))
        {
            out.push(sep);
        }
        out.push(ch);
        idx = idx.saturating_add(1);
    }
    out
}
