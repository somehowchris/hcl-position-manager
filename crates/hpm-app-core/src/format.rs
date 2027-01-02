//! Pure integer/decimal monetary formatter (`0` floating-point math).
//!
//! Enforces Glacier Ledger typographic and privacy laws (`ADR-026`, `ADR-031`, `SPEC-16`, `SPEC-17`):
//! - Explicit `+` or Unicode minus `−` (`U+2212`) on signed values (never ASCII hyphen `-`)
//! - Authentic locale grouping: `en-US` comma (`,`) and `de-CH` right single quotation mark (`’`, `U+2019`)
//! - Basis-point (`bps`) formatting, tabular right-alignment, and `••••` privacy redaction
//! - Short 6-hex `approval_digest` tail extraction for Dynamic Island / status-bar anti-phishing.

use serde::{Deserialize, Serialize};

use crate::model::{Locale, PrivacyMode};

/// Unicode minus sign (`U+2212`) used instead of ASCII hyphen-minus (`-`).
pub const UNICODE_MINUS: char = '\u{2212}';
const UNICODE_MINUS_STR: &str = "\u{2212}";

/// Swiss German (`de-CH`) thousands separator (`U+2019` right single quotation mark).
pub const DE_CH_GROUP_SEP: char = '\u{2019}';
const DE_CH_GROUP_SEP_STR: &str = "\u{2019}";

/// Standard `en-US` thousands separator (ASCII comma `,`).
pub const EN_US_GROUP_SEP: char = ',';
const EN_US_GROUP_SEP_STR: &str = ",";

/// 2-digit ASCII decimal lookup table (`00`..`99`) halving divisions during integer formatting.
const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Exact integer powers of ten (`10^0..=10^38`) fitting in `u128` for direct integer decimal
/// scaling without formatting discarded sub-display fractional digits.
const POW10_U128: [u128; 39] = [
    1,
    10,
    100,
    1_000,
    10_000,
    100_000,
    1_000_000,
    10_000_000,
    100_000_000,
    1_000_000_000,
    10_000_000_000,
    100_000_000_000,
    1_000_000_000_000,
    10_000_000_000_000,
    100_000_000_000_000,
    1_000_000_000_000_000,
    10_000_000_000_000_000,
    100_000_000_000_000_000,
    1_000_000_000_000_000_000,
    10_000_000_000_000_000_000,
    100_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000,
    1_000_000_000_000_000_000_000_000_000_000_000_000,
    10_000_000_000_000_000_000_000_000_000_000_000_000,
    100_000_000_000_000_000_000_000_000_000_000_000_000,
];

const TEN_POW_19: u128 = 10_000_000_000_000_000_000;
const ZEROS_64: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const SPACES_64: &str = "                                                                ";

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

    /// Standard cbBTC (`8` raw decimals, `6` displayed decimals) format specification.
    #[must_use]
    pub const fn cb_btc(locale: Locale, sign: SignDisplay, privacy: PrivacyMode) -> Self {
        Self {
            raw_decimals: 8,
            display_decimals: 6,
            locale,
            sign,
            privacy,
            rounding: TruncateMode::TowardZero,
            unit: "cbBTC",
        }
    }

    /// Format specification matching a [`crate::model::BaseCurrency`].
    #[must_use]
    pub const fn for_base_currency(
        currency: crate::model::BaseCurrency,
        locale: Locale,
        sign: SignDisplay,
        privacy: PrivacyMode,
    ) -> Self {
        match currency {
            crate::model::BaseCurrency::Usdc => Self::usdc(locale, sign, privacy),
            crate::model::BaseCurrency::Eth => Self::eth(locale, sign, privacy),
            crate::model::BaseCurrency::CbBtc => Self::cb_btc(locale, sign, privacy),
        }
    }
}

/// Formats a signed 128-bit integer smallest-unit amount into a [`FormattedAmount`] without any
/// floating-point operations.
#[must_use]
pub fn format_amount_i128(raw: i128, spec: AmountFormatSpec<'_>) -> FormattedAmount {
    let mag: u128 = raw.unsigned_abs();
    let mut raw_buf = [0u8; 40];
    let raw_digits = format_u128_stack(mag, &mut raw_buf);
    let raw_str = core::str::from_utf8(raw_digits).unwrap_or("0");
    let mut raw_signed = String::with_capacity(raw_str.len().saturating_add(usize::from(raw < 0)));
    if raw < 0 {
        raw_signed.push('-');
    }
    raw_signed.push_str(raw_str);

    let display = if spec.privacy == PrivacyMode::Redacted {
        format_redacted_display(spec.unit)
    } else if spec.raw_decimals == spec.display_decimals {
        format_display_from_ascii_digits(raw_str, 0, spec, sign_of(raw, mag))
    } else if spec.display_decimals > spec.raw_decimals {
        let trailing_zeros = usize::from(spec.display_decimals.saturating_sub(spec.raw_decimals));
        format_display_from_ascii_digits(raw_str, trailing_zeros, spec, sign_of(raw, mag))
    } else {
        // Reuse already-formatted `raw_digits` so `format_amount_i128` never pays a second
        // `u128` division + digit conversion.
        format_display_scaled_down_from_digits(raw, raw_digits, spec)
    };

    FormattedAmount {
        raw_signed,
        display,
        unit: String::from(spec.unit),
        decimals: spec.raw_decimals,
        locale: spec.locale,
        privacy: spec.privacy,
    }
}

fn format_display_scaled_down_from_digits(
    raw: i128,
    raw_digits: &[u8],
    spec: AmountFormatSpec<'_>,
) -> String {
    let drop_count = usize::from(spec.raw_decimals.saturating_sub(spec.display_decimals));
    let mut carry_buf = [0u8; 41];
    let scaled_bytes: &[u8] = match drop_count.cmp(&raw_digits.len()) {
        core::cmp::Ordering::Greater => b"0",
        core::cmp::Ordering::Equal => {
            if spec.rounding == TruncateMode::HalfAwayFromZero
                && raw_digits.first().is_some_and(|&b| b >= b'5')
            {
                b"1"
            } else {
                b"0"
            }
        }
        core::cmp::Ordering::Less => {
            let split = raw_digits.len().saturating_sub(drop_count);
            let kept = raw_digits.get(..split).unwrap_or(b"0");
            let round_up = spec.rounding == TruncateMode::HalfAwayFromZero
                && raw_digits.get(split).is_some_and(|&b| b >= b'5');
            if round_up {
                let end = split.saturating_add(1);
                let mut carried = false;
                let mut copied = false;
                if let Some(dst) = carry_buf.get_mut(1..end) {
                    dst.copy_from_slice(kept);
                    copied = true;
                    let mut carry = true;
                    for b in dst.iter_mut().rev() {
                        if !carry {
                            break;
                        }
                        if *b == b'9' {
                            *b = b'0';
                        } else {
                            *b = b.saturating_add(1);
                            carry = false;
                        }
                    }
                    carried = carry;
                }
                if !copied {
                    kept
                } else if carried {
                    if let Some(slot0) = carry_buf.first_mut() {
                        *slot0 = b'1';
                    }
                    carry_buf.get(..end).unwrap_or(b"1")
                } else {
                    carry_buf.get(1..end).unwrap_or(b"0")
                }
            } else {
                kept
            }
        }
    };

    let scaled_str = core::str::from_utf8(scaled_bytes).unwrap_or("0");
    let num_sign = if raw == 0 || scaled_str == "0" {
        NumberSign::Zero
    } else if raw < 0 {
        NumberSign::Negative
    } else {
        NumberSign::Positive
    };
    format_display_from_ascii_digits(scaled_str, 0, spec, num_sign)
}

/// Formats only the display string of a signed 128-bit integer smallest-unit amount without
/// allocating `raw_signed` or `unit` strings.
#[must_use]
pub fn format_amount_display_i128(raw: i128, spec: AmountFormatSpec<'_>) -> String {
    if spec.privacy == PrivacyMode::Redacted {
        return format_redacted_display(spec.unit);
    }
    format_display_from_mag(raw, raw.unsigned_abs(), spec)
}

fn format_redacted_display(unit: &str) -> String {
    if unit.is_empty() {
        String::from(REDACTED_MASK)
    } else {
        let mut out = String::with_capacity(
            REDACTED_MASK
                .len()
                .saturating_add(1)
                .saturating_add(unit.len()),
        );
        out.push_str(REDACTED_MASK);
        out.push(' ');
        out.push_str(unit);
        out
    }
}

#[inline]
const fn sign_of(raw: i128, scaled_mag: u128) -> NumberSign {
    if scaled_mag == 0 || raw == 0 {
        NumberSign::Zero
    } else if raw < 0 {
        NumberSign::Negative
    } else {
        NumberSign::Positive
    }
}

fn format_display_from_mag(raw: i128, mag: u128, spec: AmountFormatSpec<'_>) -> String {
    let mut digits_buf = [0u8; 40];
    if spec.raw_decimals >= spec.display_decimals {
        let drop_count = usize::from(spec.raw_decimals.saturating_sub(spec.display_decimals));
        let scaled = scale_down_u128(mag, drop_count, spec.rounding);
        let num_sign = sign_of(raw, scaled);
        let digits = format_u128_stack(scaled, &mut digits_buf);
        let digits_str = core::str::from_utf8(digits).unwrap_or("0");
        format_display_from_ascii_digits(digits_str, 0, spec, num_sign)
    } else {
        let trailing_zeros = usize::from(spec.display_decimals.saturating_sub(spec.raw_decimals));
        let num_sign = sign_of(raw, mag);
        let digits = format_u128_stack(mag, &mut digits_buf);
        let digits_str = core::str::from_utf8(digits).unwrap_or("0");
        format_display_from_ascii_digits(digits_str, trailing_zeros, spec, num_sign)
    }
}

#[inline]
const fn scale_down_const_u128<const DIV: u128>(mag: u128, rounding: TruncateMode) -> u128 {
    let q = mag / DIV;
    if matches!(rounding, TruncateMode::HalfAwayFromZero)
        && mag.wrapping_sub(q.wrapping_mul(DIV)) >= (DIV >> 1)
    {
        q.saturating_add(1)
    } else {
        q
    }
}

#[inline]
const fn scale_down_const_u64<const DIV: u64>(mag: u64, rounding: TruncateMode) -> u64 {
    let q = mag / DIV;
    if matches!(rounding, TruncateMode::HalfAwayFromZero)
        && mag.wrapping_sub(q.wrapping_mul(DIV)) >= (DIV >> 1)
    {
        q.saturating_add(1)
    } else {
        q
    }
}

#[inline]
fn scale_down_u128(mag: u128, drop_count: usize, rounding: TruncateMode) -> u128 {
    if let Ok(mag64) = u64::try_from(mag) {
        return match drop_count {
            0 => mag,
            2 => u128::from(scale_down_const_u64::<100>(mag64, rounding)),
            4 => u128::from(scale_down_const_u64::<10_000>(mag64, rounding)),
            6 => u128::from(scale_down_const_u64::<1_000_000>(mag64, rounding)),
            8 => u128::from(scale_down_const_u64::<100_000_000>(mag64, rounding)),
            14 => u128::from(scale_down_const_u64::<100_000_000_000_000>(mag64, rounding)),
            16 => u128::from(scale_down_const_u64::<10_000_000_000_000_000>(
                mag64, rounding,
            )),
            18 => u128::from(scale_down_const_u64::<1_000_000_000_000_000_000>(
                mag64, rounding,
            )),
            _ => scale_down_u128_generic(mag, drop_count, rounding),
        };
    }
    match drop_count {
        0 => mag,
        2 => scale_down_const_u128::<100>(mag, rounding),
        4 => scale_down_const_u128::<10_000>(mag, rounding),
        6 => scale_down_const_u128::<1_000_000>(mag, rounding),
        8 => scale_down_const_u128::<100_000_000>(mag, rounding),
        14 => scale_down_const_u128::<100_000_000_000_000>(mag, rounding),
        16 => scale_down_const_u128::<10_000_000_000_000_000>(mag, rounding),
        18 => scale_down_const_u128::<1_000_000_000_000_000_000>(mag, rounding),
        _ => scale_down_u128_generic(mag, drop_count, rounding),
    }
}

#[cold]
#[inline(never)]
fn scale_down_u128_generic(mag: u128, drop_count: usize, rounding: TruncateMode) -> u128 {
    let Some(&div) = POW10_U128.get(drop_count) else {
        // `u128::MAX` has 39 digits starting with `'3'`, so dropping >= 39 digits always yields 0
        // under both `TowardZero` and `HalfAwayFromZero`.
        return 0;
    };
    let q = mag / div;
    if rounding == TruncateMode::HalfAwayFromZero && (mag % div) >= (div >> 1) {
        q.saturating_add(1)
    } else {
        q
    }
}

fn format_display_from_ascii_digits(
    digits_str: &str,
    trailing_zeros: usize,
    spec: AmountFormatSpec<'_>,
    num_sign: NumberSign,
) -> String {
    let sep = group_separator_str(spec.locale);
    let is_pseudo = spec.locale == Locale::Pseudo;
    let dec = usize::from(spec.display_decimals);
    let total_scaled = digits_str.len().saturating_add(trailing_zeros);

    let sign_len = match num_sign {
        NumberSign::Negative => UNICODE_MINUS_STR.len(),
        NumberSign::Positive if spec.sign == SignDisplay::ExplicitPlus => 1,
        NumberSign::Zero | NumberSign::Positive => 0,
    };
    let whole_len = if dec == 0 {
        digits_str.len()
    } else if total_scaled <= dec {
        1
    } else {
        total_scaled.saturating_sub(dec)
    };
    let sep_bytes = whole_len
        .saturating_sub(1)
        .saturating_div(3)
        .saturating_mul(sep.len());
    let cap = usize::from(is_pseudo)
        .saturating_mul(2)
        .saturating_add(sign_len)
        .saturating_add(whole_len)
        .saturating_add(sep_bytes)
        .saturating_add(if dec > 0 {
            1usize.saturating_add(dec)
        } else {
            0
        })
        .saturating_add(if spec.unit.is_empty() {
            0
        } else {
            1usize.saturating_add(spec.unit.len())
        });

    let mut display = String::with_capacity(cap);
    if is_pseudo {
        display.push('[');
    }
    match num_sign {
        NumberSign::Negative => display.push_str(UNICODE_MINUS_STR),
        NumberSign::Positive if spec.sign == SignDisplay::ExplicitPlus => display.push('+'),
        NumberSign::Zero | NumberSign::Positive => {}
    }

    if dec == 0 {
        write_grouped_ascii_str(&mut display, digits_str, sep);
    } else if total_scaled <= dec {
        display.push_str("0.");
        push_zeros(&mut display, dec.saturating_sub(total_scaled));
        display.push_str(digits_str);
        push_zeros(&mut display, trailing_zeros);
    } else if trailing_zeros == 0 {
        let split = digits_str.len().saturating_sub(dec);
        let (whole, frac) = digits_str.split_at(split);
        write_grouped_ascii_str(&mut display, whole, sep);
        display.push('.');
        display.push_str(frac);
    } else {
        // `trailing_zeros = display_decimals - raw_decimals`, so `dec - trailing_zeros = raw_decimals`.
        let raw_dec = usize::from(spec.raw_decimals);
        let split = digits_str.len().saturating_sub(raw_dec);
        let (whole, frac) = digits_str.split_at(split);
        write_grouped_ascii_str(&mut display, whole, sep);
        display.push('.');
        display.push_str(frac);
        push_zeros(&mut display, trailing_zeros);
    }

    if !spec.unit.is_empty() {
        display.push(' ');
        display.push_str(spec.unit);
    }
    if is_pseudo {
        display.push(']');
    }
    display
}

/// Formats an unsigned 128-bit integer with locale thousands grouping (e.g., block numbers or counts).
#[must_use]
pub fn format_grouped_u128(value: u128, locale: Locale) -> String {
    let mut buf = [0u8; 40];
    let digits = format_u128_stack(value, &mut buf);
    let digits_str = core::str::from_utf8(digits).unwrap_or("0");
    let sep = group_separator_str(locale);
    let sep_count = digits_str.len().saturating_sub(1) / 3;
    let mut out = String::with_capacity(
        digits_str
            .len()
            .saturating_add(sep_count.saturating_mul(sep.len())),
    );
    write_grouped_ascii_str(&mut out, digits_str, sep);
    out
}

/// Formats a signed integer basis-point value (e.g. `41` -> `"+41 bps"`, `-1420` -> `"−1,420 bps"`
/// in `en-US` or `"−1’420 bps"` in `de-CH`).
#[must_use]
pub fn format_bps(bps: i64, locale: Locale, sign: SignDisplay, privacy: PrivacyMode) -> String {
    if privacy == PrivacyMode::Redacted {
        let mut out = String::with_capacity(REDACTED_MASK.len().saturating_add(4));
        out.push_str(REDACTED_MASK);
        out.push_str(" bps");
        return out;
    }
    let mut buf = [0u8; 20];
    let digits = format_u64_stack(bps.unsigned_abs(), &mut buf);
    let digits_str = core::str::from_utf8(digits).unwrap_or("0");
    let sep = group_separator_str(locale);
    let is_pseudo = locale == Locale::Pseudo;
    let sep_count = digits_str.len().saturating_sub(1) / 3;
    let sign_len = if bps < 0 {
        UNICODE_MINUS_STR.len()
    } else {
        usize::from(bps > 0 && sign == SignDisplay::ExplicitPlus)
    };
    let mut out = String::with_capacity(
        digits_str
            .len()
            .saturating_add(sep_count.saturating_mul(sep.len()))
            .saturating_add(sign_len)
            .saturating_add(usize::from(is_pseudo).saturating_mul(2))
            .saturating_add(4),
    );
    if is_pseudo {
        out.push('[');
    }
    if bps < 0 {
        out.push_str(UNICODE_MINUS_STR);
    } else if bps > 0 && sign == SignDisplay::ExplicitPlus {
        out.push('+');
    }
    write_grouped_ascii_str(&mut out, digits_str, sep);
    out.push_str(" bps");
    if is_pseudo {
        out.push(']');
    }
    out
}

/// Formats an unsigned health-factor basis-point value (`10_000` = `1.00`, `21_400` = `2.14`).
#[must_use]
pub fn format_health_factor_bps(hf_bps: u32, locale: Locale) -> String {
    let whole = hf_bps / 10_000;
    let frac = (hf_bps % 10_000) / 100;
    let mut buf = [0u8; 20];
    if whole < 1_000 {
        let end = buf.len().saturating_sub(3);
        let start = write_u64_into(u64::from(whole), &mut buf, end);
        let pair = usize::try_from(frac).unwrap_or(0).saturating_mul(2);
        if let Some(dot) = buf.get_mut(end) {
            *dot = b'.';
        }
        if let (Some(dst), Some(src)) = (
            buf.get_mut(end.saturating_add(1)..end.saturating_add(3)),
            DEC_DIGITS_LUT.get(pair..pair.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
        return String::from(
            buf.get(start..)
                .and_then(|s| core::str::from_utf8(s).ok())
                .unwrap_or("0.00"),
        );
    }
    let digits = format_u64_stack(u64::from(whole), &mut buf);
    let digits_str = core::str::from_utf8(digits).unwrap_or("0");
    let sep = group_separator_str(locale);
    let sep_count = digits_str.len().saturating_sub(1) / 3;
    let mut out = String::with_capacity(
        digits_str
            .len()
            .saturating_add(sep_count.saturating_mul(sep.len()))
            .saturating_add(3),
    );
    write_grouped_ascii_str(&mut out, digits_str, sep);
    out.push('.');
    let tens = u8::try_from(frac / 10).unwrap_or(0);
    let ones = u8::try_from(frac % 10).unwrap_or(0);
    out.push(char::from(b'0'.saturating_add(tens)));
    out.push(char::from(b'0'.saturating_add(ones)));
    out
}

/// Formats a countdown in seconds as `MM:SS` (or `HH:MM:SS` when `>= 3600 s`) with zero floats.
#[must_use]
pub fn format_ttl_clock(remaining_secs: u64) -> String {
    let hours = remaining_secs / 3_600;
    let rem = remaining_secs % 3_600;
    let minutes = usize::try_from(rem / 60).unwrap_or(0);
    let seconds = usize::try_from(rem % 60).unwrap_or(0);
    let mut out_buf = [0u8; 32];
    let mut pos = 0_usize;
    if hours > 0 {
        if hours < 100 {
            let idx = usize::try_from(hours).unwrap_or(0).saturating_mul(2);
            if let (Some(dst), Some(src)) = (
                out_buf.get_mut(pos..pos.saturating_add(2)),
                DEC_DIGITS_LUT.get(idx..idx.saturating_add(2)),
            ) {
                dst.copy_from_slice(src);
                pos = pos.saturating_add(2);
            }
        } else {
            let mut hbuf = [0u8; 20];
            let hbytes = format_u64_stack(hours, &mut hbuf);
            if let Some(dst) = out_buf.get_mut(pos..pos.saturating_add(hbytes.len())) {
                dst.copy_from_slice(hbytes);
                pos = pos.saturating_add(hbytes.len());
            }
        }
        if let Some(slot) = out_buf.get_mut(pos) {
            *slot = b':';
            pos = pos.saturating_add(1);
        }
    }
    let m_idx = minutes.saturating_mul(2);
    if let (Some(dst), Some(src)) = (
        out_buf.get_mut(pos..pos.saturating_add(2)),
        DEC_DIGITS_LUT.get(m_idx..m_idx.saturating_add(2)),
    ) {
        dst.copy_from_slice(src);
        pos = pos.saturating_add(2);
    }
    if let Some(slot) = out_buf.get_mut(pos) {
        *slot = b':';
        pos = pos.saturating_add(1);
    }
    let s_idx = seconds.saturating_mul(2);
    if let (Some(dst), Some(src)) = (
        out_buf.get_mut(pos..pos.saturating_add(2)),
        DEC_DIGITS_LUT.get(s_idx..s_idx.saturating_add(2)),
    ) {
        dst.copy_from_slice(src);
        pos = pos.saturating_add(2);
    }
    String::from(
        out_buf
            .get(..pos)
            .and_then(|s| core::str::from_utf8(s).ok())
            .unwrap_or("00:00"),
    )
}

/// Right-aligns a pre-formatted tabular numeric string to at least `width` Unicode scalar values
/// using ASCII spaces for monospaced / CLI / inspector columns.
#[must_use]
pub fn align_tabular_right(text: &str, width: usize) -> String {
    let count = if text.is_ascii() {
        text.len()
    } else {
        text.chars().count()
    };
    if count >= width {
        return String::from(text);
    }
    let pad = width.saturating_sub(count);
    let mut out = String::with_capacity(text.len().saturating_add(pad));
    push_spaces(&mut out, pad);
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

/// Fast ASCII-edge trim bypassing Unicode whitespace table scans for the 99.9% ASCII-bounded
/// fast path while preserving 100% `str::trim()` parity on Unicode whitespace.
#[inline]
fn trim_ascii_fast(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    if let (Some(&first), Some(&last)) = (bytes.first(), bytes.last())
        && (0x21..=0x7E).contains(&first)
        && (0x21..=0x7E).contains(&last)
    {
        return raw;
    }
    raw.trim()
}

/// Branchless 8-byte SWAR ASCII hex validator returning `0` iff all 8 bytes are in
/// `0-9 | a-f | A-F` (zero inter-lane carries across all `0x00..=0xFF` inputs).
#[inline]
const fn hex8_invalid_mask(chunk: [u8; 8]) -> u64 {
    const M80: u64 = 0x8080_8080_8080_8080;
    const M20: u64 = 0x2020_2020_2020_2020;
    const M50: u64 = 0x5050_5050_5050_5050;
    const M46: u64 = 0x4646_4646_4646_4646;
    const M1F: u64 = 0x1F1F_1F1F_1F1F_1F1F;
    const M19: u64 = 0x1919_1919_1919_1919;

    let w = u64::from_le_bytes(chunk);
    let w7 = w & !M80;
    let is_digit = (w7.wrapping_add(M50) & !w7.wrapping_add(M46)) & M80;
    let lower = w7 | M20;
    let is_alpha = (lower.wrapping_add(M1F) & !lower.wrapping_add(M19)) & M80;
    (w & M80) | ((is_digit | is_alpha) ^ M80)
}

#[inline]
fn all_ascii_hex_swar(bytes: &[u8]) -> bool {
    let (chunks, tail) = bytes.as_chunks::<8>();
    let mut invalid = 0_u64;
    for &chunk in chunks {
        invalid |= hex8_invalid_mask(chunk);
    }
    if invalid != 0 {
        return false;
    }
    tail.iter().all(u8::is_ascii_hexdigit)
}

#[inline]
fn strip_hex_prefix_bytes(bytes: &[u8]) -> Option<&[u8]> {
    let (&[b0, b1], rest) = bytes.split_first_chunk::<2>()?;
    (b0 == b'0' && (b1 == b'x' || b1 == b'X')).then_some(rest)
}

#[inline]
fn lowercase_tail6_string(hex_bytes: &[u8]) -> Option<String> {
    let (_, &[b0, b1, b2, b3, b4, b5]) = hex_bytes.split_last_chunk::<6>()?;
    let lowered = [
        b0.to_ascii_lowercase(),
        b1.to_ascii_lowercase(),
        b2.to_ascii_lowercase(),
        b3.to_ascii_lowercase(),
        b4.to_ascii_lowercase(),
        b5.to_ascii_lowercase(),
    ];
    core::str::from_utf8(&lowered).ok().map(String::from)
}

/// Returns `true` iff `raw` is a canonical 32-byte (`0x` + 64 ASCII hex chars) digest/hash.
#[must_use]
pub fn is_valid_canonical_b256_hex(raw: &str) -> bool {
    let trimmed = trim_ascii_fast(raw);
    let Some(stripped) = strip_hex_prefix_bytes(trimmed.as_bytes()) else {
        return false;
    };
    if stripped.len() != 64 {
        return false;
    }
    let (chunks, _) = stripped.as_chunks::<8>();
    let mut invalid = 0_u64;
    for &chunk in chunks {
        invalid |= hex8_invalid_mask(chunk);
    }
    invalid == 0
}

/// Returns `true` iff `raw` is a canonical 20-byte (`0x` + 40 ASCII hex chars) EVM address.
#[must_use]
pub fn is_valid_evm_address(raw: &str) -> bool {
    let trimmed = trim_ascii_fast(raw);
    let Some(stripped) = strip_hex_prefix_bytes(trimmed.as_bytes()) else {
        return false;
    };
    if stripped.len() != 40 {
        return false;
    }
    let (chunks, _) = stripped.as_chunks::<8>();
    let mut invalid = 0_u64;
    for &chunk in chunks {
        invalid |= hex8_invalid_mask(chunk);
    }
    invalid == 0
}

/// Extracts the canonical lowercase 6-hex-character tail from a strictly canonical 32-byte
/// (`0x` + 64 hex) `approval_digest`. Rejects short or malformed strings fail-closed.
#[must_use]
pub fn canonical_approval_digest_tail(digest: &str) -> Option<String> {
    let trimmed = trim_ascii_fast(digest);
    let stripped = strip_hex_prefix_bytes(trimmed.as_bytes())?;
    if stripped.len() != 64 {
        return None;
    }
    let (chunks, _) = stripped.as_chunks::<8>();
    let mut invalid = 0_u64;
    for &chunk in chunks {
        invalid |= hex8_invalid_mask(chunk);
    }
    if invalid != 0 {
        return None;
    }
    lowercase_tail6_string(stripped)
}

/// Extracts the canonical lowercase 6-hex-character tail of an `approval_digest` (stripping any
/// leading `0x`/`0X` prefix) for Dynamic Island / Android status-bar anti-phishing verification.
///
/// Returns `None` if fewer than 6 valid ASCII hexadecimal characters are present.
#[must_use]
pub fn short_approval_digest_tail(digest: &str) -> Option<String> {
    let trimmed = trim_ascii_fast(digest).as_bytes();
    let stripped = strip_hex_prefix_bytes(trimmed).unwrap_or(trimmed);
    if stripped.len() < 6 || !all_ascii_hex_swar(stripped) {
        return None;
    }
    lowercase_tail6_string(stripped)
}

/// Formats a canonical short EIP-55/hex identifier like `"0x1111…1111"` (4 hex after `0x` + 4 tail).
#[must_use]
pub fn abbreviate_hex_id(hex_str: &str) -> String {
    let trimmed = trim_ascii_fast(hex_str);
    if trimmed.len() <= 12 {
        return String::from(trimmed);
    }
    let prefix = trimmed.get(..6).unwrap_or(trimmed);
    let tail_start = trimmed.len().saturating_sub(4);
    let suffix = trimmed.get(tail_start..).unwrap_or("");
    let mut out =
        String::with_capacity(prefix.len().saturating_add(3).saturating_add(suffix.len()));
    out.push_str(prefix);
    out.push('…');
    out.push_str(suffix);
    out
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

    /// Computes exact `floor(part * 10_000 / kept_total)` for `0 <= part <= kept_total <= u128::MAX / 10_000`
    /// using a precomputed single-division 32-bit reciprocal `(shift, recip)` plus exact `[-1, +1]`
    /// `u128` multiply verification — eliminating all software `__udivti3` calls and reducing 3
    /// divisions per microbar to 1 hardware 64-bit division.
    #[inline]
    fn div_bps_u128_recip(part: u128, kept_total: u128, shift: u32, recip: u64) -> u16 {
        if part == 0 {
            return 0;
        }
        if part == kept_total {
            return 10_000;
        }
        let num = part.wrapping_mul(10_000);
        let num_hi = u64::try_from(num >> shift).unwrap_or(0);
        let mut q =
            u64::try_from(u128::from(num_hi).wrapping_mul(u128::from(recip)) >> 64).unwrap_or(0);
        let prod = u128::from(q).wrapping_mul(kept_total);
        if prod > num {
            q = q.saturating_sub(1);
        } else if num.wrapping_sub(prod) >= kept_total {
            q = q.saturating_add(1);
            if num.wrapping_sub(u128::from(q).wrapping_mul(kept_total)) >= kept_total {
                q = q.saturating_add(1);
            }
        }
        u16::try_from(q).unwrap_or(0)
    }

    #[inline]
    fn from_u64_parts_exact(
        cost_raw: u64,
        earned_raw: u64,
        incentive_raw: u64,
        min_sliver_bps: u16,
    ) -> Self {
        let total = cost_raw
            .saturating_add(earned_raw)
            .saturating_add(incentive_raw);
        if total == 0 {
            return Self::default();
        }
        let threshold_total = total.wrapping_mul(u64::from(min_sliver_bps.min(10_000)));
        let keep_cost = if cost_raw.wrapping_mul(10_000) >= threshold_total {
            cost_raw
        } else {
            0
        };
        let keep_earned = if earned_raw.wrapping_mul(10_000) >= threshold_total {
            earned_raw
        } else {
            0
        };
        let keep_incentive = if incentive_raw.wrapping_mul(10_000) >= threshold_total {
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
        if keep_cost == kept_total {
            return Self {
                cost_bps: 10_000,
                earned_bps: 0,
                incentive_bps: 0,
            };
        }
        if keep_earned == kept_total {
            return Self {
                cost_bps: 0,
                earned_bps: 10_000,
                incentive_bps: 0,
            };
        }
        if keep_incentive == kept_total {
            return Self {
                cost_bps: 0,
                earned_bps: 0,
                incentive_bps: 10_000,
            };
        }
        let (mut c, mut e, mut i) = if let Ok(kt32) = u32::try_from(kept_total)
            && kt32 <= u32::MAX / 10_000
        {
            let div32 = |part: u64| -> u16 {
                if part == 0 {
                    return 0;
                }
                let p32 = u32::try_from(part).unwrap_or(0);
                u16::try_from(p32.wrapping_mul(10_000) / kt32).unwrap_or(0)
            };
            (div32(keep_cost), div32(keep_earned), div32(keep_incentive))
        } else {
            let div64 = |part: u64| -> u16 {
                if part == 0 {
                    return 0;
                }
                u16::try_from(part.wrapping_mul(10_000) / kept_total).unwrap_or(0)
            };
            (div64(keep_cost), div64(keep_earned), div64(keep_incentive))
        };
        let sum = c.saturating_add(e).saturating_add(i);
        let remainder = 10_000u16.saturating_sub(sum);
        if remainder > 0 {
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

    #[cold]
    #[inline(never)]
    fn from_raw_parts_saturating_fallback(
        cost_raw: u128,
        earned_raw: u128,
        incentive_raw: u128,
        total: u128,
        threshold: u128,
    ) -> Self {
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
        const MAX_U64_TOTAL: u128 = 1_844_674_407_370_955_u128;
        const MAX_U128_EXACT_TOTAL: u128 = u128::MAX / 10_000;

        let total = cost_raw
            .saturating_add(earned_raw)
            .saturating_add(incentive_raw);
        if total == 0 {
            return Self::default();
        }
        if total <= MAX_U64_TOTAL {
            return Self::from_u64_parts_exact(
                u64::try_from(cost_raw).unwrap_or(0),
                u64::try_from(earned_raw).unwrap_or(0),
                u64::try_from(incentive_raw).unwrap_or(0),
                min_sliver_bps,
            );
        }
        let threshold = u128::from(min_sliver_bps.min(10_000));
        if total > MAX_U128_EXACT_TOTAL {
            return Self::from_raw_parts_saturating_fallback(
                cost_raw,
                earned_raw,
                incentive_raw,
                total,
                threshold,
            );
        }

        let threshold_total = total.wrapping_mul(threshold);
        let keep_cost = if cost_raw.wrapping_mul(10_000) >= threshold_total {
            cost_raw
        } else {
            0
        };
        let keep_earned = if earned_raw.wrapping_mul(10_000) >= threshold_total {
            earned_raw
        } else {
            0
        };
        let keep_incentive = if incentive_raw.wrapping_mul(10_000) >= threshold_total {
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

        let shift = 128_u32
            .saturating_sub(kept_total.leading_zeros())
            .saturating_sub(32);
        let den_hi = u64::try_from(kept_total >> shift).unwrap_or(1).max(1);
        let recip = u64::MAX / den_hi;
        let mut c = Self::div_bps_u128_recip(keep_cost, kept_total, shift, recip);
        let mut e = Self::div_bps_u128_recip(keep_earned, kept_total, shift, recip);
        let mut i = Self::div_bps_u128_recip(keep_incentive, kept_total, shift, recip);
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
        Self::from_u64_parts_exact(
            u64::from(cost_bps),
            u64::from(earned_bps),
            u64::from(incentive_bps),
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

const fn group_separator_str(locale: Locale) -> &'static str {
    match locale {
        Locale::EnUs | Locale::Pseudo => EN_US_GROUP_SEP_STR,
        Locale::DeCh => DE_CH_GROUP_SEP_STR,
    }
}

#[inline]
fn write_u64_into(mut value: u64, buf: &mut [u8], mut pos: usize) -> usize {
    while value >= 100 {
        let pair = usize::try_from(value % 100).unwrap_or(0).saturating_mul(2);
        value /= 100;
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(pair..pair.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if value >= 10 {
        let pair = usize::try_from(value).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(pair..pair.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.saturating_add(u8::try_from(value).unwrap_or(0));
        }
    }
    pos
}

#[inline]
fn write_u32_4_padded(value: u32, buf: &mut [u8], pos: usize) -> usize {
    let hi = usize::try_from(value / 100).unwrap_or(0).saturating_mul(2);
    let lo = usize::try_from(value % 100).unwrap_or(0).saturating_mul(2);
    let p_lo = pos.saturating_sub(2);
    let p_hi = pos.saturating_sub(4);
    if let (Some(dst), Some(src)) = (
        buf.get_mut(p_lo..pos),
        DEC_DIGITS_LUT.get(lo..lo.saturating_add(2)),
    ) {
        dst.copy_from_slice(src);
    }
    if let (Some(dst), Some(src)) = (
        buf.get_mut(p_hi..p_lo),
        DEC_DIGITS_LUT.get(hi..hi.saturating_add(2)),
    ) {
        dst.copy_from_slice(src);
    }
    p_hi
}

#[inline]
fn write_u64_19_padded(value: u64, buf: &mut [u8], mut pos: usize) -> usize {
    // Split 19 digits into `top3 (0..=999)` + `mid8` + `lo8`, converting each 8-digit block via
    // 32-bit `u32` arithmetic (2x faster hardware division than 64-bit `u64`).
    let lo8 = u32::try_from(value % 100_000_000).unwrap_or(0);
    let rem11 = value / 100_000_000;
    let mid8 = u32::try_from(rem11 % 100_000_000).unwrap_or(0);
    let top3 = u32::try_from(rem11 / 100_000_000).unwrap_or(0);

    pos = write_u32_4_padded(lo8 % 10_000, buf, pos);
    pos = write_u32_4_padded(lo8 / 10_000, buf, pos);
    pos = write_u32_4_padded(mid8 % 10_000, buf, pos);
    pos = write_u32_4_padded(mid8 / 10_000, buf, pos);

    let pair = usize::try_from(top3 % 100).unwrap_or(0).saturating_mul(2);
    pos = pos.saturating_sub(2);
    if let (Some(dst), Some(src)) = (
        buf.get_mut(pos..pos.saturating_add(2)),
        DEC_DIGITS_LUT.get(pair..pair.saturating_add(2)),
    ) {
        dst.copy_from_slice(src);
    }
    pos = pos.saturating_sub(1);
    if let Some(slot) = buf.get_mut(pos) {
        *slot = b'0'.saturating_add(u8::try_from(top3 / 100).unwrap_or(0));
    }
    pos
}

#[inline]
fn format_u64_stack(value: u64, buf: &mut [u8; 20]) -> &[u8] {
    let end = buf.len();
    let pos = write_u64_into(value, buf, end);
    buf.get(pos..).unwrap_or(b"0")
}

#[inline]
fn format_u128_stack(value: u128, buf: &mut [u8; 40]) -> &[u8] {
    let end = buf.len();
    if let Ok(v64) = u64::try_from(value) {
        let pos = write_u64_into(v64, buf, end);
        return buf.get(pos..).unwrap_or(b"0");
    }
    let hi = value / TEN_POW_19;
    let lo = u64::try_from(value.wrapping_sub(hi.wrapping_mul(TEN_POW_19))).unwrap_or(0);
    let pos = write_u64_19_padded(lo, buf, end);
    let start = if let Ok(hi64) = u64::try_from(hi) {
        write_u64_into(hi64, buf, pos)
    } else {
        let top_u128 = hi / TEN_POW_19;
        let top = u64::try_from(top_u128).unwrap_or(0);
        let mid = u64::try_from(hi.wrapping_sub(top_u128.wrapping_mul(TEN_POW_19))).unwrap_or(0);
        let pos2 = write_u64_19_padded(mid, buf, pos);
        write_u64_into(top, buf, pos2)
    };
    buf.get(start..).unwrap_or(b"0")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NumberSign {
    Negative,
    Zero,
    Positive,
}

#[inline]
fn push_zeros(out: &mut String, mut count: usize) {
    while count > 0 {
        let take = count.min(ZEROS_64.len());
        if let Some(chunk) = ZEROS_64.get(..take) {
            out.push_str(chunk);
        }
        count = count.saturating_sub(take);
    }
}

#[inline]
fn push_spaces(out: &mut String, mut count: usize) {
    while count > 0 {
        let take = count.min(SPACES_64.len());
        if let Some(chunk) = SPACES_64.get(..take) {
            out.push_str(chunk);
        }
        count = count.saturating_sub(take);
    }
}

#[inline]
fn write_grouped_ascii_str(out: &mut String, digits: &str, sep: &str) {
    let len = digits.len();
    if len <= 3 {
        out.push_str(digits);
        return;
    }
    let first_group = match len % 3 {
        0 => 3,
        rem => rem,
    };
    let (head, mut rest) = digits.split_at(first_group);
    out.push_str(head);
    while let Some((chunk, tail)) = rest.split_at_checked(3) {
        out.push_str(sep);
        out.push_str(chunk);
        rest = tail;
    }
}

#[cfg(test)]
mod format_parity_tests {
    use super::{
        AmountFormatSpec, DE_CH_GROUP_SEP, EN_US_GROUP_SEP, REDACTED_MASK, SignDisplay,
        StrataMicrobar, TruncateMode, UNICODE_MINUS, abbreviate_hex_id, align_tabular_right,
        canonical_approval_digest_tail, format_amount_display_i128, format_amount_i128, format_bps,
        format_grouped_u128, format_health_factor_bps, format_ttl_clock, hex8_invalid_mask,
        is_valid_canonical_b256_hex, is_valid_evm_address, short_approval_digest_tail,
    };
    use crate::model::{Locale, PrivacyMode};

    fn ref_group_sep(locale: Locale) -> char {
        match locale {
            Locale::EnUs | Locale::Pseudo => EN_US_GROUP_SEP,
            Locale::DeCh => DE_CH_GROUP_SEP,
        }
    }

    fn ref_grouped(digits: &str, sep: char) -> String {
        let mut out = String::new();
        let len = digits.len();
        let first = len % 3;
        for (idx, ch) in digits.chars().enumerate() {
            if idx > 0
                && ((first == 0 && idx.is_multiple_of(3))
                    || (first > 0 && idx >= first && (idx - first).is_multiple_of(3)))
            {
                out.push(sep);
            }
            out.push(ch);
        }
        out
    }

    fn ref_format_display_i128(raw: i128, spec: AmountFormatSpec<'_>) -> String {
        if spec.privacy == PrivacyMode::Redacted {
            return if spec.unit.is_empty() {
                String::from(REDACTED_MASK)
            } else {
                format!("{REDACTED_MASK} {}", spec.unit)
            };
        }
        let raw_digits = raw.unsigned_abs().to_string();
        let scaled = match spec.display_decimals.cmp(&spec.raw_decimals) {
            core::cmp::Ordering::Equal => raw_digits,
            core::cmp::Ordering::Greater => {
                let extra = usize::from(spec.display_decimals - spec.raw_decimals);
                format!("{raw_digits}{}", "0".repeat(extra))
            }
            core::cmp::Ordering::Less => {
                let drop_count = usize::from(spec.raw_decimals - spec.display_decimals);
                match drop_count.cmp(&raw_digits.len()) {
                    core::cmp::Ordering::Greater => String::from("0"),
                    core::cmp::Ordering::Equal => {
                        let up = spec.rounding == TruncateMode::HalfAwayFromZero
                            && raw_digits.as_bytes().first().is_some_and(|&b| b >= b'5');
                        String::from(if up { "1" } else { "0" })
                    }
                    core::cmp::Ordering::Less => {
                        let split = raw_digits.len() - drop_count;
                        let first_dropped =
                            raw_digits.as_bytes().get(split).copied().unwrap_or(b'0');
                        let kept = raw_digits.get(..split).unwrap_or("0");
                        if spec.rounding == TruncateMode::HalfAwayFromZero && first_dropped >= b'5'
                        {
                            let mut bytes = kept.as_bytes().to_vec();
                            let mut carry = true;
                            for b in bytes.iter_mut().rev() {
                                if !carry {
                                    break;
                                }
                                if *b == b'9' {
                                    *b = b'0';
                                } else {
                                    *b += 1;
                                    carry = false;
                                }
                            }
                            if carry {
                                bytes.insert(0, b'1');
                            }
                            String::from_utf8(bytes).unwrap_or_default()
                        } else {
                            String::from(kept)
                        }
                    }
                }
            }
        };

        let is_zero = raw == 0 || scaled.bytes().all(|b| b == b'0');
        let sep = ref_group_sep(spec.locale);
        let dec = usize::from(spec.display_decimals);
        let mut out = String::new();
        if spec.locale == Locale::Pseudo {
            out.push('[');
        }
        if !is_zero && raw < 0 {
            out.push(UNICODE_MINUS);
        } else if !is_zero && raw > 0 && spec.sign == SignDisplay::ExplicitPlus {
            out.push('+');
        }
        if dec == 0 {
            let trimmed = scaled.trim_start_matches('0');
            out.push_str(&ref_grouped(
                if trimmed.is_empty() { "0" } else { trimmed },
                sep,
            ));
        } else if scaled.len() <= dec {
            out.push_str("0.");
            out.push_str(&"0".repeat(dec - scaled.len()));
            out.push_str(&scaled);
        } else {
            let split = scaled.len() - dec;
            let whole = scaled.get(..split).unwrap_or("0").trim_start_matches('0');
            let frac = scaled.get(split..).unwrap_or("");
            out.push_str(&ref_grouped(
                if whole.is_empty() { "0" } else { whole },
                sep,
            ));
            out.push('.');
            out.push_str(frac);
        }
        if !spec.unit.is_empty() {
            out.push(' ');
            out.push_str(spec.unit);
        }
        if spec.locale == Locale::Pseudo {
            out.push(']');
        }
        out
    }

    #[test]
    fn fast_format_amount_matches_reference_across_extremes_and_decimal_edges() {
        let samples: &[i128] = &[
            i128::MIN,
            i128::MIN + 1,
            -100_000_000_000_000_000_000_000_000_000_000_000_000,
            -99_999_999_999_999_999_999_999_999_999_999_999_999,
            -10_000_000_000_000_000_000,
            -1_000_000_000_000_000_000,
            -999_999,
            -500_000,
            -499_999,
            -50,
            -49,
            -5,
            -4,
            -1,
            0,
            1,
            4,
            5,
            49,
            50,
            499_999,
            500_000,
            999_999,
            1_000_000,
            42_630_500_000,
            i128::from(u64::MAX),
            i128::from(u64::MAX) + 1,
            10_000_000_000_000_000_000,
            99_999_999_999_999_999_999,
            100_000_000_000_000_000_000_000_000_000_000_000_000,
            i128::MAX - 1,
            i128::MAX,
        ];
        let decimal_pairs: &[(u8, u8)] = &[
            (0, 0),
            (0, 2),
            (0, 72),
            (2, 4),
            (6, 0),
            (6, 2),
            (6, 6),
            (8, 6),
            (18, 0),
            (18, 4),
            (38, 0),
            (39, 0),
            (50, 2),
            (255, 0),
        ];

        for &(raw_decimals, display_decimals) in decimal_pairs {
            for locale in [Locale::EnUs, Locale::DeCh, Locale::Pseudo] {
                for sign in [SignDisplay::Standard, SignDisplay::ExplicitPlus] {
                    for rounding in [TruncateMode::TowardZero, TruncateMode::HalfAwayFromZero] {
                        for unit in ["", "ETH"] {
                            let spec = AmountFormatSpec {
                                raw_decimals,
                                display_decimals,
                                locale,
                                sign,
                                privacy: PrivacyMode::Visible,
                                rounding,
                                unit,
                            };
                            for &raw in samples {
                                let expected = ref_format_display_i128(raw, spec);
                                let actual_disp = format_amount_display_i128(raw, spec);
                                assert_eq!(
                                    actual_disp, expected,
                                    "display mismatch raw={raw} dec=({raw_decimals},{display_decimals}) {locale:?} {sign:?} {rounding:?}"
                                );
                                let fa = format_amount_i128(raw, spec);
                                assert_eq!(fa.raw_signed, raw.to_string());
                                assert_eq!(fa.display, expected);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fast_grouped_and_bps_match_reference() {
        let u128_samples: &[u128] = &[
            0,
            1,
            9,
            10,
            99,
            100,
            999,
            1_000,
            999_999,
            1_000_000,
            u128::from(u64::MAX),
            u128::from(u64::MAX) + 1,
            9_999_999_999_999_999_999,
            10_000_000_000_000_000_000,
            99_999_999_999_999_999_999_999_999_999_999_999_999,
            100_000_000_000_000_000_000_000_000_000_000_000_000,
            u128::MAX - 1,
            u128::MAX,
        ];
        for locale in [Locale::EnUs, Locale::DeCh, Locale::Pseudo] {
            let sep = ref_group_sep(locale);
            for &val in u128_samples {
                assert_eq!(
                    format_grouped_u128(val, locale),
                    ref_grouped(&val.to_string(), sep),
                    "grouped mismatch val={val} locale={locale:?}"
                );
            }
        }

        for bps in [i64::MIN, -1_000_000, -1_420, -1, 0, 1, 41, 1_420, i64::MAX] {
            for locale in [Locale::EnUs, Locale::DeCh, Locale::Pseudo] {
                for sign in [SignDisplay::Standard, SignDisplay::ExplicitPlus] {
                    let expected = {
                        let sep = ref_group_sep(locale);
                        let digits = ref_grouped(&bps.unsigned_abs().to_string(), sep);
                        let pfx = if bps < 0 {
                            UNICODE_MINUS.to_string()
                        } else if bps > 0 && sign == SignDisplay::ExplicitPlus {
                            String::from("+")
                        } else {
                            String::new()
                        };
                        if locale == Locale::Pseudo {
                            format!("[{pfx}{digits} bps]")
                        } else {
                            format!("{pfx}{digits} bps")
                        }
                    };
                    assert_eq!(
                        format_bps(bps, locale, sign, PrivacyMode::Visible),
                        expected
                    );
                }
            }
        }
    }

    #[test]
    fn fast_hf_ttl_and_align_match_reference() {
        for hf in [0_u32, 99, 100, 9_999, 10_000, 21_400, 12_345_678, u32::MAX] {
            for locale in [Locale::EnUs, Locale::DeCh] {
                let whole = hf / 10_000;
                let frac = (hf % 10_000) / 100;
                let expected = format!(
                    "{}.{frac:02}",
                    ref_grouped(&whole.to_string(), ref_group_sep(locale))
                );
                assert_eq!(format_health_factor_bps(hf, locale), expected);
            }
        }

        for secs in [
            0_u64,
            1,
            59,
            60,
            61,
            3_599,
            3_600,
            3_661,
            359_999,
            360_000,
            u64::MAX,
        ] {
            let h = secs / 3_600;
            let m = (secs % 3_600) / 60;
            let s = secs % 60;
            let expected = if h > 0 {
                format!("{h:02}:{m:02}:{s:02}")
            } else {
                format!("{m:02}:{s:02}")
            };
            assert_eq!(format_ttl_clock(secs), expected, "ttl mismatch secs={secs}");
        }

        for text in ["", "42.50", "\u{2212}1\u{2019}420.00 ETH", REDACTED_MASK] {
            for width in [0_usize, 5, 16, 80] {
                let count = text.chars().count();
                let expected = if count >= width {
                    String::from(text)
                } else {
                    format!("{}{text}", " ".repeat(width - count))
                };
                assert_eq!(align_tabular_right(text, width), expected);
            }
        }
    }

    #[test]
    fn swar_hex_validators_and_tail_helpers_match_scalar_reference() {
        for lane in 0..8_usize {
            for byte in 0_u8..=u8::MAX {
                let mut chunk = [b'a'; 8];
                if let Some(slot) = chunk.get_mut(lane) {
                    *slot = byte;
                }
                let expected_valid = byte.is_ascii_hexdigit();
                assert_eq!(
                    hex8_invalid_mask(chunk) == 0,
                    expected_valid,
                    "lane={lane} byte=0x{byte:02x}"
                );
            }
        }

        let valid_64 = format!("0x{}", "aB09".repeat(16));
        let valid_40 = format!("0X{}", "fE12".repeat(10));
        let padded_64 = format!("  \t{valid_64}\n ");
        let nbsp = char::from_u32(0x00A0).unwrap_or(' ');
        let nbsp_64 = format!("{nbsp}{valid_64}{nbsp}");
        let bad_64 = format!("0x{}g", "a".repeat(63));
        let bad_40 = format!("0x{}z", "0".repeat(39));

        for raw in [
            valid_64.as_str(),
            valid_40.as_str(),
            padded_64.as_str(),
            nbsp_64.as_str(),
            bad_64.as_str(),
            bad_40.as_str(),
            "0x12345",
            "0x123456",
            "  ABCDEF  ",
            "",
        ] {
            let trimmed = raw.trim();
            let stripped_opt = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"));
            let ref_b256 = stripped_opt
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
            let ref_addr = stripped_opt
                .is_some_and(|s| s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()));
            let stripped_any = stripped_opt.unwrap_or(trimmed);
            let ref_short = (stripped_any.len() >= 6
                && stripped_any.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| {
                stripped_any
                    .get(stripped_any.len().saturating_sub(6)..)
                    .map(str::to_ascii_lowercase)
            })
            .flatten();
            let ref_canon = ref_b256.then(|| ref_short.clone()).flatten();

            assert_eq!(is_valid_canonical_b256_hex(raw), ref_b256, "raw={raw:?}");
            assert_eq!(is_valid_evm_address(raw), ref_addr, "raw={raw:?}");
            assert_eq!(short_approval_digest_tail(raw), ref_short, "raw={raw:?}");
            assert_eq!(
                canonical_approval_digest_tail(raw),
                ref_canon,
                "raw={raw:?}"
            );
            let ref_abbr = if trimmed.len() <= 12 {
                String::from(trimmed)
            } else {
                let p = trimmed.get(..6).unwrap_or(trimmed);
                let s = trimmed.get(trimmed.len().saturating_sub(4)..).unwrap_or("");
                format!("{p}…{s}")
            };
            assert_eq!(abbreviate_hex_id(raw), ref_abbr, "raw={raw:?}");
        }
    }

    #[test]
    fn fast_strata_microbar_matches_naive_u128_across_u64_u128_and_saturating_edges() {
        let naive = |c: u128, e: u128, i: u128, min_s: u16| -> StrataMicrobar {
            let total = c.saturating_add(e).saturating_add(i);
            if total == 0 {
                return StrataMicrobar::default();
            }
            let t = u128::from(min_s.min(10_000));
            let kc = if c.saturating_mul(10_000) / total >= t {
                c
            } else {
                0
            };
            let ke = if e.saturating_mul(10_000) / total >= t {
                e
            } else {
                0
            };
            let ki = if i.saturating_mul(10_000) / total >= t {
                i
            } else {
                0
            };
            let kt = kc.saturating_add(ke).saturating_add(ki);
            if kt == 0 {
                return StrataMicrobar::default();
            }
            let mut cb = u16::try_from(kc.saturating_mul(10_000) / kt).unwrap_or(0);
            let mut eb = u16::try_from(ke.saturating_mul(10_000) / kt).unwrap_or(0);
            let mut ib = u16::try_from(ki.saturating_mul(10_000) / kt).unwrap_or(0);
            let rem = 10_000_u16.saturating_sub(cb.saturating_add(eb).saturating_add(ib));
            if rem > 0 {
                if ke >= kc && ke >= ki {
                    eb = eb.saturating_add(rem);
                } else if kc >= ki {
                    cb = cb.saturating_add(rem);
                } else {
                    ib = ib.saturating_add(rem);
                }
            }
            StrataMicrobar {
                cost_bps: cb,
                earned_bps: eb,
                incentive_bps: ib,
            }
        };

        let edge_vals: [u128; 10] = [
            0,
            1,
            167,
            10_000,
            1_844_674_407_370_955,
            1_844_674_407_370_956,
            1_000_000_000_000_000_000_000_000_u128,
            u128::MAX / 30_000,
            u128::MAX / 10_000,
            u128::MAX,
        ];
        for &c in &edge_vals {
            for &e in &edge_vals {
                for &i in &[0_u128, 1, 9_999, 10_u128.pow(22), u128::MAX / 20_000] {
                    for min_s in [0_u16, 1, 167, 5_000, 10_000, 12_000] {
                        assert_eq!(
                            StrataMicrobar::from_raw_parts(c, e, i, min_s),
                            naive(c, e, i, min_s),
                            "mismatch c={c} e={e} i={i} min_s={min_s}"
                        );
                    }
                }
            }
        }
        let mut rng = 0xD1B5_4A32_D192_ED03_u64;
        let mut next = || {
            rng = rng.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        for _ in 0..1_000 {
            let shift = u32::try_from(next() % 50).unwrap_or(0);
            let c = (u128::from(next()) << shift) | u128::from(next());
            let e = (u128::from(next()) << shift) | u128::from(next());
            let i = (u128::from(next()) << shift) | u128::from(next());
            let min_s = u16::try_from(next() % 500).unwrap_or(167);
            assert_eq!(
                StrataMicrobar::from_raw_parts(c, e, i, min_s),
                naive(c, e, i, min_s)
            );
        }
    }
}
