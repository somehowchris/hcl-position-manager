//! Compare compact live row JSON to the projection's source, including hidden rows.
//! No bytes from the previous command are retained. Multiple changes and
//! unsupported encodings fall through to normal command deserialization.

use super::{FleetHydration, LiveFleetRowInput};
use serde::{Deserialize, Serialize};
use std::io;

/// A sink for Serde's canonical JSON bytes. Fail on the first mismatch.
struct Remaining<'a>(&'a [u8]);

impl io::Write for Remaining<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.strip_prefix(buf).ok_or(io::ErrorKind::InvalidData)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Remaining<'_> {
    fn field(&mut self, prefix: &[u8], value: &impl Serialize) -> Option<()> {
        self.0 = self.0.strip_prefix(prefix)?;
        serde_json::to_writer(self, value).ok()
    }

    fn amount(&mut self, prefix: &[u8], value: &i128) -> Option<()> {
        self.0 = self.0.strip_prefix(prefix)?;
        // i128_flex accepts decimal strings even for small values. Match an
        // exact quoted decimal when supplied. For numbers let the normal
        // serializer enforce the range of unquoted JSON integers.
        let quoted = self.0.starts_with(b"\"");
        let mut writer = serde_json::Serializer::new(self);
        if quoted {
            serde::Serializer::collect_str(&mut writer, value)
        } else {
            crate::serde_int128::i128_flex::serialize(value, &mut writer)
        }
        .ok()
    }

    // Match each fixed key in one step. Use the row's Serde encoders for all
    // values, including JSON escapes and quoted 128-bit amounts.
    fn row(&mut self, row: &LiveFleetRowInput) -> Option<()> {
        let LiveFleetRowInput {
            id,
            label,
            protocol,
            chain,
            firn_mark_raw,
            ice_realizable_raw,
            delta_24h_raw,
            exit_gap_bps,
            health_factor_bps,
            needs_attention,
            attention_reason,
            tone,
        } = row;
        self.field(br#"{"id":"#, id)?;
        self.field(br#","label":"#, label)?;
        self.field(br#","protocol":"#, protocol)?;
        self.field(br#","chain":"#, chain)?;
        self.amount(br#","firn_mark_raw":"#, firn_mark_raw)?;
        self.amount(br#","ice_realizable_raw":"#, ice_realizable_raw)?;
        self.amount(br#","delta_24h_raw":"#, delta_24h_raw)?;
        self.field(br#","exit_gap_bps":"#, exit_gap_bps)?;
        self.field(br#","health_factor_bps":"#, health_factor_bps)?;
        self.field(br#","needs_attention":"#, needs_attention)?;
        self.field(br#","attention_reason":"#, attention_reason)?;
        self.field(br#","tone":"#, tone)?;
        self.0 = self.0.strip_prefix(b"}")?;
        Some(())
    }
}

pub(super) fn check(rows: &[LiveFleetRowInput], wire: &str) -> Option<FleetHydration> {
    let mut result = FleetHydration::Unchanged;
    let mut rest = Remaining(wire.as_bytes().strip_prefix(b"[")?);
    for (index, row) in rows.iter().enumerate() {
        if index != 0 {
            rest.0 = rest.0.strip_prefix(b",")?;
        }
        let start = rest.0;
        if rest.row(row).is_none() {
            if result != FleetHydration::Unchanged {
                return None;
            }
            // Bound speculative decoding under the caller's lock. Require
            // exactly the same wire checks as for every unchanged row.
            let bytes = start.get(..4096).unwrap_or(start);
            let after =
                LiveFleetRowInput::deserialize(&mut serde_json::Deserializer::from_slice(bytes))
                    .ok()?;
            rest = Remaining(start);
            rest.row(&after)?;
            result = FleetHydration::Single {
                index,
                row: Box::new(after),
            };
        }
    }
    (rest.0 == b"]").then_some(result)
}

#[cfg(test)]
mod tests {
    use super::{FleetHydration, LiveFleetRowInput, check};
    use crate::StatusTone;

    #[test]
    fn compact_rows_require_exact_bytes_and_at_most_one_replacement() {
        let first = LiveFleetRowInput {
            id: String::from("α"),
            label: String::from("Vault [base], \"quoted\"\n"),
            protocol: String::from("lending"),
            chain: String::from("base"),
            firn_mark_raw: i128::from(i64::MAX),
            ice_realizable_raw: 42,
            delta_24h_raw: i128::from(i64::MIN),
            exit_gap_bps: 101,
            health_factor_bps: None,
            needs_attention: false,
            attention_reason: None,
            tone: StatusTone::Lagoon,
        };
        let second = LiveFleetRowInput {
            id: String::from("β"),
            health_factor_bps: Some(999),
            needs_attention: true,
            attention_reason: Some(String::from("],\"sagas\":[]}")),
            tone: StatusTone::Garnet,
            ..first.clone()
        };
        let mut rows = [first, second];
        let wire = serde_json::to_string(&rows).expect("encode live rows");
        assert_eq!(
            check(&rows, &wire),
            Some(FleetHydration::Unchanged),
            "match Serde's exact bytes"
        );
        let mut changed = rows.last().expect("two rows").clone();
        changed.health_factor_bps = Some(998);
        assert_eq!(
            check(&rows, &wire.replacen("999", "998", 1)),
            Some(FleetHydration::Single {
                index: 1,
                row: Box::new(changed)
            })
        );
        for altered in [
            wire.replacen("999", "998", 1).replacen("α", "γ", 1),
            wire.replacen("α", "γ", 1).replacen("999", "nullx", 1),
            wire.replacen("999", r#"998,"extra":true"#, 1),
            wire.replacen("42", "\"042\"", 1),
            wire.replacen("base", &"x".repeat(4096), 1),
            wire.replacen("garnet", "unknown_tone", 1),
            format!(r#"{wire},"ignored":[{{}}]"#),
        ] {
            assert_eq!(check(&rows, &altered), None, "require the entire array");
        }
        rows.reverse();
        assert_eq!(check(&rows, &wire), None, "preserve row order");
        for row in &mut rows {
            row.firn_mark_raw = i128::MAX;
            row.ice_realizable_raw = i128::from(u64::MAX);
            row.delta_24h_raw = i128::MIN;
        }
        let large_amounts = serde_json::to_string(&rows).expect("encode wide amounts");
        assert_eq!(
            check(&rows, &large_amounts),
            Some(FleetHydration::Unchanged),
            "match the row serializer for wide amounts"
        );
        let quoted = large_amounts.replace(&u64::MAX.to_string(), &format!(r#""{}""#, u64::MAX));
        assert_eq!(
            check(&rows, &quoted),
            Some(FleetHydration::Unchanged),
            "allow exact decimal strings"
        );
        let unquoted =
            large_amounts.replacen(&format!(r#""{}""#, i128::MAX), &i128::MAX.to_string(), 1);
        assert_eq!(
            check(&rows, &unquoted),
            None,
            "require quotes for wide amounts"
        );
    }
}
