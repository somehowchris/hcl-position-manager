//! Deterministic, domain-separated BLAKE3 canonical hashing primitive.
//!
//! Length-prefixes every variable-width field so distinct structured inputs can never collide
//! across boundary concatenation.

use core::fmt::{self, Write as _};

use alloy_primitives::{Address, B256, U256};

/// Stack-backed `fmt::Write` scratch buffer avoiding heap allocations for short formatted values.
struct StackFmtBuf {
    buf: [u8; 96],
    len: usize,
}

impl StackFmtBuf {
    #[inline]
    const fn new() -> Self {
        Self {
            buf: [0u8; 96],
            len: 0,
        }
    }

    #[inline]
    fn as_str(&self) -> Option<&str> {
        let slice = self.buf.get(..self.len)?;
        core::str::from_utf8(slice).ok()
    }
}

impl fmt::Write for StackFmtBuf {
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let next_len = self.len.checked_add(bytes.len()).ok_or(fmt::Error)?;
        let dst = self.buf.get_mut(self.len..next_len).ok_or(fmt::Error)?;
        dst.copy_from_slice(bytes);
        self.len = next_len;
        Ok(())
    }
}

/// Streaming domain-separated BLAKE3 canonical digest builder.
#[derive(Clone, Debug)]
pub struct CanonicalWriter {
    hasher: blake3::Hasher,
}

impl CanonicalWriter {
    /// Creates a new domain-separated writer keyed by a unique context string
    /// (e.g. `"hpm.dev/v1/compiled-program"`).
    #[must_use]
    pub fn new(context: &str) -> Self {
        Self {
            hasher: blake3::Hasher::new_derive_key(context),
        }
    }

    /// Writes a single byte tag.
    pub fn write_u8(&mut self, v: u8) -> &mut Self {
        self.hasher.update(&[v]);
        self
    }

    /// Writes a little-endian `u16`.
    pub fn write_u16(&mut self, v: u16) -> &mut Self {
        self.hasher.update(&v.to_le_bytes());
        self
    }

    /// Writes a little-endian `u32`.
    pub fn write_u32(&mut self, v: u32) -> &mut Self {
        self.hasher.update(&v.to_le_bytes());
        self
    }

    /// Writes a little-endian `u64`.
    pub fn write_u64(&mut self, v: u64) -> &mut Self {
        self.hasher.update(&v.to_le_bytes());
        self
    }

    /// Writes a collection count as a little-endian `u32`, the width of every count in the v1
    /// mandate hash and the v2 intent id (design §5.4.4).
    ///
    /// A count above `u32::MAX` saturates to `u32::MAX`, so two such counts would share an
    /// encoding. No type bounds its collections that tightly; the saturation is unreachable in
    /// practice only because no digested value (a mandate, an observation, an intent set) holds
    /// four billion elements.
    pub fn write_len(&mut self, len: usize) -> &mut Self {
        self.write_u32(u32::try_from(len).unwrap_or(u32::MAX))
    }

    /// Writes a little-endian `u128`.
    pub fn write_u128(&mut self, v: u128) -> &mut Self {
        self.hasher.update(&v.to_le_bytes());
        self
    }

    /// Writes a `u64`-length-prefixed byte slice.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.hasher.update(&len.to_le_bytes());
        self.hasher.update(bytes);
        self
    }

    /// Writes a `u64`-length-prefixed UTF-8 string.
    pub fn write_str(&mut self, s: &str) -> &mut Self {
        self.write_bytes(s.as_bytes())
    }

    /// Writes a `u64`-length-prefixed UTF-8 representation of `value`'s [`core::fmt::Display`]
    /// output using a 96-byte stack buffer (falling back to heap only when output exceeds 96
    /// bytes).
    ///
    /// Produces a byte-identical BLAKE3 digest to `self.write_str(&value.to_string())`.
    pub fn write_display<T: fmt::Display + ?Sized>(&mut self, value: &T) -> &mut Self {
        let mut stack = StackFmtBuf::new();
        if write!(stack, "{value}").is_ok()
            && let Some(text) = stack.as_str()
        {
            return self.write_str(text);
        }
        let mut owned = String::new();
        let _ = write!(owned, "{value}");
        self.write_str(&owned)
    }

    /// Writes a `u64`-length-prefixed canonical [`crate::AssetId`] string
    /// (`<chain_id>:native` or `<chain_id>:<EIP-55 address>`) without heap allocation.
    ///
    /// Produces a byte-identical BLAKE3 digest to `self.write_str(&asset.to_string())`.
    pub fn write_asset_id(&mut self, asset: crate::AssetId) -> &mut Self {
        let (buf, len) = crate::ids::format_asset_id_bytes(asset);
        if let Some(bytes) = buf.get(..len) {
            return self.write_bytes(bytes);
        }
        self.write_display(&asset)
    }

    /// Writes a fixed 32-byte digest.
    pub fn write_b256(&mut self, v: B256) -> &mut Self {
        self.hasher.update(v.as_slice());
        self
    }

    /// Writes a fixed 20-byte EVM address.
    pub fn write_address(&mut self, v: Address) -> &mut Self {
        self.hasher.update(v.as_slice());
        self
    }

    /// Writes a fixed 32-byte big-endian `U256`.
    pub fn write_u256(&mut self, v: U256) -> &mut Self {
        self.hasher.update(&v.to_be_bytes::<32>());
        self
    }

    /// Finalizes the digest into a 32-byte [`B256`].
    #[must_use]
    pub fn finalize(self) -> B256 {
        B256::from(*self.hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::address;

    use super::CanonicalWriter;
    use crate::{AssetId, Chain};

    #[test]
    fn write_display_and_write_asset_id_match_write_str_byte_for_byte() {
        let ctx = "hpm.dev/test/canonical-display";

        // Native and ERC-20 AssetId parity.
        let assets = [
            AssetId::native(Chain::EthereumMainnet),
            AssetId::native(Chain::Base),
            AssetId::erc20(
                Chain::Base,
                address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
            ),
            AssetId::erc20(
                Chain::EthereumMainnet,
                address!("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"),
            ),
        ];
        for asset in assets {
            let mut via_str = CanonicalWriter::new(ctx);
            via_str.write_str(&asset.to_string());

            let mut via_asset = CanonicalWriter::new(ctx);
            via_asset.write_asset_id(asset);

            let mut via_display = CanonicalWriter::new(ctx);
            via_display.write_display(&asset);

            let expected = via_str.finalize();
            assert_eq!(
                via_asset.finalize(),
                expected,
                "write_asset_id must produce byte-identical BLAKE3 digest for {asset}"
            );
            assert_eq!(
                via_display.finalize(),
                expected,
                "write_display must produce byte-identical BLAKE3 digest for {asset}"
            );
        }

        // Exact stack boundary (0, 95, 96, 97, 256 bytes) + multi-byte UTF-8.
        let exact_96 = "a".repeat(96);
        let over_96 = "b".repeat(97);
        let large_256 = "c".repeat(256);
        let utf8_long = "€".repeat(40); // 120 UTF-8 bytes (> 96)
        let utf8_short = "€".repeat(32); // 96 UTF-8 bytes (== 96)
        let samples = [
            "",
            "short",
            exact_96.as_str(),
            over_96.as_str(),
            large_256.as_str(),
            utf8_short.as_str(),
            utf8_long.as_str(),
        ];
        for sample in samples {
            let mut via_str = CanonicalWriter::new(ctx);
            via_str.write_str(sample);

            let mut via_display = CanonicalWriter::new(ctx);
            via_display.write_display(sample);

            assert_eq!(
                via_display.finalize(),
                via_str.finalize(),
                "write_display must match write_str across stack and heap fallback (len={})",
                sample.len()
            );
        }
    }
}
