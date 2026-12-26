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

/// Stack write buffer size in bytes (`512 B` = 8 BLAKE3 internal blocks) coalescing tiny
/// canonical primitive writes before feeding [`blake3::Hasher::update`].
const CANONICAL_BUF_CAP: usize = 512;

/// Streaming domain-separated BLAKE3 canonical digest builder.
#[derive(Clone, Debug)]
pub struct CanonicalWriter {
    hasher: blake3::Hasher,
    buf: [u8; CANONICAL_BUF_CAP],
    len: usize,
}

impl CanonicalWriter {
    /// Creates a new domain-separated writer keyed by a unique context string
    /// (e.g. `"hpm.dev/v1/compiled-program"`).
    #[must_use]
    pub fn new(context: &str) -> Self {
        Self {
            hasher: blake3::Hasher::new_derive_key(context),
            buf: [0u8; CANONICAL_BUF_CAP],
            len: 0,
        }
    }

    #[inline]
    fn flush(&mut self) {
        if self.len > 0 {
            if let Some(filled) = self.buf.get(..self.len) {
                self.hasher.update(filled);
            }
            self.len = 0;
        }
    }

    #[inline]
    fn push_raw(&mut self, bytes: &[u8]) {
        if let Some(end) = self.len.checked_add(bytes.len())
            && let Some(dst) = self.buf.get_mut(self.len..end)
        {
            dst.copy_from_slice(bytes);
            self.len = end;
            return;
        }
        self.push_raw_slow(bytes);
    }

    #[cold]
    #[inline(never)]
    fn push_raw_slow(&mut self, mut bytes: &[u8]) {
        // Fill the current 512-byte buffer to an exact 64-byte BLAKE3 block multiple whenever
        // partially populated so `blake3::Hasher::update` avoids internal unaligned staging copies.
        if self.len > 0 {
            let space = CANONICAL_BUF_CAP.saturating_sub(self.len);
            if let Some((head, tail)) = bytes.split_at_checked(space)
                && let Some(dst) = self.buf.get_mut(self.len..CANONICAL_BUF_CAP)
            {
                dst.copy_from_slice(head);
                self.hasher.update(&self.buf);
                self.len = 0;
                bytes = tail;
            } else {
                self.flush();
            }
        }
        if bytes.len() >= CANONICAL_BUF_CAP {
            self.hasher.update(bytes);
        } else if let Some(dst) = self.buf.get_mut(..bytes.len()) {
            dst.copy_from_slice(bytes);
            self.len = bytes.len();
        } else {
            self.hasher.update(bytes);
        }
    }

    /// Writes a single byte tag.
    #[inline]
    pub fn write_u8(&mut self, v: u8) -> &mut Self {
        self.push_raw(&[v]);
        self
    }

    /// Writes a little-endian `u16`.
    #[inline]
    pub fn write_u16(&mut self, v: u16) -> &mut Self {
        self.push_raw(&v.to_le_bytes());
        self
    }

    /// Writes a little-endian `u32`.
    #[inline]
    pub fn write_u32(&mut self, v: u32) -> &mut Self {
        self.push_raw(&v.to_le_bytes());
        self
    }

    /// Writes a little-endian `u64`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) -> &mut Self {
        self.push_raw(&v.to_le_bytes());
        self
    }

    /// Writes a collection count as a little-endian `u32`, the width of every count in the v1
    /// mandate hash and the v2 intent id (design §5.4.4).
    ///
    /// A count above `u32::MAX` saturates to `u32::MAX`, so two such counts would share an
    /// encoding. No type bounds its collections that tightly; the saturation is unreachable in
    /// practice only because no digested value (a mandate, an observation, an intent set) holds
    /// four billion elements.
    #[inline]
    pub fn write_len(&mut self, len: usize) -> &mut Self {
        self.write_u32(u32::try_from(len).unwrap_or(u32::MAX))
    }

    /// Writes a little-endian `u128`.
    #[inline]
    pub fn write_u128(&mut self, v: u128) -> &mut Self {
        self.push_raw(&v.to_le_bytes());
        self
    }

    /// Writes a `u64`-length-prefixed byte slice.
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.push_raw(&len.to_le_bytes());
        self.push_raw(bytes);
        self
    }

    /// Writes a `u64`-length-prefixed UTF-8 string.
    #[inline]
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
    #[inline]
    pub fn write_b256(&mut self, v: B256) -> &mut Self {
        self.push_raw(v.as_slice());
        self
    }

    /// Writes a fixed 20-byte EVM address.
    #[inline]
    pub fn write_address(&mut self, v: Address) -> &mut Self {
        self.push_raw(v.as_slice());
        self
    }

    /// Writes a fixed 32-byte big-endian `U256`.
    #[inline]
    pub fn write_u256(&mut self, v: U256) -> &mut Self {
        self.push_raw(&v.to_be_bytes::<32>());
        self
    }

    /// Finalizes the digest into a 32-byte [`B256`].
    #[must_use]
    pub fn finalize(mut self) -> B256 {
        self.flush();
        B256::from(*self.hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, B256, U256, address};

    use super::{CANONICAL_BUF_CAP, CanonicalWriter};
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

    #[test]
    fn buffered_writer_matches_direct_blake3_across_boundaries_and_clone() {
        let ctx = "hpm.dev/test/canonical-buffered-parity";

        // 1. Empty writer parity.
        let empty_direct = B256::from(*blake3::Hasher::new_derive_key(ctx).finalize().as_bytes());
        assert_eq!(
            CanonicalWriter::new(ctx).finalize(),
            empty_direct,
            "empty CanonicalWriter must match direct blake3"
        );

        // 2. Exact 512B buffer boundaries across prefix fills and large slices (>= 512B).
        for prefix_len in [0usize, 1, 7, 63, 64, 503, 504, 510, 511, 512, 513] {
            for payload_len in [0usize, 1, 8, 64, 503, 511, 512, 513, 1024, 1537] {
                let prefix = vec![0xA5u8; prefix_len];
                let payload = (0..payload_len)
                    .map(|i| u8::try_from(i % 251).expect("mod 251 fits u8"))
                    .collect::<Vec<u8>>();

                let mut writer = CanonicalWriter::new(ctx);
                for &b in &prefix {
                    writer.write_u8(b);
                }
                writer.write_bytes(&payload);
                writer.write_u64(0x0123_4567_89AB_CDEF);

                let mut direct = blake3::Hasher::new_derive_key(ctx);
                direct.update(&prefix);
                let len_u64 = u64::try_from(payload.len()).expect("len fits u64");
                direct.update(&len_u64.to_le_bytes());
                direct.update(&payload);
                direct.update(&0x0123_4567_89AB_CDEFu64.to_le_bytes());

                assert_eq!(
                    writer.finalize(),
                    B256::from(*direct.finalize().as_bytes()),
                    "boundary mismatch for prefix_len={prefix_len}, payload_len={payload_len} (cap={CANONICAL_BUF_CAP})"
                );
            }
        }

        // 3. Mid-stream Clone preserves buffered bytes independently across diverging writes.
        for pre_bytes in [0usize, 37, 511, 512, 520] {
            let mut base = CanonicalWriter::new(ctx);
            let mut direct_a = blake3::Hasher::new_derive_key(ctx);
            let mut direct_b = blake3::Hasher::new_derive_key(ctx);
            for i in 0..pre_bytes {
                let b = u8::try_from(i % 256).expect("mod 256 fits u8");
                base.write_u8(b);
                direct_a.update(&[b]);
                direct_b.update(&[b]);
            }
            let mut branch_b = base.clone();
            base.write_str("branch-alpha");
            direct_a.update(&(12u64).to_le_bytes());
            direct_a.update(b"branch-alpha");

            branch_b.write_u128(0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0);
            direct_b.update(&0xDEAD_BEEF_CAFE_BABE_1234_5678_9ABC_DEF0u128.to_le_bytes());

            assert_eq!(
                base.finalize(),
                B256::from(*direct_a.finalize().as_bytes()),
                "original writer after mid-stream clone mismatch (pre_bytes={pre_bytes})"
            );
            assert_eq!(
                branch_b.finalize(),
                B256::from(*direct_b.finalize().as_bytes()),
                "cloned writer after mid-stream clone mismatch (pre_bytes={pre_bytes})"
            );
        }
    }

    #[test]
    fn buffered_writer_matches_direct_blake3_across_all_primitives() {
        let ctx = "hpm.dev/test/canonical-buffered-primitives";
        let addr = Address::repeat_byte(0x42);
        let b256 = B256::repeat_byte(0xAB);
        let u256 = U256::from(987_654_321_098_765_432u128);
        let asset = AssetId::erc20(Chain::Base, addr);
        let asset_text = asset.to_string();

        let mut writer = CanonicalWriter::new(ctx);
        let mut direct = blake3::Hasher::new_derive_key(ctx);
        writer.write_len(2_000);
        direct.update(&2_000u32.to_le_bytes());

        for i in 0u32..2_000 {
            let b = u8::try_from(i % 256).expect("mod 256 fits u8");
            let u16_v = u16::try_from(i).expect("fits u16");
            let u64_v = u64::from(i).wrapping_mul(1_000_003);
            let u128_v = u128::from(u64_v).wrapping_mul(65_537);
            let label = format!("node_{i}");

            writer
                .write_u8(b)
                .write_u16(u16_v)
                .write_u32(i)
                .write_u64(u64_v)
                .write_u128(u128_v)
                .write_address(addr)
                .write_b256(b256)
                .write_u256(u256)
                .write_asset_id(asset)
                .write_display(&u64_v)
                .write_str(&label);

            direct.update(&[b]);
            direct.update(&u16_v.to_le_bytes());
            direct.update(&i.to_le_bytes());
            direct.update(&u64_v.to_le_bytes());
            direct.update(&u128_v.to_le_bytes());
            direct.update(addr.as_slice());
            direct.update(b256.as_slice());
            direct.update(&u256.to_be_bytes::<32>());
            let asset_len = u64::try_from(asset_text.len()).expect("fits u64");
            direct.update(&asset_len.to_le_bytes());
            direct.update(asset_text.as_bytes());
            let disp = format!("{u64_v}");
            let disp_len = u64::try_from(disp.len()).expect("fits u64");
            direct.update(&disp_len.to_le_bytes());
            direct.update(disp.as_bytes());
            let label_len = u64::try_from(label.len()).expect("fits u64");
            direct.update(&label_len.to_le_bytes());
            direct.update(label.as_bytes());
        }

        assert_eq!(
            writer.finalize(),
            B256::from(*direct.finalize().as_bytes()),
            "2000-node canonical digest must match unbuffered direct blake3 bit-for-bit"
        );
    }
}
