//! Deterministic, domain-separated BLAKE3 canonical hashing primitive.
//!
//! Length-prefixes every variable-width field so distinct structured inputs can never collide
//! across boundary concatenation.

use core::cell::RefCell;
use core::fmt::{self, Write as _};
use core::mem;

use alloy_primitives::{Address, B256, U256};
use blake3::hazmat::{ContextKey, HasherExt as _, hash_derive_key_context};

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

/// Inline stack staging buffer size in bytes (`256 B` = 4 BLAKE3 blocks) for small structs so
/// tiny digests avoid both large stack zero-init and thread-local pool touches.
const INLINE_BUF_CAP: usize = 256;

/// SIMD-aligned staging buffer size in bytes (`16 KiB` = 16 BLAKE3 chunks = exact 16-way AVX-512
/// / 2× 8-way AVX2 subtree multiple), enabling full multi-chunk SIMD throughput in `blake3`.
const LARGE_BUF_CAP: usize = 16 * 1024;

/// Maximum number of `16 KiB` staging buffers retained per thread (covers concurrent multi-writer
/// paths such as `seal.rs::compute_seal_digests` while bounding per-thread memory to 128 KiB).
const MAX_POOLED_BUFS: usize = 8;

/// Direct-mapped thread-local `ContextKey` cache slots (power of two).
const CONTEXT_CACHE_SLOTS: usize = 64;
const CONTEXT_CACHE_MASK: u8 = 63;
const CONTEXT_CACHE_MAX_LEN: usize = 64;

#[derive(Clone, Copy)]
struct ContextCacheEntry {
    hash: u64,
    key: ContextKey,
    bytes: [u8; CONTEXT_CACHE_MAX_LEN],
    len: u8,
    occupied: bool,
}

impl ContextCacheEntry {
    const EMPTY: Self = Self {
        hash: 0,
        key: [0u8; 32],
        bytes: [0u8; CONTEXT_CACHE_MAX_LEN],
        len: 0,
        occupied: false,
    };
}

thread_local! {
    static LARGE_BUF_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
    static CONTEXT_KEY_CACHE: RefCell<Option<Box<[ContextCacheEntry]>>> = const { RefCell::new(None) };
}

#[inline]
fn hash_context_bytes(bytes: &[u8]) -> u64 {
    let len = u64::try_from(bytes.len()).unwrap_or(0);
    let head = bytes
        .split_first_chunk::<8>()
        .map_or(0u64, |(c, _)| u64::from_le_bytes(*c));
    let tail = bytes
        .split_last_chunk::<8>()
        .map_or(0u64, |(_, c)| u64::from_le_bytes(*c));
    let mid = bytes
        .get(bytes.len() / 2..)
        .and_then(|s| s.split_first_chunk::<4>())
        .map_or(0u64, |(c, _)| u64::from(u32::from_le_bytes(*c)));
    (head ^ tail.rotate_left(17) ^ mid.rotate_left(33) ^ len.wrapping_mul(0x9e37_79b9_7f4a_7c15))
        .wrapping_mul(0x517c_c1b7_2722_0a95)
}

#[inline]
fn resolve_context_key(context: &str) -> ContextKey {
    let bytes = context.as_bytes();
    if bytes.len() > CONTEXT_CACHE_MAX_LEN {
        return hash_derive_key_context(context);
    }
    let hash = hash_context_bytes(bytes);
    let [.., top] = hash.to_le_bytes();
    let slot_idx = usize::from(top & CONTEXT_CACHE_MASK);

    CONTEXT_KEY_CACHE
        .try_with(|cell| {
            let Ok(mut guard) = cell.try_borrow_mut() else {
                return hash_derive_key_context(context);
            };
            let table = guard.get_or_insert_with(|| {
                vec![ContextCacheEntry::EMPTY; CONTEXT_CACHE_SLOTS].into_boxed_slice()
            });
            if let Some(entry) = table.get_mut(slot_idx) {
                if entry.occupied
                    && entry.hash == hash
                    && usize::from(entry.len) == bytes.len()
                    && entry.bytes.get(..bytes.len()) == Some(bytes)
                {
                    return entry.key;
                }
                let key = hash_derive_key_context(context);
                if let Some(dst) = entry.bytes.get_mut(..bytes.len()) {
                    dst.copy_from_slice(bytes);
                    entry.hash = hash;
                    entry.key = key;
                    entry.len = u8::try_from(bytes.len()).unwrap_or(0);
                    entry.occupied = true;
                }
                return key;
            }
            hash_derive_key_context(context)
        })
        .unwrap_or_else(|_| hash_derive_key_context(context))
}

#[inline]
fn acquire_large_buf() -> Box<[u8]> {
    LARGE_BUF_POOL
        .try_with(|cell| cell.try_borrow_mut().ok().and_then(|mut pool| pool.pop()))
        .ok()
        .flatten()
        .unwrap_or_else(|| vec![0u8; LARGE_BUF_CAP].into_boxed_slice())
}

#[inline]
fn release_large_buf(buf: Box<[u8]>) {
    if buf.len() != LARGE_BUF_CAP {
        return;
    }
    let _ = LARGE_BUF_POOL.try_with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut()
            && pool.len() < MAX_POOLED_BUFS
        {
            pool.push(buf);
        }
    });
}

#[derive(Debug)]
struct PooledLargeBuf(Box<[u8]>);

impl Drop for PooledLargeBuf {
    #[inline]
    fn drop(&mut self) {
        let taken = mem::replace(&mut self.0, Box::new([]));
        release_large_buf(taken);
    }
}

impl Clone for PooledLargeBuf {
    fn clone(&self) -> Self {
        let mut copy = acquire_large_buf();
        if let Some(dst) = copy.get_mut(..self.0.len()) {
            dst.copy_from_slice(&self.0);
        }
        Self(copy)
    }
}

/// Streaming domain-separated BLAKE3 canonical digest builder.
#[derive(Clone, Debug)]
pub struct CanonicalWriter {
    hasher: blake3::Hasher,
    inline: [u8; INLINE_BUF_CAP],
    large: Option<PooledLargeBuf>,
    len: usize,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CanonicalWriter>();
};

impl CanonicalWriter {
    /// Creates a new domain-separated writer keyed by a unique context string
    /// (e.g. `"hpm.dev/v1/compiled-program"`).
    #[must_use]
    pub fn new(context: &str) -> Self {
        let key = resolve_context_key(context);
        Self {
            hasher: blake3::Hasher::new_from_context_key(&key),
            inline: [0u8; INLINE_BUF_CAP],
            large: None,
            len: 0,
        }
    }

    #[inline]
    fn active_buf_mut(&mut self) -> &mut [u8] {
        if let Some(large) = &mut self.large {
            &mut large.0
        } else {
            &mut self.inline
        }
    }

    #[inline]
    fn flush(&mut self) {
        if self.len > 0 {
            let len = self.len;
            let buf: &[u8] = if let Some(large) = &self.large {
                &large.0
            } else {
                &self.inline
            };
            if let Some(filled) = buf.get(..len) {
                self.hasher.update(filled);
            }
            self.len = 0;
        }
    }

    #[inline]
    fn push_array<const N: usize>(&mut self, bytes: &[u8; N]) {
        let len = self.len;
        let end = len.saturating_add(N);
        if let Some(dst) = self.active_buf_mut().get_mut(len..end) {
            dst.copy_from_slice(bytes);
            self.len = end;
            return;
        }
        self.push_raw_slow(bytes);
    }

    #[inline]
    fn push_raw(&mut self, bytes: &[u8]) {
        let len = self.len;
        if let Some(end) = len.checked_add(bytes.len())
            && let Some(dst) = self.active_buf_mut().get_mut(len..end)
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
        if self.large.is_none() {
            let cur_len = self.len;
            if cur_len == 0 && bytes.len() >= LARGE_BUF_CAP {
                let aligned = bytes.len() & !(LARGE_BUF_CAP - 1);
                if let Some((head, tail)) = bytes.split_at_checked(aligned) {
                    self.hasher.update(head);
                    bytes = tail;
                    if let Some(dst) = self.inline.get_mut(..bytes.len()) {
                        dst.copy_from_slice(bytes);
                        self.len = bytes.len();
                        return;
                    }
                }
            }
            let mut large = acquire_large_buf();
            if cur_len > 0
                && let Some(src) = self.inline.get(..cur_len)
                && let Some(dst) = large.get_mut(..cur_len)
            {
                dst.copy_from_slice(src);
            }
            self.large = Some(PooledLargeBuf(large));
        }

        if let Some(large) = &mut self.large {
            if self.len > 0 {
                let space = LARGE_BUF_CAP.saturating_sub(self.len);
                if let Some((head, tail)) = bytes.split_at_checked(space)
                    && let Some(dst) = large.0.get_mut(self.len..LARGE_BUF_CAP)
                {
                    dst.copy_from_slice(head);
                    self.hasher.update(&large.0);
                    self.len = 0;
                    bytes = tail;
                } else if let Some(end) = self.len.checked_add(bytes.len())
                    && let Some(dst) = large.0.get_mut(self.len..end)
                {
                    dst.copy_from_slice(bytes);
                    self.len = end;
                    return;
                } else {
                    if let Some(filled) = large.0.get(..self.len) {
                        self.hasher.update(filled);
                    }
                    self.len = 0;
                }
            }
            if bytes.len() >= LARGE_BUF_CAP {
                let aligned = bytes.len() & !(LARGE_BUF_CAP - 1);
                if let Some((head, tail)) = bytes.split_at_checked(aligned) {
                    self.hasher.update(head);
                    bytes = tail;
                }
            }
            if !bytes.is_empty() {
                if let Some(dst) = large.0.get_mut(..bytes.len()) {
                    dst.copy_from_slice(bytes);
                    self.len = bytes.len();
                } else {
                    self.hasher.update(bytes);
                }
            }
        }
    }

    /// Writes a single byte tag.
    #[inline]
    pub fn write_u8(&mut self, v: u8) -> &mut Self {
        self.push_array(&[v]);
        self
    }

    /// Writes a little-endian `u16`.
    #[inline]
    pub fn write_u16(&mut self, v: u16) -> &mut Self {
        self.push_array(&v.to_le_bytes());
        self
    }

    /// Writes a little-endian `u32`.
    #[inline]
    pub fn write_u32(&mut self, v: u32) -> &mut Self {
        self.push_array(&v.to_le_bytes());
        self
    }

    /// Writes a little-endian `u64`.
    #[inline]
    pub fn write_u64(&mut self, v: u64) -> &mut Self {
        self.push_array(&v.to_le_bytes());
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
        self.push_array(&v.to_le_bytes());
        self
    }

    /// Writes a `u64`-length-prefixed byte slice.
    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        let len_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes();
        let len = self.len;
        if let Some(total) = 8usize.checked_add(bytes.len())
            && let Some(end) = len.checked_add(total)
            && let Some(dst) = self.active_buf_mut().get_mut(len..end)
            && let Some((head, tail)) = dst.split_at_mut_checked(8)
        {
            head.copy_from_slice(&len_bytes);
            tail.copy_from_slice(bytes);
            self.len = end;
            return self;
        }
        self.push_raw(&len_bytes);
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
        self.push_array(&v.0);
        self
    }

    /// Writes a fixed 20-byte EVM address.
    #[inline]
    pub fn write_address(&mut self, v: Address) -> &mut Self {
        self.push_array(&v.0.0);
        self
    }

    /// Writes a fixed 32-byte big-endian `U256`.
    #[inline]
    pub fn write_u256(&mut self, v: U256) -> &mut Self {
        self.push_array(&v.to_be_bytes::<32>());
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

    use super::{CanonicalWriter, INLINE_BUF_CAP, LARGE_BUF_CAP};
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

        // 2. Exact inline (256 B) and SIMD-aligned (16 KiB) buffer boundaries across prefix fills
        //    and large slices.
        for prefix_len in [
            0usize,
            1,
            7,
            63,
            64,
            INLINE_BUF_CAP - 9,
            INLINE_BUF_CAP - 8,
            INLINE_BUF_CAP - 1,
            INLINE_BUF_CAP,
            INLINE_BUF_CAP + 1,
            512,
            LARGE_BUF_CAP - 8,
            LARGE_BUF_CAP,
            LARGE_BUF_CAP + 17,
        ] {
            for payload_len in [
                0usize,
                1,
                8,
                64,
                INLINE_BUF_CAP - 1,
                INLINE_BUF_CAP,
                INLINE_BUF_CAP + 1,
                1024,
                LARGE_BUF_CAP - 1,
                LARGE_BUF_CAP,
                LARGE_BUF_CAP + 37,
                LARGE_BUF_CAP * 2 + 13,
            ] {
                let prefix = vec![0xA5u8; prefix_len];
                let payload = (0..payload_len)
                    .map(|i| u8::try_from(i % 251).expect("mod 251 fits u8"))
                    .collect::<Vec<u8>>();

                let mut writer = CanonicalWriter::new(ctx);
                writer.push_raw(&prefix);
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
                    "boundary mismatch for prefix_len={prefix_len}, payload_len={payload_len}"
                );
            }
        }

        // 3. Mid-stream Clone preserves buffered bytes independently across both Inline and Large
        //    staging states and across the 256 B / 16 KiB transitions.
        for pre_bytes in [
            0usize,
            37,
            INLINE_BUF_CAP - 1,
            INLINE_BUF_CAP,
            INLINE_BUF_CAP + 17,
            LARGE_BUF_CAP - 1,
            LARGE_BUF_CAP,
            LARGE_BUF_CAP + 33,
        ] {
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
    fn pooled_staging_handles_long_context_and_concurrent_writers() {
        // Long context strings (> 64 B) bypass the TLS context cache and match direct blake3.
        let long_ctx =
            "hpm.dev/v2/extra-long-domain-separation-context-string-exceeding-sixty-four-bytes";
        assert!(long_ctx.len() > super::CONTEXT_CACHE_MAX_LEN);
        let mut long_w = CanonicalWriter::new(long_ctx);
        long_w.write_str("payload");
        let mut long_direct = blake3::Hasher::new_derive_key(long_ctx);
        long_direct.update(&7u64.to_le_bytes());
        long_direct.update(b"payload");
        assert_eq!(
            long_w.finalize(),
            B256::from(*long_direct.finalize().as_bytes())
        );

        // Concurrent simultaneous writers (> MAX_POOLED_BUFS) work cleanly without aliasing.
        let mut writers: Vec<(CanonicalWriter, blake3::Hasher)> = (0..12u32)
            .map(|idx| {
                let c = format!("hpm.dev/test/concurrent/{idx}");
                (CanonicalWriter::new(&c), blake3::Hasher::new_derive_key(&c))
            })
            .collect();
        for (idx, (w, d)) in writers.iter_mut().enumerate() {
            let chunk = vec![u8::try_from(idx + 1).expect("fits u8"); 20_000];
            w.write_bytes(&chunk);
            d.update(&20_000u64.to_le_bytes());
            d.update(&chunk);
        }
        for (w, d) in writers {
            assert_eq!(w.finalize(), B256::from(*d.finalize().as_bytes()));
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
