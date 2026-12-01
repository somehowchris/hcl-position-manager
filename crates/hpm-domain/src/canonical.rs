//! Deterministic, domain-separated BLAKE3 canonical hashing primitive.
//!
//! Length-prefixes every variable-width field so distinct structured inputs can never collide
//! across boundary concatenation.

use alloy_primitives::{Address, B256, U256};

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
