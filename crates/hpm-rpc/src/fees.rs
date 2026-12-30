//! Rollup fee oracle ABI and deterministic Fjord and Nitro compression sizing.

use core::cell::RefCell;

use alloy_primitives::{Address, U256, address};
use alloy_sol_types::{SolCall, sol};
use brotli::enc::backward_references::{AnyHasher, BrotliHasherParams, UnionHasher};
use brotli::enc::brotli_bit_stream::RecoderState;
use brotli::enc::cluster::HistogramPair;
use brotli::enc::command::Command;
use brotli::enc::encode::{
    BrotliEncoderOperation, BrotliEncoderStateStruct, BrotliEncoderStreamState, IsFirst,
};
use brotli::enc::entropy_encode::HuffmanTree;
use brotli::enc::histogram::{ContextType, HistogramCommand, HistogramDistance, HistogramLiteral};
use brotli::enc::{
    Allocator, BrotliAlloc, BrotliEncoderParams, PDF, SliceWrapper, SliceWrapperMut, StandardAlloc,
    StaticCommand, ZopfliNode, floatX, s16, v8,
};
use bytes::Bytes;

use crate::multicall::{MulticallRequest, MulticallResult};
use crate::types::{RollupDaModel, RpcError, SnapshotHeader};

pub(crate) const GAS_PRICE_ORACLE: Address = address!("420000000000000000000000000000000000000f");
const L1_BLOCK: Address = address!("4200000000000000000000000000000000000015");
const ARB_GAS_INFO: Address = address!("000000000000000000000000000000000000006c");
const ARB_OWNER_PUBLIC: Address = address!("000000000000000000000000000000000000006b");
const ARB_SYS: Address = address!("0000000000000000000000000000000000000064");

sol! {
    function l1BaseFee() external view returns (uint256);
    function blobBaseFee() external view returns (uint256);
    function baseFeeScalar() external view returns (uint32);
    function blobBaseFeeScalar() external view returns (uint32);
    function isFjord() external view returns (bool);
    function operatorFeeScalar() external view returns (uint32);
    function operatorFeeConstant() external view returns (uint64);
    function getL1Fee(bytes unsignedTxRlp) external view returns (uint256);

    function getL1BaseFeeEstimate() external view returns (uint256);
    function arbOSVersion() external view returns (uint256);
    function getBrotliCompressionLevel() external view returns (uint64);
    function getCollectTips() external view returns (bool);
    function getPricesInWei() external view returns (
        uint256 perL2Tx, uint256 perL1CalldataByte, uint256 perStorageAllocation,
        uint256 perArbGasBase, uint256 perArbGasCongestion, uint256 perArbGasTotal
    );
}

pub(crate) fn op_stack_requests() -> [MulticallRequest; 9] {
    [
        (GAS_PRICE_ORACLE, &l1BaseFeeCall::SELECTOR),
        (GAS_PRICE_ORACLE, &blobBaseFeeCall::SELECTOR),
        (GAS_PRICE_ORACLE, &baseFeeScalarCall::SELECTOR),
        (GAS_PRICE_ORACLE, &blobBaseFeeScalarCall::SELECTOR),
        (GAS_PRICE_ORACLE, &isFjordCall::SELECTOR),
        (GAS_PRICE_ORACLE, &operatorFeeScalarCall::SELECTOR),
        (GAS_PRICE_ORACLE, &operatorFeeConstantCall::SELECTOR),
        // The upstream GasPriceOracle.getOperatorFee reads these fields from L1Block.
        (L1_BLOCK, &operatorFeeScalarCall::SELECTOR),
        (L1_BLOCK, &operatorFeeConstantCall::SELECTOR),
    ]
    .map(oracle_request)
}

pub(crate) fn arbitrum_requests() -> [MulticallRequest; 5] {
    [
        (ARB_GAS_INFO, &getL1BaseFeeEstimateCall::SELECTOR),
        (ARB_GAS_INFO, &getPricesInWeiCall::SELECTOR),
        (ARB_SYS, &arbOSVersionCall::SELECTOR),
        (ARB_OWNER_PUBLIC, &getBrotliCompressionLevelCall::SELECTOR),
        (ARB_OWNER_PUBLIC, &getCollectTipsCall::SELECTOR),
    ]
    .map(oracle_request)
}

const fn oracle_request((target, selector): (Address, &'static [u8; 4])) -> MulticallRequest {
    MulticallRequest::allow_failure(target, Bytes::from_static(selector))
}

pub(crate) fn decode_op_stack(
    header: &SnapshotHeader,
    results: &[MulticallResult],
) -> Result<RollupDaModel, RpcError> {
    let [
        l1_fee,
        blob_fee,
        base_scalar,
        blob_scalar,
        fjord,
        oracle_scalar,
        oracle_constant,
        l1_scalar,
        l1_constant,
    ] = results
    else {
        return Err(oracle_error(
            header,
            "unexpected OP Stack oracle result count",
        ));
    };
    Ok(RollupDaModel::OpStack {
        l1_base_fee_wei: narrow_fee(header, required_return::<l1BaseFeeCall>(header, l1_fee)?)?,
        blob_base_fee_wei: narrow_fee(
            header,
            required_return::<blobBaseFeeCall>(header, blob_fee)?,
        )?,
        base_fee_scalar: required_return::<baseFeeScalarCall>(header, base_scalar)?,
        blob_fee_scalar: required_return::<blobBaseFeeScalarCall>(header, blob_scalar)?,
        is_fjord: optional_return::<isFjordCall>(header, fjord)?.unwrap_or_default(),
        operator_fee_scalar: operator_param::<operatorFeeScalarCall>(
            header,
            oracle_scalar,
            l1_scalar,
        )?,
        operator_fee_constant: operator_param::<operatorFeeConstantCall>(
            header,
            oracle_constant,
            l1_constant,
        )?,
    })
}

pub(crate) fn decode_arbitrum(
    header: &SnapshotHeader,
    results: &[MulticallResult],
) -> Result<RollupDaModel, RpcError> {
    let [l1_estimate, prices, version, compression, tip_collection] = results else {
        return Err(oracle_error(header, "unexpected ArbGasInfo result count"));
    };
    let prices = required_return::<getPricesInWeiCall>(header, prices)?;
    // ArbSys reports 55 plus the protocol version used by Nitro internally.
    let version = required_return::<arbOSVersionCall>(header, version)?;
    let level = if version >= U256::from(75) {
        required_return::<getBrotliCompressionLevelCall>(header, compression)?
    } else {
        0
    };
    let brotli_level = u8::try_from(level)
        .ok()
        .filter(|&level| level <= 11)
        .ok_or_else(|| oracle_error(header, "invalid Nitro Brotli compression level"))?;
    // v9 collected tips. v60 and later use the chain's pinned setting.
    let collects_tips = if version >= U256::from(115) {
        required_return::<getCollectTipsCall>(header, tip_collection)?
    } else {
        version == U256::from(64)
    };
    Ok(RollupDaModel::ArbitrumNitro {
        l1_base_fee_estimate_wei: narrow_fee(
            header,
            required_return::<getL1BaseFeeEstimateCall>(header, l1_estimate)?,
        )?,
        per_l1_calldata_byte_wei: narrow_fee(header, prices.perL1CalldataByte)?,
        l2_base_fee_wei: narrow_fee(header, prices.perArbGasTotal)?,
        brotli_level,
        collects_tips,
    })
}

const BROTLI_IO_BUF_LEN: usize = 4096;
/// Input block chunk sizes for `quality >= 2`: match `BrotliEncoderStateStruct::input_block_size`
/// (`ComputeLgBlock`: `16 KiB` for `q = 2..=3`, `64 KiB` for `q = 4..=8`, `256 KiB` for
/// `q = 9..=11`), all exact multiples of `4096`, so `BrotliCompress`'s block-boundary
/// `update_size_hint` behavior is preserved bit-for-bit while sub-block envelopes hit the one-shot
/// `n + 9`-byte ringbuffer fast path instead of allocating and zeroing the 8.4 MiB full ringbuffer
/// on chunk #2.
const BROTLI_BLOCK_CHUNK_Q2_Q3: usize = 1 << 14;
const BROTLI_BLOCK_CHUNK_Q4_Q8: usize = 1 << 16;
const BROTLI_BLOCK_CHUNK_Q9_Q11: usize = 1 << 18;
/// Minimum byte length classifying a `u8` allocation as a full-window ringbuffer (`>= 4 MiB`).
const BROTLI_LARGE_RINGBUF_MIN_LEN: usize = 1 << 22;
/// Canonical 1-byte Brotli stream (`lgwin = 22`, `is_last = 1`, `is_empty = 1`) for empty input
/// across all compression qualities `0..=11`.
const BROTLI_EMPTY_STREAM_LGWIN_22: [u8; 1] = [0x3b];
/// Output buffer large enough for `compress_stream_fast` to emit directly without intermediate
/// staging copies on 4 KiB input chunks.
const BROTLI_OUT_BUF_LEN: usize = 9216;
/// Upper bound on input size eligible for per-quality `UnionHasher` reuse. Below 1 MiB,
/// `ChooseHasher` produces a single deterministic `BrotliHasherParams` per quality (`2..=11`)
/// at `lgwin = 22` and `size_hint = 0`.
const BROTLI_HASHER_CACHE_MAX_INPUT: usize = 1 << 20;
const BROTLI_QUALITY_SLOTS: usize = 12;
const MAX_POOLED_BUFFERS_PER_TYPE: usize = 16;

struct PooledBuf<T>(Vec<T>);

impl<T> Default for PooledBuf<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> SliceWrapper<T> for PooledBuf<T> {
    fn slice(&self) -> &[T] {
        self.0.as_slice()
    }
}

impl<T> SliceWrapperMut<T> for PooledBuf<T> {
    fn slice_mut(&mut self) -> &mut [T] {
        self.0.as_mut_slice()
    }
}

struct TypedPool<T>(Vec<Vec<T>>);

impl<T> Default for TypedPool<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Clone + Default> TypedPool<T> {
    fn alloc(&mut self, len: usize) -> PooledBuf<T> {
        if len == 0 {
            return PooledBuf(Vec::new());
        }
        let max_reusable_cap = len.saturating_mul(8).max(BROTLI_IO_BUF_LEN);
        let mut best_fit: Option<(usize, usize)> = None;
        let mut largest_smaller: Option<(usize, usize)> = None;
        for (idx, buf) in self.0.iter().enumerate() {
            let cap = buf.capacity();
            if cap >= len && cap <= max_reusable_cap {
                if best_fit.is_none_or(|(_, best_cap)| cap < best_cap) {
                    best_fit = Some((idx, cap));
                }
            } else if cap < len && largest_smaller.is_none_or(|(_, max_cap)| cap > max_cap) {
                largest_smaller = Some((idx, cap));
            }
        }
        let chosen = best_fit.or_else(|| {
            (self.0.len() >= MAX_POOLED_BUFFERS_PER_TYPE)
                .then_some(largest_smaller)
                .flatten()
        });
        let mut vec = match chosen {
            Some((idx, _)) => self.0.swap_remove(idx),
            None => Vec::with_capacity(len),
        };
        // Reset every element to `T::default()` to remain 100% bit-exact with `StandardAlloc`.
        vec.clear();
        vec.resize(len, T::default());
        PooledBuf(vec)
    }

    fn free(&mut self, buf: PooledBuf<T>) {
        let mut vec = buf.0;
        if vec.capacity() == 0 {
            return;
        }
        vec.clear();
        if self.0.len() < MAX_POOLED_BUFFERS_PER_TYPE {
            self.0.push(vec);
        } else if let Some((min_idx, min_cap)) = self
            .0
            .iter()
            .enumerate()
            .map(|(idx, existing)| (idx, existing.capacity()))
            .min_by_key(|&(_, cap)| cap)
            && vec.capacity() > min_cap
            && let Some(slot) = self.0.get_mut(min_idx)
        {
            *slot = vec;
        }
    }
}

#[derive(Default)]
struct BrotliArenas {
    u8s: TypedPool<u8>,
    /// Retained full-window ringbuffer (`>= 4 MiB`) whose entire byte slice is guaranteed to be
    /// zeroed upon return from `release_brotli_encoder` via `O(envelope_len)` dirty-range clearing.
    zeroed_large_ringbuf: Option<Vec<u8>>,
    u16s: TypedPool<u16>,
    i32s: TypedPool<i32>,
    u32s: TypedPool<u32>,
    u64s: TypedPool<u64>,
    commands: TypedPool<Command>,
    floats: TypedPool<floatX>,
    v8s: TypedPool<v8>,
    s16s: TypedPool<s16>,
    pdfs: TypedPool<PDF>,
    static_commands: TypedPool<StaticCommand>,
    hist_literals: TypedPool<HistogramLiteral>,
    hist_commands: TypedPool<HistogramCommand>,
    hist_distances: TypedPool<HistogramDistance>,
    hist_pairs: TypedPool<HistogramPair>,
    context_types: TypedPool<ContextType>,
    huffman_trees: TypedPool<HuffmanTree>,
    zopfli_nodes: TypedPool<ZopfliNode>,
}

impl Allocator<u8> for BrotliArenas {
    type AllocatedMemory = PooledBuf<u8>;

    fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
        if len >= BROTLI_LARGE_RINGBUF_MIN_LEN
            && self
                .zeroed_large_ringbuf
                .as_ref()
                .is_some_and(|buf| buf.len() == len)
            && let Some(buf) = self.zeroed_large_ringbuf.take()
        {
            return PooledBuf(buf);
        }
        self.u8s.alloc(len)
    }

    fn free_cell(&mut self, data: Self::AllocatedMemory) {
        self.u8s.free(data);
    }
}

macro_rules! impl_brotli_arenas_alloc {
    ($($ty:ty => $field:ident),+ $(,)?) => {
        $(
            impl Allocator<$ty> for BrotliArenas {
                type AllocatedMemory = PooledBuf<$ty>;

                fn alloc_cell(&mut self, len: usize) -> Self::AllocatedMemory {
                    self.$field.alloc(len)
                }

                fn free_cell(&mut self, data: Self::AllocatedMemory) {
                    self.$field.free(data);
                }
            }
        )+
    };
}

impl_brotli_arenas_alloc!(
    u16 => u16s,
    i32 => i32s,
    u32 => u32s,
    u64 => u64s,
    Command => commands,
    floatX => floats,
    v8 => v8s,
    s16 => s16s,
    PDF => pdfs,
    StaticCommand => static_commands,
    HistogramLiteral => hist_literals,
    HistogramCommand => hist_commands,
    HistogramDistance => hist_distances,
    HistogramPair => hist_pairs,
    ContextType => context_types,
    HuffmanTree => huffman_trees,
    ZopfliNode => zopfli_nodes,
);

impl BrotliAlloc for BrotliArenas {}

struct CachedBrotliHasher {
    hasher: UnionHasher<BrotliArenas>,
    params: BrotliHasherParams,
}

struct BrotliScratchPool {
    io_out: Vec<u8>,
    arenas: BrotliArenas,
    encoder: Box<BrotliEncoderStateStruct<BrotliArenas>>,
    cached_hashers: [Option<CachedBrotliHasher>; BROTLI_QUALITY_SLOTS],
}

impl BrotliScratchPool {
    fn new() -> Self {
        Self {
            io_out: vec![0_u8; BROTLI_OUT_BUF_LEN],
            arenas: BrotliArenas::default(),
            encoder: Box::new(BrotliEncoderStateStruct::new(BrotliArenas::default())),
            cached_hashers: core::array::from_fn(|_| None),
        }
    }
}

const FASTLZ_WINDOW: usize = 8192;

struct FlzScratch {
    /// L1-resident 32 KiB base-offset hash table (`[u32; 8192]`). Small inputs (`<= 4 KiB`) store
    /// `base + pos` so any slot `< base` is logically empty (`0`) without clearing the table; large
    /// inputs (`> 4 KiB`) clear once and scan with zero base-offset arithmetic.
    htab: Box<[u32]>,
    next_base: u32,
}

impl FlzScratch {
    fn new() -> Self {
        Self {
            htab: vec![0_u32; FASTLZ_WINDOW].into_boxed_slice(),
            next_base: 1,
        }
    }
}

thread_local! {
    static BROTLI_POOL: RefCell<BrotliScratchPool> = RefCell::new(BrotliScratchPool::new());
    static FLZ_SCRATCH: RefCell<FlzScratch> = RefCell::new(FlzScratch::new());
}

fn reset_brotli_encoder(
    encoder: &mut BrotliEncoderStateStruct<BrotliArenas>,
    quality: u8,
    cached_hasher: Option<CachedBrotliHasher>,
) {
    let mut params = BrotliEncoderParams {
        quality: i32::from(quality),
        lgwin: 22,
        ..Default::default()
    };
    if let Some(mut cached) = cached_hasher {
        // Force `UnionHasher::Prepare` to clear only buckets touched by the next input (one-shot)
        // or perform a single full reset for multi-block inputs without reallocating/double-zeroing.
        cached.hasher.GetHasherCommon().is_prepared_ = 0;
        params.hasher = cached.params;
        encoder.hasher_ = cached.hasher;
    } else {
        encoder.hasher_ = UnionHasher::default();
    }

    encoder.params = params;
    encoder.input_pos_ = 0;
    encoder.num_commands_ = 0;
    encoder.num_literals_ = 0;
    encoder.last_insert_len_ = 0;
    encoder.last_flush_pos_ = 0;
    encoder.last_processed_pos_ = 0;
    encoder.prev_byte_ = 0;
    encoder.prev_byte2_ = 0;
    encoder.cmd_code_numbits_ = 0;
    encoder.available_out_ = 0;
    encoder.total_out_ = 0;
    encoder.is_first_mb = IsFirst::NothingWritten;
    encoder.stream_state_ = BrotliEncoderStreamState::BROTLI_STREAM_PROCESSING;
    encoder.is_last_block_emitted_ = false;
    encoder.is_initialized_ = false;
    encoder.ringbuffer_.size_ = 0;
    encoder.ringbuffer_.mask_ = 0;
    encoder.ringbuffer_.tail_size_ = 0;
    encoder.ringbuffer_.total_size_ = 0;
    encoder.ringbuffer_.cur_size_ = 0;
    encoder.ringbuffer_.pos_ = 0;
    encoder.ringbuffer_.buffer_index = 0;
    encoder.dist_cache_ = [4, 11, 15, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    encoder.saved_dist_cache_ = [4, 11, 15, 16];
    encoder.last_bytes_ = 0;
    encoder.last_bytes_bits_ = 0;
    encoder.remaining_metadata_bytes_ = 0;
    encoder.tiny_buf_.fill(0);
    encoder.recoder_state = RecoderState::new();
    // Keep `storage_`/`storage_size_`, `commands_`/`cmd_alloc_size_`, `large_table_`,
    // `command_buf_`, and `literal_buf_` allocated across calls. `small_table_` is zeroed over its
    // active prefix inside `try_get_hash_table`, and `cmd_depths_`/`cmd_bits_`/`cmd_code_` are
    // initialized by `InitCommandPrefixCodes` in `ensure_initialized()` for `quality == 0`.
    encoder.storage_size_ = encoder.storage_.slice().len();
    encoder.cmd_alloc_size_ = encoder.commands_.slice().len();
}

fn release_brotli_encoder(
    encoder: &mut BrotliEncoderStateStruct<BrotliArenas>,
    envelope_len: usize,
    cache_slot: Option<&mut Option<CachedBrotliHasher>>,
) {
    let rb_size = usize::try_from(encoder.ringbuffer_.size_).unwrap_or(0);
    let rb_tail_size = usize::try_from(encoder.ringbuffer_.tail_size_).unwrap_or(0);
    let rb_buf_idx = encoder.ringbuffer_.buffer_index;
    let rb_data = core::mem::take(&mut encoder.ringbuffer_.data_mo);
    if rb_data.0.len() >= BROTLI_LARGE_RINGBUF_MIN_LEN && rb_size > 0 {
        let mut buf = rb_data.0;
        if envelope_len < rb_size {
            // `RingBufferWrite` only writes `0..rb_buf_idx + envelope_len` (plus slack) and the
            // tail mirror starting at `rb_buf_idx + rb_size - 2`. Clearing strictly those ranges
            // restores an all-zero 8.45 MiB ringbuffer in `O(envelope_len)` time.
            let prefix_end = rb_buf_idx
                .saturating_add(envelope_len)
                .saturating_add(16)
                .min(buf.len());
            if let Some(prefix) = buf.get_mut(..prefix_end) {
                prefix.fill(0);
            }
            let mirror_start = rb_buf_idx.saturating_add(rb_size).saturating_sub(2);
            let mirror_end = rb_buf_idx
                .saturating_add(rb_size)
                .saturating_add(envelope_len.min(rb_tail_size))
                .saturating_add(16)
                .min(buf.len());
            if mirror_start < mirror_end
                && let Some(mirror) = buf.get_mut(mirror_start..mirror_end)
            {
                mirror.fill(0);
            }
        } else {
            buf.fill(0);
        }
        encoder.m8.zeroed_large_ringbuf = Some(buf);
    } else {
        <BrotliArenas as Allocator<u8>>::free_cell(&mut encoder.m8, rb_data);
    }
    encoder.ringbuffer_.size_ = 0;
    encoder.ringbuffer_.mask_ = 0;
    encoder.ringbuffer_.tail_size_ = 0;
    encoder.ringbuffer_.total_size_ = 0;
    encoder.ringbuffer_.cur_size_ = 0;
    encoder.ringbuffer_.pos_ = 0;
    encoder.ringbuffer_.buffer_index = 0;

    let mut hasher = core::mem::take(&mut encoder.hasher_);
    if let Some(slot) = cache_slot
        && !matches!(hasher, UnionHasher::Uninit)
    {
        let params = encoder.params.hasher;
        *slot = Some(CachedBrotliHasher { hasher, params });
    } else {
        hasher.free(&mut encoder.m8);
    }
}

fn stream_brotli_encoder(
    encoder: &mut BrotliEncoderStateStruct<BrotliArenas>,
    quality: u8,
    envelope: &[u8],
    out_buf: &mut [u8],
    mut emit: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<usize> {
    let mut nop_callback = |_data: &mut brotli::enc::interface::PredictionModeContextMap<
        brotli::enc::InputReferenceMut<'_>,
    >,
                            _cmds: &mut [StaticCommand],
                            _mb: brotli::enc::InputPair<'_>,
                            _m: &mut BrotliArenas| ();

    let chunk_size = match quality {
        0 | 1 => BROTLI_IO_BUF_LEN,
        2 | 3 => BROTLI_BLOCK_CHUNK_Q2_Q3,
        4..=8 => BROTLI_BLOCK_CHUNK_Q4_Q8,
        _ => BROTLI_BLOCK_CHUNK_Q9_Q11,
    };

    let mut in_cursor: usize = 0;
    let mut next_in_offset: usize = 0;
    let mut available_in: usize = 0;
    let mut eof = false;
    let mut available_out: usize = out_buf.len();
    let mut next_out_offset: usize = 0;
    let mut total_out = Some(0_usize);

    loop {
        if available_in == 0 && !eof {
            let chunk_end = in_cursor.saturating_add(chunk_size).min(envelope.len());
            next_in_offset = in_cursor;
            available_in = chunk_end.saturating_sub(in_cursor);
            in_cursor = chunk_end;
            if available_in == 0 {
                eof = true;
            }
        }
        // For `quality <= 1`, after all `PROCESS` chunks have completed, the final 0-byte `FINISH`
        // call only appends two `1` bits (`is_last = 1`, `is_empty = 1`) and byte-aligns. Flushing
        // any buffered output and emitting those 2 bits directly avoids a redundant `TryGetHashTable`
        // 2 KiB table zeroing pass without adding extra per-chunk flushes.
        if eof && quality <= 1 && encoder.is_initialized_ && encoder.available_out_ == 0 {
            if next_out_offset > 0
                && let Some(buffered) = out_buf.get(..next_out_offset)
            {
                emit(buffered)?;
            }
            let bits = usize::from(encoder.last_bytes_bits_);
            let mask = (1_u32 << bits).wrapping_sub(1);
            let word = (u32::from(encoder.last_bytes_) & mask) | (3_u32 << bits);
            let final_bytes = bits.saturating_add(2).div_ceil(8);
            let le = word.to_le_bytes();
            if let Some(slice) = le.get(..final_bytes)
                && !slice.is_empty()
            {
                emit(slice)?;
            }
            return Ok(total_out.unwrap_or(0).saturating_add(final_bytes));
        }
        let op = if available_in == 0 {
            BrotliEncoderOperation::BROTLI_OPERATION_FINISH
        } else {
            BrotliEncoderOperation::BROTLI_OPERATION_PROCESS
        };
        let ok = encoder.compress_stream(
            op,
            &mut available_in,
            envelope,
            &mut next_in_offset,
            &mut available_out,
            out_buf,
            &mut next_out_offset,
            &mut total_out,
            &mut nop_callback,
        );
        let fin = encoder.is_finished();
        if available_out == 0 || fin {
            let lim = out_buf.len().saturating_sub(available_out);
            if lim > 0 {
                emit(out_buf.get(..lim).unwrap_or_default())?;
            }
            available_out = out_buf.len();
            next_out_offset = 0;
        }
        if !ok {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Unexpected EOF",
            ));
        }
        if fin {
            return Ok(total_out.unwrap_or(0));
        }
    }
}

fn compress_nitro_envelope_with(
    envelope: &[u8],
    quality: u8,
    mut emit: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<usize> {
    if envelope.is_empty() {
        emit(&BROTLI_EMPTY_STREAM_LGWIN_22)?;
        return Ok(BROTLI_EMPTY_STREAM_LGWIN_22.len());
    }
    BROTLI_POOL.with(|cell| {
        if let Ok(mut pool) = cell.try_borrow_mut() {
            let pool = &mut *pool;
            let cache_eligible = quality >= 2
                && usize::from(quality) < BROTLI_QUALITY_SLOTS
                && envelope.len() < BROTLI_HASHER_CACHE_MAX_INPUT;
            let cached_hasher = if cache_eligible {
                pool.cached_hashers
                    .get_mut(usize::from(quality))
                    .and_then(Option::take)
            } else {
                None
            };

            core::mem::swap(&mut pool.arenas, &mut pool.encoder.m8);
            reset_brotli_encoder(&mut pool.encoder, quality, cached_hasher);
            let result =
                stream_brotli_encoder(&mut pool.encoder, quality, envelope, &mut pool.io_out, emit);
            let cache_slot = if cache_eligible {
                pool.cached_hashers.get_mut(usize::from(quality))
            } else {
                None
            };
            release_brotli_encoder(&mut pool.encoder, envelope.len(), cache_slot);
            core::mem::swap(&mut pool.arenas, &mut pool.encoder.m8);
            result
        } else {
            let params = BrotliEncoderParams {
                quality: i32::from(quality),
                lgwin: 22,
                ..Default::default()
            };
            let mut io_in = vec![0_u8; BROTLI_IO_BUF_LEN];
            let mut io_out = vec![0_u8; BROTLI_IO_BUF_LEN];
            let mut src = envelope;
            let mut fallback = Vec::new();
            let written = brotli::BrotliCompressCustomAlloc(
                &mut src,
                &mut fallback,
                &mut io_in,
                &mut io_out,
                &params,
                StandardAlloc::default(),
            )?;
            emit(&fallback)?;
            Ok(written)
        }
    })
}

#[cfg(test)]
fn compress_nitro_envelope(
    envelope: &[u8],
    out: &mut impl std::io::Write,
    quality: u8,
) -> std::io::Result<usize> {
    compress_nitro_envelope_with(envelope, quality, |chunk| out.write_all(chunk))
}

pub(crate) fn nitro_brotli_size(envelope: &[u8], quality: u8) -> usize {
    let uncompressed = envelope.len();
    compress_nitro_envelope_with(envelope, quality, |_| Ok(())).unwrap_or(uncompressed)
}

fn operator_param<C: SolCall>(
    header: &SnapshotHeader,
    oracle: &MulticallResult,
    l1_block: &MulticallResult,
) -> Result<C::Return, RpcError>
where
    C::Return: Default,
{
    match optional_return::<C>(header, oracle)? {
        Some(value) => Ok(value),
        None => Ok(optional_return::<C>(header, l1_block)?.unwrap_or_default()),
    }
}

fn optional_return<C: SolCall>(
    header: &SnapshotHeader,
    result: &MulticallResult,
) -> Result<Option<C::Return>, RpcError> {
    result
        .succeeded
        .then(|| decode_return::<C>(header, &result.return_data))
        .transpose()
}

fn required_return<C: SolCall>(
    header: &SnapshotHeader,
    result: &MulticallResult,
) -> Result<C::Return, RpcError> {
    optional_return::<C>(header, result)?.ok_or_else(|| {
        oracle_error(
            header,
            format!("required oracle view {} reverted", C::SIGNATURE),
        )
    })
}

pub(crate) fn decode_return<C: SolCall>(
    header: &SnapshotHeader,
    data: &[u8],
) -> Result<C::Return, RpcError> {
    C::abi_decode_returns_validate(data)
        .map_err(|err| oracle_error(header, format!("invalid {} return: {err}", C::SIGNATURE)))
}

pub(crate) fn narrow_fee(header: &SnapshotHeader, value: U256) -> Result<u128, RpcError> {
    u128::try_from(value).map_err(|_| oracle_error(header, "oracle fee does not fit u128"))
}

fn oracle_error(header: &SnapshotHeader, detail: impl Into<String>) -> RpcError {
    RpcError::RpcCallFailed {
        chain: header.chain,
        method: "eth_call",
        detail: detail.into(),
    }
}

/// Counts the literal and match bytes emitted by the Fjord `FastLZ` level-1 encoder.
/// The protocol's reference counter is `op-geth`'s `FlzCompressLen`.
pub(crate) fn fastlz_size(input: &[u8]) -> usize {
    // The reference scans with 13 bytes of lookahead and leaves four bytes outside matches.
    let scan_end = input.len().saturating_sub(14);
    if 2 >= scan_end {
        return literal_size(input.len());
    }
    if let Ok(input_len_u32) = u32::try_from(input.len())
        && let Some(sized) = fastlz_size_base_offset(input, input_len_u32)
    {
        return sized;
    }

    let mut table = vec![0_usize; FASTLZ_WINDOW];
    fastlz_size_with(input, |sequence, pos| remember(&mut table, sequence, pos))
}

fn fastlz_size_base_offset(input: &[u8], input_len_u32: u32) -> Option<usize> {
    let span = input_len_u32.checked_add(1)?;
    let scan_end = input_len_u32.saturating_sub(14);
    let match_end = input.len().saturating_sub(4);
    FLZ_SCRATCH.with(|cell| {
        let mut scratch = cell.try_borrow_mut().ok()?;
        let base = if let Some(new_next) = scratch.next_base.checked_add(span) {
            let b = scratch.next_base;
            scratch.next_base = new_next;
            b
        } else {
            scratch.htab.fill(0);
            scratch.next_base = span.saturating_add(1);
            1
        };
        let htab = scratch.htab.as_mut();
        let mut cursor: u32 = 2;
        let mut output: usize = 0;
        let mut literal_start: u32 = 0;

        'outer: while cursor < scan_end {
            let previous: u32;
            loop {
                let c_idx = usize::try_from(cursor).unwrap_or_default();
                let seq = read_sequence_u24(input, c_idx);
                let bucket = hash_bucket(seq);
                let prev_stored = htab.get_mut(bucket).map_or(0, |slot| {
                    let old = *slot;
                    *slot = base.wrapping_add(cursor);
                    old
                });
                let candidate = if prev_stored >= base {
                    prev_stored.wrapping_sub(base)
                } else {
                    0
                };
                let dist = cursor.wrapping_sub(candidate);
                if dist < 8192
                    && read_sequence_u24(input, usize::try_from(candidate).unwrap_or_default())
                        == seq
                {
                    previous = candidate;
                    break;
                }
                cursor = cursor.wrapping_add(1);
                if cursor >= scan_end {
                    break 'outer;
                }
            }

            output = output.saturating_add(literal_size(
                usize::try_from(cursor.wrapping_sub(literal_start)).unwrap_or_default(),
            ));
            let p = usize::try_from(previous.wrapping_add(3)).unwrap_or_default();
            let q = usize::try_from(cursor.wrapping_add(3)).unwrap_or_default();
            let extension = fastlz_match_extension(input, p, q, match_end);
            let match_code = extension.saturating_sub(1);
            output = output
                .saturating_add(3 * (match_code / 262) + if match_code % 262 < 6 { 2 } else { 3 });

            let ext_u32 = u32::try_from(extension).unwrap_or(u32::MAX);
            let next1 = cursor.wrapping_add(ext_u32);
            let b1 = hash_bucket(read_sequence_u24(
                input,
                usize::try_from(next1).unwrap_or_default(),
            ));
            if let Some(slot) = htab.get_mut(b1) {
                *slot = base.wrapping_add(next1);
            }
            let next2 = next1.wrapping_add(1);
            let b2 = hash_bucket(read_sequence_u24(
                input,
                usize::try_from(next2).unwrap_or_default(),
            ));
            if let Some(slot) = htab.get_mut(b2) {
                *slot = base.wrapping_add(next2);
            }
            cursor = next2.wrapping_add(1);
            literal_start = cursor;
        }
        Some(output.saturating_add(literal_size(
            usize::try_from(input_len_u32.wrapping_sub(literal_start)).unwrap_or_default(),
        )))
    })
}

#[inline]
fn fastlz_match_extension(input: &[u8], p: usize, q: usize, match_end: usize) -> usize {
    let max_len = match_end.saturating_sub(q);
    let (Some(a), Some(b)) = (
        input.get(p..p.saturating_add(max_len)),
        input.get(q..match_end),
    ) else {
        return 0;
    };
    let mut matched = 0_usize;
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    for (&ab, &bb) in a_chunks.iter().zip(b_chunks.iter()) {
        let diff = u64::from_le_bytes(ab) ^ u64::from_le_bytes(bb);
        if diff != 0 {
            let tz = usize::try_from(diff.trailing_zeros() >> 3).unwrap_or_default();
            return matched.saturating_add(tz).saturating_add(1);
        }
        matched = matched.saturating_add(8);
    }
    for (&ab, &bb) in a_rem.iter().zip(b_rem.iter()) {
        if ab != bb {
            return matched.saturating_add(1);
        }
        matched = matched.saturating_add(1);
    }
    matched
}

#[inline]
fn read_sequence_u24(input: &[u8], pos: usize) -> u32 {
    input
        .get(pos..pos.wrapping_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, |b| u32::from_le_bytes(b) & 0x00ff_ffff)
}

fn fastlz_size_with(input: &[u8], mut remember_pos: impl FnMut(u32, usize) -> usize) -> usize {
    let scan_end = input.len().saturating_sub(14);
    let match_end = input.len().saturating_sub(4);
    let mut cursor = 2;
    let mut output = 0_usize;
    let mut literal_start = 0;
    while cursor < scan_end {
        let sequence = read_sequence(input, cursor);
        let previous = remember_pos(sequence, cursor);
        if cursor - previous >= FASTLZ_WINDOW || read_sequence(input, previous) != sequence {
            cursor += 1;
            continue;
        }

        output = output.saturating_add(literal_size(cursor - literal_start));
        let tail = input.get(cursor + 3..match_end).unwrap_or_default();
        let earlier = input.get(previous + 3..).unwrap_or_default();
        // After the three matched bytes, count through the first differing byte if there is one.
        let extension = tail
            .iter()
            .zip(earlier)
            .position(|(a, b)| a != b)
            .map_or(tail.len(), |mismatch| mismatch + 1);
        let match_code = extension.saturating_sub(1);
        output = output
            .saturating_add(3 * (match_code / 262) + if match_code % 262 < 6 { 2 } else { 3 });

        cursor += extension;
        for _ in 0..2 {
            remember_pos(read_sequence(input, cursor), cursor);
            cursor += 1;
        }
        literal_start = cursor;
    }
    output.saturating_add(literal_size(input.len() - literal_start))
}

const fn literal_size(len: usize) -> usize {
    len.saturating_add(len.div_ceil(32))
}

fn read_sequence(input: &[u8], pos: usize) -> u32 {
    match input.get(pos..pos + 3) {
        Some(&[a, b, c]) => u32::from_le_bytes([a, b, c, 0]),
        _ => 0,
    }
}

#[inline]
fn hash_bucket(sequence: u32) -> usize {
    let hash = (sequence.wrapping_mul(2_654_435_769) >> 19) & 0x1fff;
    usize::try_from(hash).unwrap_or_default()
}

fn remember(table: &mut [usize], sequence: u32, pos: usize) -> usize {
    let bucket = hash_bucket(sequence);
    table
        .get_mut(bucket)
        .map_or(0, |entry| core::mem::replace(entry, pos))
}

#[cfg(test)]
mod tests {
    use brotli::enc::BrotliEncoderParams;

    use super::{
        BROTLI_POOL, FASTLZ_WINDOW, FLZ_SCRATCH, compress_nitro_envelope, fastlz_size,
        fastlz_size_with, nitro_brotli_size, remember,
    };
    use crate::RollupDaModel;

    #[derive(Clone, Copy)]
    enum Upgrade {
        Ecotone,
        Fjord,
    }

    fn op_stack(upgrade: Upgrade) -> RollupDaModel {
        RollupDaModel::OpStack {
            l1_base_fee_wei: 1_000_000_000,
            blob_base_fee_wei: 2_000_000_000,
            base_fee_scalar: 1_000_000,
            blob_fee_scalar: 500_000,
            is_fjord: matches!(upgrade, Upgrade::Fjord),
            operator_fee_scalar: 0,
            operator_fee_constant: 0,
        }
    }

    fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            out.push(u8::try_from((state >> 56) & 0xff).unwrap_or_default());
        }
        out
    }

    fn varied_tx_envelopes() -> Vec<Vec<u8>> {
        let mut envelopes = Vec::with_capacity(20);
        // 1-4: empty and tiny envelopes (0B, 1B, 16B, 32B)
        envelopes.push(Vec::new());
        envelopes.push(vec![0x02]);
        envelopes.push(vec![0x02; 16]);
        envelopes.push(pseudo_random_bytes(1, 32));
        // 5-8: small ERC-20 / EIP-1559 envelopes (~100B - 256B)
        envelopes.push(vec![0_u8; 100]);
        envelopes.push((0_u8..=199).collect());
        envelopes.push(pseudo_random_bytes(2, 200));
        let mut abi_call = vec![0x02, 0xf8, 0x90, 0x01, 0xa9, 0x05, 0x9c, 0xbb];
        abi_call.extend_from_slice(&[0_u8; 12]);
        abi_call.extend_from_slice(&[0xab_u8; 20]);
        abi_call.extend_from_slice(&[0_u8; 31]);
        abi_call.push(0x42);
        abi_call.extend_from_slice(&pseudo_random_bytes(3, 128));
        envelopes.push(abi_call);
        // 9-12: medium DEX swap / multicall envelopes (512B - 2KB)
        envelopes.push([0x00, 0x00, 0x00, 0x20].repeat(128));
        envelopes.push(pseudo_random_bytes(4, 768));
        envelopes.push(pseudo_random_bytes(5, 2048));
        let mut repeated_words = Vec::with_capacity(2048);
        for word_idx in 0_u16..64 {
            repeated_words.extend_from_slice(&[0_u8; 28]);
            repeated_words.extend_from_slice(&(word_idx % 7).to_be_bytes());
            repeated_words.extend_from_slice(&[0xde, 0xad]);
        }
        envelopes.push(repeated_words);
        // 13-16: multi-hop / batch calldata (4KB - 8KB)
        envelopes.push(vec![0x55; 4096]);
        envelopes.push(pseudo_random_bytes(6, 4096));
        let mut mixed_8k = Vec::with_capacity(8192);
        for chunk in 0_u64..16 {
            mixed_8k.extend_from_slice(&[0_u8; 256]);
            mixed_8k.extend_from_slice(&pseudo_random_bytes(10 + chunk, 256));
        }
        envelopes.push(mixed_8k);
        envelopes.push((0_u8..=u8::MAX).cycle().take(8192).collect());
        // 17-20: large rollup envelopes (12KB - 16KB)
        envelopes.push(vec![0_u8; 16_384]);
        envelopes.push(pseudo_random_bytes(7, 16_384));
        let mut semi_compressible = Vec::with_capacity(16_384);
        let pattern = pseudo_random_bytes(8, 256);
        for rep in 0_u8..64 {
            semi_compressible.extend_from_slice(&pattern);
            if let Some(last) = semi_compressible.last_mut() {
                *last ^= rep;
            }
        }
        envelopes.push(semi_compressible);
        let mut ascii_json = Vec::with_capacity(16_384);
        let snippet = br#"{"to":"0xcA11bde05977b3631167028862bE2a173976CA11","data":"0x82ad56cb"}"#;
        while ascii_json.len() < 16_384 {
            let remaining = 16_384 - ascii_json.len();
            let take = remaining.min(snippet.len());
            ascii_json.extend_from_slice(snippet.get(..take).unwrap_or_default());
        }
        envelopes.push(ascii_json);
        envelopes
    }

    fn fastlz_size_reference(input: &[u8]) -> usize {
        if 2 >= input.len().saturating_sub(14) {
            return super::literal_size(input.len());
        }
        let mut table = vec![0_usize; FASTLZ_WINDOW];
        fastlz_size_with(input, |sequence, pos| remember(&mut table, sequence, pos))
    }

    #[test]
    fn fjord_uses_fastlz_and_floors_only_after_pricing() {
        let literals: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(fastlz_size(&[]), 0);
        assert_eq!(fastlz_size(b"FACADE"), 7);
        assert_eq!(fastlz_size(&[0; 1000]), 21);
        assert_eq!(fastlz_size(&[42; 1000]), 21);
        assert_eq!(fastlz_size(&literals), 264);
        let model = op_stack(Upgrade::Fjord);
        assert_eq!(model.estimate_l1_da_fee_wei(&literals), 3_030_256_800_000);
        assert_eq!(model.estimate_l1_da_fee_for_bytes(264), 3_030_256_800_000);
        assert_eq!(model.estimate_l1_da_fee_wei(&[0; 1000]), 1_700_000_000_000);
    }

    #[test]
    fn ecotone_weights_zero_bytes_and_nitro_uses_compressed_envelope_bytes() {
        let model = op_stack(Upgrade::Ecotone);
        assert_eq!(model.estimate_l1_da_fee_wei(&[0, 7, 1]), 38_250_000_000);
        assert_eq!(model.estimate_l1_da_fee_for_bytes(3), 51_000_000_000);
        let arbitrum = RollupDaModel::ArbitrumNitro {
            l1_base_fee_estimate_wei: 99,
            per_l1_calldata_byte_wei: 512,
            l2_base_fee_wei: 31,
            brotli_level: 1,
            collects_tips: false,
        };
        // Reference Brotli level 1, window 22: this envelope compresses to 20 bytes.
        assert_eq!(arbitrum.estimate_l1_da_fee_wei(&[0; 1024]), 20 * 512);
        assert_eq!(arbitrum.estimate_l1_da_fee_for_bytes(10), 5120);
        assert_eq!(RollupDaModel::None.estimate_l1_da_fee_wei(&[0, 7, 1]), 0);
    }

    #[test]
    fn pooled_brotli_is_bit_exact_with_standard_alloc_across_varied_envelopes() {
        let envelopes = varied_tx_envelopes();
        assert_eq!(envelopes.len(), 20);

        for quality in [0_u8, 1, 4] {
            let params = BrotliEncoderParams {
                quality: i32::from(quality),
                lgwin: 22,
                ..Default::default()
            };
            for (idx, envelope) in envelopes.iter().enumerate() {
                let mut expected_bytes = Vec::new();
                let mut src = envelope.as_slice();
                let expected_len = brotli::BrotliCompress(&mut src, &mut expected_bytes, &params)
                    .expect("reference brotli compression must succeed");

                let mut pooled_bytes = Vec::new();
                let pooled_len = compress_nitro_envelope(envelope, &mut pooled_bytes, quality)
                    .expect("pooled brotli compression must succeed");

                assert_eq!(
                    pooled_len,
                    expected_len,
                    "length mismatch on envelope {idx} (len={}) at quality {quality}",
                    envelope.len()
                );
                assert_eq!(
                    pooled_bytes,
                    expected_bytes,
                    "bitstream mismatch on envelope {idx} (len={}) at quality {quality}",
                    envelope.len()
                );
                assert_eq!(
                    nitro_brotli_size(envelope, quality),
                    expected_len,
                    "nitro_brotli_size mismatch on envelope {idx} at quality {quality}"
                );
            }
        }

        // Verify the thread-local pool retained buffers for reuse across calls.
        let retained_u8_buffers = BROTLI_POOL.with(|cell| cell.borrow().arenas.u8s.0.len());
        assert!(
            retained_u8_buffers > 0,
            "BROTLI_POOL must retain freed u8 buffers for reuse"
        );
    }

    type GoldenChunk = Vec<((u8, usize), Vec<u8>)>;

    fn reference_brotli_compress(envelope: &[u8], quality: u8) -> Vec<u8> {
        let params = BrotliEncoderParams {
            quality: i32::from(quality),
            lgwin: 22,
            ..Default::default()
        };
        let mut expected = Vec::new();
        let mut src = envelope;
        let expected_len = brotli::BrotliCompress(&mut src, &mut expected, &params)
            .expect("reference brotli compression must succeed");
        assert_eq!(expected.len(), expected_len);
        expected
    }

    fn verify_brotli_against_reference(envelope: &[u8], quality: u8, expected: &[u8], tag: &str) {
        let mut actual = Vec::new();
        let actual_len = compress_nitro_envelope(envelope, &mut actual, quality)
            .expect("persistent brotli compression must succeed");

        assert_eq!(
            actual_len,
            expected.len(),
            "{tag}: compressed len mismatch at q={quality} (in_len={})",
            envelope.len()
        );
        assert_eq!(
            actual,
            expected,
            "{tag}: compressed bitstream mismatch at q={quality} (in_len={})",
            envelope.len()
        );
        assert_eq!(
            nitro_brotli_size(envelope, quality),
            expected.len(),
            "{tag}: nitro_brotli_size mismatch at q={quality} (in_len={})",
            envelope.len()
        );
    }

    #[test]
    fn persistent_brotli_encoder_is_bit_exact_across_all_qualities_and_mixed_sequences() {
        let mut envelopes = varied_tx_envelopes();
        // Add chunk-boundary (4095, 4096, 4097) and 64 KiB repeated/incompressible stress payloads.
        envelopes.push(pseudo_random_bytes(101, 4095));
        envelopes.push(pseudo_random_bytes(102, 4096));
        envelopes.push(pseudo_random_bytes(103, 4097));
        envelopes.push(vec![0xaa_u8; 65_536]);
        envelopes.push(pseudo_random_bytes(104, 65_536));

        // Sweep all 12 Brotli quality levels across empty, tiny, 256B, 4KB, and 64KB payloads
        // in parallel (longest quality/size jobs first) while caching each reference bitstream
        // for the sequential mixed-quality bleed test below.
        let mut jobs: Vec<(u8, usize)> = Vec::new();
        for quality in 0_u8..=11 {
            for (idx, envelope) in envelopes.iter().enumerate() {
                if quality >= 10 && envelope.len() > 4097 {
                    continue;
                }
                jobs.push((quality, idx));
            }
        }
        // Schedule heaviest (highest quality, largest payload) jobs first to minimize critical path.
        jobs.sort_by(|&(qa, ia), &(qb, ib)| {
            let la = envelopes.get(ia).map_or(0, Vec::len);
            let lb = envelopes.get(ib).map_or(0, Vec::len);
            let cost_a = lb.saturating_mul(usize::from(qb).saturating_add(1));
            let cost_b = la.saturating_mul(usize::from(qa).saturating_add(1));
            cost_a
                .cmp(&cost_b)
                .then_with(|| qb.cmp(&qa))
                .then_with(|| lb.cmp(&la))
        });

        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(12)
            .min(jobs.len().max(1));
        let next_job = std::sync::atomic::AtomicUsize::new(0);
        let jobs_ref = jobs.as_slice();
        let envelopes_ref = envelopes.as_slice();

        let golden_chunks: Vec<GoldenChunk> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                handles.push(scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let pos = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&(quality, idx)) = jobs_ref.get(pos) else {
                            break;
                        };
                        let envelope = envelopes_ref.get(idx).expect("valid sweep envelope index");
                        let expected = reference_brotli_compress(envelope, quality);
                        verify_brotli_against_reference(
                            envelope,
                            quality,
                            &expected,
                            &format!("sweep[{idx}]"),
                        );
                        local.push(((quality, idx), expected));
                    }
                    local
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().expect("brotli parity worker panicked"))
                .collect()
        });

        let mut golden = std::collections::BTreeMap::new();
        for chunk in golden_chunks {
            for (key, expected) in chunk {
                golden.insert(key, expected);
            }
        }

        // Back-to-back mixed-quality interleaved sequence on one thread verifying zero stale
        // hasher bleed across every quality transition against the exact reference bitstreams.
        let mixed_qualities = [9_u8, 4, 11, 0, 9, 6, 10, 2, 1, 9, 5, 8, 7, 3, 4, 9];
        for (step, &quality) in mixed_qualities.iter().enumerate() {
            let idx_a = step % envelopes.len();
            let idx_b = (step + 7) % envelopes.len();
            let env_a = envelopes.get(idx_a).expect("valid mixed_a index");
            let env_b = envelopes.get(idx_b).expect("valid mixed_b index");
            let (use_a, use_b) = if quality >= 10 && (env_a.len() > 4097 || env_b.len() > 4097) {
                (7usize, 13usize)
            } else {
                (idx_a, idx_b)
            };
            let slice_a = envelopes.get(use_a).expect("envelope a");
            let slice_b = envelopes.get(use_b).expect("envelope b");
            let exp_a = golden
                .get(&(quality, use_a))
                .expect("cached reference bitstream a");
            let exp_b = golden
                .get(&(quality, use_b))
                .expect("cached reference bitstream b");
            verify_brotli_against_reference(slice_a, quality, exp_a, &format!("mixed_a[{step}]"));
            verify_brotli_against_reference(slice_b, quality, exp_b, &format!("mixed_b[{step}]"));
        }
    }

    #[test]
    fn fastlz_generation_scratch_matches_reference_and_never_leaks_prior_matches() {
        let envelopes = varied_tx_envelopes();
        for (idx, envelope) in envelopes.iter().enumerate() {
            assert_eq!(
                fastlz_size(envelope),
                fastlz_size_reference(envelope),
                "fastlz mismatch on envelope {idx} (len={})",
                envelope.len()
            );
        }

        // Repeated calls with distinct overlapping sequences must never leak matches across calls.
        let first = b"AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLL";
        let second = b"XXXXYYYYZZZZ00001111222233334444AAAABBBBCCCCDDDD";
        for _ in 0..8 {
            assert_eq!(fastlz_size(first), fastlz_size_reference(first));
            assert_eq!(fastlz_size(second), fastlz_size_reference(second));
            assert_eq!(
                fastlz_size(&[0_u8; 9_000]),
                fastlz_size_reference(&[0_u8; 9_000])
            );
        }

        // Exercise u32::MAX base-offset wraparound explicitly.
        FLZ_SCRATCH.with(|cell| {
            cell.borrow_mut().next_base = u32::MAX - 10;
        });
        assert_eq!(fastlz_size(first), fastlz_size_reference(first));
        assert_eq!(fastlz_size(second), fastlz_size_reference(second));
        let wrapped_base = FLZ_SCRATCH.with(|cell| cell.borrow().next_base);
        assert!(
            wrapped_base < 1_000,
            "base offset must reset cleanly after wraparound"
        );
    }

    #[test]
    fn large_ringbuf_reuse_restores_all_zero_invariant_across_block_sizes_and_qualities() {
        let cases: &[(u8, Vec<u8>)] = &[
            (2, pseudo_random_bytes(198, 16_383)),
            (2, pseudo_random_bytes(199, 16_384)),
            (2, pseudo_random_bytes(200, 16_385)),
            (3, pseudo_random_bytes(201, 20_000)),
            (3, pseudo_random_bytes(202, 40_000)),
            (4, pseudo_random_bytes(203, 65_535)),
            (4, pseudo_random_bytes(204, 65_536)),
            (4, pseudo_random_bytes(205, 65_537)),
            (6, vec![0x3c_u8; 98_304]),
            (4, pseudo_random_bytes(206, 131_072)),
            (9, pseudo_random_bytes(207, 262_144)),
            (2, pseudo_random_bytes(208, 65_536)),
            (4, vec![0_u8; 65_536]),
        ];

        for (step, (quality, payload)) in cases.iter().enumerate() {
            let expected = reference_brotli_compress(payload, *quality);
            verify_brotli_against_reference(
                payload,
                *quality,
                &expected,
                &format!("large_ringbuf[{step}]"),
            );
            let block_limit = match quality {
                2 | 3 => super::BROTLI_BLOCK_CHUNK_Q2_Q3,
                4..=8 => super::BROTLI_BLOCK_CHUNK_Q4_Q8,
                _ => super::BROTLI_BLOCK_CHUNK_Q9_Q11,
            };
            if payload.len() >= block_limit {
                let all_zero = BROTLI_POOL.with(|cell| {
                    let pool = cell.borrow();
                    pool.arenas
                        .zeroed_large_ringbuf
                        .as_ref()
                        .is_some_and(|buf| buf.iter().all(|&b| b == 0))
                });
                assert!(
                    all_zero,
                    "retained large ringbuffer must remain 100% zeroed after step {step} (q={quality}, len={})",
                    payload.len()
                );
            }
        }
    }

    #[test]
    fn fast_quality_direct_finish_matches_reference_across_all_bit_alignments() {
        let mut cases: Vec<Vec<u8>> = Vec::new();
        for len in [
            0_usize, 1, 2, 3, 7, 15, 16, 17, 63, 64, 4095, 4096, 4097, 8191, 8192, 8193,
        ] {
            cases.push(pseudo_random_bytes(
                300 + u64::try_from(len).unwrap_or(0),
                len,
            ));
        }
        for seed in 0_u64..48 {
            let len = 100 + usize::try_from((seed * 73) % 512).unwrap_or(0);
            let mut payload = pseudo_random_bytes(500 + seed, len);
            if seed.is_multiple_of(3) {
                payload.extend_from_slice(&[0_u8; 64]);
            }
            cases.push(payload);
        }
        // Add compressible ABI-like payloads of varying lengths to hit every non-zero tail bit
        // alignment (`last_bytes_bits_ in 0..=7`), including `bits == 7` (2-byte tail emit).
        let abi_seed = b"000000000000000000000000cA11bde05977b3631167028862bE2a173976CA11";
        for extra in 0_usize..64 {
            let mut payload = Vec::with_capacity(512 + extra);
            for rep in 0_usize..8 {
                payload.extend_from_slice(abi_seed);
                payload.push(u8::try_from((rep + extra) & 0xff).unwrap_or(0));
            }
            payload.extend_from_slice(abi_seed.get(..extra.min(abi_seed.len())).unwrap_or(&[]));
            cases.push(payload);
        }

        for quality in [0_u8, 1] {
            let mut seen_tail_bits = 0_u8;
            for (idx, payload) in cases.iter().enumerate() {
                let expected = reference_brotli_compress(payload, quality);
                verify_brotli_against_reference(
                    payload,
                    quality,
                    &expected,
                    &format!("fast_finish_q{quality}[{idx}]"),
                );
                if !payload.is_empty() {
                    let tail_bits = BROTLI_POOL.with(|cell| cell.borrow().encoder.last_bytes_bits_);
                    seen_tail_bits |= 1_u8 << (tail_bits & 7);
                }
            }
            assert_eq!(
                seen_tail_bits, 0xff,
                "direct finish parity test must exercise all 8 bit alignments (0..=7) at q={quality}"
            );
        }
    }

    #[test]
    fn fastlz_word_extension_and_window_boundary_match_reference() {
        // 1. All lengths 0..=64 including matching at offset 0.
        for len in 0_usize..=64 {
            let mut buf = pseudo_random_bytes(700 + u64::try_from(len).unwrap_or(0), len);
            assert_eq!(fastlz_size(&buf), fastlz_size_reference(&buf));
            if len >= 18
                && let Some(&[b0, b1, b2]) = buf.get(..3)
                && let Some(dst) = buf.get_mut(10..13)
            {
                dst.copy_from_slice(&[b0, b1, b2]);
                assert_eq!(fastlz_size(&buf), fastlz_size_reference(&buf));
            }
        }

        // 2. Exact 8-byte word-extension mismatch positions (1..=33 bytes past 3-byte match).
        for ext in 1_usize..=33 {
            let mut buf = vec![0x41_u8; 128];
            let anchor = 64_usize;
            if let Some(slot) = buf.get_mut(anchor.saturating_add(3).saturating_add(ext)) {
                *slot = 0x5a;
            }
            assert_eq!(
                fastlz_size(&buf),
                fastlz_size_reference(&buf),
                "word extension mismatch at ext={ext}"
            );
        }

        // 3. Exact 8192-byte window distance boundaries (8190..=8194).
        for dist in 8190_usize..=8194 {
            let mut buf = pseudo_random_bytes(800 + u64::try_from(dist).unwrap_or(0), dist + 64);
            let pattern = [
                0xde_u8, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            ];
            if let Some(dst) = buf.get_mut(2..12) {
                dst.copy_from_slice(&pattern);
            }
            if let Some(dst) = buf.get_mut(2 + dist..12 + dist) {
                dst.copy_from_slice(&pattern);
            }
            assert_eq!(
                fastlz_size(&buf),
                fastlz_size_reference(&buf),
                "window boundary mismatch at dist={dist}"
            );
        }

        // 4. Large zero and semi-compressible payloads.
        let zeros_16k = vec![0_u8; 16_384];
        assert_eq!(fastlz_size(&zeros_16k), fastlz_size_reference(&zeros_16k));
        let mut mixed_64k = Vec::with_capacity(65_536);
        for w in 0_u64..2048 {
            if w.is_multiple_of(3) {
                mixed_64k.extend_from_slice(&[0_u8; 32]);
            } else {
                mixed_64k.extend_from_slice(&pseudo_random_bytes(900 + w, 32));
            }
        }
        assert_eq!(fastlz_size(&mixed_64k), fastlz_size_reference(&mixed_64k));
    }

    #[test]
    fn fee_arithmetic_preserves_wide_intermediates_and_saturates_final_result() {
        let model = RollupDaModel::OpStack {
            l1_base_fee_wei: u128::MAX,
            blob_base_fee_wei: 0,
            base_fee_scalar: 1,
            blob_fee_scalar: 0,
            is_fjord: false,
            operator_fee_scalar: 0,
            operator_fee_constant: 0,
        };
        assert_eq!(model.estimate_l1_da_fee_for_bytes(1), u128::MAX / 62_500);
        assert_eq!(model.estimate_l1_da_fee_for_bytes(62_501), u128::MAX);
    }
}
