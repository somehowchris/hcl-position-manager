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
    u8 => u8s,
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
    /// `(generation, pos)` per hash bucket. Any bucket whose stored generation differs from the
    /// active `generation` logically holds `0`, matching `op-geth`'s zero-initialized hash table.
    entries: Box<[(u32, u32)]>,
    generation: u32,
}

impl FlzScratch {
    fn new() -> Self {
        Self {
            entries: vec![(0, 0); FASTLZ_WINDOW].into_boxed_slice(),
            generation: 0,
        }
    }

    fn next_generation(&mut self) -> u32 {
        if self.generation == u32::MAX {
            self.entries.fill((0, 0));
            self.generation = 1;
        } else {
            self.generation = self.generation.wrapping_add(1);
        }
        self.generation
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
    encoder.cmd_bits_.fill(0);
    encoder.cmd_depths_.fill(0);
    encoder.last_bytes_ = 0;
    encoder.last_bytes_bits_ = 0;
    encoder.cmd_code_.fill(0);
    encoder.remaining_metadata_bytes_ = 0;
    encoder.small_table_.fill(0);
    encoder.tiny_buf_.fill(0);
    encoder.recoder_state = RecoderState::new();
    // Keep `storage_`/`storage_size_`, `commands_`/`cmd_alloc_size_`, `large_table_`,
    // `command_buf_`, and `literal_buf_` allocated across calls.
    encoder.storage_size_ = encoder.storage_.slice().len();
    encoder.cmd_alloc_size_ = encoder.commands_.slice().len();
}

fn release_brotli_encoder(
    encoder: &mut BrotliEncoderStateStruct<BrotliArenas>,
    cache_slot: Option<&mut Option<CachedBrotliHasher>>,
) {
    <BrotliArenas as Allocator<u8>>::free_cell(
        &mut encoder.m8,
        core::mem::take(&mut encoder.ringbuffer_.data_mo),
    );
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

    let mut in_cursor: usize = 0;
    let mut next_in_offset: usize = 0;
    let mut available_in: usize = 0;
    let mut eof = false;
    let mut available_out: usize = out_buf.len();
    let mut next_out_offset: usize = 0;
    let mut total_out = Some(0_usize);

    loop {
        if available_in == 0 && !eof {
            let chunk_end = in_cursor
                .saturating_add(BROTLI_IO_BUF_LEN)
                .min(envelope.len());
            next_in_offset = in_cursor;
            available_in = chunk_end.saturating_sub(in_cursor);
            in_cursor = chunk_end;
            if available_in == 0 {
                eof = true;
            }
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
            let result = stream_brotli_encoder(&mut pool.encoder, envelope, &mut pool.io_out, emit);
            let cache_slot = if cache_eligible {
                pool.cached_hashers.get_mut(usize::from(quality))
            } else {
                None
            };
            release_brotli_encoder(&mut pool.encoder, cache_slot);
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
    if u32::try_from(input.len()).is_ok() {
        let maybe_sized = FLZ_SCRATCH.with(|cell| {
            let mut scratch = cell.try_borrow_mut().ok()?;
            let generation = scratch.next_generation();
            let entries = scratch.entries.as_mut();
            Some(fastlz_size_with(input, |sequence, pos| {
                let pos_u32 = u32::try_from(pos).unwrap_or_default();
                remember_gen(entries, generation, sequence, pos_u32)
            }))
        });
        if let Some(sized) = maybe_sized {
            return sized;
        }
    }

    let mut table = vec![0_usize; FASTLZ_WINDOW];
    fastlz_size_with(input, |sequence, pos| remember(&mut table, sequence, pos))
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

fn remember_gen(entries: &mut [(u32, u32)], generation: u32, sequence: u32, pos: u32) -> usize {
    let bucket = hash_bucket(sequence);
    entries.get_mut(bucket).map_or(0, |entry| {
        let prev = if entry.0 == generation {
            usize::try_from(entry.1).unwrap_or_default()
        } else {
            0
        };
        *entry = (generation, pos);
        prev
    })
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

        // Exercise u32::MAX generation wraparound explicitly.
        FLZ_SCRATCH.with(|cell| {
            cell.borrow_mut().generation = u32::MAX;
        });
        assert_eq!(fastlz_size(first), fastlz_size_reference(first));
        assert_eq!(fastlz_size(second), fastlz_size_reference(second));
        let wrapped_gen = FLZ_SCRATCH.with(|cell| cell.borrow().generation);
        assert_eq!(wrapped_gen, 2);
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
