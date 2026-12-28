//! Dual-engine ONNX execution runtime: pure-Rust `tract-onnx` (always enabled) + optional
//! ONNX Runtime (`ort-backend` / `ort-dynamic`) with mandatory startup golden-vector & cross-engine
//! parity verification (`SPEC-14 §4.1` & `§4.3`).

use std::fmt;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use tokio::sync::Mutex as TokioMutex;

use tract_onnx::prelude::{
    Datum, Framework, InferenceFact, InferenceModelExt, IntoRunnable, RunnableModel, TVec, Tensor,
    TypedFact, TypedOp, tvec,
};
use tract_onnx::tract_core::plan::SimpleState;

use crate::error::SidecarError;
use crate::manifest::VerifiedManifestBundle;
use crate::postprocess::{logits_to_bps_and_uncertainty, max_abs_bps_drift, top_4_frame_indices};
use crate::wire::{
    ArchivedTierABatchInferenceRequest, ArchivedTierAInferenceRequest,
    ArchivedTierBInferenceRequest, MAX_TIER_A_BATCH_SIZE, NUM_CLASSES, OnnxVerdict,
    TIER_A_CALLDATA_LEN, TIER_A_CODE_LEN, TIER_A_META_LEN, TIER_B_FRAME_CALLDATA_LEN,
    TIER_B_FRAME_META_LEN, TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN, TierABatchInferenceRequest,
    TierABatchVerdictResponse, TierAInferenceRequest, TierBInferenceRequest,
};

type TractRunnable = Arc<RunnableModel<TypedFact, Box<dyn TypedOp>>>;
type TractSimpleState = SimpleState<TypedFact, Box<dyn TypedOp>>;

/// Maximum pooled `tract` [`SimpleState`] instances retained per plan (matches default max
/// concurrent UDS connections without ever holding states in TLS destructors).
const MAX_POOLED_TRACT_STATES: usize = 64;

/// Bounded spin attempts for non-blocking `try_lock` checkout/checkin on [`TractStatePool`].
/// Critical section is a single `Vec::pop` / `Vec::push` (~10 ns), so bounded spinning avoids
/// blocking Tokio workers if called synchronously while still achieving near-100% pool reuse.
const TRACT_STATE_POOL_TRY_SPINS: usize = 64;

/// Bounded LIFO pool of reusable `tract` [`SimpleState`] instances owned by [`TractEngine`].
///
/// Storing states on the engine rather than in `thread_local!` guarantees clean deterministic
/// destruction when [`TractEngine`] drops (never racing with `tract`'s internal `KEPT_PACKS`
/// TLS destructor on thread exit), while eliminating per-call `SimpleState::new` and global
/// `LIVE_SESSIONS` mutex contention on every forward pass.
struct TractStatePool {
    plan: TractRunnable,
    idle: TokioMutex<Vec<TractSimpleState>>,
}

impl TractStatePool {
    fn new(plan: TractRunnable) -> Self {
        Self {
            plan,
            idle: TokioMutex::new(Vec::with_capacity(8)),
        }
    }

    fn try_pop(&self) -> Option<TractSimpleState> {
        for _ in 0..TRACT_STATE_POOL_TRY_SPINS {
            if let Ok(mut guard) = self.idle.try_lock() {
                return guard.pop();
            }
            std::hint::spin_loop();
        }
        None
    }

    fn try_push(&self, state: TractSimpleState) {
        let mut pending = Some(state);
        for _ in 0..TRACT_STATE_POOL_TRY_SPINS {
            if let Ok(mut guard) = self.idle.try_lock() {
                if guard.len() < MAX_POOLED_TRACT_STATES
                    && let Some(s) = pending.take()
                {
                    guard.push(s);
                }
                break;
            }
            std::hint::spin_loop();
        }
        drop(pending);
    }

    fn run(
        &self,
        inputs: TVec<tract_onnx::prelude::TValue>,
        label: &str,
    ) -> Result<TVec<tract_onnx::prelude::TValue>, SidecarError> {
        let mut active = match self.try_pop() {
            Some(existing) => existing,
            None => self
                .plan
                .spawn()
                .map_err(|err| SidecarError::Engine(format!("{label} spawn failed: {err}")))?,
        };
        let res = active
            .run(inputs)
            .map_err(|err| SidecarError::Engine(format!("{label} run failed: {err}")));
        if res.is_ok() {
            self.try_push(active);
        }
        res
    }
}

/// Active primary inference backend serving live UDS traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveBackend {
    /// Pure-Rust deterministic `tract-onnx` backend.
    TractOnnx,
    /// ONNX Runtime C++ INT8 backend (`ort-backend` or `ort-dynamic`) verified against `tract-onnx`.
    OrtPrimaryWithTractVerifier,
}

/// Summary metrics collected during fail-closed startup verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupVerificationReport {
    /// Active serving backend selected after startup verification.
    pub active_backend: ActiveBackend,
    /// Number of Tier A golden vectors verified.
    pub tier_a_vectors_verified: usize,
    /// Number of Tier B golden vectors verified.
    pub tier_b_vectors_verified: usize,
    /// Maximum basis-point drift observed between `tract-onnx` and golden reference.
    pub max_tract_golden_drift_bps: u16,
    /// Maximum basis-point drift observed between `ort` and `tract-onnx` (when `ort` is enabled).
    pub max_ort_tract_parity_drift_bps: Option<u16>,
    /// Verified Tier A `.onnx` SHA-256 digest.
    pub tier_a_sha256: [u8; 32],
    /// Verified Tier B `.onnx` SHA-256 digest.
    pub tier_b_sha256: [u8; 32],
}

/// Concrete static-shape Tier-A batch bucket sizes compiled into specialized `tract` plans
/// so batched MatMul/Gather/Pool kernels get full static-shape fusion instead of symbolic-dim
/// fallbacks (`1` handled by `pre_exec`, `2..=32` padded to the smallest bucket >= `batch_len`).
const TIER_A_BATCH_BUCKETS: [usize; 4] = [4, 8, 16, 32];

/// Selects the smallest static batch bucket `>= batch_len` (`2..=32`).
const fn tier_a_batch_bucket_index(batch_len: usize) -> usize {
    if batch_len <= 4 {
        0
    } else if batch_len <= 8 {
        1
    } else if batch_len <= 16 {
        2
    } else {
        3
    }
}

/// Lazily-initialized static-shape Tier-A batch bucket.
///
/// Cold startup compiles only `batch=1` (`pre_exec`) and `Tier B` (`deep_trace`) in parallel so
/// single-request startup & golden verification never pay for 4 unused batch graph optimizations.
/// On first batched call for a given bucket (`4, 8, 16, 32`), [`OnceLock::get_or_init`] compiles
/// the verified static plan once without poisonable locks; every subsequent call is a single
/// atomic load.
struct LazyTractBucket {
    batch_size: usize,
    pool: OnceLock<Result<TractStatePool, String>>,
}

impl LazyTractBucket {
    const fn new(batch_size: usize) -> Self {
        Self {
            batch_size,
            pool: OnceLock::new(),
        }
    }

    fn get_or_init(&self, pre_exec_bytes: &[u8]) -> Result<&TractStatePool, SidecarError> {
        match self.pool.get_or_init(|| {
            TractEngine::load_tier_a_static_plan(pre_exec_bytes, self.batch_size)
                .map(TractStatePool::new)
                .map_err(|err| err.to_string())
        }) {
            Ok(pool) => Ok(pool),
            Err(msg) => Err(SidecarError::Engine(msg.clone())),
        }
    }
}

/// Pure-Rust `tract-onnx` session bundle (always compiled & verified).
///
/// Uses engine-owned bounded LIFO [`TractStatePool`] instances with static-shape specialized
/// batch buckets (`1, 4, 8, 16, 32`) to eliminate per-request `SimpleState::new` allocations,
/// global `LIVE_SESSIONS` mutex contention, and symbolic-dim kernel overhead while preserving
/// bit-exact `f32` inference parity. Startup compiles `batch=1` and `Tier B` concurrently and
/// defers batch buckets `4, 8, 16, 32` to first use via [`LazyTractBucket`].
struct TractEngine {
    pre_exec_bytes: Arc<[u8]>,
    pre_exec: TractStatePool,
    pre_exec_buckets: [LazyTractBucket; 4],
    deep_trace: TractStatePool,
}

impl fmt::Debug for TractEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TractEngine").finish_non_exhaustive()
    }
}

impl TractEngine {
    fn load_tier_a_static_plan(
        pre_exec_bytes: &[u8],
        batch_size: usize,
    ) -> Result<TractRunnable, SidecarError> {
        let mut cursor_pre = Cursor::new(pre_exec_bytes);
        tract_onnx::onnx()
            .model_for_read(&mut cursor_pre)
            .map_err(|err| {
                SidecarError::Engine(format!(
                    "tract load Tier A (batch={batch_size}) failed: {err}"
                ))
            })?
            .with_input_fact(
                0,
                InferenceFact::dt_shape(u16::datum_type(), tvec!(batch_size, TIER_A_CALLDATA_LEN)),
            )
            .map_err(|err| {
                SidecarError::Engine(format!(
                    "tract Tier A (batch={batch_size}) input 0 fact: {err}"
                ))
            })?
            .with_input_fact(
                1,
                InferenceFact::dt_shape(u16::datum_type(), tvec!(batch_size, TIER_A_CODE_LEN)),
            )
            .map_err(|err| {
                SidecarError::Engine(format!(
                    "tract Tier A (batch={batch_size}) input 1 fact: {err}"
                ))
            })?
            .with_input_fact(
                2,
                InferenceFact::dt_shape(i32::datum_type(), tvec!(batch_size, TIER_A_META_LEN)),
            )
            .map_err(|err| {
                SidecarError::Engine(format!(
                    "tract Tier A (batch={batch_size}) input 2 fact: {err}"
                ))
            })?
            .into_optimized()
            .map_err(|err| {
                SidecarError::Engine(format!(
                    "tract optimize Tier A (batch={batch_size}) failed: {err}"
                ))
            })?
            .into_runnable()
            .map_err(|err| {
                SidecarError::Engine(format!(
                    "tract runnable Tier A (batch={batch_size}) failed: {err}"
                ))
            })
    }

    fn load_tier_b_static_plan(deep_trace_bytes: &[u8]) -> Result<TractRunnable, SidecarError> {
        let mut cursor_deep = Cursor::new(deep_trace_bytes);
        tract_onnx::onnx()
            .model_for_read(&mut cursor_deep)
            .map_err(|err| SidecarError::Engine(format!("tract load Tier B failed: {err}")))?
            .with_input_fact(
                0,
                InferenceFact::dt_shape(
                    u16::datum_type(),
                    tvec!(1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN),
                ),
            )
            .map_err(|err| SidecarError::Engine(format!("tract Tier B input 0 fact: {err}")))?
            .with_input_fact(
                1,
                InferenceFact::dt_shape(
                    i32::datum_type(),
                    tvec!(1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN),
                ),
            )
            .map_err(|err| SidecarError::Engine(format!("tract Tier B input 1 fact: {err}")))?
            .with_input_fact(
                2,
                InferenceFact::dt_shape(i32::datum_type(), tvec!(1, TIER_B_STATE_DIFF_LEN)),
            )
            .map_err(|err| SidecarError::Engine(format!("tract Tier B input 2 fact: {err}")))?
            .into_optimized()
            .map_err(|err| SidecarError::Engine(format!("tract optimize Tier B failed: {err}")))?
            .into_runnable()
            .map_err(|err| SidecarError::Engine(format!("tract runnable Tier B failed: {err}")))
    }

    fn load(pre_exec_bytes: &[u8], deep_trace_bytes: &[u8]) -> Result<Self, SidecarError> {
        let (pre_exec_res, deep_trace_res) = std::thread::scope(|scope| {
            let deep_handle = scope.spawn(|| Self::load_tier_b_static_plan(deep_trace_bytes));
            let pre_res = Self::load_tier_a_static_plan(pre_exec_bytes, 1);
            let deep_res = deep_handle.join().unwrap_or_else(|_| {
                Err(SidecarError::Engine(
                    "tract Tier B loader thread panicked".to_owned(),
                ))
            });
            (pre_res, deep_res)
        });
        let pre_exec_plan = pre_exec_res?;
        let deep_trace_plan = deep_trace_res?;

        Ok(Self {
            pre_exec_bytes: Arc::from(pre_exec_bytes),
            pre_exec: TractStatePool::new(pre_exec_plan),
            pre_exec_buckets: [
                LazyTractBucket::new(TIER_A_BATCH_BUCKETS[0]),
                LazyTractBucket::new(TIER_A_BATCH_BUCKETS[1]),
                LazyTractBucket::new(TIER_A_BATCH_BUCKETS[2]),
                LazyTractBucket::new(TIER_A_BATCH_BUCKETS[3]),
            ],
            deep_trace: TractStatePool::new(deep_trace_plan),
        })
    }

    fn run_tier_a_tensors(
        &self,
        t_cd: Tensor,
        t_tc: Tensor,
        t_meta: Tensor,
    ) -> Result<[f32; NUM_CLASSES], SidecarError> {
        let outputs = self.pre_exec.run(
            tvec!(t_cd.into(), t_tc.into(), t_meta.into()),
            "tract Tier A",
        )?;

        let out_tensor = outputs.first().ok_or_else(|| {
            SidecarError::InvalidVerdict("tract Tier A produced zero outputs".to_owned())
        })?;
        let out_plain = out_tensor.try_as_plain_ram().map_err(|err| {
            SidecarError::InvalidVerdict(format!("tract Tier A output plain view error: {err}"))
        })?;
        let slice = out_plain.as_slice::<f32>().map_err(|err| {
            SidecarError::InvalidVerdict(format!("tract Tier A output dtype error: {err}"))
        })?;
        extract_logits(slice, "tract Tier A")
    }

    fn run_tier_a_slices(
        &self,
        calldata: &[u16; TIER_A_CALLDATA_LEN],
        target_code: &[u16; TIER_A_CODE_LEN],
        meta: &[i32; TIER_A_META_LEN],
    ) -> Result<[f32; NUM_CLASSES], SidecarError> {
        let t_cd = Tensor::from_shape(&[1, TIER_A_CALLDATA_LEN], calldata)
            .map_err(|err| SidecarError::Engine(format!("tract Tier A calldata tensor: {err}")))?;
        let t_tc = Tensor::from_shape(&[1, TIER_A_CODE_LEN], target_code)
            .map_err(|err| SidecarError::Engine(format!("tract Tier A code tensor: {err}")))?;
        let t_meta = Tensor::from_shape(&[1, TIER_A_META_LEN], meta)
            .map_err(|err| SidecarError::Engine(format!("tract Tier A meta tensor: {err}")))?;
        self.run_tier_a_tensors(t_cd, t_tc, t_meta)
    }

    fn run_tier_a_batch_tensors(
        &self,
        bucket_idx: usize,
        bucket_size: usize,
        batch_len: usize,
        t_cd: Tensor,
        t_tc: Tensor,
        t_meta: Tensor,
    ) -> Result<Vec<[f32; NUM_CLASSES]>, SidecarError> {
        let bucket = self.pre_exec_buckets.get(bucket_idx).ok_or_else(|| {
            SidecarError::Engine(format!("invalid Tier A batch bucket index {bucket_idx}"))
        })?;
        let pool = bucket.get_or_init(&self.pre_exec_bytes)?;
        let outputs = pool.run(
            tvec!(t_cd.into(), t_tc.into(), t_meta.into()),
            "tract Tier A batch",
        )?;

        let out_tensor = outputs.first().ok_or_else(|| {
            SidecarError::InvalidVerdict("tract Tier A batch produced zero outputs".to_owned())
        })?;
        let out_plain = out_tensor.try_as_plain_ram().map_err(|err| {
            SidecarError::InvalidVerdict(format!(
                "tract Tier A batch output plain view error: {err}"
            ))
        })?;
        let slice = out_plain.as_slice::<f32>().map_err(|err| {
            SidecarError::InvalidVerdict(format!("tract Tier A batch output dtype error: {err}"))
        })?;
        extract_batch_logits(slice, bucket_size, batch_len, "tract Tier A batch")
    }

    fn run_tier_b_tensors(
        &self,
        t_fcd: Tensor,
        t_fm: Tensor,
        t_sd: Tensor,
    ) -> Result<([f32; NUM_CLASSES], [f32; TIER_B_MAX_FRAMES]), SidecarError> {
        let outputs = self.deep_trace.run(
            tvec!(t_fcd.into(), t_fm.into(), t_sd.into()),
            "tract Tier B",
        )?;

        let logits_tensor = outputs.first().ok_or_else(|| {
            SidecarError::InvalidVerdict("tract Tier B missing class_logits output".to_owned())
        })?;
        let scores_tensor = outputs.get(1).ok_or_else(|| {
            SidecarError::InvalidVerdict("tract Tier B missing frame_scores output".to_owned())
        })?;

        let logits_plain = logits_tensor.try_as_plain_ram().map_err(|err| {
            SidecarError::InvalidVerdict(format!("tract Tier B logits plain view error: {err}"))
        })?;
        let logits_slice = logits_plain.as_slice::<f32>().map_err(|err| {
            SidecarError::InvalidVerdict(format!("tract Tier B logits dtype error: {err}"))
        })?;
        let scores_plain = scores_tensor.try_as_plain_ram().map_err(|err| {
            SidecarError::InvalidVerdict(format!(
                "tract Tier B frame_scores plain view error: {err}"
            ))
        })?;
        let scores_slice = scores_plain.as_slice::<f32>().map_err(|err| {
            SidecarError::InvalidVerdict(format!("tract Tier B frame_scores dtype error: {err}"))
        })?;

        Ok((
            extract_logits(logits_slice, "tract Tier B")?,
            extract_frame_scores(scores_slice, "tract Tier B")?,
        ))
    }

    fn run_tier_b_slices(
        &self,
        frame_calldata: &[u16],
        frame_meta: &[i32],
        state_diff: &[i32; TIER_B_STATE_DIFF_LEN],
    ) -> Result<([f32; NUM_CLASSES], [f32; TIER_B_MAX_FRAMES]), SidecarError> {
        let t_fcd = Tensor::from_shape(
            &[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN],
            frame_calldata,
        )
        .map_err(|err| SidecarError::Engine(format!("tract Tier B calldata tensor: {err}")))?;
        let t_fm = Tensor::from_shape(&[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN], frame_meta)
            .map_err(|err| {
            SidecarError::Engine(format!("tract Tier B frame_meta tensor: {err}"))
        })?;
        let t_sd = Tensor::from_shape(&[1, TIER_B_STATE_DIFF_LEN], state_diff).map_err(|err| {
            SidecarError::Engine(format!("tract Tier B state_diff tensor: {err}"))
        })?;
        self.run_tier_b_tensors(t_fcd, t_fm, t_sd)
    }
}

#[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
mod ort_backend {
    use std::fmt;

    use ort::environment::Environment;
    use ort::session::Session;
    use ort::session::builder::GraphOptimizationLevel;
    use ort::value::TensorRef;
    use parking_lot::Mutex;

    use super::{extract_frame_scores, extract_logits};
    use crate::error::SidecarError;
    use crate::wire::{
        NUM_CLASSES, TIER_A_CALLDATA_LEN, TIER_A_CODE_LEN, TIER_A_META_LEN,
        TIER_B_FRAME_CALLDATA_LEN, TIER_B_FRAME_META_LEN, TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN,
    };

    /// ONNX Runtime C++ INT8 backend pinned to deterministic single-threaded execution
    /// (`intra_op_num_threads = 1`, `inter_op_num_threads = 1` per `SPEC-14 §4.3`).
    pub(super) struct OrtEngine {
        _env: Environment,
        tier_a: Mutex<Session>,
        tier_b: Mutex<Session>,
    }

    impl fmt::Debug for OrtEngine {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("OrtEngine").finish_non_exhaustive()
        }
    }

    impl OrtEngine {
        pub(super) fn load(
            pre_exec_bytes: &[u8],
            deep_trace_bytes: &[u8],
        ) -> Result<Self, SidecarError> {
            let env = init_ort_env()?;
            let tier_a = Session::builder(&env)
                .map_err(|err| SidecarError::Engine(format!("ort Tier A builder: {err}")))?
                .with_optimization_level(GraphOptimizationLevel::Level1)
                .map_err(|err| SidecarError::Engine(format!("ort Tier A opt_level: {err}")))?
                .with_deterministic_compute(true)
                .map_err(|err| SidecarError::Engine(format!("ort Tier A deterministic: {err}")))?
                .with_intra_threads(1)
                .map_err(|err| SidecarError::Engine(format!("ort Tier A intra_threads: {err}")))?
                .with_inter_threads(1)
                .map_err(|err| SidecarError::Engine(format!("ort Tier A inter_threads: {err}")))?
                .commit_from_memory(pre_exec_bytes)
                .map_err(|err| SidecarError::Engine(format!("ort Tier A load: {err}")))?;

            let tier_b = Session::builder(&env)
                .map_err(|err| SidecarError::Engine(format!("ort Tier B builder: {err}")))?
                .with_optimization_level(GraphOptimizationLevel::Level1)
                .map_err(|err| SidecarError::Engine(format!("ort Tier B opt_level: {err}")))?
                .with_deterministic_compute(true)
                .map_err(|err| SidecarError::Engine(format!("ort Tier B deterministic: {err}")))?
                .with_intra_threads(1)
                .map_err(|err| SidecarError::Engine(format!("ort Tier B intra_threads: {err}")))?
                .with_inter_threads(1)
                .map_err(|err| SidecarError::Engine(format!("ort Tier B inter_threads: {err}")))?
                .commit_from_memory(deep_trace_bytes)
                .map_err(|err| SidecarError::Engine(format!("ort Tier B load: {err}")))?;

            Ok(Self {
                _env: env,
                tier_a: Mutex::new(tier_a),
                tier_b: Mutex::new(tier_b),
            })
        }

        pub(super) fn run_tier_a_slices(
            &self,
            calldata: &[u16; TIER_A_CALLDATA_LEN],
            target_code: &[u16; TIER_A_CODE_LEN],
            meta: &[i32; TIER_A_META_LEN],
        ) -> Result<[f32; NUM_CLASSES], SidecarError> {
            let t_cd = TensorRef::from_array_view(([1usize, TIER_A_CALLDATA_LEN], &calldata[..]))
                .map_err(|err| {
                SidecarError::Engine(format!("ort Tier A calldata tensor: {err}"))
            })?;
            let t_tc = TensorRef::from_array_view(([1usize, TIER_A_CODE_LEN], &target_code[..]))
                .map_err(|err| SidecarError::Engine(format!("ort Tier A code tensor: {err}")))?;
            let t_meta = TensorRef::from_array_view(([1usize, TIER_A_META_LEN], &meta[..]))
                .map_err(|err| SidecarError::Engine(format!("ort Tier A meta tensor: {err}")))?;

            let mut session = self.tier_a.lock();
            let outputs = session
                .run(ort::inputs! {
                    "calldata_tokens" => t_cd,
                    "target_code_tokens" => t_tc,
                    "tier_a_meta" => t_meta,
                })
                .map_err(|err| SidecarError::Engine(format!("ort Tier A run failed: {err}")))?;

            let logits_val = outputs.get("class_logits").ok_or_else(|| {
                SidecarError::InvalidVerdict("ort Tier A missing class_logits output".to_owned())
            })?;
            let (_, slice) = logits_val.try_extract_tensor::<f32>().map_err(|err| {
                SidecarError::InvalidVerdict(format!("ort Tier A extract logits: {err}"))
            })?;
            extract_logits(slice, "ort Tier A")
        }

        pub(super) fn run_tier_b_slices(
            &self,
            frame_calldata: &[u16],
            frame_meta: &[i32],
            state_diff: &[i32; TIER_B_STATE_DIFF_LEN],
        ) -> Result<([f32; NUM_CLASSES], [f32; TIER_B_MAX_FRAMES]), SidecarError> {
            let t_fcd = TensorRef::from_array_view((
                [1usize, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN],
                frame_calldata,
            ))
            .map_err(|err| SidecarError::Engine(format!("ort Tier B calldata tensor: {err}")))?;
            let t_fm = TensorRef::from_array_view((
                [1usize, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN],
                frame_meta,
            ))
            .map_err(|err| SidecarError::Engine(format!("ort Tier B frame_meta tensor: {err}")))?;
            let t_sd =
                TensorRef::from_array_view(([1usize, TIER_B_STATE_DIFF_LEN], &state_diff[..]))
                    .map_err(|err| {
                        SidecarError::Engine(format!("ort Tier B state_diff tensor: {err}"))
                    })?;

            let mut session = self.tier_b.lock();
            let outputs = session
                .run(ort::inputs! {
                    "frame_calldata_tokens" => t_fcd,
                    "frame_meta" => t_fm,
                    "state_diff_features" => t_sd,
                })
                .map_err(|err| SidecarError::Engine(format!("ort Tier B run failed: {err}")))?;

            let logits_val = outputs.get("class_logits").ok_or_else(|| {
                SidecarError::InvalidVerdict("ort Tier B missing class_logits output".to_owned())
            })?;
            let scores_val = outputs.get("frame_scores").ok_or_else(|| {
                SidecarError::InvalidVerdict("ort Tier B missing frame_scores output".to_owned())
            })?;

            let (_, logits_slice) = logits_val.try_extract_tensor::<f32>().map_err(|err| {
                SidecarError::InvalidVerdict(format!("ort Tier B extract logits: {err}"))
            })?;
            let (_, scores_slice) = scores_val.try_extract_tensor::<f32>().map_err(|err| {
                SidecarError::InvalidVerdict(format!("ort Tier B extract frame_scores: {err}"))
            })?;

            Ok((
                extract_logits(logits_slice, "ort Tier B")?,
                extract_frame_scores(scores_slice, "ort Tier B")?,
            ))
        }
    }

    static SHARED_ORT_ENV: Mutex<Option<Environment>> = Mutex::new(None);

    fn init_ort_env() -> Result<Environment, SidecarError> {
        let mut guard = SHARED_ORT_ENV.lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let env = create_ort_env()?;
        *guard = Some(env.clone());
        Ok(env)
    }

    #[cfg(feature = "ort-dynamic")]
    fn create_ort_env() -> Result<Environment, SidecarError> {
        let dylib_path = std::env::var("ORT_DYLIB_PATH").map_err(|_| {
            SidecarError::Engine(
                "ort-dynamic feature requires ORT_DYLIB_PATH pointing to libonnxruntime.so"
                    .to_owned(),
            )
        })?;
        ort::init_from(&dylib_path)
            .map_err(|err| SidecarError::Engine(format!("ort init_from({dylib_path}): {err}")))?
            .with_name("hpm-onnx-sidecar")
            .build()
            .map_err(|err| SidecarError::Engine(format!("ort env build: {err}")))
    }

    #[cfg(all(feature = "ort-backend", not(feature = "ort-dynamic")))]
    fn create_ort_env() -> Result<Environment, SidecarError> {
        ort::init()
            .with_name("hpm-onnx-sidecar")
            .build()
            .map_err(|err| SidecarError::Engine(format!("ort env build: {err}")))
    }
}

fn extract_logits(slice: &[f32], label: &str) -> Result<[f32; NUM_CLASSES], SidecarError> {
    if slice.len() != NUM_CLASSES {
        return Err(SidecarError::InvalidVerdict(format!(
            "{label}: expected {NUM_CLASSES} logits, got {}",
            slice.len()
        )));
    }
    let mut out = [0.0f32; NUM_CLASSES];
    out.copy_from_slice(slice);
    Ok(out)
}

fn extract_batch_logits(
    slice: &[f32],
    bucket_size: usize,
    batch_len: usize,
    label: &str,
) -> Result<Vec<[f32; NUM_CLASSES]>, SidecarError> {
    let expected = bucket_size.saturating_mul(NUM_CLASSES);
    if slice.len() != expected {
        return Err(SidecarError::InvalidVerdict(format!(
            "{label}: expected {expected} logits for bucket={bucket_size}, got {}",
            slice.len()
        )));
    }
    let (chunks, _rem) = slice.as_chunks::<NUM_CLASSES>();
    let mut out = Vec::with_capacity(batch_len);
    for &row in chunks.iter().take(batch_len) {
        out.push(row);
    }
    Ok(out)
}

fn extract_frame_scores(
    slice: &[f32],
    label: &str,
) -> Result<[f32; TIER_B_MAX_FRAMES], SidecarError> {
    if slice.len() != TIER_B_MAX_FRAMES {
        return Err(SidecarError::InvalidVerdict(format!(
            "{label}: expected {TIER_B_MAX_FRAMES} frame_scores, got {}",
            slice.len()
        )));
    }
    let mut out = [0.0f32; TIER_B_MAX_FRAMES];
    out.copy_from_slice(slice);
    Ok(out)
}

/// Verified ONNX inference runtime holding loaded Tier A & Tier B models and telemetry counters.
pub struct InferenceRuntime {
    tract: TractEngine,
    #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
    ort: ort_backend::OrtEngine,
    tier_a_sha256: [u8; 32],
    tier_b_sha256: [u8; 32],
    tier_a_temperature_q16: u32,
    tier_b_temperature_q16: u32,
    tier_a_requests: AtomicU64,
    tier_b_requests: AtomicU64,
    started_at: Instant,
    startup_report: StartupVerificationReport,
}

impl fmt::Debug for InferenceRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InferenceRuntime")
            .field("active_backend", &self.startup_report.active_backend)
            .field(
                "tier_a_requests",
                &self.tier_a_requests.load(Ordering::Relaxed),
            )
            .field(
                "tier_b_requests",
                &self.tier_b_requests.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl InferenceRuntime {
    /// Initializes the verified runtime from a SHA-256-attested [`VerifiedManifestBundle`] and
    /// executes the mandatory fail-closed golden-vector + dual-engine parity self-test (`E9121`).
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::ManifestMismatch`] (`E9121`) if any golden vector or cross-engine
    /// parity check exceeds its tolerance ceiling, or [`SidecarError::Engine`] on model load errors.
    pub fn from_verified_manifest(bundle: &VerifiedManifestBundle) -> Result<Self, SidecarError> {
        let tract = TractEngine::load(&bundle.tier_a.onnx_bytes, &bundle.tier_b.onnx_bytes)?;

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        let ort =
            ort_backend::OrtEngine::load(&bundle.tier_a.onnx_bytes, &bundle.tier_b.onnx_bytes)?;

        let pre_exec_temp = bundle.tier_a.entry.temperature_q16;
        let deep_trace_temp = bundle.tier_b.entry.temperature_q16;
        let pre_exec_max_drift = bundle.tier_a.entry.max_fp32_drift_bps;
        let deep_trace_max_drift = bundle.tier_b.entry.max_fp32_drift_bps;

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        let (max_golden_a, max_parity_a) = verify_tier_a_golden(
            &tract,
            &ort,
            &bundle.golden_vectors.tier_a,
            pre_exec_temp,
            pre_exec_max_drift,
        )?;
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        let max_golden_a = verify_tier_a_golden(
            &tract,
            &bundle.golden_vectors.tier_a,
            pre_exec_temp,
            pre_exec_max_drift,
        )?;

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        let (max_golden_b, max_parity_b) = verify_tier_b_golden(
            &tract,
            &ort,
            &bundle.golden_vectors.tier_b,
            deep_trace_temp,
            deep_trace_max_drift,
        )?;
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        let max_golden_b = verify_tier_b_golden(
            &tract,
            &bundle.golden_vectors.tier_b,
            deep_trace_temp,
            deep_trace_max_drift,
        )?;

        let max_golden_drift = max_golden_a.max(max_golden_b);
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        let (active_backend, max_ort_tract_parity_drift_bps) = (
            ActiveBackend::OrtPrimaryWithTractVerifier,
            Some(max_parity_a.max(max_parity_b)),
        );
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        let (active_backend, max_ort_tract_parity_drift_bps) = (ActiveBackend::TractOnnx, None);

        let startup_report = StartupVerificationReport {
            active_backend,
            tier_a_vectors_verified: bundle.golden_vectors.tier_a.len(),
            tier_b_vectors_verified: bundle.golden_vectors.tier_b.len(),
            max_tract_golden_drift_bps: max_golden_drift,
            max_ort_tract_parity_drift_bps,
            tier_a_sha256: bundle.tier_a.onnx_sha256,
            tier_b_sha256: bundle.tier_b.onnx_sha256,
        };

        Ok(Self {
            tract,
            #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
            ort,
            tier_a_sha256: bundle.tier_a.onnx_sha256,
            tier_b_sha256: bundle.tier_b.onnx_sha256,
            tier_a_temperature_q16: pre_exec_temp,
            tier_b_temperature_q16: deep_trace_temp,
            tier_a_requests: AtomicU64::new(0),
            tier_b_requests: AtomicU64::new(0),
            started_at: Instant::now(),
            startup_report,
        })
    }

    /// Returns the startup verification report.
    pub fn startup_report(&self) -> &StartupVerificationReport {
        &self.startup_report
    }

    /// Returns the pinned SHA-256 digest of the Tier A `.onnx` model.
    pub fn tier_a_sha256(&self) -> [u8; 32] {
        self.tier_a_sha256
    }

    /// Returns the pinned SHA-256 digest of the Tier B `.onnx` model.
    pub fn tier_b_sha256(&self) -> [u8; 32] {
        self.tier_b_sha256
    }

    /// Total Tier A requests served since startup.
    pub fn tier_a_requests(&self) -> u64 {
        self.tier_a_requests.load(Ordering::Relaxed)
    }

    /// Total Tier B requests served since startup.
    pub fn tier_b_requests(&self) -> u64 {
        self.tier_b_requests.load(Ordering::Relaxed)
    }

    /// Sidecar uptime in whole seconds.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Runs Tier A inference directly from a zero-copy `rkyv`-archived request.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Engine`] or [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_a_archived(
        &self,
        req: &ArchivedTierAInferenceRequest,
    ) -> Result<OnnxVerdict, SidecarError> {
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            let mut calldata = [0u16; TIER_A_CALLDATA_LEN];
            for (dst, src) in calldata.iter_mut().zip(req.calldata_tokens.iter()) {
                *dst = src.to_native();
            }
            let mut target_code = [0u16; TIER_A_CODE_LEN];
            for (dst, src) in target_code.iter_mut().zip(req.target_code_tokens.iter()) {
                *dst = src.to_native();
            }
            let mut meta = [0i32; TIER_A_META_LEN];
            for (dst, src) in meta.iter_mut().zip(req.tier_a_meta.iter()) {
                *dst = src.to_native();
            }
            self.infer_tier_a_native(&calldata, &target_code, &meta)
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            let t0 = Instant::now();
            let mut t_cd = Tensor::zero::<u16>(&[1, TIER_A_CALLDATA_LEN]).map_err(|err| {
                SidecarError::Engine(format!("tract Tier A calldata tensor: {err}"))
            })?;
            {
                let mut plain = t_cd.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A calldata view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A calldata slice: {err}"))
                })?;
                for (out, src) in dst.iter_mut().zip(req.calldata_tokens.iter()) {
                    *out = src.to_native();
                }
            }
            let mut t_tc = Tensor::zero::<u16>(&[1, TIER_A_CODE_LEN])
                .map_err(|err| SidecarError::Engine(format!("tract Tier A code tensor: {err}")))?;
            {
                let mut plain = t_tc.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A code view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A code slice: {err}"))
                })?;
                for (out, src) in dst.iter_mut().zip(req.target_code_tokens.iter()) {
                    *out = src.to_native();
                }
            }
            let mut t_meta = Tensor::zero::<i32>(&[1, TIER_A_META_LEN])
                .map_err(|err| SidecarError::Engine(format!("tract Tier A meta tensor: {err}")))?;
            {
                let mut plain = t_meta.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A meta view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<i32>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A meta slice: {err}"))
                })?;
                for (out, src) in dst.iter_mut().zip(req.tier_a_meta.iter()) {
                    *out = src.to_native();
                }
            }
            let logits = self.tract.run_tier_a_tensors(t_cd, t_tc, t_meta)?;
            self.finalize_tier_a_verdict(&logits, t0)
        }
    }

    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    fn pack_tier_a_batch_archived_tensors(
        req: &ArchivedTierABatchInferenceRequest,
        bucket_size: usize,
    ) -> Result<(Tensor, Tensor, Tensor), SidecarError> {
        let mut t_cd = Tensor::zero::<u16>(&[bucket_size, TIER_A_CALLDATA_LEN]).map_err(|err| {
            SidecarError::Engine(format!("tract Tier A batch calldata tensor: {err}"))
        })?;
        {
            let mut plain = t_cd.try_as_plain_ram_mut().map_err(|err| {
                SidecarError::Engine(format!("tract Tier A batch calldata view: {err}"))
            })?;
            let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                SidecarError::Engine(format!("tract Tier A batch calldata slice: {err}"))
            })?;
            for (row, item) in dst
                .as_chunks_mut::<TIER_A_CALLDATA_LEN>()
                .0
                .iter_mut()
                .zip(req.requests.iter())
            {
                for (out, src) in row.iter_mut().zip(item.calldata_tokens.iter()) {
                    *out = src.to_native();
                }
            }
        }

        let mut t_tc = Tensor::zero::<u16>(&[bucket_size, TIER_A_CODE_LEN]).map_err(|err| {
            SidecarError::Engine(format!("tract Tier A batch code tensor: {err}"))
        })?;
        {
            let mut plain = t_tc.try_as_plain_ram_mut().map_err(|err| {
                SidecarError::Engine(format!("tract Tier A batch code view: {err}"))
            })?;
            let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                SidecarError::Engine(format!("tract Tier A batch code slice: {err}"))
            })?;
            for (row, item) in dst
                .as_chunks_mut::<TIER_A_CODE_LEN>()
                .0
                .iter_mut()
                .zip(req.requests.iter())
            {
                for (out, src) in row.iter_mut().zip(item.target_code_tokens.iter()) {
                    *out = src.to_native();
                }
            }
        }

        let mut t_meta = Tensor::zero::<i32>(&[bucket_size, TIER_A_META_LEN]).map_err(|err| {
            SidecarError::Engine(format!("tract Tier A batch meta tensor: {err}"))
        })?;
        {
            let mut plain = t_meta.try_as_plain_ram_mut().map_err(|err| {
                SidecarError::Engine(format!("tract Tier A batch meta view: {err}"))
            })?;
            let dst = plain.as_slice_mut::<i32>().map_err(|err| {
                SidecarError::Engine(format!("tract Tier A batch meta slice: {err}"))
            })?;
            for (row, item) in dst
                .as_chunks_mut::<TIER_A_META_LEN>()
                .0
                .iter_mut()
                .zip(req.requests.iter())
            {
                for (out, src) in row.iter_mut().zip(item.tier_a_meta.iter()) {
                    *out = src.to_native();
                }
            }
        }

        Ok((t_cd, t_tc, t_meta))
    }

    /// Runs batched Tier A inference (`1..=32` requests in one ONNX forward pass) directly from a
    /// zero-copy `rkyv`-archived [`TierABatchInferenceRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Protocol`] (`E9120`), [`SidecarError::Engine`], or
    /// [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_a_batch_archived(
        &self,
        req: &ArchivedTierABatchInferenceRequest,
    ) -> Result<TierABatchVerdictResponse, SidecarError> {
        let batch_len = req.requests.len();
        if batch_len == 0 || batch_len > MAX_TIER_A_BATCH_SIZE {
            return Err(SidecarError::Protocol(format!(
                "TierA batch length {batch_len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
            )));
        }
        if batch_len == 1 {
            let Some(single) = req.requests.first() else {
                return Err(SidecarError::Protocol("empty TierA batch".to_owned()));
            };
            let verdict = self.infer_tier_a_archived(single)?;
            return Ok(TierABatchVerdictResponse {
                verdicts: vec![verdict],
            });
        }

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            let mut verdicts = Vec::with_capacity(batch_len);
            for item in req.requests.iter() {
                verdicts.push(self.infer_tier_a_archived(item)?);
            }
            Ok(TierABatchVerdictResponse { verdicts })
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            let t0 = Instant::now();
            let bucket_idx = tier_a_batch_bucket_index(batch_len);
            let bucket_size = TIER_A_BATCH_BUCKETS
                .get(bucket_idx)
                .copied()
                .unwrap_or(MAX_TIER_A_BATCH_SIZE);
            let (t_cd, t_tc, t_meta) = Self::pack_tier_a_batch_archived_tensors(req, bucket_size)?;
            let batch_logits = self.tract.run_tier_a_batch_tensors(
                bucket_idx,
                bucket_size,
                batch_len,
                t_cd,
                t_tc,
                t_meta,
            )?;
            self.finalize_tier_a_batch_verdicts(&batch_logits, t0)
        }
    }

    /// Runs batched Tier A inference from an owned [`TierABatchInferenceRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Protocol`] (`E9120`), [`SidecarError::Engine`], or
    /// [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_a_batch(
        &self,
        req: &TierABatchInferenceRequest,
    ) -> Result<TierABatchVerdictResponse, SidecarError> {
        let batch_len = req.requests.len();
        if batch_len == 0 || batch_len > MAX_TIER_A_BATCH_SIZE {
            return Err(SidecarError::Protocol(format!(
                "TierA batch length {batch_len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
            )));
        }
        if batch_len == 1 {
            let Some(single) = req.requests.first() else {
                return Err(SidecarError::Protocol("empty TierA batch".to_owned()));
            };
            let verdict = self.infer_tier_a(single)?;
            return Ok(TierABatchVerdictResponse {
                verdicts: vec![verdict],
            });
        }

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            let mut verdicts = Vec::with_capacity(batch_len);
            for item in &req.requests {
                verdicts.push(self.infer_tier_a(item)?);
            }
            Ok(TierABatchVerdictResponse { verdicts })
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            let t0 = Instant::now();
            let bucket_idx = tier_a_batch_bucket_index(batch_len);
            let bucket_size = TIER_A_BATCH_BUCKETS
                .get(bucket_idx)
                .copied()
                .unwrap_or(MAX_TIER_A_BATCH_SIZE);
            let mut t_cd =
                Tensor::zero::<u16>(&[bucket_size, TIER_A_CALLDATA_LEN]).map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch calldata tensor: {err}"))
                })?;
            {
                let mut plain = t_cd.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch calldata view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch calldata slice: {err}"))
                })?;
                for (row, item) in dst
                    .as_chunks_mut::<TIER_A_CALLDATA_LEN>()
                    .0
                    .iter_mut()
                    .zip(req.requests.iter())
                {
                    row.copy_from_slice(&item.calldata_tokens);
                }
            }

            let mut t_tc = Tensor::zero::<u16>(&[bucket_size, TIER_A_CODE_LEN]).map_err(|err| {
                SidecarError::Engine(format!("tract Tier A batch code tensor: {err}"))
            })?;
            {
                let mut plain = t_tc.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch code view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch code slice: {err}"))
                })?;
                for (row, item) in dst
                    .as_chunks_mut::<TIER_A_CODE_LEN>()
                    .0
                    .iter_mut()
                    .zip(req.requests.iter())
                {
                    row.copy_from_slice(&item.target_code_tokens);
                }
            }

            let mut t_meta =
                Tensor::zero::<i32>(&[bucket_size, TIER_A_META_LEN]).map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch meta tensor: {err}"))
                })?;
            {
                let mut plain = t_meta.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch meta view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<i32>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier A batch meta slice: {err}"))
                })?;
                for (row, item) in dst
                    .as_chunks_mut::<TIER_A_META_LEN>()
                    .0
                    .iter_mut()
                    .zip(req.requests.iter())
                {
                    row.copy_from_slice(&item.tier_a_meta);
                }
            }

            let batch_logits = self.tract.run_tier_a_batch_tensors(
                bucket_idx,
                bucket_size,
                batch_len,
                t_cd,
                t_tc,
                t_meta,
            )?;
            self.finalize_tier_a_batch_verdicts(&batch_logits, t0)
        }
    }

    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    fn finalize_tier_a_verdict(
        &self,
        logits: &[f32; NUM_CLASSES],
        t0: Instant,
    ) -> Result<OnnxVerdict, SidecarError> {
        let (class_probs_bps, uncertainty_bps) =
            logits_to_bps_and_uncertainty(logits, self.tier_a_temperature_q16)?;
        let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);
        let verdict = OnnxVerdict {
            class_probs_bps,
            uncertainty_bps,
            top_frame_indices: [0, 0, 0, 0],
            model_sha256: self.tier_a_sha256,
            inference_us,
        };
        verdict.validate()?;
        self.tier_a_requests.fetch_add(1, Ordering::Relaxed);
        Ok(verdict)
    }

    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    fn finalize_tier_a_batch_verdicts(
        &self,
        batch_logits: &[[f32; NUM_CLASSES]],
        t0: Instant,
    ) -> Result<TierABatchVerdictResponse, SidecarError> {
        let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);
        let mut verdicts = Vec::with_capacity(batch_logits.len());
        for logits in batch_logits {
            let (class_probs_bps, uncertainty_bps) =
                logits_to_bps_and_uncertainty(logits, self.tier_a_temperature_q16)?;
            let verdict = OnnxVerdict {
                class_probs_bps,
                uncertainty_bps,
                top_frame_indices: [0, 0, 0, 0],
                model_sha256: self.tier_a_sha256,
                inference_us,
            };
            verdict.validate()?;
            verdicts.push(verdict);
        }
        let served = u64::try_from(verdicts.len()).unwrap_or(0);
        self.tier_a_requests.fetch_add(served, Ordering::Relaxed);
        Ok(TierABatchVerdictResponse { verdicts })
    }

    /// Runs Tier A inference explicitly on the pure-Rust `tract-onnx` verifier backend.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Engine`] or [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_a_tract(
        &self,
        req: &TierAInferenceRequest,
    ) -> Result<OnnxVerdict, SidecarError> {
        let t0 = Instant::now();
        let logits = self.tract.run_tier_a_slices(
            &req.calldata_tokens,
            &req.target_code_tokens,
            &req.tier_a_meta,
        )?;
        let (class_probs_bps, uncertainty_bps) =
            logits_to_bps_and_uncertainty(&logits, self.tier_a_temperature_q16)?;
        let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);
        let verdict = OnnxVerdict {
            class_probs_bps,
            uncertainty_bps,
            top_frame_indices: [0, 0, 0, 0],
            model_sha256: self.tier_a_sha256,
            inference_us,
        };
        verdict.validate()?;
        Ok(verdict)
    }

    /// Runs Tier B inference explicitly on the pure-Rust `tract-onnx` verifier backend.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Engine`] or [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_b_tract(
        &self,
        req: &TierBInferenceRequest,
    ) -> Result<OnnxVerdict, SidecarError> {
        let t0 = Instant::now();
        let (fcd_flat, fm_flat) = flatten_tier_b_request(req);
        let (logits, frame_scores) =
            self.tract
                .run_tier_b_slices(&fcd_flat, &fm_flat, &req.state_diff_features)?;
        let (class_probs_bps, uncertainty_bps) =
            logits_to_bps_and_uncertainty(&logits, self.tier_b_temperature_q16)?;
        let top_frame_indices = top_4_frame_indices(&frame_scores)?;
        let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);
        let verdict = OnnxVerdict {
            class_probs_bps,
            uncertainty_bps,
            top_frame_indices,
            model_sha256: self.tier_b_sha256,
            inference_us,
        };
        verdict.validate()?;
        Ok(verdict)
    }

    /// Runs Tier A inference from an owned [`TierAInferenceRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Engine`] or [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_a(&self, req: &TierAInferenceRequest) -> Result<OnnxVerdict, SidecarError> {
        self.infer_tier_a_native(
            &req.calldata_tokens,
            &req.target_code_tokens,
            &req.tier_a_meta,
        )
    }

    fn infer_tier_a_native(
        &self,
        calldata: &[u16; TIER_A_CALLDATA_LEN],
        target_code: &[u16; TIER_A_CODE_LEN],
        meta: &[i32; TIER_A_META_LEN],
    ) -> Result<OnnxVerdict, SidecarError> {
        let t0 = Instant::now();

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        let logits = self.ort.run_tier_a_slices(calldata, target_code, meta)?;
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        let logits = self.tract.run_tier_a_slices(calldata, target_code, meta)?;

        let (class_probs_bps, uncertainty_bps) =
            logits_to_bps_and_uncertainty(&logits, self.tier_a_temperature_q16)?;
        let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);

        let verdict = OnnxVerdict {
            class_probs_bps,
            uncertainty_bps,
            top_frame_indices: [0, 0, 0, 0],
            model_sha256: self.tier_a_sha256,
            inference_us,
        };
        verdict.validate()?;
        self.tier_a_requests.fetch_add(1, Ordering::Relaxed);
        Ok(verdict)
    }

    /// Runs Tier B inference directly from a zero-copy `rkyv`-archived request.
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Engine`] or [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_b_archived(
        &self,
        req: &ArchivedTierBInferenceRequest,
    ) -> Result<OnnxVerdict, SidecarError> {
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            let mut fcd_flat = Vec::with_capacity(TIER_B_MAX_FRAMES * TIER_B_FRAME_CALLDATA_LEN);
            for frame in &req.frame_calldata_tokens {
                for tok in frame {
                    fcd_flat.push(tok.to_native());
                }
            }
            let mut fm_flat = Vec::with_capacity(TIER_B_MAX_FRAMES * TIER_B_FRAME_META_LEN);
            for frame in &req.frame_meta {
                for feat in frame {
                    fm_flat.push(feat.to_native());
                }
            }
            let mut state_diff = [0i32; TIER_B_STATE_DIFF_LEN];
            for (dst, src) in state_diff.iter_mut().zip(req.state_diff_features.iter()) {
                *dst = src.to_native();
            }
            self.infer_tier_b_native(&fcd_flat, &fm_flat, &state_diff)
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            let t0 = Instant::now();
            let mut t_fcd = Tensor::zero::<u16>(&[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN])
                .map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B calldata tensor: {err}"))
                })?;
            {
                let mut plain = t_fcd.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B calldata view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B calldata slice: {err}"))
                })?;
                for (frame_dst, frame_src) in dst
                    .as_chunks_mut::<TIER_B_FRAME_CALLDATA_LEN>()
                    .0
                    .iter_mut()
                    .zip(req.frame_calldata_tokens.iter())
                {
                    for (out, tok) in frame_dst.iter_mut().zip(frame_src.iter()) {
                        *out = tok.to_native();
                    }
                }
            }

            let mut t_fm = Tensor::zero::<i32>(&[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN])
                .map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B frame_meta tensor: {err}"))
                })?;
            {
                let mut plain = t_fm.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B frame_meta view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<i32>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B frame_meta slice: {err}"))
                })?;
                for (frame_dst, frame_src) in dst
                    .as_chunks_mut::<TIER_B_FRAME_META_LEN>()
                    .0
                    .iter_mut()
                    .zip(req.frame_meta.iter())
                {
                    for (out, feat) in frame_dst.iter_mut().zip(frame_src.iter()) {
                        *out = feat.to_native();
                    }
                }
            }

            let mut t_sd = Tensor::zero::<i32>(&[1, TIER_B_STATE_DIFF_LEN]).map_err(|err| {
                SidecarError::Engine(format!("tract Tier B state_diff tensor: {err}"))
            })?;
            {
                let mut plain = t_sd.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B state_diff view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<i32>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B state_diff slice: {err}"))
                })?;
                for (out, src) in dst.iter_mut().zip(req.state_diff_features.iter()) {
                    *out = src.to_native();
                }
            }

            let (logits, frame_scores) = self.tract.run_tier_b_tensors(t_fcd, t_fm, t_sd)?;
            let (class_probs_bps, uncertainty_bps) =
                logits_to_bps_and_uncertainty(&logits, self.tier_b_temperature_q16)?;
            let top_frame_indices = top_4_frame_indices(&frame_scores)?;
            let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);

            let verdict = OnnxVerdict {
                class_probs_bps,
                uncertainty_bps,
                top_frame_indices,
                model_sha256: self.tier_b_sha256,
                inference_us,
            };
            verdict.validate()?;
            self.tier_b_requests.fetch_add(1, Ordering::Relaxed);
            Ok(verdict)
        }
    }

    /// Runs Tier B inference from an owned [`TierBInferenceRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Engine`] or [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_b(&self, req: &TierBInferenceRequest) -> Result<OnnxVerdict, SidecarError> {
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            let (fcd_flat, fm_flat) = flatten_tier_b_request(req);
            self.infer_tier_b_native(&fcd_flat, &fm_flat, &req.state_diff_features)
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            let t0 = Instant::now();
            let mut t_fcd = Tensor::zero::<u16>(&[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN])
                .map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B calldata tensor: {err}"))
                })?;
            {
                let mut plain = t_fcd.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B calldata view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<u16>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B calldata slice: {err}"))
                })?;
                for (frame_dst, frame_src) in dst
                    .as_chunks_mut::<TIER_B_FRAME_CALLDATA_LEN>()
                    .0
                    .iter_mut()
                    .zip(req.frame_calldata_tokens.iter())
                {
                    frame_dst.copy_from_slice(frame_src);
                }
            }

            let mut t_fm = Tensor::zero::<i32>(&[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN])
                .map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B frame_meta tensor: {err}"))
                })?;
            {
                let mut plain = t_fm.try_as_plain_ram_mut().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B frame_meta view: {err}"))
                })?;
                let dst = plain.as_slice_mut::<i32>().map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B frame_meta slice: {err}"))
                })?;
                for (frame_dst, frame_src) in dst
                    .as_chunks_mut::<TIER_B_FRAME_META_LEN>()
                    .0
                    .iter_mut()
                    .zip(req.frame_meta.iter())
                {
                    frame_dst.copy_from_slice(frame_src);
                }
            }

            let t_sd = Tensor::from_shape(&[1, TIER_B_STATE_DIFF_LEN], &req.state_diff_features)
                .map_err(|err| {
                    SidecarError::Engine(format!("tract Tier B state_diff tensor: {err}"))
                })?;

            let (logits, frame_scores) = self.tract.run_tier_b_tensors(t_fcd, t_fm, t_sd)?;
            let (class_probs_bps, uncertainty_bps) =
                logits_to_bps_and_uncertainty(&logits, self.tier_b_temperature_q16)?;
            let top_frame_indices = top_4_frame_indices(&frame_scores)?;
            let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);

            let verdict = OnnxVerdict {
                class_probs_bps,
                uncertainty_bps,
                top_frame_indices,
                model_sha256: self.tier_b_sha256,
                inference_us,
            };
            verdict.validate()?;
            self.tier_b_requests.fetch_add(1, Ordering::Relaxed);
            Ok(verdict)
        }
    }

    #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
    fn infer_tier_b_native(
        &self,
        fcd_flat: &[u16],
        fm_flat: &[i32],
        state_diff: &[i32; TIER_B_STATE_DIFF_LEN],
    ) -> Result<OnnxVerdict, SidecarError> {
        let t0 = Instant::now();

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        let (logits, frame_scores) = self.ort.run_tier_b_slices(fcd_flat, fm_flat, state_diff)?;
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        let (logits, frame_scores) = self
            .tract
            .run_tier_b_slices(fcd_flat, fm_flat, state_diff)?;

        let (class_probs_bps, uncertainty_bps) =
            logits_to_bps_and_uncertainty(&logits, self.tier_b_temperature_q16)?;
        let top_frame_indices = top_4_frame_indices(&frame_scores)?;
        let inference_us = u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX);

        let verdict = OnnxVerdict {
            class_probs_bps,
            uncertainty_bps,
            top_frame_indices,
            model_sha256: self.tier_b_sha256,
            inference_us,
        };
        verdict.validate()?;
        self.tier_b_requests.fetch_add(1, Ordering::Relaxed);
        Ok(verdict)
    }
}

fn flatten_tier_b_request(req: &TierBInferenceRequest) -> (Vec<u16>, Vec<i32>) {
    let mut fcd_flat = Vec::with_capacity(TIER_B_MAX_FRAMES * TIER_B_FRAME_CALLDATA_LEN);
    for frame in &req.frame_calldata_tokens {
        fcd_flat.extend_from_slice(frame);
    }
    let mut fm_flat = Vec::with_capacity(TIER_B_MAX_FRAMES * TIER_B_FRAME_META_LEN);
    for frame in &req.frame_meta {
        fm_flat.extend_from_slice(frame);
    }
    (fcd_flat, fm_flat)
}

#[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
fn verify_tier_a_golden(
    tract: &TractEngine,
    vectors: &[crate::manifest::TierAGoldenVector],
    temp_q16: u32,
    max_drift_bps: u16,
) -> Result<u16, SidecarError> {
    let mut max_golden_drift = 0u16;
    for gv in vectors {
        let req = gv.to_request()?;
        let logits = tract.run_tier_a_slices(
            &req.calldata_tokens,
            &req.target_code_tokens,
            &req.tier_a_meta,
        )?;
        let (probs, _unc) = logits_to_bps_and_uncertainty(&logits, temp_q16)?;
        let tol = gv.max_tolerance_bps.min(max_drift_bps);
        let drift = max_abs_bps_drift(&probs, &gv.expected_class_probs_bps);
        if drift > tol {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier A golden '{}' tract drift {drift} bps > {tol} bps (got {probs:?}, expected {:?})",
                gv.name, gv.expected_class_probs_bps
            )));
        }
        max_golden_drift = max_golden_drift.max(drift);
    }
    Ok(max_golden_drift)
}

#[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
fn verify_tier_a_golden(
    tract: &TractEngine,
    ort: &ort_backend::OrtEngine,
    vectors: &[crate::manifest::TierAGoldenVector],
    temp_q16: u32,
    max_drift_bps: u16,
) -> Result<(u16, u16), SidecarError> {
    let mut max_golden_drift = 0u16;
    let mut max_parity_drift = 0u16;
    for gv in vectors {
        let req = gv.to_request()?;
        let tract_logits = tract.run_tier_a_slices(
            &req.calldata_tokens,
            &req.target_code_tokens,
            &req.tier_a_meta,
        )?;
        let (tract_probs, _unc) = logits_to_bps_and_uncertainty(&tract_logits, temp_q16)?;
        let tol = gv.max_tolerance_bps.min(max_drift_bps);
        let drift = max_abs_bps_drift(&tract_probs, &gv.expected_class_probs_bps);
        if drift > tol {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier A golden '{}' tract drift {drift} bps > {tol} bps (got {tract_probs:?}, expected {:?})",
                gv.name, gv.expected_class_probs_bps
            )));
        }
        max_golden_drift = max_golden_drift.max(drift);

        let ort_logits = ort.run_tier_a_slices(
            &req.calldata_tokens,
            &req.target_code_tokens,
            &req.tier_a_meta,
        )?;
        let (ort_probs, _ort_unc) = logits_to_bps_and_uncertainty(&ort_logits, temp_q16)?;
        let ort_drift = max_abs_bps_drift(&ort_probs, &gv.expected_class_probs_bps);
        if ort_drift > tol {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier A golden '{}' ort drift {ort_drift} bps > {tol} bps (got {ort_probs:?}, expected {:?})",
                gv.name, gv.expected_class_probs_bps
            )));
        }
        let parity_drift = max_abs_bps_drift(&ort_probs, &tract_probs);
        if parity_drift > max_drift_bps {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier A golden '{}' ort-vs-tract parity drift {parity_drift} bps > {max_drift_bps} bps",
                gv.name
            )));
        }
        max_parity_drift = max_parity_drift.max(parity_drift);
    }
    Ok((max_golden_drift, max_parity_drift))
}

#[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
fn verify_tier_b_golden(
    tract: &TractEngine,
    vectors: &[crate::manifest::TierBGoldenVector],
    temp_q16: u32,
    max_drift_bps: u16,
) -> Result<u16, SidecarError> {
    let mut max_golden_drift = 0u16;
    for gv in vectors {
        let req = gv.to_request()?;
        let (fcd_flat, fm_flat) = flatten_tier_b_request(&req);
        let (logits, scores) =
            tract.run_tier_b_slices(&fcd_flat, &fm_flat, &req.state_diff_features)?;
        let (probs, _unc) = logits_to_bps_and_uncertainty(&logits, temp_q16)?;
        let top_frames = top_4_frame_indices(&scores)?;
        let tol = gv.max_tolerance_bps.min(max_drift_bps);
        let drift = max_abs_bps_drift(&probs, &gv.expected_class_probs_bps);
        if drift > tol {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier B golden '{}' tract drift {drift} bps > {tol} bps (got {probs:?}, expected {:?})",
                gv.name, gv.expected_class_probs_bps
            )));
        }
        if top_frames != gv.expected_top_frame_indices {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier B golden '{}' tract top_frame_indices {top_frames:?} != expected {:?}",
                gv.name, gv.expected_top_frame_indices
            )));
        }
        max_golden_drift = max_golden_drift.max(drift);
    }
    Ok(max_golden_drift)
}

#[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
fn verify_tier_b_golden(
    tract: &TractEngine,
    ort: &ort_backend::OrtEngine,
    vectors: &[crate::manifest::TierBGoldenVector],
    temp_q16: u32,
    max_drift_bps: u16,
) -> Result<(u16, u16), SidecarError> {
    let mut max_golden_drift = 0u16;
    let mut max_parity_drift = 0u16;
    for gv in vectors {
        let req = gv.to_request()?;
        let (fcd_flat, fm_flat) = flatten_tier_b_request(&req);
        let (tract_logits, tract_scores) =
            tract.run_tier_b_slices(&fcd_flat, &fm_flat, &req.state_diff_features)?;
        let (tract_probs, _unc) = logits_to_bps_and_uncertainty(&tract_logits, temp_q16)?;
        let tract_top_frames = top_4_frame_indices(&tract_scores)?;

        let tol = gv.max_tolerance_bps.min(max_drift_bps);
        let drift = max_abs_bps_drift(&tract_probs, &gv.expected_class_probs_bps);
        if drift > tol {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier B golden '{}' tract drift {drift} bps > {tol} bps (got {tract_probs:?}, expected {:?})",
                gv.name, gv.expected_class_probs_bps
            )));
        }
        if tract_top_frames != gv.expected_top_frame_indices {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier B golden '{}' tract top_frame_indices {tract_top_frames:?} != expected {:?}",
                gv.name, gv.expected_top_frame_indices
            )));
        }
        max_golden_drift = max_golden_drift.max(drift);

        let (ort_logits, ort_scores) =
            ort.run_tier_b_slices(&fcd_flat, &fm_flat, &req.state_diff_features)?;
        let (ort_probs, _ort_unc) = logits_to_bps_and_uncertainty(&ort_logits, temp_q16)?;
        let ort_top_frames = top_4_frame_indices(&ort_scores)?;

        let ort_drift = max_abs_bps_drift(&ort_probs, &gv.expected_class_probs_bps);
        if ort_drift > tol {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier B golden '{}' ort drift {ort_drift} bps > {tol} bps (got {ort_probs:?}, expected {:?}; tract_logits={tract_logits:?}, ort_logits={ort_logits:?})",
                gv.name, gv.expected_class_probs_bps
            )));
        }
        if ort_top_frames != tract_top_frames {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier B golden '{}' ort top_frame_indices {ort_top_frames:?} != tract {tract_top_frames:?}",
                gv.name
            )));
        }
        let parity_drift = max_abs_bps_drift(&ort_probs, &tract_probs);
        if parity_drift > max_drift_bps {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier B golden '{}' ort-vs-tract parity drift {parity_drift} bps > {max_drift_bps} bps",
                gv.name
            )));
        }
        max_parity_drift = max_parity_drift.max(parity_drift);
    }
    Ok((max_golden_drift, max_parity_drift))
}
