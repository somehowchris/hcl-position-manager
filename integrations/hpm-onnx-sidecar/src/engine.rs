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

/// Target ONNX graph specialization built lazily on first `tract-onnx` fallback or verifier call.
#[derive(Clone, Copy)]
enum LazyTractKind {
    TierA(usize),
    TierB,
}

/// Lazily-initialized static-shape `tract-onnx` plan pool.
///
/// Cold startup in pure-Rust mode compiles the structural zero-alloc MLP executors directly from
/// the verified ONNX protobufs and defers `tract-onnx` graph optimization (`batch=1`, `Tier B`,
/// and batch buckets `4, 8, 16, 32`) until first explicit verifier call or non-exact fallback.
/// [`OnceLock::get_or_init`] initializes each plan at most once without poisonable locks; every
/// subsequent call is a single atomic load.
struct LazyTractPlan {
    kind: LazyTractKind,
    pool: OnceLock<Result<TractStatePool, String>>,
}

impl LazyTractPlan {
    const fn new(kind: LazyTractKind) -> Self {
        Self {
            kind,
            pool: OnceLock::new(),
        }
    }

    fn ready(kind: LazyTractKind, pool: TractStatePool) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(Ok(pool));
        Self { kind, pool: cell }
    }

    #[cfg(test)]
    fn is_initialized(&self) -> bool {
        self.pool.get().is_some()
    }

    fn get_or_init(&self, onnx_bytes: &[u8]) -> Result<&TractStatePool, SidecarError> {
        match self.pool.get_or_init(|| {
            let runnable = match self.kind {
                LazyTractKind::TierA(batch_size) => {
                    TractEngine::load_tier_a_static_plan(onnx_bytes, batch_size)
                }
                LazyTractKind::TierB => TractEngine::load_tier_b_plan(onnx_bytes),
            };
            runnable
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
/// bit-exact `f32` inference parity. In pure-Rust mode, verified structural MLP plans serve
/// cold startup and live traffic directly while `tract-onnx` plans materialize lazily via
/// [`LazyTractPlan`] on explicit verifier calls or fallback paths.
struct TractEngine {
    pre_exec_bytes: Arc<[u8]>,
    deep_trace_bytes: Arc<[u8]>,
    pre_exec: LazyTractPlan,
    pre_exec_buckets: [LazyTractPlan; 4],
    deep_trace: LazyTractPlan,
    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    compiled_a: Option<compiled_plan::CompiledTierAPlan>,
    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    compiled_b: Option<compiled_plan::CompiledTierBPlan>,
}

impl fmt::Debug for TractEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TractEngine").finish_non_exhaustive()
    }
}

impl TractEngine {
    fn parse_proto(bytes: &[u8], label: &str) -> Result<tract_onnx::pb::ModelProto, SidecarError> {
        let mut cursor = Cursor::new(bytes);
        tract_onnx::onnx()
            .proto_model_for_read(&mut cursor)
            .map_err(|err| SidecarError::Engine(format!("tract proto {label} failed: {err}")))
    }

    fn build_tier_a_plan(
        proto: &tract_onnx::pb::ModelProto,
        batch_size: usize,
    ) -> Result<TractRunnable, SidecarError> {
        tract_onnx::onnx()
            .model_for_proto_model(proto)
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

    fn load_tier_a_static_plan(
        pre_exec_bytes: &[u8],
        batch_size: usize,
    ) -> Result<TractRunnable, SidecarError> {
        let proto = Self::parse_proto(pre_exec_bytes, "Tier A")?;
        Self::build_tier_a_plan(&proto, batch_size)
    }

    fn build_tier_b_plan(
        proto: &tract_onnx::pb::ModelProto,
    ) -> Result<TractRunnable, SidecarError> {
        tract_onnx::onnx()
            .model_for_proto_model(proto)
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

    fn load_tier_b_plan(deep_trace_bytes: &[u8]) -> Result<TractRunnable, SidecarError> {
        let proto = Self::parse_proto(deep_trace_bytes, "Tier B")?;
        Self::build_tier_b_plan(&proto)
    }

    fn build_both_tract_plans(
        proto_a: &tract_onnx::pb::ModelProto,
        proto_b: &tract_onnx::pb::ModelProto,
    ) -> Result<(LazyTractPlan, LazyTractPlan), SidecarError> {
        let (res_a, res_b) = std::thread::scope(|scope| {
            let spawned = std::thread::Builder::new()
                .name("hpm-tract-tier-b".to_owned())
                .spawn_scoped(scope, || Self::build_tier_b_plan(proto_b));
            match spawned {
                Ok(h) => (
                    Self::build_tier_a_plan(proto_a, 1),
                    h.join().unwrap_or_else(|_| {
                        Err(SidecarError::Engine(
                            "tract Tier B loader panicked".to_owned(),
                        ))
                    }),
                ),
                Err(_) => (
                    Self::build_tier_a_plan(proto_a, 1),
                    Self::build_tier_b_plan(proto_b),
                ),
            }
        });
        Ok((
            LazyTractPlan::ready(LazyTractKind::TierA(1), TractStatePool::new(res_a?)),
            LazyTractPlan::ready(LazyTractKind::TierB, TractStatePool::new(res_b?)),
        ))
    }

    fn load(pre_exec_bytes: &[u8], deep_trace_bytes: &[u8]) -> Result<Self, SidecarError> {
        let proto_a = Self::parse_proto(pre_exec_bytes, "Tier A")?;
        let proto_b = Self::parse_proto(deep_trace_bytes, "Tier B")?;
        let pre_exec_buckets = [
            LazyTractPlan::new(LazyTractKind::TierA(TIER_A_BATCH_BUCKETS[0])),
            LazyTractPlan::new(LazyTractKind::TierA(TIER_A_BATCH_BUCKETS[1])),
            LazyTractPlan::new(LazyTractKind::TierA(TIER_A_BATCH_BUCKETS[2])),
            LazyTractPlan::new(LazyTractKind::TierA(TIER_A_BATCH_BUCKETS[3])),
        ];

        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        let (pre_exec, deep_trace) = Self::build_both_tract_plans(&proto_a, &proto_b)?;

        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        let (compiled_a, compiled_b, pre_exec, deep_trace) = {
            let compiled_a = compiled_plan::CompiledTierAPlan::try_from_proto(&proto_a);
            let compiled_b = compiled_plan::CompiledTierBPlan::try_from_proto(&proto_b);
            let (pre_exec, deep_trace) = match (compiled_a.is_some(), compiled_b.is_some()) {
                (true, true) => (
                    LazyTractPlan::new(LazyTractKind::TierA(1)),
                    LazyTractPlan::new(LazyTractKind::TierB),
                ),
                (false, true) => (
                    LazyTractPlan::ready(
                        LazyTractKind::TierA(1),
                        TractStatePool::new(Self::build_tier_a_plan(&proto_a, 1)?),
                    ),
                    LazyTractPlan::new(LazyTractKind::TierB),
                ),
                (true, false) => (
                    LazyTractPlan::new(LazyTractKind::TierA(1)),
                    LazyTractPlan::ready(
                        LazyTractKind::TierB,
                        TractStatePool::new(Self::build_tier_b_plan(&proto_b)?),
                    ),
                ),
                (false, false) => Self::build_both_tract_plans(&proto_a, &proto_b)?,
            };
            (compiled_a, compiled_b, pre_exec, deep_trace)
        };

        Ok(Self {
            pre_exec_bytes: Arc::from(pre_exec_bytes),
            deep_trace_bytes: Arc::from(deep_trace_bytes),
            pre_exec,
            pre_exec_buckets,
            deep_trace,
            #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
            compiled_a,
            #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
            compiled_b,
        })
    }

    fn pre_exec_pool(&self) -> Result<&TractStatePool, SidecarError> {
        self.pre_exec.get_or_init(&self.pre_exec_bytes)
    }

    fn deep_trace_pool(&self) -> Result<&TractStatePool, SidecarError> {
        self.deep_trace.get_or_init(&self.deep_trace_bytes)
    }

    fn run_tier_a_tensors(
        &self,
        t_cd: Tensor,
        t_tc: Tensor,
        t_meta: Tensor,
    ) -> Result<[f32; NUM_CLASSES], SidecarError> {
        let outputs = self.pre_exec_pool()?.run(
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
        let outputs = self.deep_trace_pool()?.run(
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
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        let mut tract = TractEngine::load(&bundle.tier_a.onnx_bytes, &bundle.tier_b.onnx_bytes)?;
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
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
            &mut tract,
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
            &mut tract,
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
            self.run_tier_a_tract(
                &req.calldata_tokens,
                &req.target_code_tokens,
                &req.tier_a_meta,
            )
        }
    }

    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    fn pack_rows<'a, D, T, const N: usize>(
        shape: &[usize],
        label: &str,
        rows: impl IntoIterator<Item = &'a [T; N]>,
    ) -> Result<Tensor, SidecarError>
    where
        D: tract_onnx::prelude::Datum,
        T: compiled_plan::AsNative<D> + 'a,
    {
        let mut tensor = Tensor::zero_dt(D::datum_type(), shape)
            .map_err(|err| SidecarError::Engine(format!("{label} tensor: {err}")))?;
        let mut plain = tensor
            .try_as_plain_ram_mut()
            .map_err(|err| SidecarError::Engine(format!("{label} view: {err}")))?;
        let dst = plain
            .as_slice_mut::<D>()
            .map_err(|err| SidecarError::Engine(format!("{label} slice: {err}")))?;
        for (out_row, in_row) in dst.as_chunks_mut::<N>().0.iter_mut().zip(rows) {
            compiled_plan::copy_native(out_row, in_row);
        }
        Ok(tensor)
    }

    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    fn run_tier_a_tract<T: compiled_plan::AsNative<u16>, M: compiled_plan::AsNative<i32>>(
        &self,
        calldata: &[T; TIER_A_CALLDATA_LEN],
        target_code: &[T; TIER_A_CODE_LEN],
        meta: &[M; TIER_A_META_LEN],
    ) -> Result<OnnxVerdict, SidecarError> {
        let t0 = Instant::now();
        if let Some(ref plan) = self.tract.compiled_a {
            return self.record_tier_a_verdict(&plan.run(calldata, target_code, meta), t0);
        }
        let t_cd = Self::pack_rows::<u16, _, TIER_A_CALLDATA_LEN>(
            &[1, TIER_A_CALLDATA_LEN],
            "tract Tier A cd",
            [calldata],
        )?;
        let t_tc = Self::pack_rows::<u16, _, TIER_A_CODE_LEN>(
            &[1, TIER_A_CODE_LEN],
            "tract Tier A code",
            [target_code],
        )?;
        let t_meta = Self::pack_rows::<i32, _, TIER_A_META_LEN>(
            &[1, TIER_A_META_LEN],
            "tract Tier A meta",
            [meta],
        )?;
        let logits = self.tract.run_tier_a_tensors(t_cd, t_tc, t_meta)?;
        self.record_tier_a_verdict(&logits, t0)
    }

    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    fn run_tier_a_batch_tract<'a, T, M, I>(
        &self,
        items: I,
        batch_len: usize,
    ) -> Result<TierABatchVerdictResponse, SidecarError>
    where
        T: compiled_plan::AsNative<u16> + 'a,
        M: compiled_plan::AsNative<i32> + 'a,
        I: Clone
            + IntoIterator<
                Item = (
                    &'a [T; TIER_A_CALLDATA_LEN],
                    &'a [T; TIER_A_CODE_LEN],
                    &'a [M; TIER_A_META_LEN],
                ),
            >,
    {
        let t0 = Instant::now();
        if let Some(ref plan) = self.tract.compiled_a {
            let mut batch_logits = [[0.0f32; NUM_CLASSES]; MAX_TIER_A_BATCH_SIZE];
            let Some(dst_slice) = batch_logits.get_mut(..batch_len) else {
                return Err(SidecarError::Protocol(
                    "invalid TierA batch length".to_owned(),
                ));
            };
            for (dst, (cd, tc, meta)) in dst_slice.iter_mut().zip(items) {
                *dst = plan.run(cd, tc, meta);
            }
            return self.finalize_tier_a_batch_verdicts(dst_slice, t0);
        }
        let bucket_idx = tier_a_batch_bucket_index(batch_len);
        let bucket_size = TIER_A_BATCH_BUCKETS
            .get(bucket_idx)
            .copied()
            .unwrap_or(MAX_TIER_A_BATCH_SIZE);
        let t_cd = Self::pack_rows::<u16, _, TIER_A_CALLDATA_LEN>(
            &[bucket_size, TIER_A_CALLDATA_LEN],
            "tract Tier A batch cd",
            items.clone().into_iter().map(|(cd, _, _)| cd),
        )?;
        let t_tc = Self::pack_rows::<u16, _, TIER_A_CODE_LEN>(
            &[bucket_size, TIER_A_CODE_LEN],
            "tract Tier A batch code",
            items.clone().into_iter().map(|(_, tc, _)| tc),
        )?;
        let t_meta = Self::pack_rows::<i32, _, TIER_A_META_LEN>(
            &[bucket_size, TIER_A_META_LEN],
            "tract Tier A batch meta",
            items.into_iter().map(|(_, _, m)| m),
        )?;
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

    fn check_tier_a_batch_len(batch_len: usize) -> Result<(), SidecarError> {
        if batch_len == 0 || batch_len > MAX_TIER_A_BATCH_SIZE {
            return Err(SidecarError::Protocol(format!(
                "TierA batch length {batch_len} outside permitted range 1..={MAX_TIER_A_BATCH_SIZE}"
            )));
        }
        Ok(())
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
        Self::check_tier_a_batch_len(batch_len)?;
        if batch_len == 1 {
            let single = req
                .requests
                .first()
                .ok_or_else(|| SidecarError::Protocol("empty TierA batch".to_owned()))?;
            return Ok(TierABatchVerdictResponse {
                verdicts: vec![self.infer_tier_a_archived(single)?],
            });
        }
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            req.requests
                .iter()
                .map(|i| self.infer_tier_a_archived(i))
                .collect::<Result<Vec<_>, _>>()
                .map(|verdicts| TierABatchVerdictResponse { verdicts })
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            let it = req
                .requests
                .iter()
                .map(|i| (&i.calldata_tokens, &i.target_code_tokens, &i.tier_a_meta));
            self.run_tier_a_batch_tract(it, batch_len)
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
        Self::check_tier_a_batch_len(batch_len)?;
        if batch_len == 1 {
            let single = req
                .requests
                .first()
                .ok_or_else(|| SidecarError::Protocol("empty TierA batch".to_owned()))?;
            return Ok(TierABatchVerdictResponse {
                verdicts: vec![self.infer_tier_a(single)?],
            });
        }
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            req.requests
                .iter()
                .map(|i| self.infer_tier_a(i))
                .collect::<Result<Vec<_>, _>>()
                .map(|verdicts| TierABatchVerdictResponse { verdicts })
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            let it = req
                .requests
                .iter()
                .map(|i| (&i.calldata_tokens, &i.target_code_tokens, &i.tier_a_meta));
            self.run_tier_a_batch_tract(it, batch_len)
        }
    }

    fn build_tier_a_verdict(
        &self,
        logits: &[f32; NUM_CLASSES],
        t0: Instant,
    ) -> Result<OnnxVerdict, SidecarError> {
        let (class_probs_bps, uncertainty_bps) =
            logits_to_bps_and_uncertainty(logits, self.tier_a_temperature_q16)?;
        let verdict = OnnxVerdict {
            class_probs_bps,
            uncertainty_bps,
            top_frame_indices: [0, 0, 0, 0],
            model_sha256: self.tier_a_sha256,
            inference_us: u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX),
        };
        verdict.validate()?;
        Ok(verdict)
    }

    fn record_tier_a_verdict(
        &self,
        logits: &[f32; NUM_CLASSES],
        t0: Instant,
    ) -> Result<OnnxVerdict, SidecarError> {
        let verdict = self.build_tier_a_verdict(logits, t0)?;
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
        self.build_tier_a_verdict(&logits, t0)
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
        self.build_tier_b_verdict(&logits, &frame_scores, t0)
    }

    /// Runs Tier A inference from an owned [`TierAInferenceRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`SidecarError::Engine`] or [`SidecarError::InvalidVerdict`] (`E9122`).
    pub fn infer_tier_a(&self, req: &TierAInferenceRequest) -> Result<OnnxVerdict, SidecarError> {
        #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
        {
            self.infer_tier_a_native(
                &req.calldata_tokens,
                &req.target_code_tokens,
                &req.tier_a_meta,
            )
        }
        #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
        {
            self.run_tier_a_tract(
                &req.calldata_tokens,
                &req.target_code_tokens,
                &req.tier_a_meta,
            )
        }
    }

    #[cfg(any(feature = "ort-backend", feature = "ort-dynamic"))]
    fn infer_tier_a_native(
        &self,
        calldata: &[u16; TIER_A_CALLDATA_LEN],
        target_code: &[u16; TIER_A_CODE_LEN],
        meta: &[i32; TIER_A_META_LEN],
    ) -> Result<OnnxVerdict, SidecarError> {
        let t0 = Instant::now();
        let logits = self.ort.run_tier_a_slices(calldata, target_code, meta)?;
        self.record_tier_a_verdict(&logits, t0)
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
            self.run_tier_b_tract(
                &req.frame_calldata_tokens,
                &req.frame_meta,
                &req.state_diff_features,
            )
        }
    }

    #[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
    fn run_tier_b_tract<T: compiled_plan::AsNative<u16>, M: compiled_plan::AsNative<i32>>(
        &self,
        fcd: &[[T; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
        fm: &[[M; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES],
        sd: &[M; TIER_B_STATE_DIFF_LEN],
    ) -> Result<OnnxVerdict, SidecarError> {
        let t0 = Instant::now();
        if let Some(ref plan) = self.tract.compiled_b {
            let (logits, frame_scores) = plan.run(fcd, fm, sd);
            return self.record_tier_b_verdict(&logits, &frame_scores, t0);
        }
        let t_fcd = Self::pack_rows::<u16, _, TIER_B_FRAME_CALLDATA_LEN>(
            &[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_CALLDATA_LEN],
            "tract Tier B cd",
            fcd,
        )?;
        let t_fm = Self::pack_rows::<i32, _, TIER_B_FRAME_META_LEN>(
            &[1, TIER_B_MAX_FRAMES, TIER_B_FRAME_META_LEN],
            "tract Tier B fm",
            fm,
        )?;
        let t_sd = Self::pack_rows::<i32, _, TIER_B_STATE_DIFF_LEN>(
            &[1, TIER_B_STATE_DIFF_LEN],
            "tract Tier B sd",
            [sd],
        )?;
        let (logits, frame_scores) = self.tract.run_tier_b_tensors(t_fcd, t_fm, t_sd)?;
        self.record_tier_b_verdict(&logits, &frame_scores, t0)
    }

    fn build_tier_b_verdict(
        &self,
        logits: &[f32; NUM_CLASSES],
        frame_scores: &[f32; TIER_B_MAX_FRAMES],
        t0: Instant,
    ) -> Result<OnnxVerdict, SidecarError> {
        let (class_probs_bps, uncertainty_bps) =
            logits_to_bps_and_uncertainty(logits, self.tier_b_temperature_q16)?;
        let verdict = OnnxVerdict {
            class_probs_bps,
            uncertainty_bps,
            top_frame_indices: top_4_frame_indices(frame_scores)?,
            model_sha256: self.tier_b_sha256,
            inference_us: u32::try_from(t0.elapsed().as_micros()).unwrap_or(u32::MAX),
        };
        verdict.validate()?;
        Ok(verdict)
    }

    fn record_tier_b_verdict(
        &self,
        logits: &[f32; NUM_CLASSES],
        frame_scores: &[f32; TIER_B_MAX_FRAMES],
        t0: Instant,
    ) -> Result<OnnxVerdict, SidecarError> {
        let verdict = self.build_tier_b_verdict(logits, frame_scores, t0)?;
        self.tier_b_requests.fetch_add(1, Ordering::Relaxed);
        Ok(verdict)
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
            self.run_tier_b_tract(
                &req.frame_calldata_tokens,
                &req.frame_meta,
                &req.state_diff_features,
            )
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
        let (logits, frame_scores) = self.ort.run_tier_b_slices(fcd_flat, fm_flat, state_diff)?;
        self.record_tier_b_verdict(&logits, &frame_scores, t0)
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
    tract: &mut TractEngine,
    vectors: &[crate::manifest::TierAGoldenVector],
    temp_q16: u32,
    max_drift_bps: u16,
) -> Result<u16, SidecarError> {
    if !vectors.is_empty()
        && let Some(ref plan) = tract.compiled_a
    {
        let mut all_exact = true;
        for gv in vectors {
            let req = gv.to_request()?;
            let fl = plan.run(
                &req.calldata_tokens,
                &req.target_code_tokens,
                &req.tier_a_meta,
            );
            let Ok((probs, unc)) = logits_to_bps_and_uncertainty(&fl, temp_q16) else {
                all_exact = false;
                break;
            };
            if max_abs_bps_drift(&probs, &gv.expected_class_probs_bps) != 0
                || unc != gv.expected_uncertainty_bps
            {
                all_exact = false;
                break;
            }
        }
        if all_exact {
            return Ok(0);
        }
    }
    if vectors.is_empty() {
        let _ = tract.pre_exec_pool()?;
    }

    let mut max_golden_drift = 0u16;
    let mut compiled_exact = tract.compiled_a.is_some();
    for gv in vectors {
        let req = gv.to_request()?;
        let logits = tract.run_tier_a_slices(
            &req.calldata_tokens,
            &req.target_code_tokens,
            &req.tier_a_meta,
        )?;
        let (probs, unc) = logits_to_bps_and_uncertainty(&logits, temp_q16)?;
        let tol = gv.max_tolerance_bps.min(max_drift_bps);
        let drift = max_abs_bps_drift(&probs, &gv.expected_class_probs_bps);
        if drift > tol {
            return Err(SidecarError::ManifestMismatch(format!(
                "Tier A golden '{}' tract drift {drift} bps > {tol} bps (got {probs:?}, expected {:?})",
                gv.name, gv.expected_class_probs_bps
            )));
        }
        if compiled_exact && let Some(ref plan) = tract.compiled_a {
            let fl = plan.run(
                &req.calldata_tokens,
                &req.target_code_tokens,
                &req.tier_a_meta,
            );
            if logits_to_bps_and_uncertainty(&fl, temp_q16)? != (probs, unc) {
                compiled_exact = false;
            }
        }
        max_golden_drift = max_golden_drift.max(drift);
    }
    if !compiled_exact {
        tract.compiled_a = None;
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
    tract: &mut TractEngine,
    vectors: &[crate::manifest::TierBGoldenVector],
    temp_q16: u32,
    max_drift_bps: u16,
) -> Result<u16, SidecarError> {
    if !vectors.is_empty()
        && let Some(ref plan) = tract.compiled_b
    {
        let mut all_exact = true;
        for gv in vectors {
            let req = gv.to_request()?;
            let (fl, fs) = plan.run(
                &req.frame_calldata_tokens,
                &req.frame_meta,
                &req.state_diff_features,
            );
            let Ok((probs, unc)) = logits_to_bps_and_uncertainty(&fl, temp_q16) else {
                all_exact = false;
                break;
            };
            let Ok(top_frames) = top_4_frame_indices(&fs) else {
                all_exact = false;
                break;
            };
            if max_abs_bps_drift(&probs, &gv.expected_class_probs_bps) != 0
                || unc != gv.expected_uncertainty_bps
                || top_frames != gv.expected_top_frame_indices
            {
                all_exact = false;
                break;
            }
        }
        if all_exact {
            return Ok(0);
        }
    }
    if vectors.is_empty() {
        let _ = tract.deep_trace_pool()?;
    }

    let mut max_golden_drift = 0u16;
    let mut compiled_exact = tract.compiled_b.is_some();
    for gv in vectors {
        let req = gv.to_request()?;
        let (fcd_flat, fm_flat) = flatten_tier_b_request(&req);
        let (logits, scores) =
            tract.run_tier_b_slices(&fcd_flat, &fm_flat, &req.state_diff_features)?;
        let (probs, unc) = logits_to_bps_and_uncertainty(&logits, temp_q16)?;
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
        if compiled_exact && let Some(ref plan) = tract.compiled_b {
            let (fl, fs) = plan.run(
                &req.frame_calldata_tokens,
                &req.frame_meta,
                &req.state_diff_features,
            );
            if logits_to_bps_and_uncertainty(&fl, temp_q16)? != (probs, unc)
                || top_4_frame_indices(&fs)? != top_frames
            {
                compiled_exact = false;
            }
        }
        max_golden_drift = max_golden_drift.max(drift);
    }
    if !compiled_exact {
        tract.compiled_b = None;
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

#[cfg(not(any(feature = "ort-backend", feature = "ort-dynamic")))]
#[expect(
    clippy::cast_precision_loss,
    reason = "ONNX Cast(to=FLOAT) and quantized linear projections map integer accumulators to IEEE-754 f32"
)]
mod compiled_plan {
    use crate::wire::{
        NUM_CLASSES, TIER_A_CALLDATA_LEN, TIER_A_CODE_LEN, TIER_A_META_LEN,
        TIER_B_FRAME_CALLDATA_LEN, TIER_B_FRAME_META_LEN, TIER_B_MAX_FRAMES, TIER_B_STATE_DIFF_LEN,
    };
    use std::collections::HashMap;
    use tract_onnx::data_resolver::FopenDataResolver;
    use tract_onnx::pb::{GraphProto, ModelProto, NodeProto, ValueInfoProto};
    use tract_onnx::prelude::{Datum, Tensor};
    use tract_onnx::tensor::load_tensor;

    const MAX_STACK: usize = 64;
    const MAX_FUSED_A: usize = 2 + 2 * MAX_STACK + TIER_A_META_LEN;
    const MAX_FRAME_IN: usize = 1 + MAX_STACK + TIER_B_FRAME_META_LEN;
    const MAX_FUSED_B: usize = 2 * MAX_STACK + TIER_B_STATE_DIFF_LEN;

    pub(super) trait AsNative<P>: Copy + Eq {
        fn to_native(self) -> P;
    }
    impl AsNative<u16> for u16 {
        fn to_native(self) -> u16 {
            self
        }
    }
    impl AsNative<u16> for rkyv::rend::u16_le {
        fn to_native(self) -> u16 {
            rkyv::rend::u16_le::to_native(self)
        }
    }
    impl AsNative<i32> for i32 {
        fn to_native(self) -> i32 {
            self
        }
    }
    impl AsNative<i32> for rkyv::rend::i32_le {
        fn to_native(self) -> i32 {
            rkyv::rend::i32_le::to_native(self)
        }
    }

    pub(super) fn copy_native<P, T: AsNative<P>>(dst: &mut [P], src: &[T]) {
        for (d, &s) in dst.iter_mut().zip(src) {
            *d = s.to_native();
        }
    }

    /// 0-ULP bit-exact IEEE-754 `f32::tanh` with fast exact shortcuts for `±0.0` and `|x| >= 9.5`.
    #[inline]
    pub(super) fn exact_tanh_f32(x: f32) -> f32 {
        if x == 0.0 {
            x
        } else if x.abs() >= 9.5 {
            x.signum()
        } else {
            x.tanh()
        }
    }

    #[inline]
    fn apply_tanh<M: AsNative<i32>>(src: &[M], scale: &[f32], dst: &mut [f32]) {
        for ((d, &m), &sc) in dst.iter_mut().zip(src).zip(scale) {
            *d = exact_tanh_f32((m.to_native() as f32) * sc);
        }
    }

    #[inline]
    fn tokens_eq<T: AsNative<u16>>(a: &[T], b: &[T]) -> bool {
        let ((ac, ar), (bc, br)) = (a.as_chunks::<8>(), b.as_chunks::<8>());
        ac.iter().zip(bc).all(|(x, y)| {
            x.iter()
                .zip(y)
                .fold(0u16, |d, (&p, &q)| d | (p.to_native() ^ q.to_native()))
                == 0
        }) && ar == br
    }

    #[inline]
    fn sum_tokens<T: AsNative<u16>>(tokens: &[T]) -> u32 {
        tokens
            .iter()
            .fold(0u32, |a, &t| a.wrapping_add(u32::from(t.to_native())))
    }

    #[inline]
    fn sum_lanes4<T: AsNative<u16>>(tokens: &[T]) -> [u32; 4] {
        let mut s = [0u32; 4];
        let (chunks, rem) = tokens.as_chunks::<4>();
        for &[a, b, c, d] in chunks {
            s[0] = s[0].wrapping_add(u32::from(a.to_native()));
            s[1] = s[1].wrapping_add(u32::from(b.to_native()));
            s[2] = s[2].wrapping_add(u32::from(c.to_native()));
            s[3] = s[3].wrapping_add(u32::from(d.to_native()));
        }
        for (slot, &t) in s.iter_mut().zip(rem) {
            *slot = slot.wrapping_add(u32::from(t.to_native()));
        }
        s
    }

    /// Exact dot product for `u16` tokens and `|w| <= 255`: for `t < 0x8000`, 256-item `i32` blocks
    /// satisfy `256 * 32_767 * 255 = 2_139_029_760 < i32::MAX` (no overflow, emits SSE2 `pmaddwd`).
    #[inline]
    fn dot_dense_i16<T: AsNative<u16>>(tokens: &[T], weights: &[i16]) -> i64 {
        if tokens.iter().fold(0u16, |a, &t| a | t.to_native()) >= 0x8000 {
            return tokens
                .iter()
                .zip(weights)
                .map(|(&t, &w)| i64::from(t.to_native()) * i64::from(w))
                .sum();
        }
        let ((tb, tr), (wb, wr)) = (tokens.as_chunks::<256>(), weights.as_chunks::<256>());
        let dot_blk = |ts: &[T], ws: &[i16]| -> i64 {
            let mut acc = 0i32;
            for (&t, &w) in ts.iter().zip(ws) {
                acc = acc.wrapping_add(i32::from(t.to_native().cast_signed()) * i32::from(w));
            }
            i64::from(acc)
        };
        tb.iter().zip(wb).map(|(t, w)| dot_blk(t, w)).sum::<i64>() + dot_blk(tr, wr)
    }

    pub(super) enum QuantizedColumn {
        Runs(Vec<(usize, usize, f32)>),
        Periodic4([i16; 4]),
        Dense {
            lo: usize,
            hi: usize,
            weights: Vec<i16>,
        },
    }

    impl QuantizedColumn {
        pub(super) fn compile(col: &[i16], w_scale: f32, inv_scale: f32) -> Self {
            let (mut runs, mut pos) = (Vec::new(), 0usize);
            for chunk in col.chunk_by(|a, b| a == b) {
                let end = pos + chunk.len();
                if let Some(&w) = chunk.first()
                    && w != 0
                {
                    runs.push((pos, end, (f32::from(w) * w_scale) * inv_scale));
                    if runs.len() > 8 {
                        break;
                    }
                }
                pos = end;
            }
            if runs.len() <= 8 {
                return Self::Runs(runs);
            }
            if let Some(&pat) = col.first_chunk::<4>()
                && col
                    .iter()
                    .enumerate()
                    .all(|(i, &w)| pat.get(i & 3) == Some(&w))
            {
                return Self::Periodic4(pat);
            }
            let lo = col.iter().position(|&v| v != 0).unwrap_or(col.len());
            let hi = col.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
            Self::Dense {
                lo,
                hi,
                weights: col.get(lo..hi).unwrap_or_default().to_vec(),
            }
        }

        #[inline]
        pub(super) fn eval<T: AsNative<u16>>(
            &self,
            tokens: &[T],
            lanes4: Option<[u32; 4]>,
            feat_mul: f32,
        ) -> f32 {
            match self {
                Self::Runs(runs) => runs.iter().fold(0.0f32, |a, &(s, e, sw)| {
                    tokens
                        .get(s..e)
                        .map_or(a, |seg| a + (sum_tokens(seg) as f32) * sw)
                }),
                Self::Periodic4(pat) => {
                    let l = lanes4.unwrap_or_else(|| sum_lanes4(tokens));
                    (pat.iter()
                        .zip(l)
                        .map(|(&p, s)| i64::from(p) * i64::from(s))
                        .sum::<i64>() as f32)
                        * feat_mul
                }
                Self::Dense { lo, hi, weights } => tokens
                    .get(*lo..*hi)
                    .map_or(0.0, |seg| (dot_dense_i16(seg, weights) as f32) * feat_mul),
            }
        }
    }

    struct TokenBranch {
        mean_mul: f32,
        feat_mul: f32,
        cols: Vec<QuantizedColumn>,
        needs_lanes4: bool,
    }

    impl TokenBranch {
        #[inline]
        fn eval_into<T: AsNative<u16>>(&self, tokens: &[T], out: &mut [f32]) -> usize {
            let (sum_u32, lanes4) = if self.needs_lanes4 {
                let l = sum_lanes4(tokens);
                (l.into_iter().fold(0u32, u32::wrapping_add), Some(l))
            } else {
                (sum_tokens(tokens), None)
            };
            if let Some(slot) = out.first_mut() {
                *slot = (sum_u32 as f32) * self.mean_mul;
            }
            for (dst, col) in out.iter_mut().skip(1).zip(&self.cols) {
                *dst = col.eval(tokens, lanes4, self.feat_mul);
            }
            1 + self.cols.len()
        }
    }

    enum LinearLayer {
        Sparse {
            entries: Vec<(u16, f32)>,
            offsets: Vec<usize>,
            bias: Vec<f32>,
        },
        Dense {
            weights: Vec<f32>,
            bias: Vec<f32>,
        },
    }

    impl LinearLayer {
        fn compile(w_rm: &[f32], in_dim: usize, out_dim: usize, bias: Vec<f32>) -> Option<Self> {
            if w_rm.len() != in_dim.checked_mul(out_dim)? || bias.len() != out_dim {
                return None;
            }
            let nnz = w_rm.iter().filter(|&&w| w != 0.0).count();
            if nnz.saturating_mul(10) > w_rm.len().saturating_mul(3)
                || u16::try_from(in_dim).is_err()
            {
                return Some(Self::Dense {
                    weights: w_rm.to_vec(),
                    bias,
                });
            }
            let (mut entries, mut offsets) =
                (Vec::with_capacity(nnz), Vec::with_capacity(out_dim + 1));
            offsets.push(0);
            for o in 0..out_dim {
                for i in 0..in_dim {
                    if let Some(&w) = w_rm.get(i * out_dim + o)
                        && w != 0.0
                    {
                        entries.push((u16::try_from(i).ok()?, w));
                    }
                }
                offsets.push(entries.len());
            }
            Some(Self::Sparse {
                entries,
                offsets,
                bias,
            })
        }

        #[inline]
        fn apply(&self, input: &[f32], out: &mut [f32]) {
            match self {
                Self::Sparse {
                    entries,
                    offsets,
                    bias,
                } => {
                    for ((dst, &b), wnd) in out.iter_mut().zip(bias).zip(offsets.windows(2)) {
                        let Some(&[s, e]) = wnd.get(0..2) else {
                            continue;
                        };
                        let acc = entries.get(s..e).map_or(0.0, |sl| {
                            sl.iter().fold(0.0f32, |a, &(i, w)| {
                                input.get(usize::from(i)).map_or(a, |&x| a + x * w)
                            })
                        });
                        *dst = acc + b;
                    }
                }
                Self::Dense { weights, bias } => {
                    out.fill(0.0);
                    for (&x, row) in input.iter().zip(weights.chunks_exact(bias.len())) {
                        for (dst, &w) in out.iter_mut().zip(row) {
                            *dst += x * w;
                        }
                    }
                    for (dst, &b) in out.iter_mut().zip(bias) {
                        *dst += b;
                    }
                }
            }
        }
    }

    struct MlpHead(LinearLayer, LinearLayer, usize);

    impl MlpHead {
        #[inline]
        fn eval(&self, input: &[f32]) -> [f32; NUM_CLASSES] {
            let mut h_buf = [0.0f32; MAX_STACK];
            let Some(h) = h_buf.get_mut(..self.2) else {
                return [0.0; NUM_CLASSES];
            };
            self.0.apply(input, h);
            for x in h.iter_mut() {
                *x = x.max(0.0);
            }
            let mut logits = [0.0f32; NUM_CLASSES];
            self.1.apply(h, &mut logits);
            logits
        }
    }

    fn nth(s: &[String], i: usize) -> Option<&str> {
        s.get(i).map(String::as_str)
    }
    fn io(v: &[ValueInfoProto], i: usize) -> Option<&str> {
        v.get(i).map(|x| x.name.as_str())
    }
    fn attr_i64(n: &NodeProto, key: &str) -> Option<i64> {
        n.get_attr_opt::<i64>(key).ok().flatten()
    }
    fn slice_of<D: Datum>(t: &Tensor) -> Option<&[D]> {
        t.try_as_plain_ram().ok()?.as_slice::<D>().ok()
    }
    fn finite_f32(t: &Tensor) -> Option<&[f32]> {
        slice_of::<f32>(t).filter(|s| s.iter().all(|x| x.is_finite()))
    }
    fn scalar_f32(t: &Tensor) -> Option<f32> {
        (t.len() == 1)
            .then(|| finite_f32(t)?.first().copied())
            .flatten()
    }
    fn tail_f32(t: &Tensor, n: usize) -> Option<Vec<f32>> {
        let (&last, lead) = t.shape().split_last()?;
        (last == n && lead.iter().all(|&d| d == 1)).then(|| finite_f32(t).map(<[f32]>::to_vec))?
    }
    fn tensor_q_i16(t: &Tensor) -> Option<Vec<i16>> {
        slice_of::<i8>(t)
            .map(|s| s.iter().map(|&v| i16::from(v)).collect())
            .or_else(|| slice_of::<u8>(t).map(|s| s.iter().map(|&v| i16::from(v)).collect()))
    }

    struct GraphView<'a> {
        graph: &'a GraphProto,
        inits: HashMap<&'a str, Tensor>,
        producers: HashMap<&'a str, usize>,
        consumed: Vec<bool>,
    }

    impl<'a> GraphView<'a> {
        fn new(graph: &'a GraphProto) -> Option<Self> {
            if !graph.sparse_initializer.is_empty() {
                return None;
            }
            let mut inits = HashMap::with_capacity(graph.initializer.len());
            for init in &graph.initializer {
                let t = load_tensor(&FopenDataResolver, init, None).ok()?;
                if init.name.is_empty() || inits.insert(init.name.as_str(), t).is_some() {
                    return None;
                }
            }
            let mut producers = HashMap::with_capacity(graph.node.len());
            for (idx, n) in graph.node.iter().enumerate() {
                let out = (n.output.len() == 1).then(|| nth(&n.output, 0)).flatten()?;
                if out.is_empty() || producers.insert(out, idx).is_some() {
                    return None;
                }
            }
            Some(Self {
                graph,
                inits,
                producers,
                consumed: vec![false; graph.node.len()],
            })
        }
        fn node(&mut self, name: &str, op: &str) -> Option<&'a NodeProto> {
            let &idx = self.producers.get(name)?;
            let n = self.graph.node.get(idx).filter(|n| n.op_type == op)?;
            if let Some(flag) = self.consumed.get_mut(idx) {
                *flag = true;
            }
            Some(n)
        }
        fn unary(&mut self, name: &str, op: &str) -> Option<&'a str> {
            let n = self.node(name, op)?;
            (n.attribute.is_empty() && n.input.len() == 1).then(|| nth(&n.input, 0))?
        }
        fn binary(&mut self, name: &str, op: &str) -> Option<(&'a str, &'a str)> {
            let n = self.node(name, op)?;
            (n.attribute.is_empty() && n.input.len() == 2)
                .then(|| Some((nth(&n.input, 0)?, nth(&n.input, 1)?)))?
        }
        fn binary_init(&mut self, name: &str, op: &str) -> Option<(&'a str, &'a str)> {
            let (a, b) = self.binary(name, op)?;
            if self.inits.contains_key(a) {
                Some((b, a))
            } else if self.inits.contains_key(b) {
                Some((a, b))
            } else {
                None
            }
        }
        fn resolve_q2d(&mut self, name: &str, rows: usize) -> Option<(usize, Vec<i16>, f32)> {
            let deq = self.node(name, "DequantizeLinear")?;
            if !deq.attribute.is_empty() || !(2..=3).contains(&deq.input.len()) {
                return None;
            }
            let wt = self.inits.get(nth(&deq.input, 0)?)?;
            let &[r, cols] = wt.shape() else { return None };
            if r != rows || cols == 0 {
                return None;
            }
            let scale = scalar_f32(self.inits.get(nth(&deq.input, 1)?)?)?;
            let zp = if let Some(zn) = nth(&deq.input, 2).filter(|s| !s.is_empty()) {
                let zt = self.inits.get(zn)?;
                (zt.datum_type() == wt.datum_type() && zt.len() == 1)
                    .then(|| tensor_q_i16(zt)?.first().copied())
                    .flatten()?
            } else {
                0i16
            };
            Some((
                cols,
                tensor_q_i16(wt)?.into_iter().map(|v| v - zp).collect(),
                scale,
            ))
        }
        fn resolve_f32_2d(&mut self, name: &str, rows: usize) -> Option<(usize, Vec<f32>)> {
            if let Some(t) = self.inits.get(name) {
                let &[r, c] = t.shape() else { return None };
                return (r == rows && c > 0).then(|| finite_f32(t).map(|s| (c, s.to_vec())))?;
            }
            let (cols, q, scale) = self.resolve_q2d(name, rows)?;
            Some((cols, q.into_iter().map(|v| f32::from(v) * scale).collect()))
        }
        fn mul_cast_f32(&mut self, name: &str, input: &str) -> Option<&'a str> {
            let (cast_name, scale_name) = self.binary_init(name, "Mul")?;
            let c = self.node(cast_name, "Cast")?;
            (c.input.len() == 1
                && nth(&c.input, 0) == Some(input)
                && c.attribute.len() == 1
                && attr_i64(c, "to") == Some(1))
            .then_some(scale_name)
        }
        fn tanh<const N: usize>(&mut self, name: &str, input: &str) -> Option<[f32; N]> {
            let pre = self.unary(name, "Tanh")?;
            let scale_name = self.mul_cast_f32(pre, input)?;
            let scale_t = self.inits.get(scale_name)?;
            let mut scale = [0.0f32; N];
            scale.copy_from_slice(&tail_f32(scale_t, N)?);
            Some(scale)
        }
        fn concat(&mut self, name: &str, axis: i64, len: usize) -> Option<&'a [String]> {
            let c = self.node(name, "Concat")?;
            (c.attribute.len() == 1 && attr_i64(c, "axis") == Some(axis) && c.input.len() == len)
                .then_some(c.input.as_slice())
        }
        fn reduce(
            &mut self,
            name: &str,
            op: &str,
            want_axis: i64,
            keepdims: i64,
        ) -> Option<&'a str> {
            const ATTRS: [&str; 3] = ["keepdims", "axes", "noop_with_empty_axes"];
            let n = self.node(name, op)?;
            if attr_i64(n, "keepdims").unwrap_or(1) != keepdims
                || !n.attribute.iter().all(|a| ATTRS.contains(&a.name.as_str()))
            {
                return None;
            }
            let ok = (n.input.len() == 1
                && n.get_attr_opt_slice::<i64>("axes").ok().flatten() == Some(&[want_axis]))
                || (n.input.len() == 2
                    && slice_of::<i64>(self.inits.get(nth(&n.input, 1)?)?) == Some(&[want_axis]));
            ok.then(|| nth(&n.input, 0))?
        }
        fn add_mm(&mut self, name: &str) -> Option<(&'a str, &'a str, &'a str)> {
            let (mm, bt) = self.binary_init(name, "Add")?;
            let (lhs, rhs) = self.binary(mm, "MatMul")?;
            Some((lhs, rhs, bt))
        }
        fn linear(
            &mut self,
            w_name: &str,
            b_name: &str,
            in_dim: usize,
            max_out: usize,
        ) -> Option<(usize, LinearLayer)> {
            let (out_dim, w) = self.resolve_f32_2d(w_name, in_dim)?;
            let bt = self.inits.get(b_name)?;
            (out_dim > 0 && out_dim <= max_out).then(|| {
                LinearLayer::compile(&w, in_dim, out_dim, tail_f32(bt, out_dim)?)
                    .map(|l| (out_dim, l))
            })?
        }
        fn relu_add_mm(&mut self, name: &str) -> Option<(&'a str, &'a str, &'a str)> {
            let pre = self.unary(name, "Relu")?;
            self.add_mm(pre)
        }
        fn mlp_spec(&mut self, out: &str) -> Option<(&'a str, [&'a str; 2], [&'a str; 2])> {
            let (relu, w2, b2) = self.add_mm(out)?;
            let (inp, w1, b1) = self.relu_add_mm(relu)?;
            Some((inp, [w1, w2], [b1, b2]))
        }
        fn build_mlp(&mut self, w: [&str; 2], b: [&str; 2], in_dim: usize) -> Option<MlpHead> {
            let (hid, l1) = self.linear(w[0], b[0], in_dim, MAX_STACK)?;
            let (out_c, l2) = self.linear(w[1], b[1], hid, NUM_CLASSES)?;
            (out_c == NUM_CLASSES).then_some(MlpHead(l1, l2, hid))
        }
        fn token_branch(
            &mut self,
            mean: &str,
            feat: &str,
            input: &str,
            seq: usize,
            axis: i64,
        ) -> Option<TokenBranch> {
            let norm = self.reduce(mean, "ReduceMean", axis, 1)?;
            let (mm_lhs, w_name) = self.binary(feat, "MatMul")?;
            if mm_lhs != norm {
                return None;
            }
            let inv_scale_name = self.mul_cast_f32(norm, input)?;
            let inv_scale = scalar_f32(self.inits.get(inv_scale_name)?)?;
            let (k_proj, q_i16, w_scale) = self.resolve_q2d(w_name, seq)?;
            if k_proj == 0 || k_proj > MAX_STACK {
                return None;
            }
            let cols: Vec<_> = (0..k_proj)
                .map(|c| {
                    let col: Vec<i16> = (0..seq)
                        .filter_map(|r| q_i16.get(r * k_proj + c).copied())
                        .collect();
                    (col.len() == seq).then(|| QuantizedColumn::compile(&col, w_scale, inv_scale))
                })
                .collect::<Option<_>>()?;
            let (mean_mul, feat_mul) = (inv_scale / (seq as f32), inv_scale * w_scale);
            (mean_mul.is_finite() && feat_mul.is_finite()).then(|| TokenBranch {
                mean_mul,
                feat_mul,
                needs_lanes4: cols
                    .iter()
                    .any(|c| matches!(c, QuantizedColumn::Periodic4(_))),
                cols,
            })
        }
    }

    pub(super) struct CompiledTierAPlan {
        cd: TokenBranch,
        tc: TokenBranch,
        meta_scale: [f32; TIER_A_META_LEN],
        head: MlpHead,
    }

    impl CompiledTierAPlan {
        pub(super) fn try_from_proto(proto: &ModelProto) -> Option<Self> {
            let g = proto.graph.as_ref()?;
            if g.input.len() != 3 || g.output.len() != 1 {
                return None;
            }
            let mut v = GraphView::new(g)?;
            let (cat_name, ws, bs) = v.mlp_spec(io(&g.output, 0)?)?;
            let cat = v.concat(cat_name, 1, 5)?;
            let cd = v.token_branch(
                nth(cat, 0)?,
                nth(cat, 1)?,
                io(&g.input, 0)?,
                TIER_A_CALLDATA_LEN,
                1,
            )?;
            let tc = v.token_branch(
                nth(cat, 2)?,
                nth(cat, 3)?,
                io(&g.input, 1)?,
                TIER_A_CODE_LEN,
                1,
            )?;
            let meta_scale = v.tanh::<TIER_A_META_LEN>(nth(cat, 4)?, io(&g.input, 2)?)?;
            let fused_dim = 2 + cd.cols.len() + tc.cols.len() + TIER_A_META_LEN;
            let head = (fused_dim <= MAX_FUSED_A).then(|| v.build_mlp(ws, bs, fused_dim))??;
            v.consumed.iter().all(|&c| c).then_some(Self {
                cd,
                tc,
                meta_scale,
                head,
            })
        }

        pub(super) fn run<T: AsNative<u16>, M: AsNative<i32>>(
            &self,
            cd: &[T; TIER_A_CALLDATA_LEN],
            tc: &[T; TIER_A_CODE_LEN],
            meta: &[M; TIER_A_META_LEN],
        ) -> [f32; NUM_CLASSES] {
            let mut buf = [0.0f32; MAX_FUSED_A];
            let Some(fused) =
                buf.get_mut(..2 + self.cd.cols.len() + self.tc.cols.len() + TIER_A_META_LEN)
            else {
                return [0.0; NUM_CLASSES];
            };
            let n1 = self.cd.eval_into(cd, fused);
            let n2 = fused.get_mut(n1..).map_or(0, |s| self.tc.eval_into(tc, s));
            if let Some(dst) = fused.get_mut(n1 + n2..n1 + n2 + TIER_A_META_LEN) {
                apply_tanh(meta, &self.meta_scale, dst);
            }
            self.head.eval(fused)
        }
    }

    pub(super) struct CompiledTierBPlan {
        fcd: TokenBranch,
        fm_scale: [f32; TIER_B_FRAME_META_LEN],
        frame_layer: LinearLayer,
        w_score: Vec<f32>,
        b_score: f32,
        sd_scale: [f32; TIER_B_STATE_DIFF_LEN],
        head: MlpHead,
    }

    impl CompiledTierBPlan {
        pub(super) fn try_from_proto(proto: &ModelProto) -> Option<Self> {
            let g = proto.graph.as_ref()?;
            if g.input.len() != 3 || g.output.len() != 2 {
                return None;
            }
            let mut v = GraphView::new(g)?;
            let rs = v.node(io(&g.output, 1)?, "Reshape")?;
            let want = [1i64, i64::try_from(TIER_B_MAX_FRAMES).ok()?];
            if rs.input.len() != 2
                || !rs
                    .attribute
                    .iter()
                    .all(|a| a.name == "allowzero" && a.i == 0)
                || slice_of::<i64>(v.inits.get(nth(&rs.input, 1)?)?) != Some(&want)
            {
                return None;
            }
            let pre_rs = nth(&rs.input, 0)?;
            let (sc_mm, b_score) = if let Some((m, b_name)) = v.binary_init(pre_rs, "Add") {
                (m, scalar_f32(v.inits.get(b_name)?)?)
            } else {
                (pre_rs, 0.0f32)
            };
            let (frame_h, w_score_name) = v.binary(sc_mm, "MatMul")?;
            let (fcat_name, w_frame, b_frame) = v.relu_add_mm(frame_h)?;
            let fcat = v.concat(fcat_name, 2, 3)?;
            let fcd = v.token_branch(
                nth(fcat, 0)?,
                nth(fcat, 1)?,
                io(&g.input, 0)?,
                TIER_B_FRAME_CALLDATA_LEN,
                2,
            )?;
            let fm_scale = v.tanh::<TIER_B_FRAME_META_LEN>(nth(fcat, 2)?, io(&g.input, 1)?)?;
            let frame_in = 1 + fcd.cols.len() + TIER_B_FRAME_META_LEN;
            let (h_frame, frame_layer) = (frame_in <= MAX_FRAME_IN)
                .then(|| v.linear(w_frame, b_frame, frame_in, MAX_STACK))??;
            let (sc_cols, w_score) = v.resolve_f32_2d(w_score_name, h_frame)?;
            if sc_cols != 1 || w_score.len() != h_frame {
                return None;
            }
            let (pcat_name, ws, bs) = v.mlp_spec(io(&g.output, 0)?)?;
            let fused_b = 2 * h_frame + TIER_B_STATE_DIFF_LEN;
            let head = (fused_b <= MAX_FUSED_B).then(|| v.build_mlp(ws, bs, fused_b))??;
            let pcat = v.concat(pcat_name, 1, 3)?;
            if v.reduce(nth(pcat, 0)?, "ReduceMax", 1, 0)? != frame_h
                || v.reduce(nth(pcat, 1)?, "ReduceMean", 1, 0)? != frame_h
            {
                return None;
            }
            let sd_scale = v.tanh::<TIER_B_STATE_DIFF_LEN>(nth(pcat, 2)?, io(&g.input, 2)?)?;
            v.consumed.iter().all(|&c| c).then_some(Self {
                fcd,
                fm_scale,
                frame_layer,
                w_score,
                b_score,
                sd_scale,
                head,
            })
        }

        pub(super) fn run<T: AsNative<u16>, M: AsNative<i32>>(
            &self,
            fcd: &[[T; TIER_B_FRAME_CALLDATA_LEN]; TIER_B_MAX_FRAMES],
            fm: &[[M; TIER_B_FRAME_META_LEN]; TIER_B_MAX_FRAMES],
            sd: &[M; TIER_B_STATE_DIFF_LEN],
        ) -> ([f32; NUM_CLASSES], [f32; TIER_B_MAX_FRAMES]) {
            let (h_frame, frame_in) = (
                self.w_score.len(),
                1 + self.fcd.cols.len() + TIER_B_FRAME_META_LEN,
            );
            let mut scores = [0.0f32; TIER_B_MAX_FRAMES];
            let (mut f_max, mut f_sum, mut prev_h) = (
                [f32::NEG_INFINITY; MAX_STACK],
                [0.0f32; MAX_STACK],
                [0.0f32; MAX_STACK],
            );
            let (mut prev_score, mut prev_frame) = (
                0.0f32,
                None::<(&[T; TIER_B_FRAME_CALLDATA_LEN], &[M; TIER_B_FRAME_META_LEN])>,
            );
            let (mut fin_buf, mut fh_buf) = ([0.0f32; MAX_FRAME_IN], [0.0f32; MAX_STACK]);

            for ((score_dst, frame_cd), frame_meta) in scores.iter_mut().zip(fcd).zip(fm) {
                if !prev_frame
                    .is_some_and(|(pcd, pfm)| pfm == frame_meta && tokens_eq(pcd, frame_cd))
                {
                    prev_frame = Some((frame_cd, frame_meta));
                    let (Some(fin), Some(fh)) =
                        (fin_buf.get_mut(..frame_in), fh_buf.get_mut(..h_frame))
                    else {
                        break;
                    };
                    let off = self.fcd.eval_into(frame_cd, fin);
                    if let Some(dst) = fin.get_mut(off..off + TIER_B_FRAME_META_LEN) {
                        apply_tanh(frame_meta, &self.fm_scale, dst);
                    }
                    self.frame_layer.apply(fin, fh);
                    let mut sc = 0.0f32;
                    for ((&val, &ws), ph) in fh.iter().zip(&self.w_score).zip(&mut prev_h) {
                        *ph = val.max(0.0);
                        sc += *ph * ws;
                    }
                    prev_score = sc + self.b_score;
                }
                *score_dst = prev_score;
                for ((mx, sm), &ph) in f_max.iter_mut().zip(&mut f_sum).zip(&prev_h).take(h_frame) {
                    *mx = mx.max(ph);
                    *sm += ph;
                }
            }

            let mut fused_buf = [0.0f32; MAX_FUSED_B];
            let Some(fused) = fused_buf.get_mut(..2 * h_frame + TIER_B_STATE_DIFF_LEN) else {
                return ([0.0; NUM_CLASSES], scores);
            };
            let inv = 1.0f32 / (TIER_B_MAX_FRAMES as f32);
            let (max_dst, rest) = fused.split_at_mut(h_frame);
            let (mean_dst, sd_dst) = rest.split_at_mut(h_frame);
            for ((md, av), (&mx, &sm)) in max_dst
                .iter_mut()
                .zip(mean_dst)
                .zip(f_max.iter().zip(&f_sum))
            {
                *md = mx;
                *av = sm * inv;
            }
            apply_tanh(sd, &self.sd_scale, sd_dst);
            (self.head.eval(fused), scores)
        }
    }
}

#[cfg(all(test, not(any(feature = "ort-backend", feature = "ort-dynamic"))))]
mod tests {
    use std::path::PathBuf;

    use super::compiled_plan::{
        CompiledTierAPlan, CompiledTierBPlan, QuantizedColumn, exact_tanh_f32,
    };
    use super::*;
    use crate::manifest::load_and_verify_manifest;
    use crate::wire::{
        access_tier_a_batch_request, access_tier_a_request, access_tier_b_request,
        dual_window_encode_into,
    };

    fn repo_manifest_bundle() -> Result<VerifiedManifestBundle, Box<dyn std::error::Error>> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .ok_or("repo root")?
            .to_path_buf();
        Ok(load_and_verify_manifest(
            &repo_root.join("models/manifest.toml"),
            &repo_root,
        )?)
    }

    #[test]
    fn exact_tanh_f32_matches_std_bit_for_bit_across_boundaries() {
        let probes: [f32; 22] = [
            0.0,
            -0.0,
            f32::MIN_POSITIVE,
            -f32::MIN_POSITIVE,
            1e-6,
            -1e-6,
            0.5,
            -0.5,
            1.92,
            -1.92,
            8.9,
            -8.9,
            9.0,
            -9.0,
            9.4999,
            -9.4999,
            9.5,
            -9.5,
            100.0,
            -100.0,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ];
        for x in probes {
            assert_eq!(
                exact_tanh_f32(x).to_bits(),
                x.tanh().to_bits(),
                "exact_tanh_f32 bit mismatch at {x}"
            );
        }
        assert!(exact_tanh_f32(f32::NAN).is_nan());
    }

    #[test]
    fn quantized_column_variants_match_exact_reference_including_u16_max() {
        let inv = 1.0f32 / 256.0f32;
        let w_scale = 0.003_921_569_f32;
        let feat_mul = inv * w_scale;

        let mut tokens_small = [0u16; 512];
        let mut tokens_large = [0u16; 512];
        for (i, (s, l)) in tokens_small
            .iter_mut()
            .zip(tokens_large.iter_mut())
            .enumerate()
        {
            *s = u16::try_from((i * 17) % 258).unwrap_or(0);
            *l = if i % 7 == 0 {
                u16::MAX
            } else {
                u16::try_from((i * 131) % 60_000).unwrap_or(0)
            };
        }

        let col_zero = vec![0i16; 512];
        let mut col_runs = vec![0i16; 512];
        for slot in col_runs.iter_mut().take(128) {
            *slot = 127;
        }
        for slot in col_runs.iter_mut().skip(200).take(100) {
            *slot = -63;
        }
        let col_periodic: Vec<i16> = (0..512)
            .map(|i| match i & 3 {
                0 => 63,
                1 => -32,
                2 => 15,
                _ => -127,
            })
            .collect();
        let col_dense: Vec<i16> = (0..512)
            .map(|i| i16::try_from((i * 29) % 255).unwrap_or(0) - 127)
            .collect();

        for col in [&col_zero, &col_runs, &col_periodic, &col_dense] {
            let compiled = QuantizedColumn::compile(col, w_scale, inv);
            for tokens in [&tokens_small, &tokens_large] {
                let got = compiled.eval(tokens, None, feat_mul);
                let ref_f64: f64 = tokens
                    .iter()
                    .zip(col.iter())
                    .map(|(&t, &w)| {
                        (f64::from(t) * f64::from(inv)) * (f64::from(w) * f64::from(w_scale))
                    })
                    .sum();
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "test reference downcasts f64 to f32"
                )]
                let ref_exact = ref_f64 as f32;
                let tol = ref_exact.abs().max(1.0) * 1e-5;
                assert!(
                    (got - ref_exact).abs() <= tol,
                    "QuantizedColumn mismatch: got={got}, ref={ref_exact}"
                );
            }
        }
    }

    #[test]
    fn compiled_tier_a_matches_tract_zero_bps_across_golden_extreme_and_batches()
    -> Result<(), Box<dyn std::error::Error>> {
        let bundle = repo_manifest_bundle()?;
        let runtime = InferenceRuntime::from_verified_manifest(&bundle)?;
        assert!(runtime.tract.compiled_a.is_some());

        let mut reqs: Vec<TierAInferenceRequest> = bundle
            .golden_vectors
            .tier_a
            .iter()
            .map(|gv| Ok(*gv.to_request()?))
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;

        for case in 0u8..16 {
            let mut req = TierAInferenceRequest::boxed_empty();
            let raw_cd: Vec<u8> = (0..1500usize)
                .map(|i| u8::try_from((i.wrapping_mul(usize::from(case) + 3)) & 0xFF).unwrap_or(0))
                .collect();
            let raw_tc: Vec<u8> = (0..3000usize)
                .map(|i| u8::try_from((i.wrapping_mul(usize::from(case) + 7)) & 0xFF).unwrap_or(0))
                .collect();
            dual_window_encode_into(&raw_cd, 768, &mut req.calldata_tokens);
            dual_window_encode_into(&raw_tc, 1536, &mut req.target_code_tokens);
            for (idx, slot) in req.tier_a_meta.iter_mut().enumerate() {
                *slot = match (case % 4, idx % 3) {
                    (0, _) => 0,
                    (1, 0) => i32::MAX,
                    (1, 1) => i32::MIN,
                    (2, _) => 10_000,
                    _ => i32::from(case) * 37 - 100,
                };
            }
            reqs.push(*req);
        }

        let mut rng = 0xfeed_face_cafe_beef_u64;
        let mut next_u64 = || {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            rng
        };
        for _ in 0..100 {
            let mut req = TierAInferenceRequest::boxed_empty();
            for t in &mut req.calldata_tokens {
                *t = u16::try_from(next_u64() % 258).unwrap_or(0);
            }
            for t in &mut req.target_code_tokens {
                *t = u16::try_from(next_u64() % 258).unwrap_or(0);
            }
            for m in &mut req.tier_a_meta {
                *m = i32::try_from((next_u64() % 20_000).cast_signed() - 10_000).unwrap_or(0);
            }
            reqs.push(*req);
        }

        for req in &reqs {
            let tract_v = runtime.infer_tier_a_tract(req)?;
            let owned_v = runtime.infer_tier_a(req)?;
            let rkyv_bytes = req.to_rkyv_bytes()?;
            let arch_v = runtime.infer_tier_a_archived(access_tier_a_request(&rkyv_bytes)?)?;
            assert_eq!(owned_v.class_probs_bps, tract_v.class_probs_bps);
            assert_eq!(owned_v.uncertainty_bps, tract_v.uncertainty_bps);
            assert_eq!(arch_v.class_probs_bps, tract_v.class_probs_bps);
            assert_eq!(arch_v.uncertainty_bps, tract_v.uncertainty_bps);
        }

        for bs in [1usize, 3, 4, 7, 8, 16, 17, 32] {
            let batch_req = TierABatchInferenceRequest {
                requests: (0..bs)
                    .filter_map(|i| reqs.get(i % reqs.len()).cloned())
                    .collect(),
            };
            let owned_batch = runtime.infer_tier_a_batch(&batch_req)?;
            let batch_bytes = batch_req.to_rkyv_bytes()?;
            let arch_batch =
                runtime.infer_tier_a_batch_archived(access_tier_a_batch_request(&batch_bytes)?)?;
            assert_eq!(owned_batch.verdicts.len(), bs);
            assert_eq!(arch_batch.verdicts.len(), bs);
            for (idx, (ov, av)) in owned_batch
                .verdicts
                .iter()
                .zip(arch_batch.verdicts.iter())
                .enumerate()
            {
                let Some(src) = batch_req.requests.get(idx) else {
                    return Err("missing batch src".into());
                };
                let tv = runtime.infer_tier_a_tract(src)?;
                assert_eq!(ov.class_probs_bps, tv.class_probs_bps);
                assert_eq!(av.class_probs_bps, tv.class_probs_bps);
                assert_eq!(ov.uncertainty_bps, tv.uncertainty_bps);
                assert_eq!(av.uncertainty_bps, tv.uncertainty_bps);
            }
        }
        Ok(())
    }

    #[test]
    fn compiled_tier_b_matches_tract_zero_bps_across_golden_dense_and_sparse()
    -> Result<(), Box<dyn std::error::Error>> {
        let bundle = repo_manifest_bundle()?;
        let runtime = InferenceRuntime::from_verified_manifest(&bundle)?;
        assert!(runtime.tract.compiled_b.is_some());

        let mut reqs: Vec<TierBInferenceRequest> = bundle
            .golden_vectors
            .tier_b
            .iter()
            .map(|gv| Ok(*gv.to_request()?))
            .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;

        let mut rng = 0x1234_5678_9abc_def0_u64;
        let mut next_u64 = || {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            rng
        };
        for idx in 0..60usize {
            let mut req = TierBInferenceRequest::boxed_empty();
            let active_frames = if idx % 2 == 0 {
                TIER_B_MAX_FRAMES
            } else {
                (idx % 7) + 1
            };
            for f in 0..active_frames {
                if let Some(cd) = req.frame_calldata_tokens.get_mut(f) {
                    for t in cd.iter_mut() {
                        *t = u16::try_from(next_u64() % 258).unwrap_or(0);
                    }
                }
                if let Some(fm) = req.frame_meta.get_mut(f) {
                    for m in fm.iter_mut() {
                        *m = i32::try_from((next_u64() % 20_000).cast_signed() - 10_000)
                            .unwrap_or(0);
                    }
                }
            }
            for s in &mut req.state_diff_features {
                *s = i32::try_from((next_u64() % 20_000).cast_signed() - 10_000).unwrap_or(0);
            }
            reqs.push(*req);
        }

        for req in &reqs {
            let tract_v = runtime.infer_tier_b_tract(req)?;
            let owned_v = runtime.infer_tier_b(req)?;
            let rkyv_bytes = req.to_rkyv_bytes()?;
            let arch_v = runtime.infer_tier_b_archived(access_tier_b_request(&rkyv_bytes)?)?;
            assert_eq!(owned_v.class_probs_bps, tract_v.class_probs_bps);
            assert_eq!(owned_v.uncertainty_bps, tract_v.uncertainty_bps);
            assert_eq!(owned_v.top_frame_indices, tract_v.top_frame_indices);
            assert_eq!(arch_v.class_probs_bps, tract_v.class_probs_bps);
            assert_eq!(arch_v.uncertainty_bps, tract_v.uncertainty_bps);
            assert_eq!(arch_v.top_frame_indices, tract_v.top_frame_indices);
        }
        Ok(())
    }

    #[test]
    fn compiled_plan_extractor_fails_closed_on_extra_or_empty_graphs()
    -> Result<(), Box<dyn std::error::Error>> {
        let empty = tract_onnx::pb::ModelProto::default();
        assert!(CompiledTierAPlan::try_from_proto(&empty).is_none());
        assert!(CompiledTierBPlan::try_from_proto(&empty).is_none());

        let bundle = repo_manifest_bundle()?;
        let mut cur_a = Cursor::new(&bundle.tier_a.onnx_bytes);
        let mut proto_a = tract_onnx::onnx().proto_model_for_read(&mut cur_a)?;
        if let Some(ref mut g) = proto_a.graph {
            g.node.push(tract_onnx::pb::NodeProto {
                op_type: "Identity".to_owned(),
                input: vec!["class_logits".to_owned()],
                output: vec!["extra_unused".to_owned()],
                ..tract_onnx::pb::NodeProto::default()
            });
        }
        assert!(
            CompiledTierAPlan::try_from_proto(&proto_a).is_none(),
            "extra unconsumed ONNX node must fail closed to None fallback"
        );
        Ok(())
    }

    #[test]
    fn lazy_tract_defers_cold_startup_and_falls_back_cleanly_on_drift_or_verifier_calls()
    -> Result<(), Box<dyn std::error::Error>> {
        let bundle = repo_manifest_bundle()?;
        let runtime = InferenceRuntime::from_verified_manifest(&bundle)?;

        // 1. Clean 0-bps verified startup leaves both heavy `tract` plans uninitialized.
        assert!(runtime.tract.compiled_a.is_some());
        assert!(runtime.tract.compiled_b.is_some());
        assert!(!runtime.tract.pre_exec.is_initialized());
        assert!(!runtime.tract.deep_trace.is_initialized());
        assert_eq!(runtime.startup_report().max_tract_golden_drift_bps, 0);

        // 2. Live compiled inference still leaves `tract` plans uninitialized.
        let req_a = bundle
            .golden_vectors
            .tier_a
            .first()
            .ok_or("missing tier_a[0]")?
            .to_request()?;
        let req_b = bundle
            .golden_vectors
            .tier_b
            .first()
            .ok_or("missing tier_b[0]")?
            .to_request()?;
        let pre_exec_compiled = runtime.infer_tier_a(&req_a)?;
        let deep_trace_compiled = runtime.infer_tier_b(&req_b)?;
        assert!(!runtime.tract.pre_exec.is_initialized());
        assert!(!runtime.tract.deep_trace.is_initialized());

        // 3. Explicit verifier calls lazily initialize `tract` and match compiled verdicts 0-bps.
        let pre_exec_tract = runtime.infer_tier_a_tract(&req_a)?;
        let deep_trace_tract = runtime.infer_tier_b_tract(&req_b)?;
        assert!(runtime.tract.pre_exec.is_initialized());
        assert!(runtime.tract.deep_trace.is_initialized());
        assert_eq!(
            pre_exec_compiled.class_probs_bps,
            pre_exec_tract.class_probs_bps
        );
        assert_eq!(
            pre_exec_compiled.uncertainty_bps,
            pre_exec_tract.uncertainty_bps
        );
        assert_eq!(
            deep_trace_compiled.class_probs_bps,
            deep_trace_tract.class_probs_bps
        );
        assert_eq!(
            deep_trace_compiled.uncertainty_bps,
            deep_trace_tract.uncertainty_bps
        );
        assert_eq!(
            deep_trace_compiled.top_frame_indices,
            deep_trace_tract.top_frame_indices
        );

        // 4. Small in-tolerance golden drift (1 bps <= tol) falls back to `tract` and reports
        //    exact `max_tract_golden_drift_bps == 1` while keeping compiled execution active.
        let mut slight_drift = bundle.clone();
        if let Some(gv) = slight_drift.golden_vectors.tier_a.first_mut() {
            gv.expected_class_probs_bps[0] = gv.expected_class_probs_bps[0].saturating_sub(1);
            gv.expected_class_probs_bps[1] = gv.expected_class_probs_bps[1].saturating_add(1);
        }
        let drifted_rt = InferenceRuntime::from_verified_manifest(&slight_drift)?;
        assert!(drifted_rt.tract.pre_exec.is_initialized());
        assert!(!drifted_rt.tract.deep_trace.is_initialized());
        assert_eq!(drifted_rt.startup_report().max_tract_golden_drift_bps, 1);
        assert!(drifted_rt.tract.compiled_a.is_some());

        // 5. Out-of-tolerance golden drift fails closed via `tract` with exact ManifestMismatch.
        let mut bad_drift = bundle.clone();
        if let Some(gv) = bad_drift.golden_vectors.tier_b.first_mut() {
            gv.expected_top_frame_indices = [31, 30, 29, 28];
        }
        assert!(matches!(
            InferenceRuntime::from_verified_manifest(&bad_drift),
            Err(SidecarError::ManifestMismatch(_))
        ));

        // 6. Empty golden suite still validates the model against `tract` rather than skipping.
        let mut empty_golden = bundle;
        empty_golden.golden_vectors.tier_a.clear();
        let empty_rt = InferenceRuntime::from_verified_manifest(&empty_golden)?;
        assert!(empty_rt.tract.pre_exec.is_initialized());
        assert!(!empty_rt.tract.deep_trace.is_initialized());

        Ok(())
    }
}
