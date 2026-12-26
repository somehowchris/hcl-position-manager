//! Zero-dependency, zero-`dyn` atomic Prometheus `text/plain; version=0.0.4` telemetry
//! (`SPEC-09 §4.7`).

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Canonical Prometheus exposition MIME type (`text/plain; version=0.0.4; charset=utf-8`).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Exact worst-case exposition capacity (all 17 `u64` series at `u64::MAX` and all 3 `i64` gauges
/// at `i64::MAX` produce 3,625 bytes), rounded to a 64-byte boundary so [`ApiMetrics::render_prometheus`]
/// completes in a single heap allocation with zero reallocations across the full counter domain.
const PROMETHEUS_INITIAL_CAPACITY: usize = 3_648;

/// Two-digit ASCII decimal lookup table (`"00"`, `"01"`, ..., `"99"`).
const DEC_DIGITS_LUT: [u8; 200] = *b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Static `# HELP` / `# TYPE` / metric name prefixes for the 20 exported Prometheus series.
///
/// Ordering matches [`ApiMetrics::render_prometheus`] one-for-one so the exposition body is
/// emitted directly into a single pre-sized buffer without `core::fmt` dispatch.
const PROMETHEUS_PREFIXES: [&str; 20] = [
    "# HELP hpm_http_requests_total Total HTTP requests handled by hpm-api.\n\
     # TYPE hpm_http_requests_total counter\n\
     hpm_http_requests_total ",
    "\n# HELP hpm_http_request_errors_total Total HTTP 4xx/5xx error responses returned.\n\
     # TYPE hpm_http_request_errors_total counter\n\
     hpm_http_request_errors_total ",
    "\n# HELP hpm_http_in_flight_requests Current active in-flight HTTP requests.\n\
     # TYPE hpm_http_in_flight_requests gauge\n\
     hpm_http_in_flight_requests ",
    "\n# HELP hpm_hcl_check_duration_seconds Cumulative Stage-1 HCL compile duration in seconds.\n\
     # TYPE hpm_hcl_check_duration_seconds counter\n\
     hpm_hcl_check_duration_seconds ",
    "\n# HELP hpm_hcl_compile_requests_total Total HCL compilation requests processed.\n\
     # TYPE hpm_hcl_compile_requests_total counter\n\
     hpm_hcl_compile_requests_total ",
    "\n# HELP hpm_convex_solve_duration_seconds Cumulative plan and convex routing duration in seconds.\n\
     # TYPE hpm_convex_solve_duration_seconds counter\n\
     hpm_convex_solve_duration_seconds ",
    "\n# HELP hpm_plan_requests_total Total DAG planning requests processed.\n\
     # TYPE hpm_plan_requests_total counter\n\
     hpm_plan_requests_total ",
    "\n# HELP hpm_revm_sim_duration_seconds Cumulative local REVM 43 simulation duration in seconds.\n\
     # TYPE hpm_revm_sim_duration_seconds counter\n\
     hpm_revm_sim_duration_seconds ",
    "\n# HELP hpm_revm_sim_requests_total Total local REVM 43 simulation requests processed.\n\
     # TYPE hpm_revm_sim_requests_total counter\n\
     hpm_revm_sim_requests_total ",
    "\n# HELP hpm_history_backfill_duration_seconds Cumulative RPC-only historical wallet analysis duration in seconds.\n\
     # TYPE hpm_history_backfill_duration_seconds counter\n\
     hpm_history_backfill_duration_seconds ",
    "\n# HELP hpm_history_analyze_requests_total Total historical wallet analysis requests processed.\n\
     # TYPE hpm_history_analyze_requests_total counter\n\
     hpm_history_analyze_requests_total ",
    "\n# HELP hpm_erpc_requests_total Total upstream eRPC probe requests initiated by hpm-api.\n\
     # TYPE hpm_erpc_requests_total counter\n\
     hpm_erpc_requests_total ",
    "\n# HELP hpm_risk_guard_blocks_total Total plans or simulations blocked by scam/drain or invariant guards.\n\
     # TYPE hpm_risk_guard_blocks_total counter\n\
     hpm_risk_guard_blocks_total ",
    "\n# HELP hpm_zero_custody_rejections_total Total requests rejected for supplying forbidden secret/key fields (INV-CLI-06).\n\
     # TYPE hpm_zero_custody_rejections_total counter\n\
     hpm_zero_custody_rejections_total ",
    "\n# HELP hpm_inefficiency_spread_bps Last observed dual-valuation inefficiency spread in basis points.\n\
     # TYPE hpm_inefficiency_spread_bps gauge\n\
     hpm_inefficiency_spread_bps ",
    "\n# HELP hpm_sse_events_published_total Total SSE events published into the ring buffer.\n\
     # TYPE hpm_sse_events_published_total counter\n\
     hpm_sse_events_published_total ",
    "\n# HELP hpm_sse_active_clients Active SSE client connections.\n\
     # TYPE hpm_sse_active_clients gauge\n\
     hpm_sse_active_clients ",
    "\n# HELP hpm_ws_active_clients Active WebSocket telemetry connections.\n\
     # TYPE hpm_ws_active_clients gauge\n\
     hpm_ws_active_clients ",
    "\n# HELP hpm_otlp_spans_exported_total Total HTTP spans exported via OTLP/HTTP JSON.\n\
     # TYPE hpm_otlp_spans_exported_total counter\n\
     hpm_otlp_spans_exported_total ",
    "\n# HELP hpm_otlp_export_failures_total Total OTLP/HTTP span export failures.\n\
     # TYPE hpm_otlp_export_failures_total counter\n\
     hpm_otlp_export_failures_total ",
];

/// Internal value formatting tag for [`ApiMetrics::render_prometheus`].
#[derive(Clone, Copy)]
enum MetricValue {
    /// Base-10 unsigned integer counter or clamped non-negative gauge.
    Int(u64),
    /// Fixed-point microseconds formatted as decimal seconds (`"{whole}.{frac:06}"`).
    Micros(u64),
}

/// Lock-free atomic metrics registry for `hpm-api`.
///
/// Every counter and gauge uses relaxed/acq-rel atomics — zero heap allocation on increment,
/// zero mutex contention, zero `dyn` trait objects, zero floats.
#[derive(Debug, Default)]
pub struct ApiMetrics {
    http_requests_total: AtomicU64,
    http_request_errors_total: AtomicU64,
    http_in_flight_requests: AtomicI64,
    hcl_compile_requests_total: AtomicU64,
    hcl_compile_duration_micros_sum: AtomicU64,
    plan_requests_total: AtomicU64,
    plan_duration_micros_sum: AtomicU64,
    revm_sim_requests_total: AtomicU64,
    revm_sim_duration_micros_sum: AtomicU64,
    history_analyze_requests_total: AtomicU64,
    history_analyze_duration_micros_sum: AtomicU64,
    erpc_requests_total: AtomicU64,
    risk_guard_blocks_total: AtomicU64,
    zero_custody_rejections_total: AtomicU64,
    inefficiency_spread_bps_last: AtomicU64,
    sse_events_published_total: AtomicU64,
    sse_active_clients: AtomicI64,
    ws_active_clients: AtomicI64,
    otlp_spans_exported_total: AtomicU64,
    otlp_export_failures_total: AtomicU64,
}

/// Outcome of safety/drain guards for Prometheus telemetry (avoids bool parameters).
#[expect(
    clippy::exhaustive_enums,
    reason = "closed 2-variant guard outcome classification for metrics"
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SimGuardOutcome {
    /// Simulation passed all guards cleanly.
    Passed,
    /// Simulation was blocked by a scam/drain or invariant guard.
    Blocked,
}

impl ApiMetrics {
    /// Creates a zero-initialized [`ApiMetrics`] registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks the start of an HTTP request (increments in-flight gauge).
    pub fn on_request_start(&self) {
        self.http_in_flight_requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrements the in-flight HTTP request gauge (called from RAII drop guards so cancelled or
    /// disconnected requests never leak the gauge).
    pub fn dec_in_flight(&self) {
        self.http_in_flight_requests.fetch_sub(1, Ordering::Relaxed);
    }

    /// Records completion status counters for an HTTP request without adjusting in-flight gauge.
    pub fn record_request_completed(&self, status_code: u16) {
        self.http_requests_total.fetch_add(1, Ordering::Relaxed);
        if status_code >= 400 {
            self.http_request_errors_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Marks completion of an HTTP request, recording error counter when `status >= 400`.
    pub fn on_request_end(&self, status_code: u16) {
        self.dec_in_flight();
        self.record_request_completed(status_code);
    }

    /// Records a `/v1/compile` operation and its elapsed microseconds.
    pub fn record_hcl_compile(&self, elapsed_micros: u64) {
        self.hcl_compile_requests_total
            .fetch_add(1, Ordering::Relaxed);
        self.hcl_compile_duration_micros_sum
            .fetch_add(elapsed_micros, Ordering::Relaxed);
    }

    /// Records a `/v1/plan` operation and its elapsed microseconds.
    pub fn record_plan(&self, elapsed_micros: u64) {
        self.plan_requests_total.fetch_add(1, Ordering::Relaxed);
        self.plan_duration_micros_sum
            .fetch_add(elapsed_micros, Ordering::Relaxed);
    }

    /// Records a `/v1/simulate` operation and its elapsed microseconds.
    pub fn record_revm_sim(
        &self,
        elapsed_micros: u64,
        spread_bps: Option<u32>,
        guard_outcome: SimGuardOutcome,
    ) {
        self.revm_sim_requests_total.fetch_add(1, Ordering::Relaxed);
        self.revm_sim_duration_micros_sum
            .fetch_add(elapsed_micros, Ordering::Relaxed);
        if let Some(bps) = spread_bps {
            self.inefficiency_spread_bps_last
                .store(u64::from(bps), Ordering::Relaxed);
        }
        if guard_outcome == SimGuardOutcome::Blocked {
            self.risk_guard_blocks_total.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a `/v1/analyze` historical wallet reconstruction operation.
    pub fn record_history_analyze(&self, elapsed_micros: u64) {
        self.history_analyze_requests_total
            .fetch_add(1, Ordering::Relaxed);
        self.history_analyze_duration_micros_sum
            .fetch_add(elapsed_micros, Ordering::Relaxed);
    }

    /// Increments the eRPC upstream request counter.
    pub fn record_erpc_request(&self) {
        self.erpc_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the risk-guard block counter.
    pub fn record_risk_guard_block(&self) {
        self.risk_guard_blocks_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the zero-custody (`INV-CLI-06`) rejection counter.
    pub fn record_zero_custody_rejection(&self) {
        self.zero_custody_rejections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the SSE event publication counter.
    pub fn record_sse_event_published(&self) {
        self.sse_events_published_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Adjusts the active SSE subscriber gauge by `+1` or `-1`.
    pub fn adjust_sse_clients(&self, delta: i64) {
        self.sse_active_clients.fetch_add(delta, Ordering::Relaxed);
    }

    /// Adjusts the active WebSocket client gauge by `+1` or `-1`.
    pub fn adjust_ws_clients(&self, delta: i64) {
        self.ws_active_clients.fetch_add(delta, Ordering::Relaxed);
    }

    /// Records successfully exported OTLP spans.
    pub fn record_otlp_exported(&self, span_count: u64) {
        self.otlp_spans_exported_total
            .fetch_add(span_count, Ordering::Relaxed);
    }

    /// Records a failed OTLP export attempt.
    pub fn record_otlp_failure(&self) {
        self.otlp_export_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Returns the total HTTP requests served so far.
    #[must_use]
    pub fn http_requests_total(&self) -> u64 {
        self.http_requests_total.load(Ordering::Relaxed)
    }

    /// Returns the total zero-custody secret rejections so far.
    #[must_use]
    pub fn zero_custody_rejections_total(&self) -> u64 {
        self.zero_custody_rejections_total.load(Ordering::Relaxed)
    }

    /// Renders all metrics in canonical Prometheus `text/plain; version=0.0.4` exposition format.
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let values: [MetricValue; 20] = [
            MetricValue::Int(self.http_requests_total.load(Ordering::Relaxed)),
            MetricValue::Int(self.http_request_errors_total.load(Ordering::Relaxed)),
            MetricValue::Int(
                self.http_in_flight_requests
                    .load(Ordering::Relaxed)
                    .max(0)
                    .unsigned_abs(),
            ),
            MetricValue::Micros(self.hcl_compile_duration_micros_sum.load(Ordering::Relaxed)),
            MetricValue::Int(self.hcl_compile_requests_total.load(Ordering::Relaxed)),
            MetricValue::Micros(self.plan_duration_micros_sum.load(Ordering::Relaxed)),
            MetricValue::Int(self.plan_requests_total.load(Ordering::Relaxed)),
            MetricValue::Micros(self.revm_sim_duration_micros_sum.load(Ordering::Relaxed)),
            MetricValue::Int(self.revm_sim_requests_total.load(Ordering::Relaxed)),
            MetricValue::Micros(
                self.history_analyze_duration_micros_sum
                    .load(Ordering::Relaxed),
            ),
            MetricValue::Int(self.history_analyze_requests_total.load(Ordering::Relaxed)),
            MetricValue::Int(self.erpc_requests_total.load(Ordering::Relaxed)),
            MetricValue::Int(self.risk_guard_blocks_total.load(Ordering::Relaxed)),
            MetricValue::Int(self.zero_custody_rejections_total.load(Ordering::Relaxed)),
            MetricValue::Int(self.inefficiency_spread_bps_last.load(Ordering::Relaxed)),
            MetricValue::Int(self.sse_events_published_total.load(Ordering::Relaxed)),
            MetricValue::Int(
                self.sse_active_clients
                    .load(Ordering::Relaxed)
                    .max(0)
                    .unsigned_abs(),
            ),
            MetricValue::Int(
                self.ws_active_clients
                    .load(Ordering::Relaxed)
                    .max(0)
                    .unsigned_abs(),
            ),
            MetricValue::Int(self.otlp_spans_exported_total.load(Ordering::Relaxed)),
            MetricValue::Int(self.otlp_export_failures_total.load(Ordering::Relaxed)),
        ];

        let mut out = String::with_capacity(PROMETHEUS_INITIAL_CAPACITY);
        for (prefix, value) in PROMETHEUS_PREFIXES.iter().zip(values) {
            out.push_str(prefix);
            match value {
                MetricValue::Int(v) => push_u64(&mut out, v),
                MetricValue::Micros(us) => push_micros_as_decimal_secs(&mut out, us),
            }
        }
        out.push('\n');
        out
    }
}

/// Appends a base-10 unsigned 64-bit integer directly into `out` via a 20-byte stack buffer
/// (zero heap allocations, zero `core::fmt`, zero `unsafe`).
#[inline]
fn push_u64(out: &mut String, mut value: u64) {
    if value < 10 {
        out.push(char::from(
            b'0'.wrapping_add(u8::try_from(value).unwrap_or(0)),
        ));
        return;
    }

    let mut buf = [0u8; 20];
    let mut pos = buf.len();
    while value >= 100 {
        let rem = usize::try_from(value % 100).unwrap_or(0);
        value /= 100;
        let lut_idx = rem.saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }

    if value >= 10 {
        let lut_idx = usize::try_from(value).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            buf.get_mut(pos..pos.saturating_add(2)),
            DEC_DIGITS_LUT.get(lut_idx..lut_idx.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        pos = pos.saturating_sub(1);
        if let Some(slot) = buf.get_mut(pos) {
            *slot = b'0'.wrapping_add(u8::try_from(value).unwrap_or(0));
        }
    }

    if let Some(slice) = buf.get(pos..)
        && let Ok(digits) = core::str::from_utf8(slice)
    {
        out.push_str(digits);
    }
}

/// Appends integer microseconds as exact base-10 decimal seconds (`"{whole}.{frac:06}"`) directly
/// into `out` via stack buffers (zero heap allocations, zero `f64`, zero `core::fmt`).
#[inline]
fn push_micros_as_decimal_secs(out: &mut String, micros: u64) {
    let whole = micros / 1_000_000;
    let frac = u32::try_from(micros % 1_000_000).unwrap_or(0);
    push_u64(out, whole);

    let d0 = u8::try_from(frac / 100_000).unwrap_or(0);
    let r0 = frac % 100_000;
    let d1 = u8::try_from(r0 / 10_000).unwrap_or(0);
    let r1 = r0 % 10_000;
    let d2 = u8::try_from(r1 / 1_000).unwrap_or(0);
    let r2 = r1 % 1_000;
    let d3 = u8::try_from(r2 / 100).unwrap_or(0);
    let r3 = r2 % 100;
    let d4 = u8::try_from(r3 / 10).unwrap_or(0);
    let d5 = u8::try_from(r3 % 10).unwrap_or(0);
    let frac_buf = [
        b'.',
        b'0'.wrapping_add(d0),
        b'0'.wrapping_add(d1),
        b'0'.wrapping_add(d2),
        b'0'.wrapping_add(d3),
        b'0'.wrapping_add(d4),
        b'0'.wrapping_add(d5),
    ];
    if let Ok(frac_str) = core::str::from_utf8(&frac_buf) {
        out.push_str(frac_str);
    }
}

/// Formats integer microseconds as exact base-10 decimal seconds (zero `f64`!).
#[must_use]
pub fn format_micros_as_decimal_secs(micros: u64) -> String {
    let mut out = String::with_capacity(21);
    push_micros_as_decimal_secs(&mut out, micros);
    out
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn reference_format_micros(micros: u64) -> String {
        let whole = micros / 1_000_000;
        let frac = micros % 1_000_000;
        format!("{whole}.{frac:06}")
    }

    fn reference_render_prometheus(m: &ApiMetrics) -> String {
        let mut out = String::new();
        let http_req = m.http_requests_total.load(Ordering::Relaxed);
        let http_err = m.http_request_errors_total.load(Ordering::Relaxed);
        let in_flight = m.http_in_flight_requests.load(Ordering::Relaxed).max(0);
        let compile_cnt = m.hcl_compile_requests_total.load(Ordering::Relaxed);
        let compile_us = m.hcl_compile_duration_micros_sum.load(Ordering::Relaxed);
        let plan_cnt = m.plan_requests_total.load(Ordering::Relaxed);
        let plan_us = m.plan_duration_micros_sum.load(Ordering::Relaxed);
        let sim_cnt = m.revm_sim_requests_total.load(Ordering::Relaxed);
        let sim_us = m.revm_sim_duration_micros_sum.load(Ordering::Relaxed);
        let hist_cnt = m.history_analyze_requests_total.load(Ordering::Relaxed);
        let hist_us = m
            .history_analyze_duration_micros_sum
            .load(Ordering::Relaxed);
        let erpc_cnt = m.erpc_requests_total.load(Ordering::Relaxed);
        let guard_blocks = m.risk_guard_blocks_total.load(Ordering::Relaxed);
        let custody_rej = m.zero_custody_rejections_total.load(Ordering::Relaxed);
        let spread_bps = m.inefficiency_spread_bps_last.load(Ordering::Relaxed);
        let sse_pub = m.sse_events_published_total.load(Ordering::Relaxed);
        let sse_clients = m.sse_active_clients.load(Ordering::Relaxed).max(0);
        let ws_clients = m.ws_active_clients.load(Ordering::Relaxed).max(0);
        let otlp_ok = m.otlp_spans_exported_total.load(Ordering::Relaxed);
        let otlp_err = m.otlp_export_failures_total.load(Ordering::Relaxed);

        let _ = writeln!(
            out,
            "# HELP hpm_http_requests_total Total HTTP requests handled by hpm-api.\n\
             # TYPE hpm_http_requests_total counter\n\
             hpm_http_requests_total {http_req}\n\
             # HELP hpm_http_request_errors_total Total HTTP 4xx/5xx error responses returned.\n\
             # TYPE hpm_http_request_errors_total counter\n\
             hpm_http_request_errors_total {http_err}\n\
             # HELP hpm_http_in_flight_requests Current active in-flight HTTP requests.\n\
             # TYPE hpm_http_in_flight_requests gauge\n\
             hpm_http_in_flight_requests {in_flight}\n\
             # HELP hpm_hcl_check_duration_seconds Cumulative Stage-1 HCL compile duration in seconds.\n\
             # TYPE hpm_hcl_check_duration_seconds counter\n\
             hpm_hcl_check_duration_seconds {}\n\
             # HELP hpm_hcl_compile_requests_total Total HCL compilation requests processed.\n\
             # TYPE hpm_hcl_compile_requests_total counter\n\
             hpm_hcl_compile_requests_total {compile_cnt}\n\
             # HELP hpm_convex_solve_duration_seconds Cumulative plan and convex routing duration in seconds.\n\
             # TYPE hpm_convex_solve_duration_seconds counter\n\
             hpm_convex_solve_duration_seconds {}\n\
             # HELP hpm_plan_requests_total Total DAG planning requests processed.\n\
             # TYPE hpm_plan_requests_total counter\n\
             hpm_plan_requests_total {plan_cnt}\n\
             # HELP hpm_revm_sim_duration_seconds Cumulative local REVM 43 simulation duration in seconds.\n\
             # TYPE hpm_revm_sim_duration_seconds counter\n\
             hpm_revm_sim_duration_seconds {}\n\
             # HELP hpm_revm_sim_requests_total Total local REVM 43 simulation requests processed.\n\
             # TYPE hpm_revm_sim_requests_total counter\n\
             hpm_revm_sim_requests_total {sim_cnt}\n\
             # HELP hpm_history_backfill_duration_seconds Cumulative RPC-only historical wallet analysis duration in seconds.\n\
             # TYPE hpm_history_backfill_duration_seconds counter\n\
             hpm_history_backfill_duration_seconds {}\n\
             # HELP hpm_history_analyze_requests_total Total historical wallet analysis requests processed.\n\
             # TYPE hpm_history_analyze_requests_total counter\n\
             hpm_history_analyze_requests_total {hist_cnt}\n\
             # HELP hpm_erpc_requests_total Total upstream eRPC probe requests initiated by hpm-api.\n\
             # TYPE hpm_erpc_requests_total counter\n\
             hpm_erpc_requests_total {erpc_cnt}\n\
             # HELP hpm_risk_guard_blocks_total Total plans or simulations blocked by scam/drain or invariant guards.\n\
             # TYPE hpm_risk_guard_blocks_total counter\n\
             hpm_risk_guard_blocks_total {guard_blocks}\n\
             # HELP hpm_zero_custody_rejections_total Total requests rejected for supplying forbidden secret/key fields (INV-CLI-06).\n\
             # TYPE hpm_zero_custody_rejections_total counter\n\
             hpm_zero_custody_rejections_total {custody_rej}\n\
             # HELP hpm_inefficiency_spread_bps Last observed dual-valuation inefficiency spread in basis points.\n\
             # TYPE hpm_inefficiency_spread_bps gauge\n\
             hpm_inefficiency_spread_bps {spread_bps}\n\
             # HELP hpm_sse_events_published_total Total SSE events published into the ring buffer.\n\
             # TYPE hpm_sse_events_published_total counter\n\
             hpm_sse_events_published_total {sse_pub}\n\
             # HELP hpm_sse_active_clients Active SSE client connections.\n\
             # TYPE hpm_sse_active_clients gauge\n\
             hpm_sse_active_clients {sse_clients}\n\
             # HELP hpm_ws_active_clients Active WebSocket telemetry connections.\n\
             # TYPE hpm_ws_active_clients gauge\n\
             hpm_ws_active_clients {ws_clients}\n\
             # HELP hpm_otlp_spans_exported_total Total HTTP spans exported via OTLP/HTTP JSON.\n\
             # TYPE hpm_otlp_spans_exported_total counter\n\
             hpm_otlp_spans_exported_total {otlp_ok}\n\
             # HELP hpm_otlp_export_failures_total Total OTLP/HTTP span export failures.\n\
             # TYPE hpm_otlp_export_failures_total counter\n\
             hpm_otlp_export_failures_total {otlp_err}",
            reference_format_micros(compile_us),
            reference_format_micros(plan_us),
            reference_format_micros(sim_us),
            reference_format_micros(hist_us),
        );
        out
    }

    #[test]
    fn format_micros_and_push_u64_match_reference_across_boundary_values() {
        let cases: [u64; 18] = [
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
            1_000_001,
            12_345_678,
            99_999_999,
            1_000_000_000,
            u64::from(u32::MAX),
            999_999_999_999_999,
            u64::MAX - 1,
            u64::MAX,
        ];
        for micros in cases {
            assert_eq!(
                format_micros_as_decimal_secs(micros),
                reference_format_micros(micros),
                "decimal-seconds parity mismatch for {micros}"
            );
            let mut int_out = String::new();
            push_u64(&mut int_out, micros);
            assert_eq!(
                int_out,
                micros.to_string(),
                "push_u64 parity mismatch for {micros}"
            );
        }
    }

    #[test]
    fn render_prometheus_zero_and_negative_clamping_matches_reference() {
        let zero_metrics = ApiMetrics::new();
        zero_metrics.dec_in_flight();
        zero_metrics.adjust_sse_clients(-5);
        zero_metrics.adjust_ws_clients(-9);
        let zero_out = zero_metrics.render_prometheus();
        assert_eq!(
            zero_out,
            reference_render_prometheus(&zero_metrics),
            "all-zero Prometheus output must match reference byte-for-byte"
        );
        assert_eq!(
            zero_out.capacity(),
            PROMETHEUS_INITIAL_CAPACITY,
            "all-zero render must not reallocate"
        );
    }

    #[test]
    fn render_prometheus_realistic_counters_match_reference() {
        let realistic = ApiMetrics::new();
        realistic
            .http_requests_total
            .store(482_190, Ordering::Relaxed);
        realistic
            .http_request_errors_total
            .store(1_042, Ordering::Relaxed);
        realistic
            .http_in_flight_requests
            .store(17, Ordering::Relaxed);
        realistic
            .hcl_compile_requests_total
            .store(94_120, Ordering::Relaxed);
        realistic
            .hcl_compile_duration_micros_sum
            .store(12_345_678, Ordering::Relaxed);
        realistic
            .plan_requests_total
            .store(41_008, Ordering::Relaxed);
        realistic
            .plan_duration_micros_sum
            .store(999_999, Ordering::Relaxed);
        realistic
            .revm_sim_requests_total
            .store(18_750, Ordering::Relaxed);
        realistic
            .revm_sim_duration_micros_sum
            .store(1_000_000, Ordering::Relaxed);
        realistic
            .history_analyze_requests_total
            .store(2_304, Ordering::Relaxed);
        realistic
            .history_analyze_duration_micros_sum
            .store(1, Ordering::Relaxed);
        realistic
            .erpc_requests_total
            .store(1_250_000, Ordering::Relaxed);
        realistic
            .risk_guard_blocks_total
            .store(38, Ordering::Relaxed);
        realistic
            .zero_custody_rejections_total
            .store(4, Ordering::Relaxed);
        realistic
            .inefficiency_spread_bps_last
            .store(142, Ordering::Relaxed);
        realistic
            .sse_events_published_total
            .store(65_536, Ordering::Relaxed);
        realistic.sse_active_clients.store(12, Ordering::Relaxed);
        realistic.ws_active_clients.store(8, Ordering::Relaxed);
        realistic
            .otlp_spans_exported_total
            .store(390_000, Ordering::Relaxed);
        realistic
            .otlp_export_failures_total
            .store(2, Ordering::Relaxed);

        let realistic_out = realistic.render_prometheus();
        assert_eq!(
            realistic_out,
            reference_render_prometheus(&realistic),
            "realistic Prometheus output must match reference byte-for-byte"
        );
        assert_eq!(
            realistic_out.capacity(),
            PROMETHEUS_INITIAL_CAPACITY,
            "realistic render must not reallocate"
        );
    }

    #[test]
    fn render_prometheus_all_max_counters_match_reference_without_reallocation() {
        let max_metrics = ApiMetrics::new();
        max_metrics
            .http_requests_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .http_request_errors_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .http_in_flight_requests
            .store(i64::MAX, Ordering::Relaxed);
        max_metrics
            .hcl_compile_requests_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .hcl_compile_duration_micros_sum
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .plan_requests_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .plan_duration_micros_sum
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .revm_sim_requests_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .revm_sim_duration_micros_sum
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .history_analyze_requests_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .history_analyze_duration_micros_sum
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .erpc_requests_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .risk_guard_blocks_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .zero_custody_rejections_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .inefficiency_spread_bps_last
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .sse_events_published_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .sse_active_clients
            .store(i64::MAX, Ordering::Relaxed);
        max_metrics
            .ws_active_clients
            .store(i64::MAX, Ordering::Relaxed);
        max_metrics
            .otlp_spans_exported_total
            .store(u64::MAX, Ordering::Relaxed);
        max_metrics
            .otlp_export_failures_total
            .store(u64::MAX, Ordering::Relaxed);

        let max_out = max_metrics.render_prometheus();
        assert_eq!(
            max_out,
            reference_render_prometheus(&max_metrics),
            "u64::MAX / i64::MAX Prometheus output must match reference byte-for-byte"
        );
        assert_eq!(
            max_out.capacity(),
            PROMETHEUS_INITIAL_CAPACITY,
            "u64::MAX / i64::MAX render must not reallocate (len={})",
            max_out.len()
        );
    }
}
