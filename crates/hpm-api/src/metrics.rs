//! Zero-dependency, zero-`dyn` atomic Prometheus `text/plain; version=0.0.4` telemetry
//! (`SPEC-09 §4.7`).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

/// Canonical Prometheus exposition MIME type (`text/plain; version=0.0.4; charset=utf-8`).
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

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
        let mut out = String::with_capacity(2_048);
        let http_req = self.http_requests_total.load(Ordering::Relaxed);
        let http_err = self.http_request_errors_total.load(Ordering::Relaxed);
        let in_flight = self.http_in_flight_requests.load(Ordering::Relaxed).max(0);
        let compile_cnt = self.hcl_compile_requests_total.load(Ordering::Relaxed);
        let compile_us = self.hcl_compile_duration_micros_sum.load(Ordering::Relaxed);
        let plan_cnt = self.plan_requests_total.load(Ordering::Relaxed);
        let plan_us = self.plan_duration_micros_sum.load(Ordering::Relaxed);
        let sim_cnt = self.revm_sim_requests_total.load(Ordering::Relaxed);
        let sim_us = self.revm_sim_duration_micros_sum.load(Ordering::Relaxed);
        let hist_cnt = self.history_analyze_requests_total.load(Ordering::Relaxed);
        let hist_us = self
            .history_analyze_duration_micros_sum
            .load(Ordering::Relaxed);
        let erpc_cnt = self.erpc_requests_total.load(Ordering::Relaxed);
        let guard_blocks = self.risk_guard_blocks_total.load(Ordering::Relaxed);
        let custody_rej = self.zero_custody_rejections_total.load(Ordering::Relaxed);
        let spread_bps = self.inefficiency_spread_bps_last.load(Ordering::Relaxed);
        let sse_pub = self.sse_events_published_total.load(Ordering::Relaxed);
        let sse_clients = self.sse_active_clients.load(Ordering::Relaxed).max(0);
        let ws_clients = self.ws_active_clients.load(Ordering::Relaxed).max(0);
        let otlp_ok = self.otlp_spans_exported_total.load(Ordering::Relaxed);
        let otlp_err = self.otlp_export_failures_total.load(Ordering::Relaxed);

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
            format_micros_as_decimal_secs(compile_us),
            format_micros_as_decimal_secs(plan_us),
            format_micros_as_decimal_secs(sim_us),
            format_micros_as_decimal_secs(hist_us),
        );
        out
    }
}

/// Formats integer microseconds as exact base-10 decimal seconds (zero `f64`!).
#[must_use]
pub fn format_micros_as_decimal_secs(micros: u64) -> String {
    let whole = micros / 1_000_000;
    let frac = micros % 1_000_000;
    format!("{whole}.{frac:06}")
}
