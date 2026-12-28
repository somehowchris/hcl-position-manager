//! End-to-end execution orchestrator for `doctor`, `run`, `diff`, `approve`, and `pr-summary`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

use crate::a11y::{A11yAuditConfig, A11yTree, diff_and_audit_a11y};
use crate::cli::{
    ApproveArgs, DiffArgs, DoctorArgs, DriverKind, OutputFormat, PrSummaryArgs, RunArgs,
};
use crate::doctor::{format_doctor_human, run_doctor};
use crate::driver::{DriverObservation, PlatformDriver};
use crate::error::{HarnessError, HarnessExitCode, HarnessResult};
use crate::html_report::{EmbeddedStepImages, write_offline_html_report_with_images};
use crate::image_io::{PixelRect, RgbaImage, bytes_sha256};
use crate::motion::evaluate_motion;
use crate::pr_summary::{PrSummaryOptions, build_pr_summary, write_pr_summary_files};
use crate::report::{
    GoldenEntry, GoldenManifest, HarnessReport, REPORT_SCHEMA_VERSION, ReportSummary,
    ScenarioReport, StepArtifacts, StepReport, approve_from_report,
};
use crate::scenario::{
    ScenarioSpec, ScenarioStep, ScenarioSuite, StepAction, ThemeMode, ViewportSpec, load_suite,
};
use crate::time::now_utc_rfc3339;
use crate::visual_diff::{VisualDiffConfig, compare_images};

/// Upper bound on concurrent step post-processing workers in `execute_run`.
/// Keeps nested PNG encoder threads within host core budgets while saturating multi-core CPUs.
const MAX_STEP_WORKERS: usize = 16;

/// Maximum synthetic steps buffered per parallel capture+evaluation wave to bound peak memory.
const MAX_SYNTHETIC_WAVE_STEPS: usize = 32;

/// Execute `hpm-native-harness doctor`.
pub fn execute_doctor(args: &DoctorArgs) -> HarnessResult<HarnessExitCode> {
    let report = run_doctor(args.platform);
    match args.format {
        OutputFormat::Human => write_stdout(&format_doctor_human(&report))?,
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&report)
                .map_err(|err| HarnessError::json("serializing doctor report", err))?;
            write_stdout(&format!("{json}\n"))?;
        }
    }
    if args.strict && !report.requested_platform_ready {
        Ok(HarnessExitCode::RuntimeError)
    } else {
        Ok(HarnessExitCode::Pass)
    }
}

/// Execute `hpm-native-harness run`.
pub fn execute_run(args: &RunArgs) -> HarnessResult<HarnessExitCode> {
    let suite = load_suite(&args.suite)?;
    fs::create_dir_all(&args.out).map_err(|err| HarnessError::io(&args.out, err))?;

    let platform_label = args
        .platform_label
        .clone()
        .unwrap_or_else(|| args.driver.default_platform_label().to_owned());
    let git_sha = args
        .git_sha
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "local".to_owned());

    let mut driver = PlatformDriver::for_kind(args.driver, args.inject_fault);
    let mut golden_manifest = GoldenManifest::load_or_empty(&args.goldens)?;

    let total_steps: usize = suite.scenarios.iter().map(|s| s.steps.len()).sum();
    let workers = step_worker_count(args.fail_fast, total_steps, &suite);

    let (scenario_reports, embedded_images, rollup) = if workers > 1 {
        if args.driver == DriverKind::Synthetic && suite.scenarios.len() > 1 {
            execute_run_synthetic_parallel(args, &suite, &mut golden_manifest, workers)?
        } else {
            execute_run_pipelined(args, &suite, &mut driver, &mut golden_manifest, workers)?
        }
    } else {
        execute_run_sequential(args, &suite, &mut driver, &mut golden_manifest)?
    };

    if args.update_goldens {
        golden_manifest.save(&args.goldens)?;
    }

    let scenarios_total = scenario_reports.len();
    let scenarios_passed = scenario_reports.iter().filter(|s| s.passed).count();
    let scenarios_failed = scenarios_total.saturating_sub(scenarios_passed);
    let passed = scenarios_failed == 0;

    let report = HarnessReport {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        harness_version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: platform_label,
        driver: args.driver.as_str().to_owned(),
        git_sha,
        generated_at_utc: now_utc_rfc3339(),
        suite_name: suite.suite_name,
        passed,
        visual_changes_detected: rollup.visual_diffs_count > 0,
        a11y_regressions_detected: rollup.a11y_issues_count > 0,
        motion_regressions_detected: rollup.motion_issues_count > 0,
        summary: ReportSummary {
            scenarios_total,
            scenarios_passed,
            scenarios_failed,
            steps_total: rollup.steps_total,
            steps_passed: rollup.steps_passed,
            steps_failed: rollup.steps_failed,
            visual_diffs_count: rollup.visual_diffs_count,
            a11y_issues_count: rollup.a11y_issues_count,
            motion_issues_count: rollup.motion_issues_count,
            min_ssim: rollup.min_ssim,
            max_diff_ratio: rollup.max_diff_ratio,
        },
        html_report_path: "trace.html".to_owned(),
        scenarios: scenario_reports,
    };

    let report_path = args.out.join("report.json");
    let report_json = serde_json::to_string_pretty(&report)
        .map_err(|err| HarnessError::json("serializing report.json", err))?;
    fs::write(&report_path, format!("{report_json}\n"))
        .map_err(|err| HarnessError::io(&report_path, err))?;

    let trace_path = args.out.join("trace.html");
    write_offline_html_report_with_images(&report, &args.out, &trace_path, embedded_images)?;

    match args.format {
        OutputFormat::Human => {
            write_stdout(&format_run_human(&report, &report_path, &trace_path))?;
        }
        OutputFormat::Json => {
            write_stdout(&format!("{report_json}\n"))?;
        }
    }

    if passed {
        Ok(HarnessExitCode::Pass)
    } else if rollup.regression_seen {
        Ok(HarnessExitCode::Regression)
    } else if rollup.missing_golden_seen {
        Ok(HarnessExitCode::MissingGolden)
    } else {
        Ok(HarnessExitCode::Regression)
    }
}

#[derive(Clone, Copy)]
struct StepEvalContext<'a> {
    goldens_dir: &'a Path,
    driver_kind: DriverKind,
    update_goldens: bool,
}

struct StepEvalJob<'a> {
    seq_idx: usize,
    scenario_id: &'a str,
    step_idx: usize,
    step: &'a ScenarioStep,
    step_dir_rel: String,
    step_dir: PathBuf,
    obs: DriverObservation,
}

struct EvaluatedStep {
    embed_key: String,
    embedded_images: EmbeddedStepImages,
    golden_update: Option<(String, GoldenEntry)>,
    report: StepReport,
    missing_golden: bool,
    step_passed: bool,
}

struct RunRollup {
    steps_total: usize,
    steps_passed: usize,
    steps_failed: usize,
    visual_diffs_count: usize,
    a11y_issues_count: usize,
    motion_issues_count: usize,
    min_ssim: f64,
    max_diff_ratio: f64,
    missing_golden_seen: bool,
    regression_seen: bool,
}

impl Default for RunRollup {
    fn default() -> Self {
        Self {
            steps_total: 0,
            steps_passed: 0,
            steps_failed: 0,
            visual_diffs_count: 0,
            a11y_issues_count: 0,
            motion_issues_count: 0,
            min_ssim: 1.0,
            max_diff_ratio: 0.0,
            missing_golden_seen: false,
            regression_seen: false,
        }
    }
}

fn has_duplicate_step_keys(suite: &ScenarioSuite) -> bool {
    let total_steps: usize = suite.scenarios.iter().map(|s| s.steps.len()).sum();
    let mut seen_scenarios: HashSet<&str> = HashSet::with_capacity(suite.scenarios.len());
    let mut seen_steps: HashSet<(&str, &str)> = HashSet::with_capacity(total_steps);
    for scenario in &suite.scenarios {
        if !seen_scenarios.insert(scenario.id.as_str()) {
            return true;
        }
        for step in &scenario.steps {
            if !seen_steps.insert((scenario.id.as_str(), step.id.as_str())) {
                return true;
            }
        }
    }
    false
}

fn step_worker_count(fail_fast: bool, total_steps: usize, suite: &ScenarioSuite) -> usize {
    if fail_fast || total_steps < 2 || has_duplicate_step_keys(suite) {
        return 1;
    }
    thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_STEP_WORKERS)
        .min(total_steps)
}

fn execute_run_sequential(
    args: &RunArgs,
    suite: &ScenarioSuite,
    driver: &mut PlatformDriver,
    golden_manifest: &mut GoldenManifest,
) -> HarnessResult<(
    Vec<ScenarioReport>,
    BTreeMap<String, EmbeddedStepImages>,
    RunRollup,
)> {
    let ctx = StepEvalContext {
        goldens_dir: &args.goldens,
        driver_kind: args.driver,
        update_goldens: args.update_goldens,
    };
    let mut scenario_reports = Vec::with_capacity(suite.scenarios.len());
    let mut embedded_images: BTreeMap<String, EmbeddedStepImages> = BTreeMap::new();
    let mut rollup = RunRollup::default();

    for scenario in &suite.scenarios {
        let scenario_work = args.out.join("work").join(&scenario.id);
        fs::create_dir_all(&scenario_work).map_err(|err| HarnessError::io(&scenario_work, err))?;

        let _prep_trace = driver.prepare_scenario(scenario, &scenario_work)?;
        let mut evaluated_steps = Vec::with_capacity(scenario.steps.len());

        for (step_idx, step) in scenario.steps.iter().enumerate() {
            let step_dir_rel = format!("artifacts/{}/{step_idx:02}-{}", scenario.id, step.id);
            let step_dir = args.out.join(&step_dir_rel);
            fs::create_dir_all(&step_dir).map_err(|err| HarnessError::io(&step_dir, err))?;

            let obs = driver.execute_step(scenario, &step.action, &step_dir)?;
            let job = StepEvalJob {
                seq_idx: step_idx,
                scenario_id: &scenario.id,
                step_idx,
                step,
                step_dir_rel,
                step_dir,
                obs,
            };
            evaluated_steps.push(evaluate_captured_step(ctx, job)?);
        }

        driver.teardown_scenario(scenario)?;
        let scen_report = finalize_scenario_report(
            scenario,
            evaluated_steps,
            golden_manifest,
            &mut embedded_images,
            &mut rollup,
        );
        let scen_passed = scen_report.passed;
        scenario_reports.push(scen_report);

        if args.fail_fast && !scen_passed {
            break;
        }
    }

    Ok((scenario_reports, embedded_images, rollup))
}

fn execute_run_pipelined(
    args: &RunArgs,
    suite: &ScenarioSuite,
    driver: &mut PlatformDriver,
    golden_manifest: &mut GoldenManifest,
    workers: usize,
) -> HarnessResult<(
    Vec<ScenarioReport>,
    BTreeMap<String, EmbeddedStepImages>,
    RunRollup,
)> {
    let total_steps: usize = suite.scenarios.iter().map(|s| s.steps.len()).sum();
    if args.update_goldens {
        fs::create_dir_all(&args.goldens).map_err(|err| HarnessError::io(&args.goldens, err))?;
    }

    let ctx = StepEvalContext {
        goldens_dir: &args.goldens,
        driver_kind: args.driver,
        update_goldens: args.update_goldens,
    };

    let mut slots: Vec<Option<HarnessResult<EvaluatedStep>>> =
        std::iter::repeat_with(|| None).take(total_steps).collect();
    let mut driver_err: Option<HarnessError> = None;
    let mut dispatched_steps: usize = 0;

    thread::scope(|scope| {
        let (result_tx, result_rx) =
            mpsc::channel::<(usize, usize, HarnessResult<EvaluatedStep>)>();
        let mut job_txs = Vec::with_capacity(workers);
        let mut handles = Vec::with_capacity(workers);
        for worker_id in 0..workers {
            let (job_tx, job_rx) = mpsc::channel::<StepEvalJob<'_>>();
            let tx_clone = result_tx.clone();
            job_txs.push(job_tx);
            handles.push(scope.spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    let seq_idx = job.seq_idx;
                    let res = evaluate_captured_step(ctx, job);
                    if tx_clone.send((worker_id, seq_idx, res)).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(result_tx);

        // Track idle worker indices in a LIFO stack so each captured step dispatches immediately
        // to a free worker with zero Mutexes, zero spin-waits, and <= `workers` in-flight steps.
        let mut free_workers: Vec<usize> = (0..workers).rev().collect();

        'capture: for scenario in &suite.scenarios {
            let scenario_work = args.out.join("work").join(&scenario.id);
            if let Err(err) = fs::create_dir_all(&scenario_work) {
                driver_err = Some(HarnessError::io(&scenario_work, err));
                break 'capture;
            }
            if let Err(err) = driver.prepare_scenario(scenario, &scenario_work) {
                driver_err = Some(err);
                break 'capture;
            }

            for (step_idx, step) in scenario.steps.iter().enumerate() {
                // Reclaim finished workers early and stop capturing if an earlier step errored.
                let mut eval_failed = false;
                while let Ok((wid, seq, res)) = result_rx.try_recv() {
                    if res.is_err() {
                        eval_failed = true;
                    }
                    if let Some(slot) = slots.get_mut(seq) {
                        *slot = Some(res);
                    }
                    free_workers.push(wid);
                }
                if eval_failed {
                    break 'capture;
                }

                let step_dir_rel = format!("artifacts/{}/{step_idx:02}-{}", scenario.id, step.id);
                let step_dir = args.out.join(&step_dir_rel);
                if let Err(err) = fs::create_dir_all(&step_dir) {
                    driver_err = Some(HarnessError::io(&step_dir, err));
                    break 'capture;
                }

                let obs = match driver.execute_step(scenario, &step.action, &step_dir) {
                    Ok(obs) => obs,
                    Err(err) => {
                        driver_err = Some(err);
                        break 'capture;
                    }
                };

                while let Ok((wid, seq, res)) = result_rx.try_recv() {
                    if res.is_err() {
                        eval_failed = true;
                    }
                    if let Some(slot) = slots.get_mut(seq) {
                        *slot = Some(res);
                    }
                    free_workers.push(wid);
                }
                if eval_failed {
                    break 'capture;
                }

                let worker_id = if let Some(wid) = free_workers.pop() {
                    wid
                } else if let Ok((wid, seq, res)) = result_rx.recv() {
                    let is_err = res.is_err();
                    if let Some(slot) = slots.get_mut(seq) {
                        *slot = Some(res);
                    }
                    if is_err {
                        break 'capture;
                    }
                    wid
                } else {
                    break 'capture;
                };

                let job = StepEvalJob {
                    seq_idx: dispatched_steps,
                    scenario_id: &scenario.id,
                    step_idx,
                    step,
                    step_dir_rel,
                    step_dir,
                    obs,
                };
                if let Some(tx) = job_txs.get(worker_id)
                    && tx.send(job).is_ok()
                {
                    dispatched_steps = dispatched_steps.saturating_add(1);
                } else {
                    break 'capture;
                }
            }

            if let Err(err) = driver.teardown_scenario(scenario) {
                driver_err = Some(err);
                break 'capture;
            }
        }

        // Close worker channels, drain all in-flight evaluations, and explicitly join every worker
        // so early exits or worker panics never deadlock or propagate uncaught panics.
        drop(job_txs);
        while let Ok((_wid, seq, res)) = result_rx.recv() {
            if let Some(slot) = slots.get_mut(seq) {
                *slot = Some(res);
            }
        }
        for handle in handles {
            let _ = handle.join();
        }
    });

    // Preserve exact canonical first-error precedence: if an earlier step failed or panicked
    // before a later driver error, surface that earlier step error first.
    let mut scenario_reports = Vec::with_capacity(suite.scenarios.len());
    let mut embedded_images: BTreeMap<String, EmbeddedStepImages> = BTreeMap::new();
    let mut rollup = RunRollup::default();
    let mut slot_iter = slots.into_iter().enumerate();

    for scenario in &suite.scenarios {
        let mut evaluated_steps = Vec::with_capacity(scenario.steps.len());
        for step in &scenario.steps {
            match slot_iter.next() {
                Some((_, Some(Ok(done)))) => evaluated_steps.push(done),
                Some((_, Some(Err(err)))) => return Err(err),
                Some((seq, None)) if seq < dispatched_steps => {
                    return Err(HarnessError::InvalidInput(format!(
                        "step worker did not complete '{}/{}'",
                        scenario.id, step.id
                    )));
                }
                _ => {
                    if let Some(err) = driver_err {
                        return Err(err);
                    }
                    return Err(HarnessError::InvalidInput(format!(
                        "step worker did not complete '{}/{}'",
                        scenario.id, step.id
                    )));
                }
            }
        }
        scenario_reports.push(finalize_scenario_report(
            scenario,
            evaluated_steps,
            golden_manifest,
            &mut embedded_images,
            &mut rollup,
        ));
    }

    if let Some(err) = driver_err {
        return Err(err);
    }

    Ok((scenario_reports, embedded_images, rollup))
}

/// Exact `SyntheticDriver::snapshot_counter` increment (and raw RGBA frame budget) consumed by one
/// scenario.
fn synthetic_scenario_snapshot_delta(scenario: &ScenarioSpec) -> u32 {
    let mut delta = 0_u32;
    for step in &scenario.steps {
        let step_inc = match &step.action {
            StepAction::CaptureMotion { frames, .. } => (*frames).max(2).saturating_add(1),
            _ => 1,
        };
        delta = delta.saturating_add(step_inc);
    }
    delta
}

/// Effective raw-frame buffer weight for a synthetic scenario: takes the maximum of its step count
/// and its total captured frames (`CaptureMotion` retains `frames.max(2) + 1` RGBA images per step).
fn synthetic_scenario_buffer_weight(scenario: &ScenarioSpec) -> usize {
    let frame_weight = usize::try_from(synthetic_scenario_snapshot_delta(scenario))
        .unwrap_or(usize::MAX);
    scenario.steps.len().max(frame_weight)
}

#[cfg(test)]
fn record_peak_buffered(peak: Option<&AtomicUsize>, candidate: usize) {
    if let Some(counter) = peak {
        counter.fetch_max(candidate, Ordering::Relaxed);
    }
}

#[cfg(not(test))]
const fn record_peak_buffered(_peak: Option<&AtomicUsize>, _candidate: usize) {}

fn rebase_snapshot_id(raw: &str, offset: u32) -> Option<String> {
    if offset == 0 {
        return None;
    }
    let hex_part = raw.strip_prefix('s')?;
    let local = u32::from_str_radix(hex_part, 16).ok()?;
    Some(format!("s{:08x}", local.saturating_add(offset)))
}

fn rebase_element_token(raw: &str, offset: u32) -> Option<String> {
    if offset == 0 {
        return None;
    }
    let (snap_part, node_part) = raw.split_once(':')?;
    let rebased = rebase_snapshot_id(snap_part, offset)?;
    Some(format!("{rebased}:{node_part}"))
}

/// Shift all `sXXXXXXXX` snapshot IDs and element tokens in `tree` by `offset` so parallel
/// per-scenario `SyntheticDriver` instances emit bit-for-bit identical trees to a single driver.
fn rebase_a11y_tree(tree: &mut A11yTree, offset: u32) {
    if offset == 0 {
        return;
    }
    if let Some(rebased) = rebase_snapshot_id(&tree.snapshot_id, offset) {
        tree.snapshot_id = rebased;
    }
    for node in &mut tree.nodes {
        if let Some(rebased) = rebase_element_token(&node.element_token, offset) {
            node.element_token = rebased;
        }
        if let Some(ref parent) = node.parent_token
            && let Some(rebased) = rebase_element_token(parent, offset)
        {
            node.parent_token = Some(rebased);
        }
    }
}

/// Fully parallel capture + evaluation for pure-Rust `SyntheticDriver` suites.
/// Processes normal scenarios in bounded-memory waves (`<= MAX_SYNTHETIC_WAVE_STEPS`), running
/// per-scenario synthetic rendering concurrently and dynamically work-stealing captured steps
/// across `workers` threads, while streaming any oversized scenario (`> MAX_SYNTHETIC_WAVE_STEPS`
/// steps or frames) through the bounded `<= workers` step pipeline so raw screenshots/motion
/// frames are never buffered unboundedly. Preserves bit-for-bit canonical output parity.
fn execute_run_synthetic_parallel(
    args: &RunArgs,
    suite: &ScenarioSuite,
    golden_manifest: &mut GoldenManifest,
    workers: usize,
) -> HarnessResult<(
    Vec<ScenarioReport>,
    BTreeMap<String, EmbeddedStepImages>,
    RunRollup,
)> {
    execute_run_synthetic_parallel_inner(args, suite, golden_manifest, workers, None)
}

fn execute_run_synthetic_parallel_inner(
    args: &RunArgs,
    suite: &ScenarioSuite,
    golden_manifest: &mut GoldenManifest,
    workers: usize,
    peak_buffered_steps: Option<&AtomicUsize>,
) -> HarnessResult<(
    Vec<ScenarioReport>,
    BTreeMap<String, EmbeddedStepImages>,
    RunRollup,
)> {
    if args.update_goldens {
        fs::create_dir_all(&args.goldens).map_err(|err| HarnessError::io(&args.goldens, err))?;
    }

    // Precompute exact snapshot_counter base offset for every scenario.
    let mut base_offsets = Vec::with_capacity(suite.scenarios.len());
    let mut running_offset = 0_u32;
    for scenario in &suite.scenarios {
        base_offsets.push(running_offset);
        running_offset = running_offset.saturating_add(synthetic_scenario_snapshot_delta(scenario));
    }

    let ctx = StepEvalContext {
        goldens_dir: &args.goldens,
        driver_kind: args.driver,
        update_goldens: args.update_goldens,
    };

    let mut scenario_reports = Vec::with_capacity(suite.scenarios.len());
    let mut embedded_images: BTreeMap<String, EmbeddedStepImages> = BTreeMap::new();
    let mut rollup = RunRollup::default();

    // When there are at least as many scenarios as workers, run capture + evaluation inline
    // per scenario worker with zero inter-phase barrier and O(workers) peak memory.
    if suite.scenarios.len() >= workers {
        let next_scen = AtomicUsize::new(0);
        let first_err_idx = AtomicUsize::new(usize::MAX);
        let scenarios = suite.scenarios.as_slice();
        let offsets = base_offsets.as_slice();
        let mut results: Vec<Option<HarnessResult<Vec<EvaluatedStep>>>> =
            std::iter::repeat_with(|| None)
                .take(scenarios.len())
                .collect();

        let batches = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next_scen;
                let err_ref = &first_err_idx;
                handles.push(scope.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= err_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let Some(scenario) = scenarios.get(idx) else {
                            break;
                        };
                        let offset = offsets.get(idx).copied().unwrap_or(0);
                        let res = run_synthetic_scenario_inline(args, ctx, scenario, offset);
                        if res.is_err() {
                            err_ref.fetch_min(idx, Ordering::Release);
                        }
                        local.push((idx, res));
                    }
                    local
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                if let Ok(local) = handle.join() {
                    out.push(local);
                }
            }
            out
        });

        for batch in batches {
            for (idx, res) in batch {
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some(res);
                }
            }
        }

        for (scenario, slot) in suite.scenarios.iter().zip(results) {
            let evaluated_steps = if let Some(res) = slot {
                res?
            } else {
                return Err(HarnessError::InvalidInput(format!(
                    "synthetic worker did not complete scenario '{}'",
                    scenario.id
                )));
            };
            scenario_reports.push(finalize_scenario_report(
                scenario,
                evaluated_steps,
                golden_manifest,
                &mut embedded_images,
                &mut rollup,
            ));
        }

        return Ok((scenario_reports, embedded_images, rollup));
    }

    let mut wave_start = 0_usize;
    while wave_start < suite.scenarios.len() {
        let Some(first_scen) = suite.scenarios.get(wave_start) else {
            break;
        };
        let first_weight = synthetic_scenario_buffer_weight(first_scen);
        if first_weight > MAX_SYNTHETIC_WAVE_STEPS {
            // Stream oversized scenarios through the bounded `<= workers` pipeline instead of
            // buffering all raw screenshots/motion frames in a single wave vector.
            let offset = base_offsets.get(wave_start).copied().unwrap_or(0);
            let evaluated_steps = run_synthetic_scenario_pipelined(
                args,
                ctx,
                first_scen,
                offset,
                workers,
                peak_buffered_steps,
            )?;
            scenario_reports.push(finalize_scenario_report(
                first_scen,
                evaluated_steps,
                golden_manifest,
                &mut embedded_images,
                &mut rollup,
            ));
            wave_start = wave_start.saturating_add(1);
            continue;
        }

        let mut wave_end = wave_start;
        let mut wave_weight = 0_usize;
        let mut wave_steps = 0_usize;
        while wave_end < suite.scenarios.len() {
            let Some(scen) = suite.scenarios.get(wave_end) else {
                break;
            };
            let scen_weight = synthetic_scenario_buffer_weight(scen);
            if scen_weight > MAX_SYNTHETIC_WAVE_STEPS
                || (wave_end > wave_start
                    && wave_weight.saturating_add(scen_weight) > MAX_SYNTHETIC_WAVE_STEPS)
            {
                break;
            }
            wave_weight = wave_weight.saturating_add(scen_weight);
            wave_steps = wave_steps.saturating_add(scen.steps.len());
            wave_end = wave_end.saturating_add(1);
        }

        record_peak_buffered(peak_buffered_steps, wave_steps);

        let Some(wave_scenarios) = suite.scenarios.get(wave_start..wave_end) else {
            break;
        };
        let Some(wave_offsets) = base_offsets.get(wave_start..wave_end) else {
            break;
        };

        // Phase 1: Capture every scenario in this wave concurrently with isolated SyntheticDrivers.
        let cap_workers = workers.min(wave_scenarios.len()).max(1);
        let next_scen = AtomicUsize::new(0);
        let first_cap_err = AtomicUsize::new(usize::MAX);
        let mut captured_per_scen: Vec<Option<HarnessResult<Vec<StepEvalJob<'_>>>>> =
            std::iter::repeat_with(|| None)
                .take(wave_scenarios.len())
                .collect();

        let cap_batches = thread::scope(|scope| {
            let mut handles = Vec::with_capacity(cap_workers);
            for _ in 0..cap_workers {
                let next_ref = &next_scen;
                let err_ref = &first_cap_err;
                handles.push(scope.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let local_idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if local_idx >= err_ref.load(Ordering::Acquire) {
                            break;
                        }
                        let Some(scenario) = wave_scenarios.get(local_idx) else {
                            break;
                        };
                        let offset = wave_offsets.get(local_idx).copied().unwrap_or(0);
                        let res = capture_synthetic_scenario(args, scenario, offset);
                        if res.is_err() {
                            err_ref.fetch_min(local_idx, Ordering::Release);
                        }
                        local.push((local_idx, res));
                    }
                    local
                }));
            }
            let mut out = Vec::with_capacity(handles.len());
            for handle in handles {
                if let Ok(local) = handle.join() {
                    out.push(local);
                }
            }
            out
        });

        for batch in cap_batches {
            for (local_idx, res) in batch {
                if let Some(slot) = captured_per_scen.get_mut(local_idx) {
                    *slot = Some(res);
                }
            }
        }

        // Flatten captured steps in canonical order, surfacing the first capture error if any.
        let mut jobs: Vec<StepEvalJob<'_>> = Vec::with_capacity(wave_steps);
        let mut counts_per_scen = Vec::with_capacity(wave_scenarios.len());
        for (local_idx, slot) in captured_per_scen.into_iter().enumerate() {
            let scen_jobs = if let Some(res) = slot {
                res?
            } else {
                let sid = wave_scenarios.get(local_idx).map_or("", |s| s.id.as_str());
                return Err(HarnessError::InvalidInput(format!(
                    "synthetic capture worker did not complete scenario '{sid}'"
                )));
            };
            counts_per_scen.push(scen_jobs.len());
            for mut job in scen_jobs {
                job.seq_idx = jobs.len();
                jobs.push(job);
            }
        }

        // Phase 2: Dynamically work-steal all captured steps across `workers` threads.
        let eval_workers = workers.min(jobs.len()).max(1);
        let mut eval_slots: Vec<Option<HarnessResult<EvaluatedStep>>> =
            std::iter::repeat_with(|| None).take(jobs.len()).collect();

        if eval_workers <= 1 {
            for (idx, job) in jobs.into_iter().enumerate() {
                if let Some(slot) = eval_slots.get_mut(idx) {
                    *slot = Some(evaluate_captured_step(ctx, job));
                }
            }
        } else {
            // Move jobs into `Option<StepEvalJob>` slots? Instead distribute via `mpsc` workers
            // fed by dynamic `free_workers` OR chunked slices. To avoid holding jobs behind a Mutex
            // while keeping zero-head-of-line-blocking work stealing, hand ownership via indexed
            // `Vec<mpsc::Sender>` + `free_workers` LIFO stack fed immediately by this thread.
            let mut job_iter = jobs.into_iter();
            thread::scope(|scope| {
                let (result_tx, result_rx) =
                    mpsc::channel::<(usize, usize, HarnessResult<EvaluatedStep>)>();
                let mut job_txs = Vec::with_capacity(eval_workers);
                let mut handles = Vec::with_capacity(eval_workers);
                for worker_id in 0..eval_workers {
                    let (job_tx, job_rx) = mpsc::channel::<StepEvalJob<'_>>();
                    let tx_clone = result_tx.clone();
                    job_txs.push(job_tx);
                    handles.push(scope.spawn(move || {
                        while let Ok(job) = job_rx.recv() {
                            let seq = job.seq_idx;
                            let res = evaluate_captured_step(ctx, job);
                            if tx_clone.send((worker_id, seq, res)).is_err() {
                                break;
                            }
                        }
                    }));
                }
                drop(result_tx);

                let mut free_workers: Vec<usize> = (0..eval_workers).rev().collect();
                for job in &mut job_iter {
                    let mut eval_failed = false;
                    while let Ok((wid, seq, res)) = result_rx.try_recv() {
                        if res.is_err() {
                            eval_failed = true;
                        }
                        if let Some(slot) = eval_slots.get_mut(seq) {
                            *slot = Some(res);
                        }
                        free_workers.push(wid);
                    }
                    if eval_failed {
                        break;
                    }
                    let wid = if let Some(w) = free_workers.pop() {
                        w
                    } else if let Ok((w, seq, res)) = result_rx.recv() {
                        let is_err = res.is_err();
                        if let Some(slot) = eval_slots.get_mut(seq) {
                            *slot = Some(res);
                        }
                        if is_err {
                            break;
                        }
                        w
                    } else {
                        break;
                    };
                    if let Some(tx) = job_txs.get(wid)
                        && tx.send(job).is_err()
                    {
                        break;
                    }
                }
                drop(job_txs);
                while let Ok((_wid, seq, res)) = result_rx.recv() {
                    if let Some(slot) = eval_slots.get_mut(seq) {
                        *slot = Some(res);
                    }
                }
                for handle in handles {
                    let _ = handle.join();
                }
            });
        }

        let mut slot_iter = eval_slots.into_iter();
        for (scenario, step_count) in wave_scenarios.iter().zip(counts_per_scen) {
            let mut evaluated_steps = Vec::with_capacity(step_count);
            for step in &scenario.steps {
                match slot_iter.next().flatten() {
                    Some(Ok(done)) => evaluated_steps.push(done),
                    Some(Err(err)) => return Err(err),
                    None => {
                        return Err(HarnessError::InvalidInput(format!(
                            "synthetic evaluation worker did not complete '{}/{}'",
                            scenario.id, step.id
                        )));
                    }
                }
            }
            scenario_reports.push(finalize_scenario_report(
                scenario,
                evaluated_steps,
                golden_manifest,
                &mut embedded_images,
                &mut rollup,
            ));
        }

        wave_start = wave_end;
    }

    Ok((scenario_reports, embedded_images, rollup))
}

fn run_synthetic_scenario_pipelined(
    args: &RunArgs,
    ctx: StepEvalContext<'_>,
    scenario: &ScenarioSpec,
    snapshot_offset: u32,
    workers: usize,
    peak_buffered_steps: Option<&AtomicUsize>,
) -> HarnessResult<Vec<EvaluatedStep>> {
    let eval_workers = workers
        .min(scenario.steps.len())
        .clamp(1, MAX_SYNTHETIC_WAVE_STEPS);
    if eval_workers <= 1 {
        if !scenario.steps.is_empty() {
            record_peak_buffered(peak_buffered_steps, 1);
        }
        return run_synthetic_scenario_inline(args, ctx, scenario, snapshot_offset);
    }

    let scenario_work = args.out.join("work").join(&scenario.id);
    fs::create_dir_all(&scenario_work).map_err(|err| HarnessError::io(&scenario_work, err))?;

    let mut driver = PlatformDriver::for_kind(DriverKind::Synthetic, args.inject_fault);
    let _prep_trace = driver.prepare_scenario(scenario, &scenario_work)?;

    let total_steps = scenario.steps.len();
    let mut slots: Vec<Option<HarnessResult<EvaluatedStep>>> =
        std::iter::repeat_with(|| None).take(total_steps).collect();
    let mut driver_err: Option<HarnessError> = None;
    let mut dispatched_steps = 0_usize;

    thread::scope(|scope| {
        let (result_tx, result_rx) =
            mpsc::channel::<(usize, usize, HarnessResult<EvaluatedStep>)>();
        let mut job_txs = Vec::with_capacity(eval_workers);
        let mut handles = Vec::with_capacity(eval_workers);
        for worker_id in 0..eval_workers {
            let (job_tx, job_rx) = mpsc::channel::<StepEvalJob<'_>>();
            let tx_clone = result_tx.clone();
            job_txs.push(job_tx);
            handles.push(scope.spawn(move || {
                while let Ok(job) = job_rx.recv() {
                    let seq_idx = job.seq_idx;
                    let res = evaluate_captured_step(ctx, job);
                    if tx_clone.send((worker_id, seq_idx, res)).is_err() {
                        break;
                    }
                }
            }));
        }
        drop(result_tx);

        // Acquire a free worker slot BEFORE capturing the next step so at most `eval_workers`
        // raw `DriverObservation`s exist in flight simultaneously (never `eval_workers + 1`).
        let mut free_workers: Vec<usize> = (0..eval_workers).rev().collect();
        let mut in_flight = 0_usize;

        for (step_idx, step) in scenario.steps.iter().enumerate() {
            let mut eval_failed = false;
            while let Ok((wid, seq, res)) = result_rx.try_recv() {
                in_flight = in_flight.saturating_sub(1);
                if res.is_err() {
                    eval_failed = true;
                }
                if let Some(slot) = slots.get_mut(seq) {
                    *slot = Some(res);
                }
                free_workers.push(wid);
            }
            if eval_failed {
                break;
            }

            let worker_id = if let Some(wid) = free_workers.pop() {
                wid
            } else if let Ok((wid, seq, res)) = result_rx.recv() {
                in_flight = in_flight.saturating_sub(1);
                let is_err = res.is_err();
                if let Some(slot) = slots.get_mut(seq) {
                    *slot = Some(res);
                }
                if is_err {
                    break;
                }
                wid
            } else {
                break;
            };

            let step_dir_rel = format!("artifacts/{}/{step_idx:02}-{}", scenario.id, step.id);
            let step_dir = args.out.join(&step_dir_rel);
            if let Err(err) = fs::create_dir_all(&step_dir) {
                driver_err = Some(HarnessError::io(&step_dir, err));
                break;
            }

            let mut obs = match driver.execute_step(scenario, &step.action, &step_dir) {
                Ok(obs) => obs,
                Err(err) => {
                    driver_err = Some(err);
                    break;
                }
            };
            rebase_a11y_tree(&mut obs.a11y, snapshot_offset);

            in_flight = in_flight.saturating_add(1);
            record_peak_buffered(peak_buffered_steps, in_flight);

            let job = StepEvalJob {
                seq_idx: step_idx,
                scenario_id: &scenario.id,
                step_idx,
                step,
                step_dir_rel,
                step_dir,
                obs,
            };
            if let Some(tx) = job_txs.get(worker_id)
                && tx.send(job).is_ok()
            {
                dispatched_steps = dispatched_steps.saturating_add(1);
            } else {
                break;
            }
        }

        if driver_err.is_none()
            && dispatched_steps == total_steps
            && let Err(err) = driver.teardown_scenario(scenario)
        {
            driver_err = Some(err);
        }

        drop(job_txs);
        while let Ok((_wid, seq, res)) = result_rx.recv() {
            if let Some(slot) = slots.get_mut(seq) {
                *slot = Some(res);
            }
        }
        for handle in handles {
            let _ = handle.join();
        }
    });

    let mut evaluated_steps = Vec::with_capacity(total_steps);
    for (step_idx, (step, slot)) in scenario.steps.iter().zip(slots).enumerate() {
        match slot {
            Some(Ok(done)) => evaluated_steps.push(done),
            Some(Err(err)) => return Err(err),
            None if step_idx < dispatched_steps => {
                return Err(HarnessError::InvalidInput(format!(
                    "synthetic step worker did not complete '{}/{}'",
                    scenario.id, step.id
                )));
            }
            None => {
                if let Some(err) = driver_err {
                    return Err(err);
                }
                return Err(HarnessError::InvalidInput(format!(
                    "synthetic step worker did not complete '{}/{}'",
                    scenario.id, step.id
                )));
            }
        }
    }

    if let Some(err) = driver_err {
        return Err(err);
    }

    Ok(evaluated_steps)
}

fn run_synthetic_scenario_inline(
    args: &RunArgs,
    ctx: StepEvalContext<'_>,
    scenario: &ScenarioSpec,
    snapshot_offset: u32,
) -> HarnessResult<Vec<EvaluatedStep>> {
    let scenario_work = args.out.join("work").join(&scenario.id);
    fs::create_dir_all(&scenario_work).map_err(|err| HarnessError::io(&scenario_work, err))?;

    let mut driver = PlatformDriver::for_kind(DriverKind::Synthetic, args.inject_fault);
    let _prep_trace = driver.prepare_scenario(scenario, &scenario_work)?;

    let mut evaluated = Vec::with_capacity(scenario.steps.len());
    for (step_idx, step) in scenario.steps.iter().enumerate() {
        let step_dir_rel = format!("artifacts/{}/{step_idx:02}-{}", scenario.id, step.id);
        let step_dir = args.out.join(&step_dir_rel);
        fs::create_dir_all(&step_dir).map_err(|err| HarnessError::io(&step_dir, err))?;

        let mut obs = driver.execute_step(scenario, &step.action, &step_dir)?;
        rebase_a11y_tree(&mut obs.a11y, snapshot_offset);
        let job = StepEvalJob {
            seq_idx: step_idx,
            scenario_id: &scenario.id,
            step_idx,
            step,
            step_dir_rel,
            step_dir,
            obs,
        };
        evaluated.push(evaluate_captured_step(ctx, job)?);
    }
    driver.teardown_scenario(scenario)?;
    Ok(evaluated)
}

fn capture_synthetic_scenario<'a>(
    args: &RunArgs,
    scenario: &'a ScenarioSpec,
    snapshot_offset: u32,
) -> HarnessResult<Vec<StepEvalJob<'a>>> {
    let scenario_work = args.out.join("work").join(&scenario.id);
    fs::create_dir_all(&scenario_work).map_err(|err| HarnessError::io(&scenario_work, err))?;

    let mut driver = PlatformDriver::for_kind(DriverKind::Synthetic, args.inject_fault);
    let _prep_trace = driver.prepare_scenario(scenario, &scenario_work)?;

    let mut jobs = Vec::with_capacity(scenario.steps.len());
    for (step_idx, step) in scenario.steps.iter().enumerate() {
        let step_dir_rel = format!("artifacts/{}/{step_idx:02}-{}", scenario.id, step.id);
        let step_dir = args.out.join(&step_dir_rel);
        fs::create_dir_all(&step_dir).map_err(|err| HarnessError::io(&step_dir, err))?;

        let mut obs = driver.execute_step(scenario, &step.action, &step_dir)?;
        rebase_a11y_tree(&mut obs.a11y, snapshot_offset);
        jobs.push(StepEvalJob {
            seq_idx: step_idx,
            scenario_id: &scenario.id,
            step_idx,
            step,
            step_dir_rel,
            step_dir,
            obs,
        });
    }
    driver.teardown_scenario(scenario)?;
    Ok(jobs)
}

fn finalize_scenario_report(
    scenario: &ScenarioSpec,
    evaluated_steps: Vec<EvaluatedStep>,
    golden_manifest: &mut GoldenManifest,
    embedded_images: &mut BTreeMap<String, EmbeddedStepImages>,
    rollup: &mut RunRollup,
) -> ScenarioReport {
    let mut step_reports = Vec::with_capacity(evaluated_steps.len());
    let mut scen_visual_changed = false;
    let mut scen_a11y_regressed = false;
    let mut scen_motion_regressed = false;
    let mut scen_passed = true;

    for done in evaluated_steps {
        rollup.steps_total = rollup.steps_total.saturating_add(1);
        if let Some((rel_dir, entry)) = done.golden_update {
            golden_manifest.entries.insert(rel_dir, entry);
        }
        embedded_images.insert(done.embed_key, done.embedded_images);

        if done.missing_golden {
            rollup.missing_golden_seen = true;
        }
        if done.report.visual_changed {
            rollup.visual_diffs_count = rollup.visual_diffs_count.saturating_add(1);
            scen_visual_changed = true;
        }
        if done.report.a11y_regressed {
            rollup.a11y_issues_count = rollup.a11y_issues_count.saturating_add(1);
            scen_a11y_regressed = true;
        }
        if done.report.motion_regressed {
            rollup.motion_issues_count = rollup.motion_issues_count.saturating_add(1);
            scen_motion_regressed = true;
        }
        if done.report.visual.ssim < rollup.min_ssim {
            rollup.min_ssim = done.report.visual.ssim;
        }
        if done.report.visual.diff_ratio > rollup.max_diff_ratio {
            rollup.max_diff_ratio = done.report.visual.diff_ratio;
        }

        if done.step_passed {
            rollup.steps_passed = rollup.steps_passed.saturating_add(1);
        } else {
            rollup.steps_failed = rollup.steps_failed.saturating_add(1);
            scen_passed = false;
            if !(done.missing_golden
                && !done.report.a11y_regressed
                && !done.report.motion_regressed)
            {
                rollup.regression_seen = true;
            }
        }

        step_reports.push(done.report);
    }

    let theme_str = match scenario.env.theme {
        ThemeMode::Light => "light",
        ThemeMode::Dark => "dark",
    };
    ScenarioReport {
        id: scenario.id.clone(),
        name: scenario.name.clone(),
        surface: scenario.surface.clone(),
        theme: theme_str.to_owned(),
        viewport: scenario.viewport,
        passed: scen_passed,
        visual_changes_detected: scen_visual_changed,
        a11y_regressions_detected: scen_a11y_regressed,
        motion_regressions_detected: scen_motion_regressed,
        steps: step_reports,
    }
}

fn evaluate_captured_step(
    ctx: StepEvalContext<'_>,
    job: StepEvalJob<'_>,
) -> HarnessResult<EvaluatedStep> {
    let StepEvalJob {
        seq_idx: _,
        scenario_id,
        step_idx,
        step,
        step_dir_rel,
        step_dir,
        obs,
    } = job;

    let golden_rel_dir = format!("{scenario_id}/{}", step.id);
    let golden_png_rel = format!("{golden_rel_dir}/baseline.png");
    let golden_a11y_rel = format!("{golden_rel_dir}/a11y.json");
    let golden_png_path = ctx.goldens_dir.join(&golden_png_rel);
    let golden_a11y_path = ctx.goldens_dir.join(&golden_a11y_rel);

    let vcfg = VisualDiffConfig {
        max_diff_ratio: step.assertions.max_diff_ratio,
        min_ssim: step.assertions.min_ssim,
        yiq_threshold: step.assertions.yiq_threshold,
        ignore_rects: step.assertions.ignore_rects.clone(),
        detect_anti_aliasing: true,
    };

    let (
        vdiff,
        encoded_pngs,
        actual_sha256,
        baseline_sha256,
        baseline_a11y_rel_artifact,
        a11y_report,
        golden_update,
    ) = if ctx.update_goldens {
        // Zero-double-encode path: compare screenshot against itself without cloning,
        // encode `actual.png` once, and reuse the identical encoded bytes + JSON payload
        // for both step artifacts and the committed golden fixture.
        let vdiff = compare_images(Some(&obs.screenshot), &obs.screenshot, &vcfg)?;
        let encoded_pngs = vdiff.write_artifacts_encoded(&step_dir)?;
        let actual_sha256 = bytes_sha256(&encoded_pngs.actual_png);

        if let Some(parent) = golden_png_path.parent() {
            fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
        }
        fs::write(&golden_png_path, &encoded_pngs.actual_png)
            .map_err(|err| HarnessError::io(&golden_png_path, err))?;

        let actual_a11y_json = serde_json::to_string_pretty(&obs.a11y)
            .map_err(|err| HarnessError::json("serializing actual a11y", err))?;
        let actual_a11y_payload = format!("{actual_a11y_json}\n");
        let actual_a11y_path = step_dir.join("a11y-actual.json");
        let baseline_a11y_path = step_dir.join("a11y-baseline.json");
        fs::write(&golden_a11y_path, &actual_a11y_payload)
            .map_err(|err| HarnessError::io(&golden_a11y_path, err))?;
        fs::write(&actual_a11y_path, &actual_a11y_payload)
            .map_err(|err| HarnessError::io(&actual_a11y_path, err))?;
        fs::write(&baseline_a11y_path, &actual_a11y_payload)
            .map_err(|err| HarnessError::io(&baseline_a11y_path, err))?;

        let a11y_sha256 = bytes_sha256(actual_a11y_payload.as_bytes());
        let audit_platform = step.assertions.audit_platform.unwrap_or(ctx.driver_kind);
        let mut audit_cfg = A11yAuditConfig::for_platform(audit_platform);
        audit_cfg.max_layout_shift_px = step.assertions.max_layout_shift_px;
        let a11y_report = diff_and_audit_a11y(Some(&obs.a11y), &obs.a11y, &audit_cfg);

        let entry = GoldenEntry {
            png_path: golden_png_rel,
            png_sha256: actual_sha256.clone(),
            a11y_path: golden_a11y_rel,
            a11y_sha256,
        };
        (
            vdiff,
            encoded_pngs,
            actual_sha256.clone(),
            Some(actual_sha256),
            Some(format!("{step_dir_rel}/a11y-baseline.json")),
            a11y_report,
            Some((golden_rel_dir.clone(), entry)),
        )
    } else {
        let (baseline_img, baseline_sha256, baseline_a11y) =
            load_existing_golden(&golden_png_path, &golden_a11y_path)?;

        let vdiff = compare_images(baseline_img.as_ref(), &obs.screenshot, &vcfg)?;
        let encoded_pngs = vdiff.write_artifacts_encoded(&step_dir)?;
        let actual_sha256 = bytes_sha256(&encoded_pngs.actual_png);

        let actual_a11y_path = step_dir.join("a11y-actual.json");
        let actual_a11y_json = serde_json::to_string_pretty(&obs.a11y)
            .map_err(|err| HarnessError::json("serializing actual a11y", err))?;
        fs::write(&actual_a11y_path, format!("{actual_a11y_json}\n"))
            .map_err(|err| HarnessError::io(&actual_a11y_path, err))?;

        let baseline_a11y_rel_artifact = if let Some(ref ba) = baseline_a11y {
            let bp = step_dir.join("a11y-baseline.json");
            let bjson = serde_json::to_string_pretty(ba)
                .map_err(|err| HarnessError::json("serializing baseline a11y", err))?;
            fs::write(&bp, format!("{bjson}\n")).map_err(|err| HarnessError::io(&bp, err))?;
            Some(format!("{step_dir_rel}/a11y-baseline.json"))
        } else {
            None
        };

        let audit_platform = step.assertions.audit_platform.unwrap_or(ctx.driver_kind);
        let mut audit_cfg = A11yAuditConfig::for_platform(audit_platform);
        audit_cfg.max_layout_shift_px = step.assertions.max_layout_shift_px;
        let a11y_report = diff_and_audit_a11y(baseline_a11y.as_ref(), &obs.a11y, &audit_cfg);
        (
            vdiff,
            encoded_pngs,
            actual_sha256,
            baseline_sha256,
            baseline_a11y_rel_artifact,
            a11y_report,
            None,
        )
    };

    let embedded_images = EmbeddedStepImages::from_encoded_artifacts(&encoded_pngs);
    let motion_report = match (&step.action, &obs.motion_frames) {
        (StepAction::CaptureMotion { budget, .. }, Some(frames)) => {
            Some(evaluate_motion(frames, budget))
        }
        _ => None,
    };

    let mut failure_reasons = Vec::new();
    let mut missing_golden_step = false;
    if !vdiff.metrics.baseline_exists {
        missing_golden_step = true;
        failure_reasons.push(format!(
            "missing golden baseline '{}'",
            golden_png_path.display()
        ));
    } else if !vdiff.metrics.passed {
        failure_reasons.push(format!(
            "visual regression: diff_ratio={:.4}% (max {:.4}%), ssim={:.4} (min {:.4}), clusters={}",
            vdiff.metrics.diff_ratio * 100.0,
            vdiff.metrics.max_diff_ratio_threshold * 100.0,
            vdiff.metrics.ssim,
            vdiff.metrics.min_ssim_threshold,
            vdiff.metrics.change_clusters.len()
        ));
    }

    append_a11y_failures(
        &a11y_report,
        step.assertions.max_layout_shift_px,
        &mut failure_reasons,
    );

    let mut semantic_assert_failed = false;
    for query in &step.assertions.expect_present {
        if obs.a11y.find_by_query(query).is_empty() {
            semantic_assert_failed = true;
            failure_reasons.push(format!(
                "expected accessibility element matching '{query}' not found"
            ));
        }
    }
    for exp in &step.assertions.expect_enabled {
        let found = obs.a11y.find_by_query(&exp.target);
        match found.first() {
            None => {
                semantic_assert_failed = true;
                failure_reasons.push(format!(
                    "expected element '{}' for enabled={} check not found",
                    exp.target, exp.enabled
                ));
            }
            Some(node) if node.state.enabled != exp.enabled => {
                semantic_assert_failed = true;
                failure_reasons.push(format!(
                    "element '{}' expected enabled={}, observed enabled={}",
                    exp.target, exp.enabled, node.state.enabled
                ));
            }
            Some(_) => {}
        }
    }

    let motion_regressed = motion_report.as_ref().is_some_and(|m| !m.passed);
    if let Some(ref mr) = motion_report {
        for v in &mr.violations {
            failure_reasons.push(format!("motion: {v}"));
        }
    }

    let visual_changed = !vdiff.metrics.passed;
    let a11y_regressed = !a11y_report.passed || semantic_assert_failed;
    let step_passed = failure_reasons.is_empty();
    let status = if step_passed {
        "passed"
    } else if missing_golden_step && !a11y_regressed && !motion_regressed {
        "missing-golden"
    } else {
        "failed"
    };

    Ok(EvaluatedStep {
        embed_key: golden_rel_dir,
        embedded_images,
        golden_update,
        missing_golden: missing_golden_step,
        step_passed,
        report: StepReport {
            id: step.id.clone(),
            index: step_idx,
            action: action_label(&step.action).to_owned(),
            status: status.to_owned(),
            visual_changed,
            a11y_regressed,
            motion_regressed,
            visual: vdiff.metrics,
            a11y: a11y_report,
            motion: motion_report,
            artifacts: StepArtifacts {
                baseline_png: format!("{step_dir_rel}/baseline.png"),
                actual_png: format!("{step_dir_rel}/actual.png"),
                diff_heatmap_png: format!("{step_dir_rel}/diff-heatmap.png"),
                side_by_side_png: format!("{step_dir_rel}/side-by-side.png"),
                baseline_a11y_json: baseline_a11y_rel_artifact,
                actual_a11y_json: format!("{step_dir_rel}/a11y-actual.json"),
                actual_sha256,
                baseline_sha256,
            },
            failure_reasons,
        },
    })
}

fn append_a11y_failures(
    a11y_report: &crate::a11y::A11yDiffReport,
    max_layout_shift_px: f64,
    failure_reasons: &mut Vec<String>,
) {
    if a11y_report.passed {
        return;
    }
    if !a11y_report.added_keys.is_empty() || !a11y_report.removed_keys.is_empty() {
        failure_reasons.push(format!(
            "a11y tree structure changed: +{} added, -{} removed",
            a11y_report.added_nodes, a11y_report.removed_nodes
        ));
    }
    for ch in &a11y_report.node_changes {
        failure_reasons.push(format!(
            "a11y '{}' {} mutated: '{}' -> '{}'",
            ch.stable_key, ch.field, ch.before, ch.after
        ));
    }
    for sh in &a11y_report.layout_shifts {
        failure_reasons.push(format!(
            "layout shift on '{}' ({}): {:.1}px > {:.1}px",
            sh.stable_key, sh.label, sh.max_delta_px, max_layout_shift_px
        ));
    }
    for tv in &a11y_report.touch_target_violations {
        failure_reasons.push(format!(
            "touch target '{}' ({}) is {:.0}x{:.0} < min {:.0}",
            tv.stable_key, tv.label, tv.width, tv.height, tv.required_min_px
        ));
    }
    for cv in &a11y_report.contrast_violations {
        failure_reasons.push(format!(
            "contrast violation on '{}': {:.2}:1 < {:.1}:1 ({} on {})",
            cv.stable_key,
            cv.contrast_ratio,
            cv.required_ratio,
            cv.foreground_hex,
            cv.background_hex
        ));
    }
    for dv in &a11y_report.duplicate_label_violations {
        failure_reasons.push(format!(
            "duplicate interactive {} label '{}' ({}x)",
            dv.role, dv.label, dv.occurrences
        ));
    }
}

/// Execute `hpm-native-harness diff`.
pub fn execute_diff(args: &DiffArgs) -> HarnessResult<HarnessExitCode> {
    fs::create_dir_all(&args.out).map_err(|err| HarnessError::io(&args.out, err))?;
    let (base_join, act_join, base_a11y_join, act_a11y_join) = thread::scope(|scope| {
        let h_base = scope.spawn(|| RgbaImage::load_png(&args.baseline));
        let h_act = scope.spawn(|| RgbaImage::load_png(&args.actual));
        let h_base_a11y = scope.spawn(|| load_optional_a11y(args.baseline_a11y.as_deref()));
        let h_act_a11y = scope.spawn(|| load_optional_a11y(args.actual_a11y.as_deref()));
        (
            h_base.join(),
            h_act.join(),
            h_base_a11y.join(),
            h_act_a11y.join(),
        )
    });
    let base_img = base_join.map_err(|_| HarnessError::PngDecode {
        path: args.baseline.clone(),
        message: "baseline PNG decode worker panicked".to_owned(),
    })??;
    let act_img = act_join.map_err(|_| HarnessError::PngDecode {
        path: args.actual.clone(),
        message: "actual PNG decode worker panicked".to_owned(),
    })??;

    let mut ignore_rects = Vec::with_capacity(args.ignore_rects.len());
    for raw in &args.ignore_rects {
        ignore_rects.push(PixelRect::parse_csv(raw)?);
    }

    let vcfg = VisualDiffConfig {
        max_diff_ratio: args.max_diff_ratio,
        min_ssim: args.min_ssim,
        yiq_threshold: args.yiq_threshold,
        ignore_rects,
        detect_anti_aliasing: true,
    };
    let vdiff = compare_images(Some(&base_img), &act_img, &vcfg)?;
    let encoded_pngs = vdiff.write_artifacts_encoded(&args.out)?;
    let actual_sha256 = bytes_sha256(&encoded_pngs.actual_png);
    let baseline_sha256 = Some(bytes_sha256(&encoded_pngs.baseline_png));
    let mut embedded_images = BTreeMap::new();
    embedded_images.insert(
        "standalone-diff/compare".to_owned(),
        EmbeddedStepImages::from_encoded_artifacts(&encoded_pngs),
    );

    let base_a11y = base_a11y_join
        .map_err(|_| HarnessError::InvalidInput("baseline a11y loader panicked".to_owned()))??;
    let act_a11y_opt = act_a11y_join
        .map_err(|_| HarnessError::InvalidInput("actual a11y loader panicked".to_owned()))??;

    let act_a11y = act_a11y_opt.unwrap_or_else(|| A11yTree {
        snapshot_id: "s00000001".to_owned(),
        platform: args.platform.as_str().to_owned(),
        viewport_width: f64::from(act_img.width()),
        viewport_height: f64::from(act_img.height()),
        nodes: Vec::new(),
    });
    let mut audit_cfg = A11yAuditConfig::for_platform(args.platform);
    audit_cfg.max_layout_shift_px = args.max_layout_shift_px;
    let a11y_rep = diff_and_audit_a11y(base_a11y.as_ref(), &act_a11y, &audit_cfg);

    let actual_a11y_path = args.out.join("a11y-actual.json");
    let a11y_str = serde_json::to_string_pretty(&act_a11y)
        .map_err(|err| HarnessError::json("serializing actual a11y", err))?;
    fs::write(&actual_a11y_path, format!("{a11y_str}\n"))
        .map_err(|err| HarnessError::io(&actual_a11y_path, err))?;

    let passed = vdiff.metrics.passed && a11y_rep.passed;
    let mut reasons = Vec::new();
    if !vdiff.metrics.passed {
        reasons.push(format!(
            "visual diff exceeded threshold: {:.4}% (max {:.4}%), ssim {:.4} (min {:.4})",
            vdiff.metrics.diff_ratio * 100.0,
            args.max_diff_ratio * 100.0,
            vdiff.metrics.ssim,
            args.min_ssim
        ));
    }
    if !a11y_rep.passed {
        reasons.push(format!(
            "a11y/layout regression: +{} -{} ~{}, shifts={}, targets={}, contrast={}",
            a11y_rep.added_nodes,
            a11y_rep.removed_nodes,
            a11y_rep.changed_nodes,
            a11y_rep.layout_shifts.len(),
            a11y_rep.touch_target_violations.len(),
            a11y_rep.contrast_violations.len()
        ));
    }

    let report = HarnessReport {
        schema_version: REPORT_SCHEMA_VERSION.to_owned(),
        harness_version: env!("CARGO_PKG_VERSION").to_owned(),
        platform: args.platform.default_platform_label().to_owned(),
        driver: args.platform.as_str().to_owned(),
        git_sha: "standalone-diff".to_owned(),
        generated_at_utc: now_utc_rfc3339(),
        suite_name: "standalone-diff".to_owned(),
        passed,
        visual_changes_detected: !vdiff.metrics.passed,
        a11y_regressions_detected: !a11y_rep.passed,
        motion_regressions_detected: false,
        summary: ReportSummary {
            scenarios_total: 1,
            scenarios_passed: usize::from(passed),
            scenarios_failed: usize::from(!passed),
            steps_total: 1,
            steps_passed: usize::from(passed),
            steps_failed: usize::from(!passed),
            visual_diffs_count: usize::from(!vdiff.metrics.passed),
            a11y_issues_count: usize::from(!a11y_rep.passed),
            motion_issues_count: 0,
            min_ssim: vdiff.metrics.ssim,
            max_diff_ratio: vdiff.metrics.diff_ratio,
        },
        html_report_path: "trace.html".to_owned(),
        scenarios: vec![ScenarioReport {
            id: "standalone-diff".to_owned(),
            name: "Standalone Perceptual & Semantic Diff".to_owned(),
            surface: "standalone".to_owned(),
            theme: "unknown".to_owned(),
            viewport: ViewportSpec {
                width: vdiff.metrics.width,
                height: vdiff.metrics.height,
                scale_factor: 1.0,
            },
            passed,
            visual_changes_detected: !vdiff.metrics.passed,
            a11y_regressions_detected: !a11y_rep.passed,
            motion_regressions_detected: false,
            steps: vec![StepReport {
                id: "compare".to_owned(),
                index: 0,
                action: "diff".to_owned(),
                status: if passed { "passed" } else { "failed" }.to_owned(),
                visual_changed: !vdiff.metrics.passed,
                a11y_regressed: !a11y_rep.passed,
                motion_regressed: false,
                visual: vdiff.metrics,
                a11y: a11y_rep,
                motion: None,
                artifacts: StepArtifacts {
                    baseline_png: "baseline.png".to_owned(),
                    actual_png: "actual.png".to_owned(),
                    diff_heatmap_png: "diff-heatmap.png".to_owned(),
                    side_by_side_png: "side-by-side.png".to_owned(),
                    baseline_a11y_json: None,
                    actual_a11y_json: "a11y-actual.json".to_owned(),
                    actual_sha256,
                    baseline_sha256,
                },
                failure_reasons: reasons,
            }],
        }],
    };

    let diff_json_path = args.out.join("diff.json");
    let json = serde_json::to_string_pretty(&report)
        .map_err(|err| HarnessError::json("serializing diff.json", err))?;
    fs::write(&diff_json_path, format!("{json}\n"))
        .map_err(|err| HarnessError::io(&diff_json_path, err))?;

    let trace_path = args.out.join("trace.html");
    write_offline_html_report_with_images(&report, &args.out, &trace_path, embedded_images)?;

    match args.format {
        OutputFormat::Human => {
            write_stdout(&format_run_human(&report, &diff_json_path, &trace_path))?;
        }
        OutputFormat::Json => write_stdout(&format!("{json}\n"))?,
    }

    Ok(if passed {
        HarnessExitCode::Pass
    } else {
        HarnessExitCode::Regression
    })
}

/// Execute `hpm-native-harness approve`.
pub fn execute_approve(args: &ApproveArgs) -> HarnessResult<HarnessExitCode> {
    let outcome = approve_from_report(
        &args.report,
        &args.goldens,
        &args.scenarios,
        &args.steps,
        args.dry_run,
    )?;
    match args.format {
        OutputFormat::Human => {
            use std::fmt::Write as _;

            let mode = if outcome.dry_run {
                "DRY-RUN"
            } else {
                "APPROVED"
            };
            let mut out = format!(
                "[{mode}] {} golden(s) -> {}\n",
                outcome.updated_count, outcome.manifest_path
            );
            for k in &outcome.approved_keys {
                let _ = writeln!(out, "  - {k}");
            }
            write_stdout(&out)?;
        }
        OutputFormat::Json => {
            let json = serde_json::to_string_pretty(&outcome)
                .map_err(|err| HarnessError::json("serializing approve outcome", err))?;
            write_stdout(&format!("{json}\n"))?;
        }
    }
    Ok(HarnessExitCode::Pass)
}

/// Execute `hpm-native-harness pr-summary`.
pub fn execute_pr_summary(args: &PrSummaryArgs) -> HarnessResult<HarnessExitCode> {
    let opts = PrSummaryOptions {
        image_base_url: args.image_base_url.clone(),
        run_url: args.run_url.clone(),
        comment_marker: args.comment_marker.clone(),
        max_inline_diffs: args.max_inline_diffs,
    };
    let (markdown, manifest) = build_pr_summary(&args.reports, &opts)?;
    write_pr_summary_files(&args.out_md, &args.out_manifest, &markdown, &manifest)?;

    write_stdout(&format!(
        "pr-summary written: md='{}', manifest='{}', visual_changes={}, attachments={}\n",
        args.out_md.display(),
        args.out_manifest.display(),
        manifest.visual_changes_detected,
        manifest.attachments.len()
    ))?;

    if args.fail_on_diff && manifest.any_failure {
        Ok(HarnessExitCode::Regression)
    } else {
        Ok(HarnessExitCode::Pass)
    }
}

fn load_existing_golden(
    png_path: &Path,
    a11y_path: &Path,
) -> HarnessResult<(Option<RgbaImage>, Option<String>, Option<A11yTree>)> {
    let (baseline_img, baseline_sha256) = match fs::read(png_path) {
        Ok(bytes) => {
            let decoded = RgbaImage::decode_png_bytes(&bytes, png_path)?;
            let sha = bytes_sha256(&bytes);
            (Some(decoded), Some(sha))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (None, None),
        Err(err) => return Err(HarnessError::io(png_path, err)),
    };

    let baseline_a11y = match fs::read_to_string(a11y_path) {
        Ok(raw) => Some(serde_json::from_str(&raw).map_err(|err| {
            HarnessError::json(
                format!("parsing golden a11y '{}'", a11y_path.display()),
                err,
            )
        })?),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(HarnessError::io(a11y_path, err)),
    };

    Ok((baseline_img, baseline_sha256, baseline_a11y))
}

fn load_optional_a11y(path: Option<&Path>) -> HarnessResult<Option<A11yTree>> {
    let Some(p) = path else {
        return Ok(None);
    };
    let raw = fs::read_to_string(p).map_err(|err| HarnessError::io(p, err))?;
    let tree: A11yTree = serde_json::from_str(&raw)
        .map_err(|err| HarnessError::json(format!("parsing '{}'", p.display()), err))?;
    Ok(Some(tree))
}

const fn action_label(action: &StepAction) -> &'static str {
    match action {
        StepAction::Snapshot => "snapshot",
        StepAction::Click { .. } => "click",
        StepAction::SetValue { .. } => "set-value",
        StepAction::DeepLink { .. } => "deep-link",
        StepAction::PushNotification { .. } => "push-notification",
        StepAction::CaptureMotion { .. } => "capture-motion",
        StepAction::SetEnvironment { .. } => "set-environment",
    }
}

fn format_run_human(report: &HarnessReport, report_path: &Path, trace_path: &Path) -> String {
    use std::fmt::Write as _;

    let status = if report.passed { "PASS" } else { "FAIL" };
    let mut out = format!(
        "[{status}] suite='{}' platform='{}' driver='{}' steps={}/{} visual_diffs={} a11y_issues={} motion_issues={} min_ssim={:.4}\n",
        report.suite_name,
        report.platform,
        report.driver,
        report.summary.steps_passed,
        report.summary.steps_total,
        report.summary.visual_diffs_count,
        report.summary.a11y_issues_count,
        report.summary.motion_issues_count,
        report.summary.min_ssim
    );
    for scen in &report.scenarios {
        for step in &scen.steps {
            if !step.failure_reasons.is_empty() {
                let _ = writeln!(out, "  FAIL {}/{}:", scen.id, step.id);
                for reason in &step.failure_reasons {
                    let _ = writeln!(out, "    - {reason}");
                }
            }
        }
    }
    let _ = writeln!(
        out,
        "  report: {}\n  trace:  {}",
        report_path.display(),
        trace_path.display()
    );
    out
}

fn write_stdout(text: &str) -> HarnessResult<()> {
    let mut handle = std::io::stdout().lock();
    handle.write_all(text.as_bytes())?;
    handle.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{
        MAX_SYNTHETIC_WAVE_STEPS, execute_run, execute_run_pipelined, execute_run_sequential,
        execute_run_synthetic_parallel, execute_run_synthetic_parallel_inner,
        has_duplicate_step_keys,
    };
    use crate::cli::{DriverKind, FaultInjection, OutputFormat, RunArgs};
    use crate::driver::PlatformDriver;
    use crate::error::{HarnessError, HarnessExitCode};
    use crate::motion::MotionBudget;
    use crate::report::GoldenManifest;
    use crate::scenario::{
        DeterministicEnv, ScenarioSpec, ScenarioStep, ScenarioSuite, StepAction, StepAssertions,
        ViewportSpec, load_suite,
    };

    #[test]
    fn duplicate_step_key_detection_forces_sequential_safety() {
        let step = ScenarioStep {
            id: "dup".to_owned(),
            description: String::new(),
            action: StepAction::Snapshot,
            assertions: StepAssertions::default(),
        };
        let scen = ScenarioSpec {
            id: "s1".to_owned(),
            name: "S1".to_owned(),
            surface: "review-desk".to_owned(),
            app_target: None,
            viewport: ViewportSpec::default(),
            env: DeterministicEnv::default(),
            steps: vec![step.clone(), step],
        };
        let suite = ScenarioSuite {
            suite_name: "dup-suite".to_owned(),
            schema_version: "1.0.0".to_owned(),
            scenarios: vec![scen],
        };
        assert!(has_duplicate_step_keys(&suite));

        let step_a = ScenarioStep {
            id: "step-a".to_owned(),
            description: String::new(),
            action: StepAction::Snapshot,
            assertions: StepAssertions::default(),
        };
        let step_b = ScenarioStep {
            id: "step-b".to_owned(),
            description: String::new(),
            action: StepAction::Snapshot,
            assertions: StepAssertions::default(),
        };
        let dup_scen_suite = ScenarioSuite {
            suite_name: "dup-scen-suite".to_owned(),
            schema_version: "1.0.0".to_owned(),
            scenarios: vec![
                ScenarioSpec {
                    id: "same-id".to_owned(),
                    name: "First".to_owned(),
                    surface: "review-desk".to_owned(),
                    app_target: None,
                    viewport: ViewportSpec::default(),
                    env: DeterministicEnv::default(),
                    steps: vec![step_a],
                },
                ScenarioSpec {
                    id: "same-id".to_owned(),
                    name: "Second".to_owned(),
                    surface: "review-desk".to_owned(),
                    app_target: None,
                    viewport: ViewportSpec::default(),
                    env: DeterministicEnv::default(),
                    steps: vec![step_b],
                },
            ],
        };
        assert!(has_duplicate_step_keys(&dup_scen_suite));
    }

    #[test]
    fn pipelined_and_sequential_runs_produce_identical_reports_and_artifacts() {
        let suite_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/suites/glacier-core.toml");
        let suite = load_suite(&suite_path).expect("load glacier-core suite");
        let tmp = tempfile::TempDir::new().expect("tempdir");

        // 1) Update-goldens parity (sequential vs pipelined)
        let seq_goldens = tmp.path().join("goldens-seq");
        let par_goldens = tmp.path().join("goldens-par");
        let seq_out = tmp.path().join("out-seq-update");
        let par_out = tmp.path().join("out-par-update");

        let mk_args =
            |out: PathBuf, goldens: PathBuf, update: bool, fault: FaultInjection| RunArgs {
                suite: suite_path.clone(),
                goldens,
                out,
                driver: DriverKind::Synthetic,
                platform_label: Some("synthetic".to_owned()),
                git_sha: Some("parity-test".to_owned()),
                update_goldens: update,
                fail_fast: false,
                inject_fault: fault,
                format: OutputFormat::Json,
            };

        let seq_args = mk_args(seq_out, seq_goldens.clone(), true, FaultInjection::None);
        let par_args = mk_args(par_out, par_goldens.clone(), true, FaultInjection::None);
        let mut seq_drv = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut par_drv = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut seq_manifest = GoldenManifest::load_or_empty(&seq_goldens).expect("seq manifest");
        let mut par_manifest = GoldenManifest::load_or_empty(&par_goldens).expect("par manifest");

        let (seq_scens, seq_imgs, seq_roll) =
            execute_run_sequential(&seq_args, &suite, &mut seq_drv, &mut seq_manifest)
                .expect("seq update");
        let (par_scens, par_imgs, par_roll) =
            execute_run_pipelined(&par_args, &suite, &mut par_drv, &mut par_manifest, 4)
                .expect("par update");

        assert_eq!(seq_manifest.entries.len(), par_manifest.entries.len());
        for (k, se) in &seq_manifest.entries {
            let pe = par_manifest.entries.get(k).expect("matching golden entry");
            assert_eq!(se.png_sha256, pe.png_sha256);
            assert_eq!(se.a11y_sha256, pe.a11y_sha256);
        }
        assert_eq!(seq_roll.steps_total, par_roll.steps_total);
        assert_eq!(seq_roll.steps_passed, par_roll.steps_passed);
        assert_eq!(seq_roll.min_ssim.to_bits(), par_roll.min_ssim.to_bits());
        assert_eq!(
            serde_json::to_string(&seq_scens).expect("ser seq"),
            serde_json::to_string(&par_scens).expect("ser par")
        );
        assert_eq!(
            seq_imgs.keys().collect::<Vec<_>>(),
            par_imgs.keys().collect::<Vec<_>>()
        );

        // 2) Regression fault parity (sequential vs pipelined against the freshly built goldens)
        let seq_fault_args = mk_args(
            tmp.path().join("out-seq-fault"),
            seq_goldens,
            false,
            FaultInjection::ColorDrift,
        );
        let par_fault_args = mk_args(
            tmp.path().join("out-par-fault"),
            par_goldens,
            false,
            FaultInjection::ColorDrift,
        );
        let mut fault_seq_driver =
            PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::ColorDrift);
        let mut fault_par_driver =
            PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::ColorDrift);
        let mut fm1 = GoldenManifest::load_or_empty(tmp.path()).expect("m1");
        let mut fm2 = GoldenManifest::load_or_empty(tmp.path()).expect("m2");

        let (sf_scens, _, sf_roll) =
            execute_run_sequential(&seq_fault_args, &suite, &mut fault_seq_driver, &mut fm1)
                .expect("seq fault");
        let (pf_scens, _, pf_roll) =
            execute_run_pipelined(&par_fault_args, &suite, &mut fault_par_driver, &mut fm2, 4)
                .expect("par fault");

        assert_eq!(sf_roll.visual_diffs_count, pf_roll.visual_diffs_count);
        assert_eq!(sf_roll.min_ssim.to_bits(), pf_roll.min_ssim.to_bits());
        assert_eq!(
            sf_roll.max_diff_ratio.to_bits(),
            pf_roll.max_diff_ratio.to_bits()
        );
        assert_eq!(
            serde_json::to_string(&sf_scens).expect("ser sf"),
            serde_json::to_string(&pf_scens).expect("ser pf")
        );

        // 3) Synthetic full-parallel capture+eval parity (must match sequential bit-for-bit!)
        let syn_goldens = tmp.path().join("goldens-syn");
        let syn_args = mk_args(
            tmp.path().join("out-syn-update"),
            syn_goldens.clone(),
            true,
            FaultInjection::None,
        );
        let mut syn_manifest = GoldenManifest::load_or_empty(&syn_goldens).expect("syn manifest");
        let (syn_scens, syn_imgs, syn_roll) =
            execute_run_synthetic_parallel(&syn_args, &suite, &mut syn_manifest, 4)
                .expect("syn update");
        assert_eq!(seq_roll.steps_total, syn_roll.steps_total);
        assert_eq!(seq_roll.min_ssim.to_bits(), syn_roll.min_ssim.to_bits());
        assert_eq!(
            serde_json::to_string(&seq_scens).expect("ser seq2"),
            serde_json::to_string(&syn_scens).expect("ser syn")
        );
        assert_eq!(
            seq_imgs.keys().collect::<Vec<_>>(),
            syn_imgs.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn deterministic_first_error_precedence_and_early_exit_across_modes() {
        let suite_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/suites/glacier-core.toml");
        let suite = load_suite(&suite_path).expect("load glacier-core suite");
        assert!(suite.scenarios.len() >= 2);
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let goldens = tmp.path().join("goldens");

        let mk_args = |out: PathBuf, update: bool, fault: FaultInjection| RunArgs {
            suite: suite_path.clone(),
            goldens: goldens.clone(),
            out,
            driver: DriverKind::Synthetic,
            platform_label: Some("synthetic".to_owned()),
            git_sha: Some("err-precedence".to_owned()),
            update_goldens: update,
            fail_fast: false,
            inject_fault: fault,
            format: OutputFormat::Json,
        };

        // Seed valid goldens first.
        let seed_args = mk_args(tmp.path().join("seed"), true, FaultInjection::None);
        let mut seed_drv = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut seed_manifest = GoldenManifest::load_or_empty(&goldens).expect("seed manifest");
        execute_run_sequential(&seed_args, &suite, &mut seed_drv, &mut seed_manifest)
            .expect("seed goldens");

        // Corrupt BOTH the first scenario's first step and the last scenario's first step.
        let first_scen = suite.scenarios.first().expect("first scenario");
        let first_step = first_scen.steps.first().expect("first step");
        let last_scen = suite.scenarios.last().expect("last scenario");
        let last_step = last_scen.steps.first().expect("last step");
        let first_png = goldens
            .join(&first_scen.id)
            .join(&first_step.id)
            .join("baseline.png");
        let last_png = goldens
            .join(&last_scen.id)
            .join(&last_step.id)
            .join("baseline.png");
        fs::write(&first_png, b"corrupt-first-png").expect("corrupt first");
        fs::write(&last_png, b"corrupt-last-png").expect("corrupt last");

        let check_first_png_err = |res: Result<_, HarnessError>, label: &str| match res {
            Err(HarnessError::PngDecode { path, .. }) => {
                assert_eq!(path, first_png, "{label} returned wrong error precedence");
            }
            other => {
                assert!(
                    matches!(other, Err(HarnessError::PngDecode { .. })),
                    "{label} expected PngDecode on first step"
                );
            }
        };

        let mut d_seq = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut m_seq = GoldenManifest::load_or_empty(&goldens).expect("m_seq");
        check_first_png_err(
            execute_run_sequential(
                &mk_args(tmp.path().join("out-seq"), false, FaultInjection::None),
                &suite,
                &mut d_seq,
                &mut m_seq,
            ),
            "sequential",
        );

        let mut d_pipe = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut m_pipe = GoldenManifest::load_or_empty(&goldens).expect("m_pipe");
        check_first_png_err(
            execute_run_pipelined(
                &mk_args(tmp.path().join("out-pipe"), false, FaultInjection::None),
                &suite,
                &mut d_pipe,
                &mut m_pipe,
                4,
            ),
            "pipelined",
        );

        // Inline synthetic parallel path (`scenarios.len() >= workers`).
        let mut m_inline = GoldenManifest::load_or_empty(&goldens).expect("m_inline");
        check_first_png_err(
            execute_run_synthetic_parallel(
                &mk_args(tmp.path().join("out-inline"), false, FaultInjection::None),
                &suite,
                &mut m_inline,
                2,
            ),
            "synthetic-inline",
        );

        // Wave synthetic parallel path (`scenarios.len() < workers`).
        let mut m_wave = GoldenManifest::load_or_empty(&goldens).expect("m_wave");
        check_first_png_err(
            execute_run_synthetic_parallel(
                &mk_args(tmp.path().join("out-wave"), false, FaultInjection::None),
                &suite,
                &mut m_wave,
                8,
            ),
            "synthetic-wave",
        );

        // Verify worker eval error on step 0 beats a later driver error on step 1 in pipelined mode,
        // and that fixing step 0 surfaces the step 1 driver error cleanly.
        let mixed_suite = ScenarioSuite {
            suite_name: "mixed-err-suite".to_owned(),
            schema_version: "1.0.0".to_owned(),
            scenarios: vec![
                ScenarioSpec {
                    id: first_scen.id.clone(),
                    name: "Valid first".to_owned(),
                    surface: "review-desk".to_owned(),
                    app_target: None,
                    viewport: ViewportSpec::default(),
                    env: DeterministicEnv::default(),
                    steps: vec![ScenarioStep {
                        id: first_step.id.clone(),
                        description: String::new(),
                        action: StepAction::Snapshot,
                        assertions: StepAssertions::default(),
                    }],
                },
                ScenarioSpec {
                    id: "bad-viewport".to_owned(),
                    name: "Zero viewport".to_owned(),
                    surface: "review-desk".to_owned(),
                    app_target: None,
                    viewport: ViewportSpec {
                        width: 0,
                        height: 0,
                        scale_factor: 1.0,
                    },
                    env: DeterministicEnv::default(),
                    steps: vec![ScenarioStep {
                        id: "fail-capture".to_owned(),
                        description: String::new(),
                        action: StepAction::Snapshot,
                        assertions: StepAssertions::default(),
                    }],
                },
            ],
        };

        let mut d_mix_seq = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut m_mix_seq = GoldenManifest::load_or_empty(&goldens).expect("m_mix_seq");
        check_first_png_err(
            execute_run_sequential(
                &mk_args(tmp.path().join("out-mix-seq"), false, FaultInjection::None),
                &mixed_suite,
                &mut d_mix_seq,
                &mut m_mix_seq,
            ),
            "mixed-seq-eval-before-driver",
        );

        let mut d_mix_pipe = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut m_mix_pipe = GoldenManifest::load_or_empty(&goldens).expect("m_mix_pipe");
        check_first_png_err(
            execute_run_pipelined(
                &mk_args(tmp.path().join("out-mix-pipe"), false, FaultInjection::None),
                &mixed_suite,
                &mut d_mix_pipe,
                &mut m_mix_pipe,
                2,
            ),
            "mixed-pipe-eval-before-driver",
        );

        // Remove the corrupt golden so step 0 completes as missing-golden and step 1 fails capture.
        fs::remove_file(&first_png).expect("remove corrupt golden");
        let mut d_drv_seq = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut m_drv_seq = GoldenManifest::load_or_empty(&goldens).expect("m_drv_seq");
        let seq_drv_res = execute_run_sequential(
            &mk_args(tmp.path().join("out-drv-seq"), false, FaultInjection::None),
            &mixed_suite,
            &mut d_drv_seq,
            &mut m_drv_seq,
        );
        assert!(matches!(seq_drv_res, Err(HarnessError::InvalidImage(_))));

        let mut d_drv_pipe = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut m_drv_pipe = GoldenManifest::load_or_empty(&goldens).expect("m_drv_pipe");
        let drv_res = execute_run_pipelined(
            &mk_args(tmp.path().join("out-drv-pipe"), false, FaultInjection::None),
            &mixed_suite,
            &mut d_drv_pipe,
            &mut m_drv_pipe,
            2,
        );
        assert!(matches!(drv_res, Err(HarnessError::InvalidImage(_))));
    }

    #[test]
    fn deterministic_exit_code_precedence_missing_golden_vs_regression() {
        let suite_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/suites/glacier-core.toml");
        let tmp = tempfile::TempDir::new().expect("tempdir");

        // Pure missing goldens (no fault injection) -> MissingGolden exit code.
        let empty_goldens = tmp.path().join("empty-goldens");
        let code_missing = execute_run(&RunArgs {
            suite: suite_path.clone(),
            goldens: empty_goldens.clone(),
            out: tmp.path().join("out-missing"),
            driver: DriverKind::Synthetic,
            platform_label: Some("synthetic".to_owned()),
            git_sha: Some("exit-code-test".to_owned()),
            update_goldens: false,
            fail_fast: false,
            inject_fault: FaultInjection::None,
            format: OutputFormat::Json,
        })
        .expect("missing golden run");
        assert_eq!(code_missing, HarnessExitCode::MissingGolden);

        // Missing goldens + active a11y target-size fault -> Regression beats MissingGolden.
        let code_regression = execute_run(&RunArgs {
            suite: suite_path,
            goldens: empty_goldens,
            out: tmp.path().join("out-missing-plus-fault"),
            driver: DriverKind::Synthetic,
            platform_label: Some("synthetic".to_owned()),
            git_sha: Some("exit-code-test".to_owned()),
            update_goldens: false,
            fail_fast: false,
            inject_fault: FaultInjection::A11yTargetSize,
            format: OutputFormat::Json,
        })
        .expect("missing + fault run");
        assert_eq!(code_regression, HarnessExitCode::Regression);
    }

    #[test]
    fn oversized_synthetic_scenario_streams_with_bounded_buffering_and_exact_parity() {
        let oversized_steps = MAX_SYNTHETIC_WAVE_STEPS + 10; // 42 steps > 32 wave cap
        let make_steps = |prefix: &str, count: usize| -> Vec<ScenarioStep> {
            (0..count)
                .map(|i| ScenarioStep {
                    id: format!("{prefix}-{i:02}"),
                    description: format!("Step {i}"),
                    action: if i % 15 == 14 {
                        StepAction::CaptureMotion {
                            trigger: "advance-bridge-saga".to_owned(),
                            frames: 3,
                            budget: MotionBudget::default(),
                        }
                    } else {
                        StepAction::Snapshot
                    },
                    assertions: StepAssertions::default(),
                })
                .collect()
        };

        // 2 scenarios < 4 workers -> exercises the wave/oversized streaming path in
        // `execute_run_synthetic_parallel`, combining an oversized 42-step scenario
        // with a normal 3-step trailing scenario (verifying snapshot_counter rebase too!).
        let suite = ScenarioSuite {
            suite_name: "oversized-bounded-suite".to_owned(),
            schema_version: "1.0.0".to_owned(),
            scenarios: vec![
                ScenarioSpec {
                    id: "oversized-scenario".to_owned(),
                    name: "Oversized Scenario".to_owned(),
                    surface: "review-desk".to_owned(),
                    app_target: None,
                    viewport: ViewportSpec {
                        width: 128,
                        height: 96,
                        scale_factor: 1.0,
                    },
                    env: DeterministicEnv::default(),
                    steps: make_steps("snap", oversized_steps),
                },
                ScenarioSpec {
                    id: "trailing-normal".to_owned(),
                    name: "Trailing Normal".to_owned(),
                    surface: "review-desk".to_owned(),
                    app_target: None,
                    viewport: ViewportSpec {
                        width: 128,
                        height: 96,
                        scale_factor: 1.0,
                    },
                    env: DeterministicEnv::default(),
                    steps: make_steps("tail", 3),
                },
            ],
        };

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let seq_goldens = tmp.path().join("goldens-seq");
        let par_goldens = tmp.path().join("goldens-par");
        let mk_args = |out: PathBuf, goldens: PathBuf, update: bool| RunArgs {
            suite: tmp.path().join("inline.toml"),
            goldens,
            out,
            driver: DriverKind::Synthetic,
            platform_label: Some("synthetic".to_owned()),
            git_sha: Some("oversized-test".to_owned()),
            update_goldens: update,
            fail_fast: false,
            inject_fault: FaultInjection::None,
            format: OutputFormat::Json,
        };

        let seq_args = mk_args(tmp.path().join("out-seq"), seq_goldens.clone(), true);
        let par_args = mk_args(tmp.path().join("out-par"), par_goldens.clone(), true);

        let mut seq_drv = PlatformDriver::for_kind(DriverKind::Synthetic, FaultInjection::None);
        let mut seq_manifest = GoldenManifest::load_or_empty(&seq_goldens).expect("seq manifest");
        let (seq_scens, seq_imgs, seq_roll) =
            execute_run_sequential(&seq_args, &suite, &mut seq_drv, &mut seq_manifest)
                .expect("seq oversized run");

        let workers = 4_usize;
        assert!(suite.scenarios.len() < workers);
        let peak_buffered = AtomicUsize::new(0);
        let mut par_manifest = GoldenManifest::load_or_empty(&par_goldens).expect("par manifest");
        let (par_scens, par_imgs, par_roll) = execute_run_synthetic_parallel_inner(
            &par_args,
            &suite,
            &mut par_manifest,
            workers,
            Some(&peak_buffered),
        )
        .expect("par oversized run");

        // Peak simultaneously buffered steps MUST stay strictly bounded (`<= workers`, never 42!).
        let observed_peak = peak_buffered.load(Ordering::Relaxed);
        assert!(
            observed_peak >= 1 && observed_peak <= workers,
            "expected peak buffered steps in 1..={workers}, got {observed_peak}"
        );
        assert!(observed_peak < oversized_steps);

        // Bit-for-bit parity on reports, golden SHA-256 hashes, snapshot_id rebasing, and rollup.
        assert_eq!(seq_roll.steps_total, par_roll.steps_total);
        assert_eq!(seq_roll.steps_passed, par_roll.steps_passed);
        assert_eq!(seq_roll.min_ssim.to_bits(), par_roll.min_ssim.to_bits());
        assert_eq!(
            serde_json::to_string(&seq_scens).expect("ser seq oversized"),
            serde_json::to_string(&par_scens).expect("ser par oversized")
        );
        assert_eq!(
            seq_imgs.keys().collect::<Vec<_>>(),
            par_imgs.keys().collect::<Vec<_>>()
        );
        assert_eq!(seq_manifest.entries.len(), par_manifest.entries.len());
        for (k, se) in &seq_manifest.entries {
            let pe = par_manifest.entries.get(k).expect("matching golden entry");
            assert_eq!(se.png_sha256, pe.png_sha256);
            assert_eq!(se.a11y_sha256, pe.a11y_sha256);
        }

        // Canonical first-error precedence inside an oversized scenario: corrupt step 0 and step 41
        // and verify step 0's PngDecode error is surfaced deterministically.
        let first_png = par_goldens
            .join("oversized-scenario")
            .join("snap-00")
            .join("baseline.png");
        let last_png = par_goldens
            .join("oversized-scenario")
            .join(format!("snap-{:02}", oversized_steps - 1))
            .join("baseline.png");
        fs::write(&first_png, b"corrupt-step-0").expect("corrupt first");
        fs::write(&last_png, b"corrupt-step-last").expect("corrupt last");

        let err_peak = AtomicUsize::new(0);
        let mut err_manifest = GoldenManifest::load_or_empty(&par_goldens).expect("err manifest");
        let err_res = execute_run_synthetic_parallel_inner(
            &mk_args(tmp.path().join("out-err"), par_goldens, false),
            &suite,
            &mut err_manifest,
            workers,
            Some(&err_peak),
        );
        match err_res {
            Err(HarnessError::PngDecode { path, .. }) => assert_eq!(path, first_png),
            other => assert!(
                matches!(other, Err(HarnessError::PngDecode { .. })),
                "expected PngDecode on step 0 of oversized scenario"
            ),
        }
        assert!(err_peak.load(Ordering::Relaxed) <= workers);
    }
}
