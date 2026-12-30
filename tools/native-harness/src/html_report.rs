//! Self-contained, zero-CDN offline single-file HTML5 Time-Travel Trace Viewer (`trace.html`).
//!
//! Embeds step PNGs as base64 data URIs and ships vanilla HTML/CSS/JS providing:
//! - Step timeline scrubber with Play/Pause and Left/Right keyboard navigation
//! - Interactive Swipe Slider (Actual over Baseline)
//! - Onion-Skin Opacity Overlay slider (`0..100%`)
//! - Diff Heatmap toggle with interactive change-cluster overlay boxes
//! - Side-by-Side tri-panel view
//! - Semantic Accessibility Tree Diff table, Layout Shift table, Touch-Target & Contrast audits
//! - Inline SVG Frame-Pacing & Motion Progress timeline chart

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroUsize;
use std::path::Path;
use std::thread;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde::Serialize;

use crate::a11y::{
    A11yDiffReport, A11yNodeChange, A11yRect, ContrastViolation, DuplicateLabelViolation,
    LayoutShift, TouchTargetViolation,
};
use crate::error::{HarnessError, HarnessResult};
use crate::image_io::bytes_to_png_data_uri;
use crate::motion::{MotionFrameSample, MotionReport};
use crate::report::{HarnessReport, ReportSummary, ScenarioReport, StepArtifacts, StepReport};
use crate::visual_diff::{ChangeCluster, EncodedVisualArtifacts, VisualDiffMetrics};

/// Data URI prefix prepended to base64-encoded PNG payloads.
const PNG_DATA_URI_PREFIX: &[u8] = b"data:image/png;base64,";
/// Minimum disk-backed steps in a batch before spawning parallel reader/encoder workers.
const PARALLEL_IMAGE_MIN_STEPS: usize = 4;
/// Upper bound on concurrent reader/encoder worker threads per batch.
const MAX_IMAGE_WORKERS: usize = 16;
/// Number of steps streamed per batch to keep peak heap memory bounded on large suites.
const STREAM_BATCH_STEPS: usize = 32;

/// Pre-encoded base64 data URIs for a single step's 4 canonical PNG artifacts.
#[derive(Debug, Clone, Serialize)]
pub struct EmbeddedStepImages {
    /// `data:image/png;base64,...` URI for `baseline.png`.
    pub baseline: String,
    /// `data:image/png;base64,...` URI for `actual.png`.
    pub actual: String,
    /// `data:image/png;base64,...` URI for `diff-heatmap.png`.
    pub heatmap: String,
    /// `data:image/png;base64,...` URI for `side-by-side.png`.
    pub side_by_side: String,
}

impl EmbeddedStepImages {
    /// Encode base64 data URIs directly from in-memory PNG bytes without disk re-reads.
    #[must_use]
    pub fn from_encoded_artifacts(artifacts: &EncodedVisualArtifacts) -> Self {
        let actual = bytes_to_png_data_uri(&artifacts.actual_png);
        let baseline = if artifacts.baseline_png == artifacts.actual_png {
            actual.clone()
        } else {
            bytes_to_png_data_uri(&artifacts.baseline_png)
        };
        Self {
            baseline,
            actual,
            heatmap: bytes_to_png_data_uri(&artifacts.heatmap_png),
            side_by_side: bytes_to_png_data_uri(&artifacts.side_by_side_png),
        }
    }
}

#[cfg(test)]
#[derive(Debug, Serialize)]
struct TracePayload<'a> {
    report: &'a HarnessReport,
    /// Map keyed by `<scenario_id>/<step_id>` to base64 data URIs.
    images: BTreeMap<String, EmbeddedStepImages>,
}

/// Render and write the self-contained offline HTML trace viewer to `out_html`.
pub fn write_offline_html_report(
    report: &HarnessReport,
    report_root_dir: &Path,
    out_html: &Path,
) -> HarnessResult<()> {
    write_offline_html_report_with_images(report, report_root_dir, out_html, BTreeMap::new())
}

/// Render and write the offline HTML trace viewer, reusing any pre-encoded step images in memory.
pub fn write_offline_html_report_with_images(
    report: &HarnessReport,
    report_root_dir: &Path,
    out_html: &Path,
    mut preloaded_images: BTreeMap<String, EmbeddedStepImages>,
) -> HarnessResult<()> {
    let mut ordered_entries: BTreeMap<String, StepImageSource<'_>> = BTreeMap::new();
    for scenario in &report.scenarios {
        for step in &scenario.steps {
            let key = format!("{}/{}", scenario.id, step.id);
            let source = preloaded_images.remove(&key).map_or(
                StepImageSource::Disk(&step.artifacts),
                StepImageSource::Preloaded,
            );
            if let Some(StepImageSource::Disk(overwritten)) = ordered_entries.insert(key, source) {
                validate_overwritten_disk_artifacts(report_root_dir, overwritten)?;
            }
        }
    }

    if let Some(parent) = out_html.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
    }
    let file = File::create(out_html).map_err(|err| HarnessError::io(out_html, err))?;
    let mut writer = io::BufWriter::with_capacity(64 * 1024, file);
    write_html_document_streaming(
        &mut writer,
        report,
        report_root_dir,
        ordered_entries,
        out_html,
    )?;
    writer
        .flush()
        .map_err(|err| HarnessError::io(out_html, err))?;
    Ok(())
}

enum StepImageSource<'a> {
    Preloaded(EmbeddedStepImages),
    Disk(&'a StepArtifacts),
}

/// Validates readability of an overwritten duplicate step's disk artifacts so error behavior
/// matches sequential insertion order even when duplicate `(scenario_id, step_id)` keys appear.
fn validate_overwritten_disk_artifacts(
    report_root_dir: &Path,
    artifacts: &StepArtifacts,
) -> HarnessResult<()> {
    let mut scratch = Vec::new();
    for rel in [
        &artifacts.baseline_png,
        &artifacts.actual_png,
        &artifacts.diff_heatmap_png,
        &artifacts.side_by_side_png,
    ] {
        let _ = read_optional_file_into(report_root_dir, rel, &mut scratch)?;
    }
    Ok(())
}

/// 8-byte SWAR scan finding the first byte requiring JSON escaping or `</` script-break checks
/// (`< 0x20`, `'"'`, `'\\'`, or `'<'`).
#[inline]
fn find_script_safe_json_stop(bytes: &[u8]) -> Option<usize> {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for (idx, &arr) in chunks.iter().enumerate() {
        let w = u64::from_le_bytes(arr);
        let ctrl = !((w | HI).wrapping_sub(0x2020_2020_2020_2020)) & !w & HI;
        let xq = w ^ 0x2222_2222_2222_2222;
        let xb = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let xl = w ^ 0x3c3c_3c3c_3c3c_3c3c;
        let hit = ctrl
            | (xq.wrapping_sub(LO) & !xq & HI)
            | (xb.wrapping_sub(LO) & !xb & HI)
            | (xl.wrapping_sub(LO) & !xl & HI);
        if hit != 0 {
            let lane = usize::try_from(hit.trailing_zeros() >> 3).unwrap_or(0);
            return Some(idx.saturating_mul(8).saturating_add(lane));
        }
    }
    let base = chunks.len().saturating_mul(8);
    remainder
        .iter()
        .position(|&b| b < 0x20 || b == b'"' || b == b'\\' || b == b'<')
        .map(|r| base.saturating_add(r))
}

const DEC_DIGITS_LUT: [[u8; 2]; 100] = [
    *b"00", *b"01", *b"02", *b"03", *b"04", *b"05", *b"06", *b"07", *b"08", *b"09", *b"10", *b"11",
    *b"12", *b"13", *b"14", *b"15", *b"16", *b"17", *b"18", *b"19", *b"20", *b"21", *b"22", *b"23",
    *b"24", *b"25", *b"26", *b"27", *b"28", *b"29", *b"30", *b"31", *b"32", *b"33", *b"34", *b"35",
    *b"36", *b"37", *b"38", *b"39", *b"40", *b"41", *b"42", *b"43", *b"44", *b"45", *b"46", *b"47",
    *b"48", *b"49", *b"50", *b"51", *b"52", *b"53", *b"54", *b"55", *b"56", *b"57", *b"58", *b"59",
    *b"60", *b"61", *b"62", *b"63", *b"64", *b"65", *b"66", *b"67", *b"68", *b"69", *b"70", *b"71",
    *b"72", *b"73", *b"74", *b"75", *b"76", *b"77", *b"78", *b"79", *b"80", *b"81", *b"82", *b"83",
    *b"84", *b"85", *b"86", *b"87", *b"88", *b"89", *b"90", *b"91", *b"92", *b"93", *b"94", *b"95",
    *b"96", *b"97", *b"98", *b"99",
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const REPORT_STACK_BUF_CAP: usize = 8_192;

/// Zero-heap-allocation stack-buffered JSON writer flushing in 8 KiB L1-resident chunks.
struct ScriptSafeReportBuf<'a, W> {
    inner: &'a mut W,
    buf: [u8; REPORT_STACK_BUF_CAP],
    len: usize,
    err: Option<io::Error>,
}

struct StackFloatBuf {
    buf: [u8; 32],
    len: usize,
}

impl StackFloatBuf {
    const fn new() -> Self {
        Self {
            buf: [0_u8; 32],
            len: 0,
        }
    }

    fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

impl io::Write for StackFloatBuf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let end = self.len.saturating_add(data.len());
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(data);
            self.len = end;
            Ok(data.len())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "float buffer overflow",
            ))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a, W: io::Write> ScriptSafeReportBuf<'a, W> {
    const fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            buf: [0_u8; REPORT_STACK_BUF_CAP],
            len: 0,
            err: None,
        }
    }

    #[cold]
    #[inline(never)]
    fn flush_buf(&mut self) {
        if self.len > 0 && self.err.is_none() {
            if let Some(slice) = self.buf.get(..self.len)
                && let Err(e) = self.inner.write_all(slice)
            {
                self.err = Some(e);
            }
            self.len = 0;
        }
    }

    #[inline]
    fn push_byte(&mut self, b: u8) {
        if self.len == REPORT_STACK_BUF_CAP {
            self.flush_buf();
        }
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = b;
            self.len = self.len.saturating_add(1);
        }
    }

    #[inline]
    fn push_bytes(&mut self, data: &[u8]) {
        let end = self.len.saturating_add(data.len());
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(data);
            self.len = end;
            return;
        }
        self.push_bytes_slow(data);
    }

    #[cold]
    #[inline(never)]
    fn push_bytes_slow(&mut self, data: &[u8]) {
        self.flush_buf();
        if self.err.is_some() {
            return;
        }
        if data.len() >= REPORT_STACK_BUF_CAP {
            if let Err(e) = self.inner.write_all(data) {
                self.err = Some(e);
            }
        } else if let Some(dst) = self.buf.get_mut(..data.len()) {
            dst.copy_from_slice(data);
            self.len = data.len();
        }
    }

    fn finish(mut self) -> io::Result<()> {
        self.flush_buf();
        self.err.map_or(Ok(()), Err)
    }

    #[inline]
    fn push_u64(&mut self, mut n: u64) {
        let mut digits = [0_u8; 20];
        let mut pos = digits.len();
        while n >= 100 {
            let rem = usize::try_from(n % 100).unwrap_or(0);
            n /= 100;
            pos = pos.saturating_sub(2);
            if let (Some(dst), Some(pair)) = (
                digits.get_mut(pos..pos.saturating_add(2)),
                DEC_DIGITS_LUT.get(rem),
            ) {
                dst.copy_from_slice(pair);
            }
        }
        if n >= 10 {
            let rem = usize::try_from(n).unwrap_or(0);
            pos = pos.saturating_sub(2);
            if let (Some(dst), Some(pair)) = (
                digits.get_mut(pos..pos.saturating_add(2)),
                DEC_DIGITS_LUT.get(rem),
            ) {
                dst.copy_from_slice(pair);
            }
        } else {
            pos = pos.saturating_sub(1);
            if let Some(slot) = digits.get_mut(pos) {
                *slot = b'0'.saturating_add(u8::try_from(n).unwrap_or(0));
            }
        }
        if let Some(slice) = digits.get(pos..) {
            self.push_bytes(slice);
        }
    }

    #[inline]
    fn push_usize(&mut self, n: usize) {
        self.push_u64(u64::try_from(n).unwrap_or(u64::MAX));
    }

    #[inline]
    fn push_bool(&mut self, v: bool) {
        self.push_bytes(if v { b"true" } else { b"false" });
    }

    /// Appends a JSON number for `v` matching `serde_json` bit-for-bit, with a zero-allocation
    /// IEEE-754 integer fast path for `0.0` and exact positive integers `1..=8_388_607`.
    #[inline]
    fn push_f64(&mut self, v: f64) {
        let bits = v.to_bits();
        if bits == 0 {
            self.push_bytes(b"0.0");
            return;
        }
        let exp = (bits >> 52) & 0x7ff;
        if exp == 0x7ff {
            self.push_bytes(b"null");
            return;
        }
        let sign = bits >> 63;
        let frac = bits & ((1_u64 << 52) - 1);
        if sign == 0 && (1023..=1045).contains(&exp) {
            let shift = 1075_u64.saturating_sub(exp);
            let frac_mask = (1_u64 << shift).saturating_sub(1);
            if (frac & frac_mask) == 0 {
                let int_val = ((1_u64 << 52) | frac) >> shift;
                self.push_u64(int_val);
                self.push_bytes(b".0");
                return;
            }
        }
        let mut fbuf = StackFloatBuf::new();
        if serde_json::to_writer(&mut fbuf, &v).is_ok() {
            self.push_bytes(fbuf.as_slice());
        } else {
            self.push_bytes(b"null");
        }
    }

    /// Appends a script-safe quoted JSON string matching
    /// `serde_json::to_string(s).replace("</", "<\\/")` byte-for-byte in a single SWAR pass.
    #[inline]
    fn push_str(&mut self, value: &str) {
        let bytes = value.as_bytes();
        self.push_byte(b'"');
        let Some(first_stop) = find_script_safe_json_stop(bytes) else {
            self.push_bytes(bytes);
            self.push_byte(b'"');
            return;
        };
        self.push_str_slow(bytes, first_stop);
    }

    #[cold]
    #[inline(never)]
    fn push_str_slow(&mut self, bytes: &[u8], first_stop: usize) {
        let mut rest = bytes;
        let mut stop = first_stop;
        loop {
            if let Some(clean) = rest.get(..stop)
                && !clean.is_empty()
            {
                self.push_bytes(clean);
            }
            let Some(&b) = rest.get(stop) else {
                break;
            };
            let mut advance = stop.saturating_add(1);
            match b {
                b'"' => self.push_bytes(b"\\\""),
                b'\\' => self.push_bytes(b"\\\\"),
                0x08 => self.push_bytes(b"\\b"),
                0x0c => self.push_bytes(b"\\f"),
                b'\n' => self.push_bytes(b"\\n"),
                b'\r' => self.push_bytes(b"\\r"),
                b'\t' => self.push_bytes(b"\\t"),
                b'<' => {
                    if rest.get(advance) == Some(&b'/') {
                        self.push_bytes(b"<\\/");
                        advance = advance.saturating_add(1);
                    } else {
                        self.push_byte(b'<');
                    }
                }
                ctrl => {
                    let hi = HEX_LOWER
                        .get(usize::from(ctrl >> 4))
                        .copied()
                        .unwrap_or(b'0');
                    let lo = HEX_LOWER
                        .get(usize::from(ctrl & 0x0f))
                        .copied()
                        .unwrap_or(b'0');
                    self.push_bytes(&[b'\\', b'u', b'0', b'0', hi, lo]);
                }
            }
            rest = rest.get(advance..).unwrap_or_default();
            let Some(next_stop) = find_script_safe_json_stop(rest) else {
                self.push_bytes(rest);
                break;
            };
            stop = next_stop;
        }
        self.push_byte(b'"');
    }

    #[inline]
    fn field_str(&mut self, prefix: &[u8], value: &str) {
        self.push_bytes(prefix);
        self.push_str(value);
    }

    #[inline]
    fn field_opt_str(&mut self, prefix: &[u8], value: Option<&str>) {
        self.push_bytes(prefix);
        match value {
            Some(s) => self.push_str(s),
            None => self.push_bytes(b"null"),
        }
    }

    #[inline]
    fn field_bool(&mut self, prefix: &[u8], value: bool) {
        self.push_bytes(prefix);
        self.push_bool(value);
    }

    #[inline]
    fn field_u32(&mut self, prefix: &[u8], value: u32) {
        self.push_bytes(prefix);
        self.push_u64(u64::from(value));
    }

    #[inline]
    fn field_usize(&mut self, prefix: &[u8], value: usize) {
        self.push_bytes(prefix);
        self.push_usize(value);
    }

    #[inline]
    fn field_f64(&mut self, prefix: &[u8], value: f64) {
        self.push_bytes(prefix);
        self.push_f64(value);
    }

    #[inline]
    fn push_array<T>(&mut self, items: &[T], mut emit: impl FnMut(&mut Self, &T)) {
        self.push_byte(b'[');
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                self.push_byte(b',');
            }
            emit(self, item);
        }
        self.push_byte(b']');
    }

    fn push_str_slice(&mut self, items: &[String]) {
        self.push_array(items, |w, item| w.push_str(item));
    }

    fn push_a11y_rect(&mut self, rect: A11yRect) {
        self.field_f64(br#"{"x":"#, rect.x);
        self.field_f64(br#","y":"#, rect.y);
        self.field_f64(br#","width":"#, rect.width);
        self.field_f64(br#","height":"#, rect.height);
        self.push_byte(b'}');
    }

    fn push_change_cluster(&mut self, c: &ChangeCluster) {
        self.field_u32(br#"{"x":"#, c.x);
        self.field_u32(br#","y":"#, c.y);
        self.field_u32(br#","width":"#, c.width);
        self.field_u32(br#","height":"#, c.height);
        self.field_u32(br#","pixel_count":"#, c.pixel_count);
        self.field_f64(br#","max_yiq_delta":"#, c.max_yiq_delta);
        self.push_byte(b'}');
    }

    fn push_visual_metrics(&mut self, v: &VisualDiffMetrics) {
        self.field_bool(br#"{"baseline_exists":"#, v.baseline_exists);
        self.field_u32(br#","width":"#, v.width);
        self.field_u32(br#","height":"#, v.height);
        self.field_u32(br#","diff_pixels":"#, v.diff_pixels);
        self.field_u32(br#","compared_pixels":"#, v.compared_pixels);
        self.field_u32(br#","ignored_pixels":"#, v.ignored_pixels);
        self.field_f64(br#","diff_ratio":"#, v.diff_ratio);
        self.field_f64(br#","ssim":"#, v.ssim);
        self.field_f64(br#","max_yiq_delta":"#, v.max_yiq_delta);
        self.field_u32(br#","anti_aliased_skipped":"#, v.anti_aliased_skipped);
        self.push_bytes(br#","change_clusters":"#);
        self.push_array(&v.change_clusters, Self::push_change_cluster);
        self.field_bool(br#","passed":"#, v.passed);
        self.field_f64(
            br#","max_diff_ratio_threshold":"#,
            v.max_diff_ratio_threshold,
        );
        self.field_f64(br#","min_ssim_threshold":"#, v.min_ssim_threshold);
        self.push_byte(b'}');
    }

    fn push_node_change(&mut self, nc: &A11yNodeChange) {
        self.field_str(br#"{"stable_key":"#, &nc.stable_key);
        self.field_str(br#","field":"#, &nc.field);
        self.field_str(br#","before":"#, &nc.before);
        self.field_str(br#","after":"#, &nc.after);
        self.push_byte(b'}');
    }

    fn push_layout_shift(&mut self, ls: &LayoutShift) {
        self.field_str(br#"{"stable_key":"#, &ls.stable_key);
        self.field_str(br#","label":"#, &ls.label);
        self.push_bytes(br#","before":"#);
        self.push_a11y_rect(ls.before);
        self.push_bytes(br#","after":"#);
        self.push_a11y_rect(ls.after);
        self.field_f64(br#","max_delta_px":"#, ls.max_delta_px);
        self.push_byte(b'}');
    }

    fn push_touch_violation(&mut self, tv: &TouchTargetViolation) {
        self.field_str(br#"{"stable_key":"#, &tv.stable_key);
        self.field_str(br#","role":"#, &tv.role);
        self.field_str(br#","label":"#, &tv.label);
        self.field_f64(br#","width":"#, tv.width);
        self.field_f64(br#","height":"#, tv.height);
        self.field_f64(br#","required_min_px":"#, tv.required_min_px);
        self.push_byte(b'}');
    }

    fn push_contrast_violation(&mut self, cv: &ContrastViolation) {
        self.field_str(br#"{"stable_key":"#, &cv.stable_key);
        self.field_str(br#","label":"#, &cv.label);
        self.field_str(br#","foreground_hex":"#, &cv.foreground_hex);
        self.field_str(br#","background_hex":"#, &cv.background_hex);
        self.field_f64(br#","contrast_ratio":"#, cv.contrast_ratio);
        self.field_f64(br#","required_ratio":"#, cv.required_ratio);
        self.push_byte(b'}');
    }

    fn push_duplicate_label_violation(&mut self, dv: &DuplicateLabelViolation) {
        self.field_str(br#"{"role":"#, &dv.role);
        self.field_str(br#","label":"#, &dv.label);
        self.field_usize(br#","occurrences":"#, dv.occurrences);
        self.push_byte(b'}');
    }

    fn push_a11y_report(&mut self, a: &A11yDiffReport) {
        self.field_str(br#"{"snapshot_id":"#, &a.snapshot_id);
        self.field_usize(br#","node_count":"#, a.node_count);
        self.field_usize(br#","added_nodes":"#, a.added_nodes);
        self.field_usize(br#","removed_nodes":"#, a.removed_nodes);
        self.field_usize(br#","changed_nodes":"#, a.changed_nodes);
        self.push_bytes(br#","added_keys":"#);
        self.push_str_slice(&a.added_keys);
        self.push_bytes(br#","removed_keys":"#);
        self.push_str_slice(&a.removed_keys);
        self.push_bytes(br#","node_changes":"#);
        self.push_array(&a.node_changes, Self::push_node_change);
        self.push_bytes(br#","layout_shifts":"#);
        self.push_array(&a.layout_shifts, Self::push_layout_shift);
        self.field_usize(br#","jitter_shifts_tolerated":"#, a.jitter_shifts_tolerated);
        self.push_bytes(br#","touch_target_violations":"#);
        self.push_array(&a.touch_target_violations, Self::push_touch_violation);
        self.push_bytes(br#","contrast_violations":"#);
        self.push_array(&a.contrast_violations, Self::push_contrast_violation);
        self.push_bytes(br#","duplicate_label_violations":"#);
        self.push_array(
            &a.duplicate_label_violations,
            Self::push_duplicate_label_violation,
        );
        self.field_bool(br#","passed":"#, a.passed);
        self.push_byte(b'}');
    }

    fn push_motion_frame(&mut self, f: &MotionFrameSample) {
        self.field_u32(br#"{"frame_index":"#, f.frame_index);
        self.field_f64(br#","timestamp_ms":"#, f.timestamp_ms);
        self.field_f64(br#","frame_duration_ms":"#, f.frame_duration_ms);
        self.field_f64(br#","progress":"#, f.progress);
        self.field_f64(br#","inter_frame_diff_ratio":"#, f.inter_frame_diff_ratio);
        self.push_byte(b'}');
    }

    fn push_motion_report(&mut self, m: &MotionReport) {
        self.field_usize(br#"{"frame_count":"#, m.frame_count);
        self.field_f64(br#","settle_latency_ms":"#, m.settle_latency_ms);
        self.field_f64(br#","max_frame_time_ms":"#, m.max_frame_time_ms);
        self.field_f64(br#","p95_frame_time_ms":"#, m.p95_frame_time_ms);
        self.field_u32(br#","dropped_frames":"#, m.dropped_frames);
        self.field_f64(br#","start_progress":"#, m.start_progress);
        self.field_f64(br#","end_progress":"#, m.end_progress);
        self.field_bool(br#","monotonic_progress":"#, m.monotonic_progress);
        self.field_f64(
            br#","peak_inter_frame_diff_ratio":"#,
            m.peak_inter_frame_diff_ratio,
        );
        self.push_bytes(br#","frames":"#);
        self.push_array(&m.frames, Self::push_motion_frame);
        self.push_bytes(br#","violations":"#);
        self.push_str_slice(&m.violations);
        self.field_bool(br#","passed":"#, m.passed);
        self.push_byte(b'}');
    }

    fn push_step_artifacts(&mut self, art: &StepArtifacts) {
        self.field_str(br#"{"baseline_png":"#, &art.baseline_png);
        self.field_str(br#","actual_png":"#, &art.actual_png);
        self.field_str(br#","diff_heatmap_png":"#, &art.diff_heatmap_png);
        self.field_str(br#","side_by_side_png":"#, &art.side_by_side_png);
        self.field_opt_str(
            br#","baseline_a11y_json":"#,
            art.baseline_a11y_json.as_deref(),
        );
        self.field_str(br#","actual_a11y_json":"#, &art.actual_a11y_json);
        self.field_str(br#","actual_sha256":"#, &art.actual_sha256);
        self.field_opt_str(br#","baseline_sha256":"#, art.baseline_sha256.as_deref());
        self.push_byte(b'}');
    }

    fn push_step_report(&mut self, step: &StepReport) {
        self.field_str(br#"{"id":"#, &step.id);
        self.field_usize(br#","index":"#, step.index);
        self.field_str(br#","action":"#, &step.action);
        self.field_str(br#","status":"#, &step.status);
        self.field_bool(br#","visual_changed":"#, step.visual_changed);
        self.field_bool(br#","a11y_regressed":"#, step.a11y_regressed);
        self.field_bool(br#","motion_regressed":"#, step.motion_regressed);
        self.push_bytes(br#","visual":"#);
        self.push_visual_metrics(&step.visual);
        self.push_bytes(br#","a11y":"#);
        self.push_a11y_report(&step.a11y);
        self.push_bytes(br#","motion":"#);
        match &step.motion {
            Some(m) => self.push_motion_report(m),
            None => self.push_bytes(b"null"),
        }
        self.push_bytes(br#","artifacts":"#);
        self.push_step_artifacts(&step.artifacts);
        self.push_bytes(br#","failure_reasons":"#);
        self.push_str_slice(&step.failure_reasons);
        self.push_byte(b'}');
    }

    fn push_summary(&mut self, s: &ReportSummary) {
        self.field_usize(br#"{"scenarios_total":"#, s.scenarios_total);
        self.field_usize(br#","scenarios_passed":"#, s.scenarios_passed);
        self.field_usize(br#","scenarios_failed":"#, s.scenarios_failed);
        self.field_usize(br#","steps_total":"#, s.steps_total);
        self.field_usize(br#","steps_passed":"#, s.steps_passed);
        self.field_usize(br#","steps_failed":"#, s.steps_failed);
        self.field_usize(br#","visual_diffs_count":"#, s.visual_diffs_count);
        self.field_usize(br#","a11y_issues_count":"#, s.a11y_issues_count);
        self.field_usize(br#","motion_issues_count":"#, s.motion_issues_count);
        self.field_f64(br#","min_ssim":"#, s.min_ssim);
        self.field_f64(br#","max_diff_ratio":"#, s.max_diff_ratio);
        self.push_byte(b'}');
    }

    fn push_scenario_report(&mut self, scen: &ScenarioReport) {
        self.field_str(br#"{"id":"#, &scen.id);
        self.field_str(br#","name":"#, &scen.name);
        self.field_str(br#","surface":"#, &scen.surface);
        self.field_str(br#","theme":"#, &scen.theme);
        self.field_u32(br#","viewport":{"width":"#, scen.viewport.width);
        self.field_u32(br#","height":"#, scen.viewport.height);
        self.field_f64(br#","scale_factor":"#, scen.viewport.scale_factor);
        self.field_bool(br#"},"passed":"#, scen.passed);
        self.field_bool(
            br#","visual_changes_detected":"#,
            scen.visual_changes_detected,
        );
        self.field_bool(
            br#","a11y_regressions_detected":"#,
            scen.a11y_regressions_detected,
        );
        self.field_bool(
            br#","motion_regressions_detected":"#,
            scen.motion_regressions_detected,
        );
        self.push_bytes(br#","steps":"#);
        self.push_array(&scen.steps, Self::push_step_report);
        self.push_byte(b'}');
    }
}

fn write_script_safe_json_string<W: io::Write>(
    writer: &mut W,
    value: &str,
    out_html: &Path,
) -> HarnessResult<()> {
    let bytes = value.as_bytes();
    let Some(first_stop) = find_script_safe_json_stop(bytes) else {
        writer
            .write_all(b"\"")
            .map_err(|err| HarnessError::io(out_html, err))?;
        writer
            .write_all(bytes)
            .map_err(|err| HarnessError::io(out_html, err))?;
        writer
            .write_all(b"\"")
            .map_err(|err| HarnessError::io(out_html, err))?;
        return Ok(());
    };
    let mut out = ScriptSafeReportBuf::new(writer);
    out.push_byte(b'"');
    out.push_str_slow(bytes, first_stop);
    out.finish().map_err(|err| HarnessError::io(out_html, err))
}

fn write_embedded_step_images<W: io::Write>(
    writer: &mut W,
    img: &EmbeddedStepImages,
    out_html: &Path,
) -> HarnessResult<()> {
    writer
        .write_all(br#"{"baseline":"#)
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_script_safe_json_string(writer, &img.baseline, out_html)?;
    writer
        .write_all(br#","actual":"#)
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_script_safe_json_string(writer, &img.actual, out_html)?;
    writer
        .write_all(br#","heatmap":"#)
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_script_safe_json_string(writer, &img.heatmap, out_html)?;
    writer
        .write_all(br#","side_by_side":"#)
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_script_safe_json_string(writer, &img.side_by_side, out_html)?;
    writer
        .write_all(b"}")
        .map_err(|err| HarnessError::io(out_html, err))?;
    Ok(())
}

/// Reads `report_root_dir.join(rel)` into `buf`, returning `Ok(false)` when absent (matching
/// `path.exists()`). Reuses `buf`'s heap capacity across files.
fn read_optional_file_into(
    report_root_dir: &Path,
    rel: &str,
    buf: &mut Vec<u8>,
) -> HarnessResult<bool> {
    buf.clear();
    let path = report_root_dir.join(rel);
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            if !path.exists() {
                return Ok(false);
            }
            return Err(HarnessError::io(&path, err));
        }
    };
    if let Ok(meta) = file.metadata()
        && let Ok(len) = usize::try_from(meta.len())
    {
        buf.reserve(len);
    }
    file.read_to_end(buf)
        .map_err(|err| HarnessError::io(&path, err))?;
    Ok(true)
}

fn append_png_data_uri_bytes(out: &mut Vec<u8>, png_bytes: &[u8]) {
    out.extend_from_slice(PNG_DATA_URI_PREFIX);
    let b64_len = png_bytes.len().div_ceil(3).saturating_mul(4);
    let start = out.len();
    out.resize(start.saturating_add(b64_len), 0);
    if let Some(dst) = out.get_mut(start..) {
        let written = BASE64_STANDARD.encode_slice(png_bytes, dst).unwrap_or(0);
        out.truncate(start.saturating_add(written));
    }
}

fn encode_disk_step_entry(
    key: &str,
    artifacts: &StepArtifacts,
    report_root_dir: &Path,
    out_html: &Path,
    raw_a: &mut Vec<u8>,
    raw_b: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> HarnessResult<()> {
    let has_baseline = read_optional_file_into(report_root_dir, &artifacts.baseline_png, raw_a)?;
    // Pre-size `out` for all 4 base64 PNG URIs + JSON keys/punctuation in one allocation.
    let est_uri_len = if has_baseline {
        PNG_DATA_URI_PREFIX
            .len()
            .saturating_add(raw_a.len().div_ceil(3).saturating_mul(4))
    } else {
        0
    };
    out.reserve(
        key.len()
            .saturating_add(96)
            .saturating_add(est_uri_len.saturating_mul(4)),
    );

    write_script_safe_json_string(out, key, out_html)?;
    out.extend_from_slice(br#":{"baseline":""#);

    let base_uri_start = out.len();
    if has_baseline {
        append_png_data_uri_bytes(out, raw_a);
    }
    let base_uri_end = out.len();

    out.extend_from_slice(br#"","actual":""#);
    let actual_uri_start = out.len();
    if artifacts.actual_png == artifacts.baseline_png {
        if has_baseline {
            out.extend_from_within(base_uri_start..base_uri_end);
        }
    } else {
        let has_actual = read_optional_file_into(report_root_dir, &artifacts.actual_png, raw_b)?;
        if has_actual {
            if has_baseline && raw_b.as_slice() == raw_a.as_slice() {
                out.extend_from_within(base_uri_start..base_uri_end);
            } else {
                append_png_data_uri_bytes(out, raw_b);
            }
        }
    }
    let actual_uri_end = out.len();

    out.extend_from_slice(br#"","heatmap":""#);
    if artifacts.diff_heatmap_png == artifacts.baseline_png {
        if has_baseline {
            out.extend_from_within(base_uri_start..base_uri_end);
        }
    } else if artifacts.diff_heatmap_png == artifacts.actual_png {
        if actual_uri_end > actual_uri_start {
            out.extend_from_within(actual_uri_start..actual_uri_end);
        }
    } else if read_optional_file_into(report_root_dir, &artifacts.diff_heatmap_png, raw_b)? {
        if has_baseline && raw_b.as_slice() == raw_a.as_slice() {
            out.extend_from_within(base_uri_start..base_uri_end);
        } else {
            append_png_data_uri_bytes(out, raw_b);
        }
    }

    out.extend_from_slice(br#"","side_by_side":""#);
    if artifacts.side_by_side_png == artifacts.baseline_png {
        if has_baseline {
            out.extend_from_within(base_uri_start..base_uri_end);
        }
    } else if artifacts.side_by_side_png == artifacts.actual_png {
        if actual_uri_end > actual_uri_start {
            out.extend_from_within(actual_uri_start..actual_uri_end);
        }
    } else if read_optional_file_into(report_root_dir, &artifacts.side_by_side_png, raw_b)? {
        if has_baseline && raw_b.as_slice() == raw_a.as_slice() {
            out.extend_from_within(base_uri_start..base_uri_end);
        } else {
            append_png_data_uri_bytes(out, raw_b);
        }
    }

    out.extend_from_slice(br#""}"#);
    Ok(())
}

fn write_escaped_html<W: io::Write>(writer: &mut W, s: &str, out_html: &Path) -> HarnessResult<()> {
    let bytes = s.as_bytes();
    let mut rest = bytes;
    while let Some(pos) = rest
        .iter()
        .position(|&b| matches!(b, b'&' | b'<' | b'>' | b'"'))
    {
        if let Some(clean) = rest.get(..pos)
            && !clean.is_empty()
        {
            writer
                .write_all(clean)
                .map_err(|err| HarnessError::io(out_html, err))?;
        }
        let escaped: &[u8] = match rest.get(pos).copied() {
            Some(b'&') => b"&amp;",
            Some(b'<') => b"&lt;",
            Some(b'>') => b"&gt;",
            _ => b"&quot;",
        };
        writer
            .write_all(escaped)
            .map_err(|err| HarnessError::io(out_html, err))?;
        rest = rest.get(pos.saturating_add(1)..).unwrap_or_default();
    }
    if !rest.is_empty() {
        writer
            .write_all(rest)
            .map_err(|err| HarnessError::io(out_html, err))?;
    }
    Ok(())
}

fn write_title_text<W: io::Write>(
    writer: &mut W,
    suite_name: &str,
    platform: &str,
    out_html: &Path,
) -> HarnessResult<()> {
    writer
        .write_all("HPM Native Trace — ".as_bytes())
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_escaped_html(writer, suite_name, out_html)?;
    writer
        .write_all(b" (")
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_escaped_html(writer, platform, out_html)?;
    writer
        .write_all(b")")
        .map_err(|err| HarnessError::io(out_html, err))
}

fn write_html_header<W: io::Write>(
    writer: &mut W,
    suite_name: &str,
    platform: &str,
    out_html: &Path,
) -> HarnessResult<()> {
    writer
        .write_all(HTML_HEAD_OPEN.as_bytes())
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_title_text(writer, suite_name, platform, out_html)?;
    writer
        .write_all(HTML_AFTER_TITLE.as_bytes())
        .map_err(|err| HarnessError::io(out_html, err))?;
    write_title_text(writer, suite_name, platform, out_html)?;
    writer
        .write_all(HTML_BEFORE_JSON.as_bytes())
        .map_err(|err| HarnessError::io(out_html, err))?;
    Ok(())
}

fn write_report_json_prefix<W: io::Write>(
    writer: &mut W,
    report: &HarnessReport,
    out_html: &Path,
) -> HarnessResult<()> {
    let mut out = ScriptSafeReportBuf::new(writer);
    out.field_str(br#"{"report":{"schema_version":"#, &report.schema_version);
    out.field_str(br#","harness_version":"#, &report.harness_version);
    out.field_str(br#","platform":"#, &report.platform);
    out.field_str(br#","driver":"#, &report.driver);
    out.field_str(br#","git_sha":"#, &report.git_sha);
    out.field_str(br#","generated_at_utc":"#, &report.generated_at_utc);
    out.field_str(br#","suite_name":"#, &report.suite_name);
    out.field_bool(br#","passed":"#, report.passed);
    out.field_bool(
        br#","visual_changes_detected":"#,
        report.visual_changes_detected,
    );
    out.field_bool(
        br#","a11y_regressions_detected":"#,
        report.a11y_regressions_detected,
    );
    out.field_bool(
        br#","motion_regressions_detected":"#,
        report.motion_regressions_detected,
    );
    out.push_bytes(br#","summary":"#);
    out.push_summary(&report.summary);
    out.field_str(br#","html_report_path":"#, &report.html_report_path);
    out.push_bytes(br#","scenarios":"#);
    out.push_array(&report.scenarios, ScriptSafeReportBuf::push_scenario_report);
    out.push_bytes(br#"},"images":{"#);
    out.finish().map_err(|err| HarnessError::io(out_html, err))
}

type EncodedStepChunk = Vec<(usize, Vec<u8>)>;

fn encode_batch_parallel(
    batch: &[(String, StepImageSource<'_>)],
    report_root_dir: &Path,
    out_html: &Path,
    workers: usize,
) -> HarnessResult<Vec<Option<Vec<u8>>>> {
    let disk_jobs: Vec<(usize, &str, &StepArtifacts)> = batch
        .iter()
        .enumerate()
        .filter_map(|(idx, (key, src))| match src {
            StepImageSource::Disk(artifacts) => Some((idx, key.as_str(), *artifacts)),
            StepImageSource::Preloaded(_) => None,
        })
        .collect();

    let chunk_size = disk_jobs.len().div_ceil(workers);
    let encoded_chunks: Vec<HarnessResult<EncodedStepChunk>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(workers);
        for job_chunk in disk_jobs.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut local_a = Vec::new();
                let mut local_b = Vec::new();
                let mut local_out = Vec::with_capacity(job_chunk.len());
                for &(idx, key, artifacts) in job_chunk {
                    let mut encoded = Vec::new();
                    encode_disk_step_entry(
                        key,
                        artifacts,
                        report_root_dir,
                        out_html,
                        &mut local_a,
                        &mut local_b,
                        &mut encoded,
                    )?;
                    local_out.push((idx, encoded));
                }
                Ok(local_out)
            }));
        }
        let mut results = Vec::with_capacity(handles.len());
        for handle in handles {
            let res = handle.join().unwrap_or_else(|_| {
                Err(HarnessError::StreamIo(io::Error::other(
                    "HTML trace image encoder worker thread panicked",
                )))
            });
            results.push(res);
        }
        results
    });

    let mut encoded_by_idx: Vec<Option<Vec<u8>>> =
        std::iter::repeat_with(|| None).take(batch.len()).collect();
    for chunk_res in encoded_chunks {
        for (idx, bytes) in chunk_res? {
            if let Some(slot) = encoded_by_idx.get_mut(idx) {
                *slot = Some(bytes);
            }
        }
    }
    Ok(encoded_by_idx)
}

fn write_batch_entries<W: io::Write>(
    writer: &mut W,
    batch: &[(String, StepImageSource<'_>)],
    encoded_by_idx: Vec<Option<Vec<u8>>>,
    wrote_any: &mut bool,
    out_html: &Path,
) -> HarnessResult<()> {
    for ((key, src), encoded_slot) in batch.iter().zip(encoded_by_idx) {
        if *wrote_any {
            writer
                .write_all(b",")
                .map_err(|err| HarnessError::io(out_html, err))?;
        }
        *wrote_any = true;
        match src {
            StepImageSource::Preloaded(img) => {
                write_script_safe_json_string(writer, key, out_html)?;
                writer
                    .write_all(b":")
                    .map_err(|err| HarnessError::io(out_html, err))?;
                write_embedded_step_images(writer, img, out_html)?;
            }
            StepImageSource::Disk(_) => {
                if let Some(bytes) = encoded_slot {
                    writer
                        .write_all(&bytes)
                        .map_err(|err| HarnessError::io(out_html, err))?;
                }
            }
        }
    }
    Ok(())
}

fn write_html_document_streaming<W: io::Write>(
    writer: &mut W,
    report: &HarnessReport,
    report_root_dir: &Path,
    ordered_entries: BTreeMap<String, StepImageSource<'_>>,
    out_html: &Path,
) -> HarnessResult<()> {
    write_html_header(writer, &report.suite_name, &report.platform, out_html)?;
    write_report_json_prefix(writer, report, out_html)?;

    let entries: Vec<(String, StepImageSource<'_>)> = ordered_entries.into_iter().collect();
    let max_workers = thread::available_parallelism()
        .map_or(1, NonZeroUsize::get)
        .min(MAX_IMAGE_WORKERS);

    let mut wrote_any = false;
    let mut raw_a = Vec::new();
    let mut raw_b = Vec::new();
    let mut step_buf = Vec::new();

    for batch in entries.chunks(STREAM_BATCH_STEPS) {
        let disk_count = batch
            .iter()
            .filter(|(_, src)| matches!(src, StepImageSource::Disk(_)))
            .count();

        if disk_count >= PARALLEL_IMAGE_MIN_STEPS && max_workers > 1 {
            let encoded = encode_batch_parallel(
                batch,
                report_root_dir,
                out_html,
                max_workers.min(disk_count),
            )?;
            write_batch_entries(writer, batch, encoded, &mut wrote_any, out_html)?;
        } else {
            for (key, src) in batch {
                if wrote_any {
                    writer
                        .write_all(b",")
                        .map_err(|err| HarnessError::io(out_html, err))?;
                }
                wrote_any = true;
                match src {
                    StepImageSource::Preloaded(img) => {
                        write_script_safe_json_string(writer, key, out_html)?;
                        writer
                            .write_all(b":")
                            .map_err(|err| HarnessError::io(out_html, err))?;
                        write_embedded_step_images(writer, img, out_html)?;
                    }
                    StepImageSource::Disk(artifacts) => {
                        step_buf.clear();
                        encode_disk_step_entry(
                            key,
                            artifacts,
                            report_root_dir,
                            out_html,
                            &mut raw_a,
                            &mut raw_b,
                            &mut step_buf,
                        )?;
                        writer
                            .write_all(&step_buf)
                            .map_err(|err| HarnessError::io(out_html, err))?;
                    }
                }
            }
        }
    }

    writer
        .write_all(b"}}")
        .map_err(|err| HarnessError::io(out_html, err))?;
    writer
        .write_all(HTML_AFTER_JSON.as_bytes())
        .map_err(|err| HarnessError::io(out_html, err))?;
    Ok(())
}

#[cfg(test)]
fn write_html_document<W: io::Write>(
    writer: &mut W,
    payload: &TracePayload<'_>,
    suite_name: &str,
    platform: &str,
    out_html: &Path,
) -> HarnessResult<()> {
    write_html_header(writer, suite_name, platform, out_html)?;
    write_report_json_prefix(writer, payload.report, out_html)?;
    for (idx, (key, img)) in payload.images.iter().enumerate() {
        if idx > 0 {
            writer
                .write_all(b",")
                .map_err(|err| HarnessError::io(out_html, err))?;
        }
        write_script_safe_json_string(writer, key, out_html)?;
        writer
            .write_all(b":")
            .map_err(|err| HarnessError::io(out_html, err))?;
        write_embedded_step_images(writer, img, out_html)?;
    }
    writer
        .write_all(b"}}")
        .map_err(|err| HarnessError::io(out_html, err))?;
    writer
        .write_all(HTML_AFTER_JSON.as_bytes())
        .map_err(|err| HarnessError::io(out_html, err))?;
    Ok(())
}

const HTML_HEAD_OPEN: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>"#;

const HTML_AFTER_TITLE: &str = r#"</title>
<style>
:root {
  --canvas: #1a141e; --surface: #251d2a; --well: #140f18;
  --ink: #f6f1ea; --ink2: #c2b5c6; --rule: #44384a;
  --glacier: #d46c48; --lagoon: #52bca6; --saffron: #e0b44a; --garnet: #e24e5c; --signal: #60c6e0;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}
* { box-sizing: border-box; }
body { margin: 0; font-family: var(--sans); background: var(--canvas); color: var(--ink); line-height: 1.45; }
header { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
  padding: 14px 20px; background: var(--surface); border-bottom: 1px solid var(--rule); }
header h1 { margin: 0; font-size: 16px; letter-spacing: 0.01em; }
.pill { display: inline-flex; align-items: center; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; font-family: var(--mono); }
.pill.pass { background: rgba(82,188,166,0.18); color: var(--lagoon); border: 1px solid var(--lagoon); }
.pill.fail { background: rgba(226,78,92,0.18); color: var(--garnet); border: 1px solid var(--garnet); }
.pill.meta { background: var(--well); color: var(--ink2); border: 1px solid var(--rule); }
.layout { display: grid; grid-template-columns: 310px 1fr; min-height: calc(100vh - 58px); }
@media (max-width: 960px) { .layout { grid-template-columns: 1fr; } }
aside { background: var(--well); border-right: 1px solid var(--rule); padding: 14px; overflow-y: auto; }
.timeline-controls { display: flex; gap: 8px; margin-bottom: 12px; }
button { background: var(--surface); color: var(--ink); border: 1px solid var(--rule); border-radius: 6px;
  padding: 6px 10px; font-size: 12px; cursor: pointer; font-weight: 500; }
button:hover { border-color: var(--signal); }
button.active { background: var(--glacier); color: #140f18; border-color: var(--glacier); font-weight: 700; }
.scenario-hdr { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--ink2); margin: 14px 0 6px; }
.step-btn { width: 100%; text-align: left; display: flex; justify-content: space-between; align-items: center;
  margin-bottom: 6px; padding: 8px 10px; background: var(--surface); }
.step-btn.selected { border-color: var(--signal); box-shadow: inset 3px 0 0 var(--signal); }
.dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; margin-right: 6px; }
.dot.pass { background: var(--lagoon); } .dot.fail { background: var(--garnet); }
main { padding: 18px 22px; overflow-x: auto; }
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }
.slider-row { display: flex; align-items: center; gap: 10px; font-size: 12px; color: var(--ink2); margin-left: auto; }
.stage { position: relative; display: inline-block; background: #0e0a12; border: 1px solid var(--rule); border-radius: 8px; overflow: hidden; max-width: 100%; }
.stage img { display: block; max-width: 100%; height: auto; user-select: none; }
.overlay-wrap { position: absolute; inset: 0; overflow: hidden; pointer-events: none; }
.swipe-line { position: absolute; top: 0; bottom: 0; width: 2px; background: var(--signal); pointer-events: none; }
.cluster-box { position: absolute; border: 2px solid var(--garnet); background: rgba(226,78,92,0.12); pointer-events: none; }
.metrics-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin: 16px 0; }
.metric-card { background: var(--surface); border: 1px solid var(--rule); border-radius: 8px; padding: 10px 12px; }
.metric-card .lbl { font-size: 11px; color: var(--ink2); }
.metric-card .val { font-size: 18px; font-family: var(--mono); font-weight: 600; margin-top: 2px; }
.panel { background: var(--surface); border: 1px solid var(--rule); border-radius: 8px; padding: 14px; margin-top: 16px; }
.panel h2 { margin: 0 0 10px; font-size: 14px; }
table { width: 100%; border-collapse: collapse; font-size: 12px; font-family: var(--mono); }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--rule); }
th { color: var(--ink2); font-weight: 600; }
.bad { color: var(--garnet); } .good { color: var(--lagoon); } .warn { color: var(--saffron); }
pre { background: var(--well); padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; font-family: var(--mono); border: 1px solid var(--rule); }
</style>
</head>
<body>
<header>
  <div>
    <h1 id="hdr-title">"#;

const HTML_BEFORE_JSON: &str = r#"</h1>
  </div>
  <div id="hdr-badges" style="display:flex;gap:8px;flex-wrap:wrap;"></div>
</header>
<div class="layout">
  <aside>
    <div class="timeline-controls">
      <button id="btn-prev" title="Previous step (Left arrow)">Prev</button>
      <button id="btn-play" title="Replay timeline">Play</button>
      <button id="btn-next" title="Next step (Right arrow)">Next</button>
    </div>
    <div id="timeline-list"></div>
  </aside>
  <main>
    <div class="toolbar">
      <button class="mode-btn active" data-mode="swipe">Swipe Slider</button>
      <button class="mode-btn" data-mode="onion">Onion Skin</button>
      <button class="mode-btn" data-mode="heatmap">Diff Heatmap</button>
      <button class="mode-btn" data-mode="sbs">Side-by-Side</button>
      <label style="font-size:12px;color:var(--ink2);display:flex;align-items:center;gap:5px;margin-left:8px;">
        <input type="checkbox" id="chk-clusters" checked /> Cluster Boxes
      </label>
      <div class="slider-row" id="slider-wrap">
        <span id="slider-label">Swipe: 50%</span>
        <input type="range" id="cmp-slider" min="0" max="100" value="50" />
      </div>
    </div>
    <div id="visual-stage"></div>
    <div class="metrics-grid" id="metrics-grid"></div>
    <div class="panel" id="failures-panel" style="display:none;"></div>
    <div class="panel" id="motion-panel" style="display:none;"></div>
    <div class="panel" id="a11y-panel"></div>
    <div class="panel">
      <h2>Approve Updated Baseline Locally</h2>
      <pre id="approve-cmd"></pre>
    </div>
  </main>
</div>
<script id="hpm-trace-data" type="application/json">"#;

const HTML_AFTER_JSON: &str = r##"</script>
<script>
(function() {
  const data = JSON.parse(document.getElementById("hpm-trace-data").textContent);
  const report = data.report;
  const images = data.images;
  const flatSteps = [];
  for (const scen of report.scenarios) {
    for (const step of scen.steps) {
      flatSteps.push({ scen, step, key: scen.id + "/" + step.id });
    }
  }
  let activeIdx = 0;
  let mode = "swipe";
  let sliderVal = 50;
  let playTimer = null;

  const badges = document.getElementById("hdr-badges");
  badges.innerHTML =
    '<span class="pill ' + (report.passed ? 'pass' : 'fail') + '">' + (report.passed ? 'PASS' : 'FAIL') + '</span>' +
    '<span class="pill meta">platform: ' + esc(report.platform) + '</span>' +
    '<span class="pill meta">driver: ' + esc(report.driver) + '</span>' +
    '<span class="pill meta">sha: ' + esc(report.git_sha.slice(0, 12)) + '</span>' +
    '<span class="pill meta">steps: ' + report.summary.steps_passed + '/' + report.summary.steps_total + '</span>';

  function esc(s) {
    return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
  }

  function renderTimeline() {
    const el = document.getElementById("timeline-list");
    let html = "";
    let lastScen = "";
    flatSteps.forEach((item, idx) => {
      if (item.scen.id !== lastScen) {
        lastScen = item.scen.id;
        html += '<div class="scenario-hdr">' + esc(item.scen.name) + '</div>';
      }
      const ok = item.step.status === "passed";
      html += '<button class="step-btn ' + (idx === activeIdx ? 'selected' : '') + '" data-idx="' + idx + '">' +
        '<span><span class="dot ' + (ok ? 'pass' : 'fail') + '"></span>' + esc(item.step.id) + '</span>' +
        '<span style="font-family:var(--mono);font-size:11px;color:var(--ink2)">' + (item.step.visual.diff_ratio * 100).toFixed(2) + '%</span>' +
        '</button>';
    });
    el.innerHTML = html;
    el.querySelectorAll(".step-btn").forEach(btn => {
      btn.addEventListener("click", () => { activeIdx = Number(btn.dataset.idx); renderAll(); });
    });
  }

  function renderStage(item) {
    const imgs = images[item.key] || {};
    const stage = document.getElementById("visual-stage");
    const showClusters = document.getElementById("chk-clusters").checked;
    const sw = item.step.visual.width || 1;
    const sh = item.step.visual.height || 1;
    let clusterHtml = "";
    if (showClusters && mode !== "sbs") {
      for (const c of item.step.visual.change_clusters || []) {
        const l = (c.x / sw * 100).toFixed(2);
        const t = (c.y / sh * 100).toFixed(2);
        const w = (c.width / sw * 100).toFixed(2);
        const h = (c.height / sh * 100).toFixed(2);
        clusterHtml += '<div class="cluster-box" style="left:' + l + '%;top:' + t + '%;width:' + w + '%;height:' + h + '%;" title="Cluster: ' + c.pixel_count + ' px"></div>';
      }
    }
    if (mode === "swipe") {
      stage.innerHTML =
        '<div class="stage">' +
        '<img src="' + imgs.baseline + '" alt="baseline" />' +
        '<div class="overlay-wrap" style="clip-path:inset(0 ' + (100 - sliderVal) + '% 0 0);"><img src="' + imgs.actual + '" alt="actual" /></div>' +
        '<div class="swipe-line" style="left:' + sliderVal + '%;"></div>' +
        clusterHtml +
        '</div>';
    } else if (mode === "onion") {
      stage.innerHTML =
        '<div class="stage">' +
        '<img src="' + imgs.baseline + '" alt="baseline" />' +
        '<div class="overlay-wrap" style="opacity:' + (sliderVal / 100).toFixed(2) + ';"><img src="' + imgs.actual + '" alt="actual" /></div>' +
        clusterHtml +
        '</div>';
    } else if (mode === "heatmap") {
      stage.innerHTML = '<div class="stage"><img src="' + imgs.heatmap + '" alt="diff heatmap" />' + clusterHtml + '</div>';
    } else {
      stage.innerHTML = '<div class="stage"><img src="' + imgs.side_by_side + '" alt="side by side" /></div>';
    }
  }

  function renderDetails(item) {
    const s = item.step;
    const v = s.visual;
    const a = s.a11y;
    document.getElementById("metrics-grid").innerHTML =
      card("Status", s.status.toUpperCase(), s.status === "passed" ? "good" : "bad") +
      card("Diff Ratio", (v.diff_ratio * 100).toFixed(3) + "%", v.passed ? "good" : "bad") +
      card("Windowed SSIM", v.ssim.toFixed(4), v.ssim >= v.min_ssim_threshold ? "good" : "bad") +
      card("Change Clusters", String((v.change_clusters || []).length), (v.change_clusters || []).length === 0 ? "good" : "warn") +
      card("A11y Nodes", String(a.node_count), a.passed ? "good" : "bad") +
      card("Layout Shifts", String((a.layout_shifts || []).length), (a.layout_shifts || []).length === 0 ? "good" : "bad");

    const failPanel = document.getElementById("failures-panel");
    if (s.failure_reasons && s.failure_reasons.length > 0) {
      failPanel.style.display = "block";
      failPanel.innerHTML = '<h2>Assertion Failures</h2><ul>' +
        s.failure_reasons.map(r => '<li class="bad">' + esc(r) + '</li>').join("") + '</ul>';
    } else {
      failPanel.style.display = "none";
    }

    const motionPanel = document.getElementById("motion-panel");
    if (s.motion) {
      motionPanel.style.display = "block";
      const m = s.motion;
      const maxDur = Math.max(20, m.max_frame_time_ms * 1.2);
      const bars = m.frames.map((f, i) => {
        const bh = Math.min(110, (f.frame_duration_ms / maxDur) * 110);
        const x = 30 + i * 44;
        const color = f.frame_duration_ms > 16.7 ? "#e24e5c" : "#52bca6";
        return '<rect x="' + x + '" y="' + (120 - bh).toFixed(1) + '" width="28" height="' + bh.toFixed(1) + '" fill="' + color + '" rx="3"/>' +
          '<text x="' + (x + 14) + '" y="135" fill="#c2b5c6" font-size="10" text-anchor="middle">F' + f.frame_index + '</text>' +
          '<text x="' + (x + 14) + '" y="' + (115 - bh).toFixed(1) + '" fill="#f6f1ea" font-size="9" text-anchor="middle">' + f.frame_duration_ms.toFixed(1) + 'ms</text>';
      }).join("");
      const budgetY = (120 - (16.7 / maxDur) * 110).toFixed(1);
      motionPanel.innerHTML =
        '<h2>Frame-Pacing & Motion Timeline (' + (m.passed ? '<span class="good">PASS</span>' : '<span class="bad">FAIL</span>') + ')</h2>' +
        '<p style="font-size:12px;color:var(--ink2)">Frames: ' + m.frame_count + ' | Settle: ' + m.settle_latency_ms.toFixed(1) + 'ms | p95: ' + m.p95_frame_time_ms.toFixed(2) + 'ms | Max: ' + m.max_frame_time_ms.toFixed(2) + 'ms | Dropped: ' + m.dropped_frames + ' | Progress: ' + (m.start_progress * 100).toFixed(0) + '% -> ' + (m.end_progress * 100).toFixed(0) + '%</p>' +
        '<svg viewBox="0 0 ' + Math.max(320, 40 + m.frames.length * 44) + ' 145" width="100%" height="150" style="background:var(--well);border-radius:6px;border:1px solid var(--rule);">' +
        '<line x1="20" y1="' + budgetY + '" x2="98%" y2="' + budgetY + '" stroke="#e0b44a" stroke-dasharray="4 4" stroke-width="1"/>' +
        bars + '</svg>';
    } else {
      motionPanel.style.display = "none";
    }

    const a11yRows = [];
    for (const k of a.added_keys || []) a11yRows.push('<tr><td class="warn">+ added</td><td>' + esc(k) + '</td><td>new node in tree</td></tr>');
    for (const k of a.removed_keys || []) a11yRows.push('<tr><td class="bad">- removed</td><td>' + esc(k) + '</td><td>node missing from tree</td></tr>');
    for (const c of a.node_changes || []) a11yRows.push('<tr><td class="bad">~ ' + esc(c.field) + '</td><td>' + esc(c.stable_key) + '</td><td>' + esc(c.before) + ' -> ' + esc(c.after) + '</td></tr>');
    for (const l of a.layout_shifts || []) a11yRows.push('<tr><td class="bad">shift</td><td>' + esc(l.stable_key) + '</td><td>max delta ' + l.max_delta_px.toFixed(1) + 'px</td></tr>');
    for (const t of a.touch_target_violations || []) a11yRows.push('<tr><td class="bad">target</td><td>' + esc(t.stable_key) + '</td><td>' + t.width.toFixed(0) + 'x' + t.height.toFixed(0) + ' &lt; min ' + t.required_min_px.toFixed(0) + '</td></tr>');
    for (const c of a.contrast_violations || []) a11yRows.push('<tr><td class="bad">contrast</td><td>' + esc(c.stable_key) + '</td><td>' + c.contrast_ratio.toFixed(2) + ':1 &lt; ' + c.required_ratio.toFixed(1) + ':1</td></tr>');
    for (const d of a.duplicate_label_violations || []) a11yRows.push('<tr><td class="bad">dup-label</td><td>' + esc(d.role) + '</td><td>"' + esc(d.label) + '" x' + d.occurrences + '</td></tr>');

    document.getElementById("a11y-panel").innerHTML =
      '<h2>Semantic Accessibility & Layout Bounds Diff (' + (a.passed ? '<span class="good">CLEAN</span>' : '<span class="bad">ISSUES FOUND</span>') + ')</h2>' +
      (a11yRows.length === 0
        ? '<p class="good" style="font-size:12px;">Zero structural mutations, zero layout shifts above threshold, all touch-targets &amp; contrast ratios compliant.</p>'
        : '<table><thead><tr><th>Kind</th><th>Element</th><th>Detail</th></tr></thead><tbody>' + a11yRows.join("") + '</tbody></table>');

    document.getElementById("approve-cmd").textContent =
      "cargo run --manifest-path tools/native-harness/Cargo.toml -- approve --report report.json --goldens tools/native-harness/fixtures/goldens --scenario " +
      item.scen.id + " --step " + item.step.id;
  }

  function card(lbl, val, cls) {
    return '<div class="metric-card"><div class="lbl">' + esc(lbl) + '</div><div class="val ' + cls + '">' + esc(val) + '</div></div>';
  }

  function renderAll() {
    if (flatSteps.length === 0) return;
    renderTimeline();
    const item = flatSteps[activeIdx];
    const sliderWrap = document.getElementById("slider-wrap");
    const sliderLabel = document.getElementById("slider-label");
    if (mode === "swipe") {
      sliderWrap.style.display = "flex";
      sliderLabel.textContent = "Swipe: " + sliderVal + "%";
    } else if (mode === "onion") {
      sliderWrap.style.display = "flex";
      sliderLabel.textContent = "Actual Opacity: " + sliderVal + "%";
    } else {
      sliderWrap.style.display = "none";
    }
    renderStage(item);
    renderDetails(item);
  }

  document.querySelectorAll(".mode-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mode-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      mode = btn.dataset.mode;
      renderAll();
    });
  });
  document.getElementById("cmp-slider").addEventListener("input", (e) => {
    sliderVal = Number(e.target.value);
    renderAll();
  });
  document.getElementById("chk-clusters").addEventListener("change", renderAll);
  document.getElementById("btn-prev").addEventListener("click", () => {
    activeIdx = (activeIdx - 1 + flatSteps.length) % flatSteps.length;
    renderAll();
  });
  document.getElementById("btn-next").addEventListener("click", () => {
    activeIdx = (activeIdx + 1) % flatSteps.length;
    renderAll();
  });
  document.getElementById("btn-play").addEventListener("click", (e) => {
    if (playTimer) {
      clearInterval(playTimer); playTimer = null; e.target.textContent = "Play";
    } else {
      e.target.textContent = "Pause";
      playTimer = setInterval(() => { activeIdx = (activeIdx + 1) % flatSteps.length; renderAll(); }, 900);
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft") { activeIdx = (activeIdx - 1 + flatSteps.length) % flatSteps.length; renderAll(); }
    if (e.key === "ArrowRight") { activeIdx = (activeIdx + 1) % flatSteps.length; renderAll(); }
  });

  renderAll();
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::io::{self, Write as _};
    use std::path::Path;

    use serde_json::json;

    use super::{
        EmbeddedStepImages, HTML_AFTER_JSON, HTML_AFTER_TITLE, HTML_BEFORE_JSON, HTML_HEAD_OPEN,
        TracePayload, write_html_document, write_offline_html_report,
    };
    use crate::report::{HarnessReport, ReportSummary};

    struct ScriptSafeJsonWriter<W> {
        inner: W,
        pending_lt: bool,
    }

    impl<W: io::Write> ScriptSafeJsonWriter<W> {
        const fn new(inner: W) -> Self {
            Self {
                inner,
                pending_lt: false,
            }
        }

        fn finish(mut self) -> io::Result<W> {
            if self.pending_lt {
                self.inner.write_all(b"<")?;
                self.pending_lt = false;
            }
            Ok(self.inner)
        }
    }

    impl<W: io::Write> io::Write for ScriptSafeJsonWriter<W> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let mut rest = buf;
            if self.pending_lt {
                self.pending_lt = false;
                if rest.first() == Some(&b'/') {
                    self.inner.write_all(b"<\\/")?;
                    rest = rest.get(1..).unwrap_or_default();
                } else {
                    self.inner.write_all(b"<")?;
                }
            }
            while let Some(pos) = rest.iter().position(|&b| b == b'<') {
                if let Some(before) = rest.get(..pos)
                    && !before.is_empty()
                {
                    self.inner.write_all(before)?;
                }
                match rest.get(pos.saturating_add(1)) {
                    Some(&b'/') => {
                        self.inner.write_all(b"<\\/")?;
                        rest = rest.get(pos.saturating_add(2)..).unwrap_or_default();
                    }
                    Some(_) => {
                        self.inner.write_all(b"<")?;
                        rest = rest.get(pos.saturating_add(1)..).unwrap_or_default();
                    }
                    None => {
                        self.pending_lt = true;
                        return Ok(buf.len());
                    }
                }
            }
            if !rest.is_empty() {
                self.inner.write_all(rest)?;
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.inner.flush()
        }
    }

    fn escape_html(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                other => out.push(other),
            }
        }
        out
    }

    fn stream_in_chunks(input: &[u8], chunk_size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut writer = ScriptSafeJsonWriter::new(&mut out);
        for chunk in input.chunks(chunk_size) {
            writer.write_all(chunk).expect("vec write cannot fail");
        }
        let _ = writer.finish().expect("finish cannot fail");
        out
    }

    #[test]
    fn script_safe_json_writer_matches_reference_across_xss_and_chunk_boundaries() {
        let adversarial = json!({
            "close_script": "</script><script>alert(1)</script>",
            "upper_script": "</SCRIPT><</script><<<</script>",
            "html_comments": "<!-- comment --> <tag> & \"quotes\" 'single'",
            "unicode_line_seps": "before\u{2028}mid\u{2029}after",
            "controls": "\u{0000}\u{0008}\u{000c}\n\r\t\u{001f}\\"
        });
        let reference = serde_json::to_string(&adversarial)
            .expect("json serialize")
            .replace("</", "<\\/");

        // Direct serde_json::to_writer parity
        let mut streamed_bytes = Vec::new();
        let mut writer = ScriptSafeJsonWriter::new(&mut streamed_bytes);
        serde_json::to_writer(&mut writer, &adversarial).expect("streaming json");
        let _ = writer.finish().expect("finish");
        assert_eq!(streamed_bytes, reference.as_bytes());
        assert!(!String::from_utf8_lossy(&streamed_bytes).contains("</"));

        // Arbitrary chunk-boundary parity (1, 2, 3, 5, 17, full) on raw JSON + trailing '<'
        let raw_samples: Vec<Vec<u8>> = vec![
            serde_json::to_vec(&adversarial).expect("raw json"),
            b"<".to_vec(),
            b"<<".to_vec(),
            b"</".to_vec(),
            b"<</".to_vec(),
            b"<<//<</script><".to_vec(),
            b"no angle brackets base64==+/0123456789".to_vec(),
        ];
        for raw in raw_samples {
            let expected = String::from_utf8(raw.clone())
                .expect("utf8")
                .replace("</", "<\\/");
            for chunk_size in [1usize, 2, 3, 5, 17, raw.len().max(1)] {
                let got = stream_in_chunks(&raw, chunk_size);
                assert_eq!(
                    got,
                    expected.as_bytes(),
                    "chunk_size={chunk_size} mismatch on {raw:?}"
                );
            }
        }
    }

    #[test]
    fn offline_html_report_streaming_matches_buffered_template_byte_for_byte() {
        let report = HarnessReport {
            schema_version: "1.0.0".to_owned(),
            harness_version: "0.1.0".to_owned(),
            suite_name: "Suite <xss> & \"quoted\" </script>".to_owned(),
            platform: "linux & <x86_64>".to_owned(),
            driver: "cua-driver".to_owned(),
            git_sha: "abcdef1234567890".to_owned(),
            generated_at_utc: "2026-12-26T00:00:00Z".to_owned(),
            passed: true,
            visual_changes_detected: false,
            a11y_regressions_detected: false,
            motion_regressions_detected: false,
            summary: ReportSummary {
                scenarios_total: 0,
                scenarios_passed: 0,
                scenarios_failed: 0,
                steps_total: 0,
                steps_passed: 0,
                steps_failed: 0,
                visual_diffs_count: 0,
                a11y_issues_count: 0,
                motion_issues_count: 0,
                min_ssim: 1.0,
                max_diff_ratio: 0.0,
            },
            html_report_path: "trace.html".to_owned(),
            scenarios: Vec::new(),
        };

        let mut images = BTreeMap::new();
        images.insert(
            "s1/step1".to_owned(),
            EmbeddedStepImages {
                baseline: "data:image/png;base64,iVBORw0KGgo=</script>".to_owned(),
                actual: "<!--comment-->\u{2028}\u{2029}".to_owned(),
                heatmap: "<>&\"\\".to_owned(),
                side_by_side: String::new(),
            },
        );
        let payload = TracePayload {
            report: &report,
            images,
        };

        let title = format!(
            "HPM Native Trace — {} ({})",
            escape_html(&report.suite_name),
            escape_html(&report.platform)
        );
        let ref_safe_json = serde_json::to_string(&payload)
            .expect("ref serialize")
            .replace("</", "<\\/");
        let expected_html = format!(
            "{HTML_HEAD_OPEN}{title}{HTML_AFTER_TITLE}{title}{HTML_BEFORE_JSON}{ref_safe_json}{HTML_AFTER_JSON}"
        );

        let mut actual_buf = Vec::new();
        write_html_document(
            &mut actual_buf,
            &payload,
            &report.suite_name,
            &report.platform,
            Path::new("memory.html"),
        )
        .expect("stream html");
        assert_eq!(actual_buf, expected_html.as_bytes());
        assert_eq!(
            escape_html("a & b < c > d \"e\""),
            "a &amp; b &lt; c &gt; d &quot;e&quot;"
        );

        // End-to-end file write check
        let dir = tempfile::tempdir().expect("tempdir");
        let out_path = dir.path().join("nested").join("trace.html");
        write_offline_html_report(&report, dir.path(), &out_path).expect("write trace html");
        let disk = fs::read_to_string(&out_path).expect("read trace html");
        assert!(disk.contains(
            "HPM Native Trace — Suite &lt;xss&gt; &amp; &quot;quoted&quot; &lt;/script&gt;"
        ));
        assert!(!disk.contains("</script><script>alert"));
    }

    #[test]
    fn parallel_streaming_html_report_matches_reference_across_batches_dedup_missing_and_xss() {
        use crate::a11y::A11yDiffReport;
        use crate::image_io::file_to_png_data_uri;
        use crate::report::{ScenarioReport, StepArtifacts, StepReport};
        use crate::scenario::ViewportSpec;
        use crate::visual_diff::VisualDiffMetrics;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        let png_a: Vec<u8> = (0..1024_usize)
            .map(|i| u8::try_from((i * 37 + 11) & 0xFF).unwrap_or(0))
            .collect();
        let png_b: Vec<u8> = (0..777_usize)
            .map(|i| u8::try_from((i * 53 + 29) & 0xFF).unwrap_or(0))
            .collect();

        // 35 steps (> STREAM_BATCH_STEPS = 32) across reverse-ordered scenarios, covering:
        // - identical baseline/actual path, identical bytes at different paths, distinct bytes
        // - 0-byte existing files, missing optional files, preloaded XSS entries
        // - duplicate scenario/step key override (last wins)
        let mut scenarios = Vec::new();
        let mut preloaded = BTreeMap::new();

        for (s_idx, sid) in ["z-scen", "a-scen<xss></script>"].into_iter().enumerate() {
            let mut steps = Vec::new();
            let count = if s_idx == 0 { 33_usize } else { 3_usize };
            for k in 0..count {
                let stid = if s_idx == 1 && k == 2 {
                    "step-00".to_owned() // duplicate key overriding step-00
                } else {
                    format!("step-{k:02}")
                };
                let rel_dir = format!("art/{s_idx}/{k}");
                fs::create_dir_all(root.join(&rel_dir)).expect("mkdir");

                let b_rel = format!("{rel_dir}/b.png");
                let a_rel = if k % 6 == 0 {
                    b_rel.clone() // same path dedup
                } else {
                    format!("{rel_dir}/a.png")
                };
                let h_rel = format!("{rel_dir}/h.png");
                let s_rel = format!("{rel_dir}/s.png");

                match k % 6 {
                    0 => {
                        fs::write(root.join(&b_rel), &png_a).expect("write b");
                        fs::write(root.join(&h_rel), &png_b).expect("write h");
                        fs::write(root.join(&s_rel), &png_a).expect("write s");
                    }
                    1 => {
                        // identical bytes across different paths
                        fs::write(root.join(&b_rel), &png_a).expect("write b");
                        fs::write(root.join(&a_rel), &png_a).expect("write a");
                        fs::write(root.join(&h_rel), &png_a).expect("write h");
                        fs::write(root.join(&s_rel), &png_b).expect("write s");
                    }
                    2 => {
                        // 0-byte existing files
                        fs::write(root.join(&b_rel), b"").expect("write empty b");
                        fs::write(root.join(&a_rel), b"").expect("write empty a");
                    }
                    3 => {
                        // missing baseline, present actual
                        fs::write(root.join(&a_rel), &png_b).expect("write a");
                        fs::write(root.join(&s_rel), &png_b).expect("write s");
                    }
                    4 => {
                        // preloaded XSS override
                        preloaded.insert(
                            format!("{sid}/{stid}"),
                            EmbeddedStepImages {
                                baseline: "data:image/png;base64,AAA</script>\"\\\n".to_owned(),
                                actual: "<!--x-->\u{2028}\u{2029}<".to_owned(),
                                heatmap: "data:image/png;base64,AAAA".to_owned(),
                                side_by_side: String::new(),
                            },
                        );
                    }
                    _ => {
                        // distinct files on all 4 slots
                        fs::write(root.join(&b_rel), &png_a).expect("write b");
                        fs::write(root.join(&a_rel), &png_b).expect("write a");
                        fs::write(root.join(&h_rel), &png_b).expect("write h");
                        fs::write(root.join(&s_rel), &png_a).expect("write s");
                    }
                }

                steps.push(StepReport {
                    id: stid,
                    index: k,
                    action: "snapshot".to_owned(),
                    status: "passed".to_owned(),
                    visual_changed: false,
                    a11y_regressed: false,
                    motion_regressed: false,
                    visual: VisualDiffMetrics {
                        baseline_exists: true,
                        width: 64,
                        height: 64,
                        diff_pixels: 0,
                        compared_pixels: 4096,
                        ignored_pixels: 0,
                        diff_ratio: 0.0,
                        ssim: 1.0,
                        max_yiq_delta: 0.0,
                        anti_aliased_skipped: 0,
                        change_clusters: Vec::new(),
                        passed: true,
                        max_diff_ratio_threshold: 0.001,
                        min_ssim_threshold: 0.995,
                    },
                    a11y: A11yDiffReport {
                        snapshot_id: format!("s{s_idx}_{k}"),
                        node_count: 1,
                        added_nodes: 0,
                        removed_nodes: 0,
                        changed_nodes: 0,
                        added_keys: Vec::new(),
                        removed_keys: Vec::new(),
                        node_changes: Vec::new(),
                        layout_shifts: Vec::new(),
                        jitter_shifts_tolerated: 0,
                        touch_target_violations: Vec::new(),
                        contrast_violations: Vec::new(),
                        duplicate_label_violations: Vec::new(),
                        passed: true,
                    },
                    motion: None,
                    artifacts: StepArtifacts {
                        baseline_png: b_rel,
                        actual_png: a_rel,
                        diff_heatmap_png: h_rel,
                        side_by_side_png: s_rel,
                        baseline_a11y_json: None,
                        actual_a11y_json: format!("{rel_dir}/a11y.json"),
                        actual_sha256: String::new(),
                        baseline_sha256: None,
                    },
                    failure_reasons: Vec::new(),
                });
            }
            scenarios.push(ScenarioReport {
                id: sid.to_owned(),
                name: format!("Scenario {s_idx}"),
                surface: "review-desk".to_owned(),
                theme: "light".to_owned(),
                viewport: ViewportSpec::default(),
                passed: true,
                visual_changes_detected: false,
                a11y_regressions_detected: false,
                motion_regressions_detected: false,
                steps,
            });
        }

        let report = HarnessReport {
            schema_version: "1.0.0".to_owned(),
            harness_version: "0.1.0".to_owned(),
            platform: "linux".to_owned(),
            driver: "synthetic".to_owned(),
            git_sha: "abc123".to_owned(),
            generated_at_utc: "2026-12-28T00:00:00Z".to_owned(),
            suite_name: "parity-suite".to_owned(),
            passed: true,
            visual_changes_detected: false,
            a11y_regressions_detected: false,
            motion_regressions_detected: false,
            summary: ReportSummary {
                scenarios_total: scenarios.len(),
                scenarios_passed: scenarios.len(),
                scenarios_failed: 0,
                steps_total: 36,
                steps_passed: 36,
                steps_failed: 0,
                visual_diffs_count: 0,
                a11y_issues_count: 0,
                motion_issues_count: 0,
                min_ssim: 1.0,
                max_diff_ratio: 0.0,
            },
            html_report_path: "trace.html".to_owned(),
            scenarios,
        };

        // Reference implementation matching original serial BTreeMap + serde_json + replace("</", "<\\/")
        let mut ref_pre = preloaded.clone();
        let mut ref_images = BTreeMap::new();
        for sc in &report.scenarios {
            for st in &sc.steps {
                let key = format!("{}/{}", sc.id, st.id);
                if let Some(emb) = ref_pre.remove(&key) {
                    ref_images.insert(key, emb);
                    continue;
                }
                let load = |rel: &str| {
                    let p = root.join(rel);
                    if p.exists() {
                        file_to_png_data_uri(&p).expect("ref load")
                    } else {
                        String::new()
                    }
                };
                ref_images.insert(
                    key,
                    EmbeddedStepImages {
                        baseline: load(&st.artifacts.baseline_png),
                        actual: load(&st.artifacts.actual_png),
                        heatmap: load(&st.artifacts.diff_heatmap_png),
                        side_by_side: load(&st.artifacts.side_by_side_png),
                    },
                );
            }
        }
        let ref_payload = TracePayload {
            report: &report,
            images: ref_images,
        };
        let title = format!(
            "HPM Native Trace — {} ({})",
            escape_html(&report.suite_name),
            escape_html(&report.platform)
        );
        let ref_json = serde_json::to_string(&ref_payload)
            .expect("ref json")
            .replace("</", "<\\/");
        let expected_html = format!(
            "{HTML_HEAD_OPEN}{title}{HTML_AFTER_TITLE}{title}{HTML_BEFORE_JSON}{ref_json}{HTML_AFTER_JSON}"
        );

        let out_path = root.join("streaming_parity.html");
        super::write_offline_html_report_with_images(&report, root, &out_path, preloaded)
            .expect("write streaming report");
        let actual_html = fs::read(&out_path).expect("read output");
        assert_eq!(actual_html, expected_html.as_bytes());
    }

    fn build_realistic_bench_report() -> HarnessReport {
        use crate::a11y::{
            A11yDiffReport, A11yNodeChange, A11yRect, ContrastViolation, DuplicateLabelViolation,
            LayoutShift, TouchTargetViolation,
        };
        use crate::motion::{MotionFrameSample, MotionReport};
        use crate::report::{ScenarioReport, StepArtifacts, StepReport};
        use crate::scenario::ViewportSpec;
        use crate::visual_diff::{ChangeCluster, VisualDiffMetrics};

        let mut scenarios = Vec::with_capacity(12);
        for s_idx in 0..12_usize {
            let mut steps = Vec::with_capacity(8);
            for k in 0..8_usize {
                let has_diffs = (s_idx + k) % 3 == 0;
                let has_motion = k % 4 == 3;
                let clusters = if has_diffs {
                    vec![
                        ChangeCluster {
                            x: 24,
                            y: 120,
                            width: 310,
                            height: 44,
                            pixel_count: 420,
                            max_yiq_delta: 0.1425,
                        },
                        ChangeCluster {
                            x: 400,
                            y: 300,
                            width: 120,
                            height: 36,
                            pixel_count: 95,
                            max_yiq_delta: 0.0875,
                        },
                    ]
                } else {
                    Vec::new()
                };
                let node_changes = if has_diffs {
                    vec![A11yNodeChange {
                        stable_key: format!("id:hpm.review.verdict-band-{k}"),
                        field: "label".to_owned(),
                        before: "Verified to sign".to_owned(),
                        after: "DO NOT SIGN — </script> guard block".to_owned(),
                    }]
                } else {
                    Vec::new()
                };
                let layout_shifts = if has_diffs {
                    vec![LayoutShift {
                        stable_key: format!("id:hpm.review.cta-{k}"),
                        label: "Hand Off to Wallet".to_owned(),
                        before: A11yRect::new(20.0, 316.0, 290.0, 44.0),
                        after: A11yRect::new(34.0, 316.0, 290.0, 44.0),
                        max_delta_px: 14.0,
                    }]
                } else {
                    Vec::new()
                };
                let touch_violations = if has_diffs && k % 2 == 0 {
                    vec![TouchTargetViolation {
                        stable_key: "id:hpm.review.inspect-btn".to_owned(),
                        role: "button".to_owned(),
                        label: "Inspect Hazard".to_owned(),
                        width: 220.0,
                        height: 32.0,
                        required_min_px: 44.0,
                    }]
                } else {
                    Vec::new()
                };
                let contrast_violations = if has_diffs && k % 2 == 1 {
                    vec![ContrastViolation {
                        stable_key: "id:hpm.review.sub".to_owned(),
                        label: "Exit gap caption".to_owned(),
                        foreground_hex: "#776688".to_owned(),
                        background_hex: "#f5eee4".to_owned(),
                        contrast_ratio: 3.75,
                        required_ratio: 4.5,
                    }]
                } else {
                    Vec::new()
                };
                let dup_violations = if has_diffs && k == 0 {
                    vec![DuplicateLabelViolation {
                        role: "button".to_owned(),
                        label: "Details".to_owned(),
                        occurrences: 2,
                    }]
                } else {
                    Vec::new()
                };
                let motion = has_motion.then(|| MotionReport {
                    frame_count: 6,
                    settle_latency_ms: 62.5,
                    max_frame_time_ms: 8.25,
                    p95_frame_time_ms: 8.1,
                    dropped_frames: 0,
                    start_progress: 0.0,
                    end_progress: 1.0,
                    monotonic_progress: true,
                    peak_inter_frame_diff_ratio: 0.0425,
                    frames: (0..6_u32)
                        .map(|fi| MotionFrameSample {
                            frame_index: fi,
                            timestamp_ms: f64::from(fi) * 12.5,
                            frame_duration_ms: 8.1,
                            progress: f64::from(fi) / 5.0,
                            inter_frame_diff_ratio: if fi == 0 { 0.0 } else { 0.03125 },
                        })
                        .collect(),
                    violations: Vec::new(),
                    passed: true,
                });
                steps.push(StepReport {
                    id: format!("step-{k:02}"),
                    index: k,
                    action: if has_motion {
                        "capture-motion".to_owned()
                    } else {
                        "snapshot".to_owned()
                    },
                    status: if has_diffs {
                        "failed".to_owned()
                    } else {
                        "passed".to_owned()
                    },
                    visual_changed: has_diffs,
                    a11y_regressed: has_diffs,
                    motion_regressed: false,
                    visual: VisualDiffMetrics {
                        baseline_exists: true,
                        width: 1280,
                        height: 800,
                        diff_pixels: if has_diffs { 515 } else { 0 },
                        compared_pixels: 1_024_000,
                        ignored_pixels: 0,
                        diff_ratio: if has_diffs { 0.000_502_929_687_5 } else { 0.0 },
                        ssim: if has_diffs { 0.9965 } else { 1.0 },
                        max_yiq_delta: if has_diffs { 0.1425 } else { 0.0 },
                        anti_aliased_skipped: 12,
                        change_clusters: clusters,
                        passed: !has_diffs,
                        max_diff_ratio_threshold: 0.001,
                        min_ssim_threshold: 0.995,
                    },
                    a11y: A11yDiffReport {
                        snapshot_id: format!("s{s_idx:04x}_{k:02}"),
                        node_count: 64,
                        added_nodes: usize::from(has_diffs),
                        removed_nodes: 0,
                        changed_nodes: node_changes.len(),
                        added_keys: if has_diffs {
                            vec![format!("id:hpm.review.banner-{k}")]
                        } else {
                            Vec::new()
                        },
                        removed_keys: Vec::new(),
                        node_changes,
                        layout_shifts,
                        jitter_shifts_tolerated: 2,
                        touch_target_violations: touch_violations,
                        contrast_violations,
                        duplicate_label_violations: dup_violations,
                        passed: !has_diffs,
                    },
                    motion,
                    artifacts: StepArtifacts {
                        baseline_png: format!("scenarios/scen-{s_idx:02}/step-{k:02}/baseline.png"),
                        actual_png: format!("scenarios/scen-{s_idx:02}/step-{k:02}/actual.png"),
                        diff_heatmap_png: format!(
                            "scenarios/scen-{s_idx:02}/step-{k:02}/diff-heatmap.png"
                        ),
                        side_by_side_png: format!(
                            "scenarios/scen-{s_idx:02}/step-{k:02}/side-by-side.png"
                        ),
                        baseline_a11y_json: Some(format!(
                            "scenarios/scen-{s_idx:02}/step-{k:02}/a11y-baseline.json"
                        )),
                        actual_a11y_json: format!(
                            "scenarios/scen-{s_idx:02}/step-{k:02}/a11y-actual.json"
                        ),
                        actual_sha256:
                            "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
                                .to_owned(),
                        baseline_sha256: Some(
                            "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
                                .to_owned(),
                        ),
                    },
                    failure_reasons: if has_diffs {
                        vec!["layout shift 14.0px exceeds 2.0px budget".to_owned()]
                    } else {
                        Vec::new()
                    },
                });
            }
            scenarios.push(ScenarioReport {
                id: format!("glacier-review-scenario-{s_idx:02}"),
                name: format!("Glacier Review Desk Scenario #{s_idx:02}"),
                surface: "review-desk".to_owned(),
                theme: if s_idx % 2 == 0 {
                    "light".to_owned()
                } else {
                    "dark".to_owned()
                },
                viewport: ViewportSpec {
                    width: 1280,
                    height: 800,
                    scale_factor: 2.0,
                },
                passed: false,
                visual_changes_detected: true,
                a11y_regressions_detected: true,
                motion_regressions_detected: false,
                steps,
            });
        }
        HarnessReport {
            schema_version: "1.0.0".to_owned(),
            harness_version: "0.1.0".to_owned(),
            platform: "linux-desktop".to_owned(),
            driver: "synthetic".to_owned(),
            git_sha: "f3fb87e8fc1592d881278b6742892943cf3beda6".to_owned(),
            generated_at_utc: "2026-12-29T18:00:00Z".to_owned(),
            suite_name: "Glacier Ledger Native Suite <ci> & \"strict\"".to_owned(),
            passed: false,
            visual_changes_detected: true,
            a11y_regressions_detected: true,
            motion_regressions_detected: false,
            summary: ReportSummary {
                scenarios_total: 12,
                scenarios_passed: 0,
                scenarios_failed: 12,
                steps_total: 96,
                steps_passed: 64,
                steps_failed: 32,
                visual_diffs_count: 32,
                a11y_issues_count: 32,
                motion_issues_count: 0,
                min_ssim: 0.9965,
                max_diff_ratio: 0.000_502_929_687_5,
            },
            html_report_path: "trace.html".to_owned(),
            scenarios,
        }
    }

    #[test]
    fn direct_report_json_and_header_match_serde_reference_across_all_fields_floats_and_xss() {
        let mut report = build_realistic_bench_report();

        // Exercise adversarial XSS, control bytes (0x00..=0x1f), trailing '<', and huge >8 KiB
        // strings crossing multiple stack-buffer flush boundaries.
        let mut ctrl_and_xss = String::from("</script></SCRIPT><</script>\"\\");
        for b in 0_u8..0x20 {
            ctrl_and_xss.push(char::from(b));
        }
        if let Some(ls) = char::from_u32(0x2028) {
            ctrl_and_xss.push(ls);
        }
        if let Some(ps) = char::from_u32(0x2029) {
            ctrl_and_xss.push(ps);
        }
        ctrl_and_xss.push('<');

        let long_clean = "A".repeat(10_500);
        let long_xss = format!("{}<</script>{}", "B".repeat(9_000), "C".repeat(1_000));
        report.git_sha = ctrl_and_xss.clone();
        report.html_report_path = long_clean;

        // Exercise every f64 boundary path: 0.0, -0.0, integer fast-path bounds (1.0, 8_388_607.0),
        // above fast-path bound (8_388_608.0), negative integer, tiny/huge exponents, NaN, +/-Inf.
        if let Some(scen) = report.scenarios.first_mut() {
            scen.name = long_xss;
            scen.viewport.scale_factor = -0.0;
            if let Some(step) = scen.steps.first_mut() {
                step.visual.diff_ratio = f64::NAN;
                step.visual.ssim = f64::INFINITY;
                step.visual.max_yiq_delta = f64::NEG_INFINITY;
                step.visual.max_diff_ratio_threshold = 8_388_607.0;
                step.visual.min_ssim_threshold = 8_388_608.0;
                step.artifacts.baseline_a11y_json = None;
                step.artifacts.baseline_sha256 = None;
                if let Some(shift) = step.a11y.layout_shifts.first_mut() {
                    shift.before.x = -42.0;
                    shift.before.y = 1.0e-20;
                    shift.after.width = 1.0e25;
                    shift.after.height = 0.0;
                    shift.max_delta_px = 1.0;
                }
                step.failure_reasons.push(ctrl_and_xss);
            }
        }

        let out_path = Path::new("parity.html");
        let mut actual = Vec::new();
        super::write_html_header(&mut actual, &report.suite_name, &report.platform, out_path)
            .expect("write_html_header");
        super::write_report_json_prefix(&mut actual, &report, out_path)
            .expect("write_report_json_prefix");

        let expected_title = format!(
            "HPM Native Trace — {} ({})",
            escape_html(&report.suite_name),
            escape_html(&report.platform)
        );
        let expected_report_json = serde_json::to_string(&report)
            .expect("serde_json reference")
            .replace("</", "<\\/");
        let expected = format!(
            "{HTML_HEAD_OPEN}{expected_title}{HTML_AFTER_TITLE}{expected_title}{HTML_BEFORE_JSON}{{\"report\":{expected_report_json},\"images\":{{"
        );

        assert_eq!(actual, expected.as_bytes());
        assert!(
            !String::from_utf8_lossy(&actual)
                .split("<script id=\"hpm-trace-data\" type=\"application/json\">")
                .nth(1)
                .unwrap_or("")
                .contains("</"),
            "script payload must never contain unescaped closing tag sequence"
        );
    }

    #[test]
    fn direct_report_json_propagates_io_errors_cleanly() {
        struct FailingWriter {
            limit: usize,
            written: usize,
        }
        impl io::Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.written >= self.limit {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "synthetic write failure",
                    ));
                }
                let take = buf.len().min(self.limit.saturating_sub(self.written));
                self.written = self.written.saturating_add(take);
                Ok(take)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let report = build_realistic_bench_report();
        let mut writer = FailingWriter {
            limit: 1024,
            written: 0,
        };
        let err = super::write_report_json_prefix(&mut writer, &report, Path::new("fail.html"))
            .expect_err("broken writer must return HarnessError::Io");
        assert!(
            err.to_string().contains("synthetic write failure"),
            "unexpected error: {err}"
        );
    }
}
