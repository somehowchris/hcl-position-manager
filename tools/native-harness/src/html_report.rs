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
use std::fs;
use std::path::Path;

use serde::Serialize;

use crate::error::{HarnessError, HarnessResult};
use crate::image_io::{bytes_to_png_data_uri, file_to_png_data_uri};
use crate::report::HarnessReport;
use crate::visual_diff::EncodedVisualArtifacts;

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
    let mut images = BTreeMap::new();
    for scenario in &report.scenarios {
        for step in &scenario.steps {
            let key = format!("{}/{}", scenario.id, step.id);
            if let Some(embedded) = preloaded_images.remove(&key) {
                images.insert(key, embedded);
                continue;
            }
            let load = |rel: &str| -> HarnessResult<String> {
                let path = report_root_dir.join(rel);
                if path.exists() {
                    file_to_png_data_uri(&path)
                } else {
                    Ok(String::new())
                }
            };
            images.insert(
                key,
                EmbeddedStepImages {
                    baseline: load(&step.artifacts.baseline_png)?,
                    actual: load(&step.artifacts.actual_png)?,
                    heatmap: load(&step.artifacts.diff_heatmap_png)?,
                    side_by_side: load(&step.artifacts.side_by_side_png)?,
                },
            );
        }
    }

    let payload = TracePayload { report, images };
    let raw_json = serde_json::to_string(&payload)
        .map_err(|err| HarnessError::json("encoding offline HTML trace payload", err))?;
    // Prevent premature </script> termination inside inline JSON script block.
    let safe_json = raw_json.replace("</", "<\\/");

    let html = build_html_document(&safe_json, &report.suite_name, &report.platform);
    if let Some(parent) = out_html.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| HarnessError::io(parent, err))?;
    }
    fs::write(out_html, html).map_err(|err| HarnessError::io(out_html, err))?;
    Ok(())
}

fn build_html_document(safe_json: &str, suite_name: &str, platform: &str) -> String {
    let title = format!(
        "HPM Native Trace — {} ({})",
        escape_html(suite_name),
        escape_html(platform)
    );
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title}</title>
<style>
:root {{
  --canvas: #1a141e; --surface: #251d2a; --well: #140f18;
  --ink: #f6f1ea; --ink2: #c2b5c6; --rule: #44384a;
  --glacier: #d46c48; --lagoon: #52bca6; --saffron: #e0b44a; --garnet: #e24e5c; --signal: #60c6e0;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; font-family: var(--sans); background: var(--canvas); color: var(--ink); line-height: 1.45; }}
header {{ display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
  padding: 14px 20px; background: var(--surface); border-bottom: 1px solid var(--rule); }}
header h1 {{ margin: 0; font-size: 16px; letter-spacing: 0.01em; }}
.pill {{ display: inline-flex; align-items: center; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; font-family: var(--mono); }}
.pill.pass {{ background: rgba(82,188,166,0.18); color: var(--lagoon); border: 1px solid var(--lagoon); }}
.pill.fail {{ background: rgba(226,78,92,0.18); color: var(--garnet); border: 1px solid var(--garnet); }}
.pill.meta {{ background: var(--well); color: var(--ink2); border: 1px solid var(--rule); }}
.layout {{ display: grid; grid-template-columns: 310px 1fr; min-height: calc(100vh - 58px); }}
@media (max-width: 960px) {{ .layout {{ grid-template-columns: 1fr; }} }}
aside {{ background: var(--well); border-right: 1px solid var(--rule); padding: 14px; overflow-y: auto; }}
.timeline-controls {{ display: flex; gap: 8px; margin-bottom: 12px; }}
button {{ background: var(--surface); color: var(--ink); border: 1px solid var(--rule); border-radius: 6px;
  padding: 6px 10px; font-size: 12px; cursor: pointer; font-weight: 500; }}
button:hover {{ border-color: var(--signal); }}
button.active {{ background: var(--glacier); color: #140f18; border-color: var(--glacier); font-weight: 700; }}
.scenario-hdr {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--ink2); margin: 14px 0 6px; }}
.step-btn {{ width: 100%; text-align: left; display: flex; justify-content: space-between; align-items: center;
  margin-bottom: 6px; padding: 8px 10px; background: var(--surface); }}
.step-btn.selected {{ border-color: var(--signal); box-shadow: inset 3px 0 0 var(--signal); }}
.dot {{ width: 8px; height: 8px; border-radius: 50%; display: inline-block; margin-right: 6px; }}
.dot.pass {{ background: var(--lagoon); }} .dot.fail {{ background: var(--garnet); }}
main {{ padding: 18px 22px; overflow-x: auto; }}
.toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 14px; }}
.slider-row {{ display: flex; align-items: center; gap: 10px; font-size: 12px; color: var(--ink2); margin-left: auto; }}
.stage {{ position: relative; display: inline-block; background: #0e0a12; border: 1px solid var(--rule); border-radius: 8px; overflow: hidden; max-width: 100%; }}
.stage img {{ display: block; max-width: 100%; height: auto; user-select: none; }}
.overlay-wrap {{ position: absolute; inset: 0; overflow: hidden; pointer-events: none; }}
.swipe-line {{ position: absolute; top: 0; bottom: 0; width: 2px; background: var(--signal); pointer-events: none; }}
.cluster-box {{ position: absolute; border: 2px solid var(--garnet); background: rgba(226,78,92,0.12); pointer-events: none; }}
.metrics-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 10px; margin: 16px 0; }}
.metric-card {{ background: var(--surface); border: 1px solid var(--rule); border-radius: 8px; padding: 10px 12px; }}
.metric-card .lbl {{ font-size: 11px; color: var(--ink2); }}
.metric-card .val {{ font-size: 18px; font-family: var(--mono); font-weight: 600; margin-top: 2px; }}
.panel {{ background: var(--surface); border: 1px solid var(--rule); border-radius: 8px; padding: 14px; margin-top: 16px; }}
.panel h2 {{ margin: 0 0 10px; font-size: 14px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 12px; font-family: var(--mono); }}
th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--rule); }}
th {{ color: var(--ink2); font-weight: 600; }}
.bad {{ color: var(--garnet); }} .good {{ color: var(--lagoon); }} .warn {{ color: var(--saffron); }}
pre {{ background: var(--well); padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; font-family: var(--mono); border: 1px solid var(--rule); }}
</style>
</head>
<body>
<header>
  <div>
    <h1 id="hdr-title">{title}</h1>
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
<script id="hpm-trace-data" type="application/json">{safe_json}</script>
<script>
(function() {{
  const data = JSON.parse(document.getElementById("hpm-trace-data").textContent);
  const report = data.report;
  const images = data.images;
  const flatSteps = [];
  for (const scen of report.scenarios) {{
    for (const step of scen.steps) {{
      flatSteps.push({{ scen, step, key: scen.id + "/" + step.id }});
    }}
  }}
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

  function esc(s) {{
    return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
  }}

  function renderTimeline() {{
    const el = document.getElementById("timeline-list");
    let html = "";
    let lastScen = "";
    flatSteps.forEach((item, idx) => {{
      if (item.scen.id !== lastScen) {{
        lastScen = item.scen.id;
        html += '<div class="scenario-hdr">' + esc(item.scen.name) + '</div>';
      }}
      const ok = item.step.status === "passed";
      html += '<button class="step-btn ' + (idx === activeIdx ? 'selected' : '') + '" data-idx="' + idx + '">' +
        '<span><span class="dot ' + (ok ? 'pass' : 'fail') + '"></span>' + esc(item.step.id) + '</span>' +
        '<span style="font-family:var(--mono);font-size:11px;color:var(--ink2)">' + (item.step.visual.diff_ratio * 100).toFixed(2) + '%</span>' +
        '</button>';
    }});
    el.innerHTML = html;
    el.querySelectorAll(".step-btn").forEach(btn => {{
      btn.addEventListener("click", () => {{ activeIdx = Number(btn.dataset.idx); renderAll(); }});
    }});
  }}

  function renderStage(item) {{
    const imgs = images[item.key] || {{}};
    const stage = document.getElementById("visual-stage");
    const showClusters = document.getElementById("chk-clusters").checked;
    const sw = item.step.visual.width || 1;
    const sh = item.step.visual.height || 1;
    let clusterHtml = "";
    if (showClusters && mode !== "sbs") {{
      for (const c of item.step.visual.change_clusters || []) {{
        const l = (c.x / sw * 100).toFixed(2);
        const t = (c.y / sh * 100).toFixed(2);
        const w = (c.width / sw * 100).toFixed(2);
        const h = (c.height / sh * 100).toFixed(2);
        clusterHtml += '<div class="cluster-box" style="left:' + l + '%;top:' + t + '%;width:' + w + '%;height:' + h + '%;" title="Cluster: ' + c.pixel_count + ' px"></div>';
      }}
    }}
    if (mode === "swipe") {{
      stage.innerHTML =
        '<div class="stage">' +
        '<img src="' + imgs.baseline + '" alt="baseline" />' +
        '<div class="overlay-wrap" style="clip-path:inset(0 ' + (100 - sliderVal) + '% 0 0);"><img src="' + imgs.actual + '" alt="actual" /></div>' +
        '<div class="swipe-line" style="left:' + sliderVal + '%;"></div>' +
        clusterHtml +
        '</div>';
    }} else if (mode === "onion") {{
      stage.innerHTML =
        '<div class="stage">' +
        '<img src="' + imgs.baseline + '" alt="baseline" />' +
        '<div class="overlay-wrap" style="opacity:' + (sliderVal / 100).toFixed(2) + ';"><img src="' + imgs.actual + '" alt="actual" /></div>' +
        clusterHtml +
        '</div>';
    }} else if (mode === "heatmap") {{
      stage.innerHTML = '<div class="stage"><img src="' + imgs.heatmap + '" alt="diff heatmap" />' + clusterHtml + '</div>';
    }} else {{
      stage.innerHTML = '<div class="stage"><img src="' + imgs.side_by_side + '" alt="side by side" /></div>';
    }}
  }}

  function renderDetails(item) {{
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
    if (s.failure_reasons && s.failure_reasons.length > 0) {{
      failPanel.style.display = "block";
      failPanel.innerHTML = '<h2>Assertion Failures</h2><ul>' +
        s.failure_reasons.map(r => '<li class="bad">' + esc(r) + '</li>').join("") + '</ul>';
    }} else {{
      failPanel.style.display = "none";
    }}

    const motionPanel = document.getElementById("motion-panel");
    if (s.motion) {{
      motionPanel.style.display = "block";
      const m = s.motion;
      const maxDur = Math.max(20, m.max_frame_time_ms * 1.2);
      const bars = m.frames.map((f, i) => {{
        const bh = Math.min(110, (f.frame_duration_ms / maxDur) * 110);
        const x = 30 + i * 44;
        const color = f.frame_duration_ms > 16.7 ? "#e24e5c" : "#52bca6";
        return '<rect x="' + x + '" y="' + (120 - bh).toFixed(1) + '" width="28" height="' + bh.toFixed(1) + '" fill="' + color + '" rx="3"/>' +
          '<text x="' + (x + 14) + '" y="135" fill="#c2b5c6" font-size="10" text-anchor="middle">F' + f.frame_index + '</text>' +
          '<text x="' + (x + 14) + '" y="' + (115 - bh).toFixed(1) + '" fill="#f6f1ea" font-size="9" text-anchor="middle">' + f.frame_duration_ms.toFixed(1) + 'ms</text>';
      }}).join("");
      const budgetY = (120 - (16.7 / maxDur) * 110).toFixed(1);
      motionPanel.innerHTML =
        '<h2>Frame-Pacing & Motion Timeline (' + (m.passed ? '<span class="good">PASS</span>' : '<span class="bad">FAIL</span>') + ')</h2>' +
        '<p style="font-size:12px;color:var(--ink2)">Frames: ' + m.frame_count + ' | Settle: ' + m.settle_latency_ms.toFixed(1) + 'ms | p95: ' + m.p95_frame_time_ms.toFixed(2) + 'ms | Max: ' + m.max_frame_time_ms.toFixed(2) + 'ms | Dropped: ' + m.dropped_frames + ' | Progress: ' + (m.start_progress * 100).toFixed(0) + '% -> ' + (m.end_progress * 100).toFixed(0) + '%</p>' +
        '<svg viewBox="0 0 ' + Math.max(320, 40 + m.frames.length * 44) + ' 145" width="100%" height="150" style="background:var(--well);border-radius:6px;border:1px solid var(--rule);">' +
        '<line x1="20" y1="' + budgetY + '" x2="98%" y2="' + budgetY + '" stroke="#e0b44a" stroke-dasharray="4 4" stroke-width="1"/>' +
        bars + '</svg>';
    }} else {{
      motionPanel.style.display = "none";
    }}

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
  }}

  function card(lbl, val, cls) {{
    return '<div class="metric-card"><div class="lbl">' + esc(lbl) + '</div><div class="val ' + cls + '">' + esc(val) + '</div></div>';
  }}

  function renderAll() {{
    if (flatSteps.length === 0) return;
    renderTimeline();
    const item = flatSteps[activeIdx];
    const sliderWrap = document.getElementById("slider-wrap");
    const sliderLabel = document.getElementById("slider-label");
    if (mode === "swipe") {{
      sliderWrap.style.display = "flex";
      sliderLabel.textContent = "Swipe: " + sliderVal + "%";
    }} else if (mode === "onion") {{
      sliderWrap.style.display = "flex";
      sliderLabel.textContent = "Actual Opacity: " + sliderVal + "%";
    }} else {{
      sliderWrap.style.display = "none";
    }}
    renderStage(item);
    renderDetails(item);
  }}

  document.querySelectorAll(".mode-btn").forEach(btn => {{
    btn.addEventListener("click", () => {{
      document.querySelectorAll(".mode-btn").forEach(b => b.classList.remove("active"));
      btn.classList.add("active");
      mode = btn.dataset.mode;
      renderAll();
    }});
  }});
  document.getElementById("cmp-slider").addEventListener("input", (e) => {{
    sliderVal = Number(e.target.value);
    renderAll();
  }});
  document.getElementById("chk-clusters").addEventListener("change", renderAll);
  document.getElementById("btn-prev").addEventListener("click", () => {{
    activeIdx = (activeIdx - 1 + flatSteps.length) % flatSteps.length;
    renderAll();
  }});
  document.getElementById("btn-next").addEventListener("click", () => {{
    activeIdx = (activeIdx + 1) % flatSteps.length;
    renderAll();
  }});
  document.getElementById("btn-play").addEventListener("click", (e) => {{
    if (playTimer) {{
      clearInterval(playTimer); playTimer = null; e.target.textContent = "Play";
    }} else {{
      e.target.textContent = "Pause";
      playTimer = setInterval(() => {{ activeIdx = (activeIdx + 1) % flatSteps.length; renderAll(); }}, 900);
    }}
  }});
  document.addEventListener("keydown", (e) => {{
    if (e.key === "ArrowLeft") {{ activeIdx = (activeIdx - 1 + flatSteps.length) % flatSteps.length; renderAll(); }}
    if (e.key === "ArrowRight") {{ activeIdx = (activeIdx + 1) % flatSteps.length; renderAll(); }}
  }});

  renderAll();
}})();
</script>
</body>
</html>
"##
    )
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
