# syntax=docker/dockerfile:1.7
# HCL Position Manager — Reproducible 2-vCPU Benchmark Image (ADR-021)
# Build once, run many times; compilation time is never part of benchmark timings.
#   docker build -f bench/Dockerfile -t hpm-bench-2vcpu:local .
#   ./bench/run-2vcpu.sh --mode docker
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b AS builder

ARG RUST_VERSION=1.100.0

# `[profile.bench]` inherits `[profile.release]` (`lto = "thin"`, `strip = "symbols"`), so
# generating DWARF debuginfo during ThinLTO is discarded at link time. Disabling bench DWARF
# keeps identical optimized machine code while slashing compile time and target disk footprint.
ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    CARGO_INCREMENTAL=0 \
    CARGO_PROFILE_BENCH_DEBUG=false

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl build-essential pkg-config git python3 \
 && rm -rf /var/lib/apt/lists/*

RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rustc --version && cargo --version \
 && mkdir -p /work /opt/hpm-benches/bin /opt/hpm-benches/manifest-dirs \
 && chown -R ubuntu:ubuntu /work /opt/hpm-benches /usr/local/rustup /usr/local/cargo

WORKDIR /work

# Copy only Rust workspace manifests and sources before compiling Criterion benchmarks so
# edits to bench scripts, docs, contracts, or web/desktop apps never invalidate this layer.
COPY --chown=ubuntu:ubuntu Cargo.toml Cargo.lock ./
COPY --chown=ubuntu:ubuntu .cargo ./.cargo
COPY --chown=ubuntu:ubuntu crates ./crates
COPY --chown=ubuntu:ubuntu bins ./bins
COPY --chown=ubuntu:ubuntu examples/rust ./examples/rust
COPY --chown=ubuntu:ubuntu xtask ./xtask

USER ubuntu

# Pre-compile ONLY explicit `[[bench]]` Criterion binaries (skipping lib/bin harnesses across
# non-benchmark crates) using direct BuildKit cache mounts for Cargo caches and target artifacts,
# then stage the compiled binaries + manifest into `/opt/hpm-benches` for the slim runtime stage.
RUN --mount=type=cache,target=/usr/local/cargo/registry,uid=1000,gid=1000,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,uid=1000,gid=1000,sharing=locked \
    --mount=type=cache,target=/tmp/hpm-bench-target,uid=1000,gid=1000,sharing=locked \
    python3 - <<'PYEOF'
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

work_root = Path("/work").resolve()
stage_root = Path("/opt/hpm-benches")
bin_root = stage_root / "bin"
dirs_root = stage_root / "manifest-dirs"

meta = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        text=True,
    )
)

expected = {}
pkg_names = set()
tgt_names = set()
for pkg in meta.get("packages", []):
    pkg_name = pkg["name"]
    manifest_path = Path(pkg["manifest_path"]).resolve()
    manifest_rel_dir = manifest_path.parent.relative_to(work_root).as_posix()
    for tgt in pkg.get("targets", []):
        if "bench" in tgt.get("kind", []):
            tgt_name = tgt["name"]
            expected[(str(manifest_path), tgt_name)] = (pkg_name, tgt_name, manifest_rel_dir)
            pkg_names.add(pkg_name)
            tgt_names.add(tgt_name)

if not expected:
    raise SystemExit("ERROR: cargo metadata discovered zero explicit [[bench]] targets")

cmd = ["cargo", "bench", "--no-run", "--locked", "--message-format=json-render-diagnostics"]
for pkg_name in sorted(pkg_names):
    cmd.extend(["-p", pkg_name])
for tgt_name in sorted(tgt_names):
    cmd.extend(["--bench", tgt_name])

env = os.environ.copy()
env["CARGO_TARGET_DIR"] = "/tmp/hpm-bench-target"

proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, env=env)
assert proc.stdout is not None
compiled = {}
for line in proc.stdout:
    line = line.strip()
    if not line or not line.startswith("{"):
        continue
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if msg.get("reason") != "compiler-artifact":
        continue
    exe = msg.get("executable")
    manifest_raw = msg.get("manifest_path")
    tgt = msg.get("target") or {}
    if not exe or not manifest_raw or "bench" not in tgt.get("kind", []):
        continue
    key = (str(Path(manifest_raw).resolve()), tgt["name"])
    if key in expected:
        compiled[key] = exe

rc = proc.wait()
if rc != 0:
    raise SystemExit(f"ERROR: cargo bench --no-run exited with status {rc}")

missing = sorted(expected.keys() - compiled.keys())
if missing:
    raise SystemExit(f"ERROR: missing compiled bench executable(s): {missing}")

entries = []
for key in sorted(expected.keys(), key=lambda k: (expected[k][0], expected[k][1])):
    pkg_name, tgt_name, manifest_rel_dir = expected[key]
    src_exe = Path(compiled[key])
    dst_exe = bin_root / pkg_name / tgt_name
    dst_exe.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_exe, dst_exe)
    dst_exe.chmod(0o755)
    # Recreate empty crate directory stubs in the runtime stage so compile-time
    # `Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contracts")` resolves cleanly.
    (dirs_root / manifest_rel_dir).mkdir(parents=True, exist_ok=True)
    entries.append({
        "package": pkg_name,
        "target": tgt_name,
        "manifest_rel_dir": manifest_rel_dir,
        "executable": str(dst_exe),
    })

rustc_version = subprocess.check_output(["rustc", "--version"], text=True).strip()
manifest = {
    "schema_version": "1.0.0",
    "rustc_version": rustc_version,
    "targets": entries,
}
(stage_root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(
    f"Staged {len(entries)} prebuilt Criterion benchmark binaries across {len(pkg_names)} crates.",
    file=sys.stderr,
)
PYEOF

# Slim runtime stage: ships ONLY the prebuilt Criterion binaries, runtime manifests/ABIs,
# and lightweight runner tools (zero toolchain, zero Cargo caches, zero /work/target bloat).
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    RAYON_NUM_THREADS=2 \
    TOKIO_WORKER_THREADS=2

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      python3 util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /work/bench/results \
 && chown -R ubuntu:ubuntu /work

WORKDIR /work

COPY --from=builder --chown=ubuntu:ubuntu /opt/hpm-benches/bin /opt/hpm-benches/bin
COPY --from=builder --chown=ubuntu:ubuntu /opt/hpm-benches/manifest.json /opt/hpm-benches/manifest.json
COPY --from=builder --chown=ubuntu:ubuntu /opt/hpm-benches/manifest-dirs/. ./

# Copy benchmark runner, lockfile digest source, and runtime registry/protocol manifests AFTER
# compilation so edits to runner scripts, contract manifests, or ABIs never invalidate the builder.
COPY --chown=ubuntu:ubuntu Cargo.lock ./Cargo.lock
COPY --chown=ubuntu:ubuntu bench/run-2vcpu.sh ./bench/run-2vcpu.sh
COPY --chown=ubuntu:ubuntu contracts/manifest.toml contracts/manifest.json ./contracts/
COPY --chown=ubuntu:ubuntu contracts/abis ./contracts/abis
COPY --chown=ubuntu:ubuntu protocols ./protocols

USER ubuntu

CMD ["bash", "bench/run-2vcpu.sh", "--inside"]
