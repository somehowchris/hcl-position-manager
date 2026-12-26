# syntax=docker/dockerfile:1.7
# HCL Position Manager — Reproducible 2-vCPU Benchmark Image (ADR-021)
# Build once, run many times; compilation time is never part of benchmark timings.
#   docker build -f bench/Dockerfile -t hpm-bench-2vcpu:local .
#   ./bench/run-2vcpu.sh --mode docker
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG RUST_VERSION=1.100.0

ENV DEBIAN_FRONTEND=noninteractive \
    RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    CARGO_INCREMENTAL=0 \
    RAYON_NUM_THREADS=2 \
    TOKIO_WORKER_THREADS=2

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl build-essential pkg-config git python3 util-linux \
 && rm -rf /var/lib/apt/lists/*

RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}" \
 && rustc --version && cargo --version \
 && mkdir -p /work \
 && chown -R ubuntu:ubuntu /work /usr/local/rustup /usr/local/cargo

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

# Pre-compile release workspace and all Criterion benchmark binaries outside the timed envelope.
# Seed /usr/local/cargo/{registry,git} from a BuildKit cache mount and retain the unpacked caches
# plus /work/target inside the image so `docker run --network=none` executes 100% offline.
RUN --mount=type=cache,target=/tmp/cargo-cache,uid=1000,gid=1000,sharing=locked \
    mkdir -p /usr/local/cargo/registry /usr/local/cargo/git \
 && if [ -d /tmp/cargo-cache/registry ]; then cp -a /tmp/cargo-cache/registry/. /usr/local/cargo/registry/; fi \
 && if [ -d /tmp/cargo-cache/git ]; then cp -a /tmp/cargo-cache/git/. /usr/local/cargo/git/; fi \
 && cargo bench --workspace --no-run --locked \
 && mkdir -p /tmp/cargo-cache/registry /tmp/cargo-cache/git \
 && cp -a /usr/local/cargo/registry/. /tmp/cargo-cache/registry/ \
 && cp -a /usr/local/cargo/git/. /tmp/cargo-cache/git/

# Copy benchmark runner and runtime registry/protocol manifests AFTER compilation so
# edits to runner scripts, contract manifests, or ABIs never invalidate `cargo bench`.
COPY --chown=ubuntu:ubuntu bench/run-2vcpu.sh ./bench/run-2vcpu.sh
COPY --chown=ubuntu:ubuntu contracts/manifest.toml contracts/manifest.json ./contracts/
COPY --chown=ubuntu:ubuntu contracts/abis ./contracts/abis
COPY --chown=ubuntu:ubuntu protocols ./protocols

CMD ["bash", "bench/run-2vcpu.sh", "--inside"]
