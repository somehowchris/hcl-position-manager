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
COPY --chown=ubuntu:ubuntu . .

USER ubuntu

# Pre-compile release workspace and all Criterion benchmark binaries outside the timed envelope.
RUN cargo bench --workspace --no-run --locked

CMD ["bash", "bench/run-2vcpu.sh", "--inside"]
