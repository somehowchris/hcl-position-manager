# `hpm-domain`

Core domain ontology, closed availability and staging types, 56 stable `DiagCode` diagnostics, `RiskMandate` guardrails, and canonical `schema_version = "1.0.0"` JSON DTOs.

## Core Invariants
- Closed-enum static dispatch (zero first-party `dyn` traits or `Any`).
- Checked financial math (`#![deny(clippy::arithmetic_side_effects)]`, zero `f32`/`f64`).
- Canonical `DiagCode::ALL` (56 codes) and `DiagCode::summary()` drive both diagnostics and generated documentation schemas.
