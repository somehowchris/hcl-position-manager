//! Analytic spring physics and "The Seal" evaluator built over generated
//! [`crate::glacier_theme::SpringSpec`] and [`crate::glacier_theme::SealCurve`].
//!
//! Presentation-layer `f32` math is strictly confined to animation curves (zero monetary math).

use crate::glacier_theme::{SealCurve, SpringSpec};

/// Evaluate unit-step displacement of a [`SpringSpec`] damped harmonic oscillator at `t_s` seconds.
///
/// Returns `0.0` for `t_s <= 0.0` and settles toward `1.0`. Critically damped springs
/// (`damping_fraction == 1.0`, e.g. `SpringSpec::smooth()`) converge monotonically with zero
/// alpha overshoot.
#[must_use]
pub fn sample_spring(spec: SpringSpec, t_s: f32) -> f32 {
    if t_s <= 0.0 {
        return 0.0;
    }
    let omega_0 = (spec.stiffness / spec.mass).sqrt();
    let zeta = spec.damping_fraction;
    if (zeta - 1.0).abs() < 1e-4 {
        let wt = omega_0 * t_s;
        1.0 - (1.0 + wt) * (-wt).exp()
    } else if zeta < 1.0 {
        let omega_d = omega_0 * (1.0 - zeta * zeta).sqrt();
        let decay = (-zeta * omega_0 * t_s).exp();
        let cos_term = (omega_d * t_s).cos();
        let sin_term = ((zeta * omega_0) / omega_d) * (omega_d * t_s).sin();
        1.0 - decay * (cos_term + sin_term)
    } else {
        let root = (zeta * zeta - 1.0).sqrt();
        let r1 = -omega_0 * (zeta - root);
        let r2 = -omega_0 * (zeta + root);
        let c1 = r2 / (r2 - r1);
        let c2 = -r1 / (r2 - r1);
        1.0 - (c1 * (r1 * t_s).exp() + c2 * (r2 * t_s).exp())
    }
}

/// Evaluate **The Latch** arc angle descriptor (`clockwise_seal`, `ccw_ttl_remaining` in `0.0..=1.0`).
///
/// While sealing (`seal_phase < 1.0`), draws clockwise (`LATCH_SEAL_DRAW_MS = 340ms` ease-out cubic).
/// Once sealed (`seal_phase >= 1.0`), seamlessly becomes the counterclockwise remaining TTL arc.
#[must_use]
pub const fn evaluate_latch_ring(seal_phase: f32, ttl_fraction: f32) -> (bool, f32) {
    let clamped_seal = seal_phase.clamp(0.0, 1.0);
    if clamped_seal < 0.999 {
        let inv = 1.0 - clamped_seal;
        (true, 1.0 - inv * inv * inv)
    } else {
        (false, ttl_fraction.clamp(0.0, 1.0))
    }
}

/// Evaluate "The Seal" clockwise stroke progress (`0.0..=1.0`) for normalized phase `phase`.
#[must_use]
pub const fn evaluate_seal_draw(_curve: SealCurve, phase: f32) -> f32 {
    let u = phase.clamp(0.0, 1.0);
    let inv = 1.0 - u;
    1.0 - inv * inv * inv
}

/// Deterministic motion policy combining OS accessibility settings and `HPM_TEST_*` hooks.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct MotionPolicy {
    /// True when `HPM_TEST_DISABLE_MOTION=1` or OS reduce-motion is active.
    pub disable_motion: bool,
    /// Optional explicit phase override from `HPM_TEST_MOTION_PHASE` (`0.0..=1.0`).
    pub forced_phase: Option<f32>,
}

impl MotionPolicy {
    /// Construct a deterministic reduced-motion policy settled at `1.0`.
    #[must_use]
    pub const fn frozen_settled() -> Self {
        Self {
            disable_motion: true,
            forced_phase: None,
        }
    }

    /// Resolve normalized phase (`0.0..=1.0`) for "The Seal" ring.
    #[must_use]
    pub const fn seal_phase(self, live_phase: f32) -> f32 {
        if let Some(p) = self.forced_phase {
            return p.clamp(0.0, 1.0);
        }
        if self.disable_motion {
            return 1.0;
        }
        live_phase.clamp(0.0, 1.0)
    }

    /// Resolve spring displacement honoring `disable_motion` and `forced_phase`.
    #[must_use]
    pub fn evaluate_spring(self, spec: SpringSpec, elapsed_s: f32) -> f32 {
        if let Some(p) = self.forced_phase {
            return p.clamp(0.0, 1.0);
        }
        if self.disable_motion {
            return 1.0;
        }
        sample_spring(spec, elapsed_s)
    }
}
