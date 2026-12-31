//! Damping constants FFI - the FRR 10 default profile.
//!
//! Mirrors `lr_damping`'s default constants so a C embedder can pass
//! them to `lr_damping_config_new` without re-deriving them from the
//! RFC. The test below pins the two sets together; changing one
//! without the other is a build failure.

#![allow(dead_code)]

// ---- Default damping parameters (RFC 2439 section 4.8 / FRR 10) ----

/// Default additive increment per flap (RFC 2439 section 4.8.1).
pub const LR_DAMPING_DEFAULT_ADDITIVE_INCR: u32 = 1000;
/// Default suppress threshold above which a route is dampened (RFC
/// 2439 section 4.8.1).
pub const LR_DAMPING_DEFAULT_SUPPRESS_THRESHOLD: u32 = 2000;
/// Default reuse threshold below which a dampened route is unsuppressed
/// (RFC 2439 section 4.8.1).
pub const LR_DAMPING_DEFAULT_REUSE_THRESHOLD: u32 = 750;
/// Default upper limit on the figure of merit - FRR's ceiling,
/// reuse x 2^(60/15), so a /15 flap interval maxes out.
pub const LR_DAMPING_DEFAULT_UPPER_LIMIT: u32 = 12000;
/// Default decay interval in seconds (RFC 2439 section 4.8.2).
pub const LR_DAMPING_DEFAULT_DECAY_INTERVAL_S: u64 = 30;
/// Default decay factor applied while the route is active (announced):
/// 2^(-30/900), a 15-minute half-life.
pub const LR_DAMPING_DEFAULT_DECAY_FACTOR_ACTIVE: f64 = 0.977160;
/// Default decay factor applied while the route is withdrawn: the same
/// 15-minute half-life.
pub const LR_DAMPING_DEFAULT_DECAY_FACTOR_WITHDRAWN: f64 = 0.977160;

#[cfg(test)]
mod tests {
    use super::*;

    /// The C constants are part of the public ABI; they must describe
    /// the same profile as `DampingConfig::default`, which
    /// `lr_damping_default_config` returns.
    #[test]
    fn ffi_damping_defaults_match_lr_damping() {
        assert_eq!(
            LR_DAMPING_DEFAULT_ADDITIVE_INCR,
            lr_damping::DEFAULT_ADDITIVE_INCR
        );
        assert_eq!(
            LR_DAMPING_DEFAULT_SUPPRESS_THRESHOLD,
            lr_damping::DEFAULT_SUPPRESS_THRESHOLD
        );
        assert_eq!(
            LR_DAMPING_DEFAULT_REUSE_THRESHOLD,
            lr_damping::DEFAULT_REUSE_THRESHOLD
        );
        assert_eq!(
            LR_DAMPING_DEFAULT_UPPER_LIMIT,
            lr_damping::DEFAULT_UPPER_LIMIT
        );
        assert_eq!(
            LR_DAMPING_DEFAULT_DECAY_INTERVAL_S,
            lr_damping::DEFAULT_DECAY_INTERVAL_S
        );
        assert_eq!(
            LR_DAMPING_DEFAULT_DECAY_FACTOR_ACTIVE,
            lr_damping::DEFAULT_DECAY_FACTOR_ACTIVE
        );
        assert_eq!(
            LR_DAMPING_DEFAULT_DECAY_FACTOR_WITHDRAWN,
            lr_damping::DEFAULT_DECAY_FACTOR_WITHDRAWN
        );
    }
}
