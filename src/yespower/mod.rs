//! Reference yespower entry point (scaffold).
//!
//! Parameter validation matches the Openwall reference ranges. The full
//! SMix / pwxform implementation replaces this stub in a later commit.

use crate::sha256::sha256;
use crate::{Error, Params};

/// Compute yespower(src, params) → 256-bit hash.
///
/// Returns [`Error::InvalidParams`] when `n` / `r` are outside the ranges
/// accepted by the Openwall reference (power-of-two `n` in
/// `1024..=512*1024`, `r` in `8..=32`).
///
/// # Temporary scaffold
///
/// Valid calls currently return `SHA-256(src)` so public API tests that only
/// need distinct digests can land before the RAM-hard mix exists.
pub fn yespower(src: &[u8], params: &Params<'_>) -> Result<[u8; 32], Error> {
    let n = params.n;
    let r = params.r;

    // `(n & (n - 1)) != 0` is the classic "not a power of two" bit trick.
    if !(1024..=512 * 1024).contains(&n) || !(8..=32).contains(&r) || (n & (n - 1)) != 0 {
        return Err(Error::InvalidParams);
    }

    let _ = (params.version, params.pers);
    Ok(sha256(src))
}
