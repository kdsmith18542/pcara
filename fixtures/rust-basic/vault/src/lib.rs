//! A toy token vault used to exercise the Rust adapter.

pub mod checks;
mod vault;

pub use crate::vault::{Vault, VaultError as Error};

/// Largest amount a single deposit may carry.
pub const MAX_DEPOSIT: u64 = 1_000_000;

static mut DEPOSIT_COUNT: u64 = 0;

macro_rules! ensure {
    ($cond:expr, $err:expr) => {
        if !$cond {
            return Err($err);
        }
    };
}

pub(crate) use ensure;

/// Record a deposit without synchronisation; callers must hold the lock.
pub unsafe fn record_deposit() {
    DEPOSIT_COUNT += 1;
}
