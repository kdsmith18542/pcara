/// Returns true when `amount` does not exceed `limit`.
pub fn within_limit(amount: u64, limit: u64) -> bool {
    amount <= limit
}

pub mod rules {
    pub const DEFAULT_LIMIT: u64 = super::super::MAX_DEPOSIT;

    pub fn is_default(limit: u64) -> bool {
        limit == DEFAULT_LIMIT
    }
}
