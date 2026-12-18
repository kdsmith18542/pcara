use std::collections::{BTreeMap, HashMap};
use std::time::SystemTime;

use ed25519_dalek::VerifyingKey;

pub struct State {
    balances: HashMap<[u8; 32], u64>,
    validators: BTreeMap<[u8; 32], VerifyingKey>,
    pub height: u64,
}

impl State {
    /// Applies a transfer. The subtraction can underflow in a release build.
    pub fn transfer(&mut self, from: [u8; 32], to: [u8; 32], amount: u64) {
        let sender_balance = self.balances.get(&from).copied().unwrap_or(0);
        self.balances.insert(from, sender_balance - amount);
        *self.balances.entry(to).or_insert(0) += amount;
    }

    /// Near miss: checked arithmetic is not reported.
    pub fn burn(&mut self, account: [u8; 32], amount: u64) -> Option<u64> {
        let balance = self.balances.get(&account).copied()?;
        let remaining = balance.checked_sub(amount)?;
        self.balances.insert(account, remaining);
        Some(remaining)
    }

    /// Every node must agree on this value, but HashMap order differs per node.
    pub fn state_root(&self) -> Vec<u8> {
        let mut root = Vec::new();
        for (account, balance) in &self.balances {
            root.extend_from_slice(account);
            root.extend_from_slice(&balance.to_le_bytes());
        }
        // Near miss: BTreeMap iteration is ordered.
        for key in self.validators.keys() {
            root.extend_from_slice(key);
        }
        root
    }

    pub fn propose_timestamp(&self) -> u64 {
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default()
    }

    pub fn participation(&self, signed: u64) -> f64 {
        signed as f64 / self.validators.len() as f64
    }
}
