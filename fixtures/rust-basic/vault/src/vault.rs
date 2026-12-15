use std::collections::{BTreeMap, btree_map::{self, Entry}};
use std::fmt;

use crate::checks::within_limit;
use crate::{ensure, MAX_DEPOSIT};

mod audit;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    ZeroAmount,
    OverLimit { amount: u64 },
    Insufficient(u64),
}

pub trait Ledger {
    type Account;

    fn credit(&mut self, account: Self::Account, amount: u64) -> Result<u64, VaultError>;

    fn name(&self) -> &str {
        "ledger"
    }
}

#[derive(Debug, Default)]
pub struct Vault {
    balances: BTreeMap<String, u64>,
    pub(crate) frozen: bool,
}

impl Vault {
    pub fn new() -> Self {
        Vault::default()
    }

    pub fn balance(&self, account: &str) -> u64 {
        self.balances.get(account).copied().unwrap_or(0)
    }

    fn entry(&mut self, account: String) -> Entry<'_, String, u64> {
        self.balances.entry(account)
    }
}

impl Ledger for Vault {
    type Account = String;

    fn credit(&mut self, account: String, amount: u64) -> Result<u64, VaultError> {
        ensure!(amount > 0, VaultError::ZeroAmount);
        ensure!(within_limit(amount, MAX_DEPOSIT), VaultError::OverLimit { amount });
        let balance = self.entry(account).or_insert(0);
        *balance = balance.saturating_add(amount);
        audit::log_credit(amount);
        Ok(*balance)
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

pub type Balances = btree_map::BTreeMap<String, u64>;
