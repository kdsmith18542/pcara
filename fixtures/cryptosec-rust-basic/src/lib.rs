use k256::ecdsa::VerifyingKey;

pub struct Transaction {
    pub id: u64,
    pub signature: Vec<u8>,
}

pub struct Wallet {
    pub key: VerifyingKey,
    pending: Vec<Transaction>,
}

impl Wallet {
    /// Stores a transaction from the chain source without checking its signature.
    pub fn apply_unconfirmed(&mut self, tx: Transaction) {
        self.pending.push(tx);
    }
}
