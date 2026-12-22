use k256::ecdsa::VerifyingKey;

pub struct DepositProof {
    pub id: u64,
    pub signature: Vec<u8>,
}

pub struct Relayer {
    pub key: VerifyingKey,
    pending: Vec<DepositProof>,
}

impl Relayer {
    /// Stores a deposit seen on the source chain without checking its signature.
    pub fn apply_unconfirmed(&mut self, deposit: DepositProof) {
        self.pending.push(deposit);
    }
}
