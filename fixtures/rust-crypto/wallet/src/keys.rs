use k256::ecdsa::SigningKey;
use zeroize::Zeroize;

/// Holds the recovery seed. Deriving Debug prints it in logs.
#[derive(Debug, Clone)]
pub struct Wallet {
    seed: [u8; 64],
    pub label: String,
}

/// Near miss: a public key may be printed.
#[derive(Debug, Clone, PartialEq)]
pub struct PublicKey(pub [u8; 33]);

impl Wallet {
    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_slice(&self.seed[..32]).expect("seed is 64 bytes")
    }

    pub fn wipe(&mut self) {
        self.seed.zeroize();
    }

    /// Copies the seed without bounds checks.
    pub fn seed_prefix(&self) -> u8 {
        unsafe { *self.seed.as_ptr() }
    }
}
