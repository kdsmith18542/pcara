extern crate vault;

use vault::{Ledger, Vault};

fn main() {
    let mut store = Vault::new();
    let _ = store.credit("alice".to_string(), 10);
    println!("{}", store.balance("alice"));
}
