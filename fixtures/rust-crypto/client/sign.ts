import { secp256k1 } from '@noble/curves/secp256k1.js';
import { Wallet } from 'ethers';

export function sign(hash: Uint8Array, key: Uint8Array): Uint8Array {
  return secp256k1.sign(hash, key).toCompactRawBytes();
}

export const fromKey = (key: string) => new Wallet(key);
