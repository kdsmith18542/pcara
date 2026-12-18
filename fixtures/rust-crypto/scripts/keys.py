from cryptography.hazmat.primitives.asymmetric import ed25519
import hashlib


def new_validator_key():
    return ed25519.Ed25519PrivateKey.generate()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
