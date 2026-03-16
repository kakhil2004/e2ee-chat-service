"""
Serialize and deserialize UserKeys to/from a password-encrypted local file.

File format (JSON):
  { "salt": <b64>, "nonce": <b64>, "ciphertext": <b64> }

The plaintext is a JSON blob of all private key material.
Key derivation: scrypt(password, salt) -> 32-byte AES-GCM key.
"""
import base64
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto import UserKeys

_RAW = serialization.Encoding.Raw
_PRIV_RAW = serialization.PrivateFormat.Raw
_NO_ENC = serialization.NoEncryption()

# scrypt parameters — tuned for interactive CLI use
_SCRYPT_N = 2 ** 15
_SCRYPT_R = 8
_SCRYPT_P = 1


def save(keys: UserKeys, path: str, password: str):
    plaintext = json.dumps(_serialize(keys)).encode()
    salt = os.urandom(16)
    aes_key = _derive_key(password, salt)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, None)
    with open(path, "w") as f:
        json.dump({
            "salt":       _enc(salt),
            "nonce":      _enc(nonce),
            "ciphertext": _enc(ciphertext),
        }, f)


def load(path: str, password: str) -> UserKeys:
    with open(path) as f:
        data = json.load(f)
    salt = _dec(data["salt"])
    nonce = _dec(data["nonce"])
    ciphertext = _dec(data["ciphertext"])
    aes_key = _derive_key(password, salt)
    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Wrong password or corrupted keys file.")
    return _deserialize(json.loads(plaintext))


# ------------------------------------------------------------------
# Internals
# ------------------------------------------------------------------

def _derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P).derive(password.encode())


def _serialize(keys: UserKeys) -> dict:
    return {
        "ik_sign_priv": _enc(keys.ik_sign_priv.private_bytes(_RAW, _PRIV_RAW, _NO_ENC)),
        "ik_priv":      _enc(keys.ik_priv.private_bytes(_RAW, _PRIV_RAW, _NO_ENC)),
        "spk_priv":     _enc(keys.spk_priv.private_bytes(_RAW, _PRIV_RAW, _NO_ENC)),
        "spk_sig":      _enc(keys.spk_sig),
        "opks": {
            str(kid): _enc(k.private_bytes(_RAW, _PRIV_RAW, _NO_ENC))
            for kid, k in keys.opks.items()
        },
    }


def _deserialize(data: dict) -> UserKeys:
    return UserKeys(
        ik_sign_priv= Ed25519PrivateKey.from_private_bytes(_dec(data["ik_sign_priv"])),
        ik_priv=      X25519PrivateKey.from_private_bytes(_dec(data["ik_priv"])),
        spk_priv=     X25519PrivateKey.from_private_bytes(_dec(data["spk_priv"])),
        spk_sig=      _dec(data["spk_sig"]),
        opks={
            int(kid): X25519PrivateKey.from_private_bytes(_dec(v))
            for kid, v in data["opks"].items()
        },
    )


def _enc(b: bytes) -> str:
    return base64.b64encode(b).decode()

def _dec(s: str) -> bytes:
    return base64.b64decode(s)
