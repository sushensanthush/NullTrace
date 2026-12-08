"""Cryptographic helpers for NullTrack.

* scrypt derives all key material from the password (memory-hard KDF).
* AES-256-GCM provides confidentiality and authentication.
* A ChaCha20 keystream is used as a deterministic, library-version-independent
  source of randomness for the key-based pixel permutation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1

NONCE_SIZE = 12
TAG_SIZE = 16
AAD = b"NullTrack-v1"

__all__ = ["Keys", "derive_keys", "encrypt", "decrypt", "permutation", "InvalidTag"]


@dataclass(frozen=True)
class Keys:
    aes_key: bytes   # 32 bytes, AES-256-GCM key
    perm_key: bytes  # 32 bytes, seeds the pixel permutation
    len_mask: bytes  # 4 bytes, masks the stored length field


def derive_keys(password: str, salt: bytes) -> Keys:
    """Derive independent AES, permutation and length-mask keys."""
    kdf = Scrypt(salt=salt, length=68, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    material = kdf.derive(password.encode("utf-8"))
    return Keys(material[:32], material[32:64], material[64:68])


def encrypt(key: bytes, plaintext: bytes) -> bytes:
    """Return nonce || ciphertext || tag."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, AAD)


def decrypt(key: bytes, blob: bytes) -> bytes:
    """Inverse of :func:`encrypt`. Raises ``InvalidTag`` on any failure."""
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise InvalidTag()
    return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], AAD)


def permutation(perm_key: bytes, mode_id: int, size: int) -> np.ndarray:
    """Deterministic key-based permutation of ``range(size)``.

    A ChaCha20 keystream yields one 32-bit sort key per index; the stable
    argsort of those keys is the permutation. Only the keystream and a stable
    sort are involved, so results do not depend on NumPy's RNG implementation.
    """
    nonce = bytes([mode_id]) + bytes(15)
    encryptor = Cipher(algorithms.ChaCha20(perm_key, nonce), mode=None).encryptor()
    raw = encryptor.update(bytes(4 * size))
    keys = np.frombuffer(raw, dtype="<u4")
    return np.argsort(keys, kind="stable")
