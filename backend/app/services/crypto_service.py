"""Cryptographic helpers.

Records use envelope encryption: every record gets its own random 256-bit data key (DEK).
The file is encrypted with AES-256-GCM under the DEK, and the DEK is wrapped (RFC 3394 AES
key wrap) under the master key (KEK). Only the wrapped DEK is stored, so deleting it
"crypto-shreds" the record: the ciphertext can never be decrypted again.
"""
import base64
import hashlib
import os
import uuid
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap
from web3 import Web3

from app.config import settings

NONCE_SIZE = 12


def _master_key() -> bytes:
    key = bytes.fromhex(settings.MASTER_KEY_HEX)
    if len(key) != 32:
        raise ValueError("MASTER_KEY_HEX must be 32 bytes (64 hex characters)")
    return key


def encrypt_field(plaintext: str, context: str) -> str:
    """Encrypt a short secret (e.g. a TOTP seed) for storage in the database.

    `context` is bound as AAD so a value copied to another row or column fails to decrypt.
    Returns base64(nonce || ciphertext || tag).
    """
    nonce = os.urandom(NONCE_SIZE)
    ct = AESGCM(_master_key()).encrypt(nonce, plaintext.encode(), context.encode())
    return base64.b64encode(nonce + ct).decode()


def decrypt_field(token: str, context: str) -> str:
    raw = base64.b64decode(token)
    nonce, ct = raw[:NONCE_SIZE], raw[NONCE_SIZE:]
    return AESGCM(_master_key()).decrypt(nonce, ct, context.encode()).decode()


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode()).hexdigest()


def compute_chain_ref(user_id: str) -> str:
    """Salted identity hash used as the subjectRef on Layer 1. Contains no personal data."""
    return Web3.to_hex(Web3.keccak(text=f"{user_id}{settings.CHAIN_SALT}"))


# ------------------------------------------------------------------
# Record encryption (envelope encryption)
# ------------------------------------------------------------------

@dataclass
class EncryptedRecord:
    ciphertext: bytes
    nonce: bytes
    wrapped_dek: bytes
    ciphertext_sha256: str


def record_aad(record_id: uuid.UUID, student_id: uuid.UUID, version: int) -> bytes:
    """Associated data bound into the GCM tag, so a ciphertext moved onto another
    record (or another version) fails to decrypt."""
    return f"{record_id}|{student_id}|{version}".encode()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def wrap_dek(dek: bytes) -> bytes:
    return aes_key_wrap(_master_key(), dek)


def unwrap_dek(wrapped: bytes) -> bytes:
    """Raises cryptography's InvalidUnwrap if the wrapped key was altered or the KEK is wrong."""
    return aes_key_unwrap(_master_key(), wrapped)


def encrypt_record(plaintext: bytes, aad: bytes) -> EncryptedRecord:
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
    return EncryptedRecord(
        ciphertext=ciphertext,
        nonce=nonce,
        wrapped_dek=wrap_dek(dek),
        ciphertext_sha256=sha256_bytes(ciphertext),
    )


def decrypt_record(ciphertext: bytes, nonce: bytes, wrapped_dek: bytes, aad: bytes) -> bytes:
    """Raises cryptography's InvalidTag if a single byte of ciphertext, nonce or AAD changed."""
    return AESGCM(unwrap_dek(wrapped_dek)).decrypt(nonce, ciphertext, aad)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text)
