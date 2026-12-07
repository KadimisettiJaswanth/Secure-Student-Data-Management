"""Unit tests for envelope encryption. No database or storage needed."""
import uuid

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from app.services import crypto_service as cs

PLAINTEXT = b"roll_no,subject,marks\n23CSE001,Maths,91\n"


def _aad(version: int = 1, record_id=None, student_id=None) -> bytes:
    return cs.record_aad(record_id or uuid.UUID(int=1), student_id or uuid.UUID(int=2), version)


def test_round_trip():
    enc = cs.encrypt_record(PLAINTEXT, _aad())
    assert cs.decrypt_record(enc.ciphertext, enc.nonce, enc.wrapped_dek, _aad()) == PLAINTEXT


def test_ciphertext_reveals_nothing_obvious():
    enc = cs.encrypt_record(PLAINTEXT, _aad())
    assert b"23CSE001" not in enc.ciphertext
    assert len(enc.nonce) == 12
    assert enc.ciphertext_sha256 == cs.sha256_bytes(enc.ciphertext)


def test_every_record_gets_its_own_key_and_nonce():
    a = cs.encrypt_record(PLAINTEXT, _aad())
    b = cs.encrypt_record(PLAINTEXT, _aad())
    assert a.wrapped_dek != b.wrapped_dek
    assert a.nonce != b.nonce
    assert a.ciphertext != b.ciphertext


def test_wrapped_key_is_not_the_key():
    dek = bytes(range(32))
    wrapped = cs.wrap_dek(dek)
    assert wrapped != dek and len(wrapped) == 40  # RFC 3394 adds 8 bytes
    assert cs.unwrap_dek(wrapped) == dek


def test_flipped_ciphertext_byte_fails():
    enc = cs.encrypt_record(PLAINTEXT, _aad())
    tampered = bytearray(enc.ciphertext)
    tampered[5] ^= 0x01
    assert cs.sha256_bytes(bytes(tampered)) != enc.ciphertext_sha256
    with pytest.raises(InvalidTag):
        cs.decrypt_record(bytes(tampered), enc.nonce, enc.wrapped_dek, _aad())


def test_ciphertext_moved_to_another_record_fails():
    enc = cs.encrypt_record(PLAINTEXT, _aad(record_id=uuid.UUID(int=1)))
    with pytest.raises(InvalidTag):
        cs.decrypt_record(enc.ciphertext, enc.nonce, enc.wrapped_dek, _aad(record_id=uuid.UUID(int=99)))


def test_old_version_cannot_pose_as_new_version():
    enc = cs.encrypt_record(PLAINTEXT, _aad(version=1))
    with pytest.raises(InvalidTag):
        cs.decrypt_record(enc.ciphertext, enc.nonce, enc.wrapped_dek, _aad(version=2))


def test_tampered_wrapped_key_fails():
    enc = cs.encrypt_record(PLAINTEXT, _aad())
    bad = bytearray(enc.wrapped_dek)
    bad[0] ^= 0x01
    with pytest.raises(InvalidUnwrap):
        cs.decrypt_record(enc.ciphertext, enc.nonce, bytes(bad), _aad())


def test_field_encryption_is_bound_to_its_context():
    token = cs.encrypt_field("JBSWY3DPEHPK3PXP", "mfa:user-1")
    assert cs.decrypt_field(token, "mfa:user-1") == "JBSWY3DPEHPK3PXP"
    with pytest.raises(InvalidTag):
        cs.decrypt_field(token, "mfa:user-2")
