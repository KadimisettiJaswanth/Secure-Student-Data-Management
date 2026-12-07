"""Upload / download / tamper / crypto-shred against real MinIO.

Needs the MinIO container running. Database changes are rolled back; stored objects are
deleted after each test.
"""
import re
import uuid

import pytest_asyncio
from sqlalchemy import select

from app.models import AccessRequest
from app.models.record import Record
from app.models.user import UserRole
from app.services import storage_service
from app.services.crypto_service import sha256_bytes
from tests.conftest import auth

MARKS_CSV = b"roll_no,subject,marks\n23CSE001,Maths,91\n23CSE001,Physics,84\n"


@pytest_asyncio.fixture
async def stored_keys():
    """Collects object keys created by a test and deletes them afterwards."""
    keys: list[str] = []
    yield keys
    for key in keys:
        await storage_service.delete_object(key)


async def _upload(client, user, student, keys, *, record_type="marks", content=MARKS_CSV, filename="marks.csv"):
    r = await client.post(
        "/records/upload",
        headers=auth(user),
        data={"student_id": str(student.id), "type": record_type},
        files={"file": (filename, content, "text/csv")},
    )
    if r.status_code == 201:
        keys.append(r.json()["s3_key"])
    return r


async def test_round_trip_returns_original_file(client, make_user, make_student, dept, stored_keys):
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    student = await make_student(dept)

    r = await _upload(client, exam_cell, student, stored_keys)
    assert r.status_code == 201
    body = r.json()
    assert body["version"] == 1 and body["sensitivity"] == "medium"
    assert body["filename"] == "marks.csv" and body["size_bytes"] == len(MARKS_CSV)

    r = await client.get(f"/records/{body['id']}", headers=auth(exam_cell))
    assert r.status_code == 200
    assert r.content == MARKS_CSV
    assert r.headers["content-type"].startswith("text/csv")
    assert "marks.csv" in r.headers["content-disposition"]


async def test_storage_holds_only_unreadable_ciphertext(client, make_user, make_student, dept, stored_keys):
    admin = await make_user(UserRole.admin)
    student = await make_student(dept)
    body = (await _upload(client, admin, student, stored_keys)).json()

    # Random key with no names or IDs in it
    assert re.fullmatch(r"records/[0-9a-f-]{36}", body["s3_key"])
    assert body["id"] not in body["s3_key"] and str(student.id) not in body["s3_key"]

    blob = await storage_service.get_object(body["s3_key"])
    assert blob != MARKS_CSV
    assert b"23CSE001" not in blob and b"Maths" not in blob
    assert len(blob) == len(MARKS_CSV) + 16  # GCM adds a 16-byte tag


async def test_flipped_byte_in_storage_is_detected_and_blocked(client, session, make_user, make_student, dept, stored_keys):
    admin = await make_user(UserRole.admin)
    student = await make_student(dept)
    body = (await _upload(client, admin, student, stored_keys)).json()

    # Attacker with bucket access flips one byte
    blob = bytearray(await storage_service.get_object(body["s3_key"]))
    blob[10] ^= 0x01
    await storage_service.put_object(body["s3_key"], bytes(blob))

    r = await client.get(f"/records/{body['id']}", headers=auth(admin))
    assert r.status_code == 409
    assert "integrity" in r.json()["detail"]

    log = await session.scalar(
        select(AccessRequest).where(AccessRequest.record_id == uuid.UUID(body["id"]), AccessRequest.action == "read")
    )
    assert log.decision.value == "deny" and "does not match its Layer 2 commitment" in log.purpose


async def test_gcm_catches_tampering_even_when_hash_is_updated(client, session, chain, make_user, make_student, dept, stored_keys):
    """Even if the bucket, the database hash AND the Layer 2 commitment were all changed, GCM still
    catches it (the attacker cannot produce a valid tag without the key)."""
    admin = await make_user(UserRole.admin)
    student = await make_student(dept)
    body = (await _upload(client, admin, student, stored_keys)).json()

    blob = bytearray(await storage_service.get_object(body["s3_key"]))
    blob[3] ^= 0x80
    await storage_service.put_object(body["s3_key"], bytes(blob))
    record = await session.get(Record, uuid.UUID(body["id"]))
    record.ciphertext_sha256 = sha256_bytes(bytes(blob))
    await session.flush()
    for key in chain.commitments:
        if key[1] == record.version and chain.commitments[key] != record.ciphertext_sha256:
            chain.commitments[key] = record.ciphertext_sha256

    r = await client.get(f"/records/{body['id']}", headers=auth(admin))
    assert r.status_code == 409
    log = await session.scalar(
        select(AccessRequest).where(AccessRequest.record_id == record.id, AccessRequest.decision == "deny")
    )
    assert "decryption failed" in log.purpose


async def test_ciphertext_swapped_onto_another_record_fails(client, session, make_user, make_student, dept, stored_keys):
    """The AAD binds ciphertext to its record: copying a valid blob, hash, nonce and key onto
    another record still fails to decrypt."""
    admin = await make_user(UserRole.admin)
    a = (await _upload(client, admin, await make_student(dept), stored_keys)).json()
    b = (await _upload(client, admin, await make_student(dept), stored_keys)).json()

    rec_a = await session.get(Record, uuid.UUID(a["id"]))
    rec_b = await session.get(Record, uuid.UUID(b["id"]))
    rec_b.s3_key, rec_b.ciphertext_sha256 = rec_a.s3_key, rec_a.ciphertext_sha256
    rec_b.nonce, rec_b.wrapped_dek = rec_a.nonce, rec_a.wrapped_dek
    await session.flush()

    assert (await client.get(f"/records/{b['id']}", headers=auth(admin))).status_code == 409


async def test_reupload_creates_new_version(client, make_user, make_student, dept, stored_keys):
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    student = await make_student(dept)
    v1 = (await _upload(client, exam_cell, student, stored_keys)).json()
    v2 = (await _upload(client, exam_cell, student, stored_keys, content=MARKS_CSV + b"x\n")).json()
    assert (v1["version"], v2["version"]) == (1, 2)
    assert v1["s3_key"] != v2["s3_key"]

    # Both versions remain readable
    assert (await client.get(f"/records/{v1['id']}", headers=auth(exam_cell))).content == MARKS_CSV


async def test_upload_permissions_and_validation(client, make_user, make_student, dept, stored_keys):
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    faculty = await make_user(UserRole.faculty, dept)
    student = await make_student(dept)

    assert (await _upload(client, faculty, student, stored_keys)).status_code == 403
    assert (await _upload(client, exam_cell, student, stored_keys, record_type="personal")).status_code == 403
    assert (await _upload(client, exam_cell, student, stored_keys, filename="run.exe")).status_code == 400
    assert (await _upload(client, exam_cell, student, stored_keys, content=b"")).status_code == 400

    r = await client.post(
        "/records/upload", headers=auth(exam_cell),
        data={"student_id": str(uuid.uuid4()), "type": "marks"},
        files={"file": ("m.csv", MARKS_CSV, "text/csv")},
    )
    assert r.status_code == 404


async def test_faculty_can_download_only_in_scope(client, make_user, make_student, dept, stored_keys):
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    own = await make_user(UserRole.faculty, dept)
    other = await make_user(UserRole.faculty, dept + "-other")
    body = (await _upload(client, exam_cell, await make_student(dept), stored_keys)).json()

    assert (await client.get(f"/records/{body['id']}", headers=auth(own))).status_code == 200
    assert (await client.get(f"/records/{body['id']}", headers=auth(other))).status_code == 404


async def test_crypto_shred(client, session, make_user, make_student, dept, stored_keys):
    admin = await make_user(UserRole.admin)
    body = (await _upload(client, admin, await make_student(dept), stored_keys)).json()

    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    r = await client.delete(f"/records/{body['id']}", params={"reason": "GDPR request"}, headers=auth(exam_cell))
    assert r.status_code == 403  # only admin may erase

    r = await client.delete(f"/records/{body['id']}", params={"reason": "GDPR request"}, headers=auth(admin))
    assert r.status_code == 200 and r.json()["shredded_at"]

    record = await session.get(Record, uuid.UUID(body["id"]))
    assert record.wrapped_dek is None
    assert await storage_service.get_object(body["s3_key"]) is None
    assert (await client.get(f"/records/{body['id']}", headers=auth(admin))).status_code == 410

    log = await session.scalar(
        select(AccessRequest).where(AccessRequest.record_id == record.id, AccessRequest.action == "delete")
    )
    assert "GDPR request" in log.purpose
