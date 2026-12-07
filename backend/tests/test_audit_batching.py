"""Merkle batching of routine reads on Layer 2, and verification from the audit API."""
import uuid
from datetime import timedelta

import pytest_asyncio
from sqlalchemy import select

from app.models import AccessRequest, Device, LoginEvent
from app.models.record import RecordType
from app.models.user import UserRole
from app.services import audit_service, merkle, storage_service, token_service
from app.services.chain_service import record_ref
from app.services.errors import ServiceError
from tests.conftest import PINNED_NOW, auth

CSV = b"roll_no,date,present\n23CSE001,2026-11-01,yes\n"


@pytest_asyncio.fixture
async def world(client, make_user, make_student, dept):
    keys = []
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    admin = await make_user(UserRole.admin)
    student = await make_student(dept)

    async def upload(record_type):
        r = await client.post("/records/upload", headers=auth(exam_cell),
                              data={"student_id": str(student.id), "type": record_type},
                              files={"file": (f"{record_type}.csv", CSV, "text/csv")})
        assert r.status_code == 201, r.text
        keys.append(r.json()["s3_key"])
        return r.json()["id"]

    yield {"exam_cell": exam_cell, "admin": admin, "student": student,
           "attendance": await upload("attendance"), "marks": await upload("marks")}
    for key in keys:
        await storage_service.delete_object(key)


async def _read(client, user, record_id, extra_headers=None):
    return await client.get(f"/records/{record_id}", headers={**auth(user), **(extra_headers or {})})


async def test_routine_low_sensitivity_read_is_batched(client, session, chain, world):
    logs_before = len(chain.logs)
    r = await _read(client, world["exam_cell"], world["attendance"])
    assert r.status_code == 200 and r.content == CSV
    assert r.headers["x-audit-mode"] == "pending" and r.headers["x-l2-tx"] == ""
    assert len(chain.logs) == logs_before  # no individual Layer 2 transaction

    row = await session.get(AccessRequest, uuid.UUID(r.headers["x-request-id"]))
    assert row.l2_mode == "pending" and row.leaf_hash.startswith("0x")

    batch = await audit_service.flush(session, force=True)
    assert batch.count == 1 and len(chain.batches) == 1
    await session.refresh(row)
    assert row.l2_mode == "batched" and row.l2_tx_hash == batch.tx_hash

    v = (await client.get(f"/audit/entries/{row.id}/verify", headers=auth(world["admin"]))).json()
    assert v["verified"] is True and v["merkle_root"] == batch.merkle_root


async def test_many_reads_share_one_anchor_and_each_has_its_own_proof(client, session, chain, world):
    ids = []
    for _ in range(7):  # odd count on purpose
        r = await _read(client, world["exam_cell"], world["attendance"])
        ids.append(uuid.UUID(r.headers["x-request-id"]))
    batch = await audit_service.flush(session, force=True)
    assert batch.count == 7 and len(chain.batches) == 1

    for request_id in ids:
        row = await session.get(AccessRequest, request_id)
        assert merkle.verify(row.leaf_hash, row.merkle_proof, batch.merkle_root)
        v = (await client.get(f"/audit/entries/{request_id}/verify", headers=auth(world["admin"]))).json()
        assert v["verified"] is True and v["batch_size"] == 7


async def test_security_relevant_reads_stay_individual(client, session, chain, world, make_user):
    # Medium-sensitivity record: individual Layer 2 entry straight away
    r = await _read(client, world["exam_cell"], world["marks"])
    assert r.headers["x-audit-mode"] == "individual" and r.headers["x-l2-tx"].startswith("0x")

    # A denial on a low-sensitivity record: individual too
    faculty = await make_user(UserRole.faculty)
    r = await _read(client, faculty, world["attendance"])
    assert r.status_code == 404
    row = await session.scalar(select(AccessRequest).where(AccessRequest.user_id == faculty.id))
    assert row.l2_mode == "individual" and row.l2_tx_hash

    # A read that needed step-up: individual, even after the code was entered
    exam_cell = world["exam_cell"]
    session.add(Device(user_id=exam_cell.id, fingerprint="known-laptop", first_seen=PINNED_NOW - timedelta(days=30)))
    session.add(LoginEvent(user_id=exam_cell.id, ip="10.9.9.9", success=True, created_at=PINNED_NOW - timedelta(minutes=5)))
    await session.flush()
    elevated = token_service.create_token(exam_cell.id, "exam_cell", token_service.ACCESS, 5, mfa_level=2)
    r = await _read(client, exam_cell, world["attendance"], {"X-Step-Up-Token": elevated})
    assert r.status_code == 200 and r.headers["x-audit-mode"] == "individual"


async def test_individual_entries_verify_against_logaccess(client, session, world):
    r = await _read(client, world["exam_cell"], world["marks"])
    request_id = r.headers["x-request-id"]
    v = (await client.get(f"/audit/entries/{request_id}/verify", headers=auth(world["admin"]))).json()
    assert v["mode"] == "individual" and v["verified"] is True

    row = await session.get(AccessRequest, uuid.UUID(request_id))
    row.decision = "deny"  # someone edits the database record of the access
    await session.flush()
    v = (await client.get(f"/audit/entries/{request_id}/verify", headers=auth(world["admin"]))).json()
    assert v["verified"] is False


async def test_editing_a_batched_entry_breaks_its_proof(client, session, world):
    r = await _read(client, world["exam_cell"], world["attendance"])
    await audit_service.flush(session, force=True)
    row = await session.get(AccessRequest, uuid.UUID(r.headers["x-request-id"]))

    row.created_at = row.created_at - timedelta(hours=3)  # e.g. moving an access out of office hours
    await session.flush()
    v = (await client.get(f"/audit/entries/{row.id}/verify", headers=auth(world["admin"]))).json()
    assert v["verified"] is False and "altered" in v["explanation"]


async def test_batches_wait_for_size_or_time(client, session, world, monkeypatch):
    monkeypatch.setattr(audit_service.settings, "AUDIT_BATCH_SIZE", 3)
    for _ in range(2):
        await _read(client, world["exam_cell"], world["attendance"])
    assert await audit_service.flush(session) is None  # 2 of 3, and nothing has waited 5 minutes

    await _read(client, world["exam_cell"], world["attendance"])
    batch = await audit_service.flush(session)
    assert batch is not None and batch.count == 3

    # A lone entry is anchored once it has waited long enough
    r = await _read(client, world["exam_cell"], world["attendance"])
    row = await session.get(AccessRequest, uuid.UUID(r.headers["x-request-id"]))
    row.created_at = row.created_at - timedelta(minutes=10)  # as if it had been waiting 10 minutes
    rec_ref = record_ref(world["student"].id, RecordType.attendance)
    row.leaf_hash = audit_service.compute_leaf(row, world["exam_cell"].chain_ref, rec_ref)
    await session.flush()
    assert (await audit_service.flush(session)).count == 1


async def test_layer2_outage_only_delays_anchoring(client, session, chain, world):
    r = await _read(client, world["exam_cell"], world["attendance"])
    chain.down = True
    try:
        await audit_service.flush(session, force=True)
        raise AssertionError("flush should fail while Layer 2 is down")
    except ServiceError:
        pass
    row = await session.get(AccessRequest, uuid.UUID(r.headers["x-request-id"]))
    assert row.l2_mode == "pending"  # still queued, nothing lost

    chain.down = False
    batch = await audit_service.flush(session, force=True)
    await session.refresh(row)
    assert batch.count == 1 and row.l2_mode == "batched"


async def test_audit_api_is_admin_only(client, world):
    assert (await client.get("/audit/entries", headers=auth(world["exam_cell"]))).status_code == 403
    r = await client.get("/audit/entries", headers=auth(world["admin"]))
    assert r.status_code == 200
