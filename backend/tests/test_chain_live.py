"""Part 7 "done when", against the REAL chains: allow, step-up, deny, revoked access and a
tampered file each leave a Layer 2 transaction, read back from the AuditLedger contract.

Skipped unless both Hardhat nodes are running with the contracts deployed:
    cd contracts && npm run node:l1   (and node:l2 in another terminal)
    npm run deploy:l1 && npm run deploy:l2
"""
import asyncio
import uuid
from datetime import timedelta

import pytest
import pytest_asyncio

from app.chain_codes import DECISION_CODES
from app.models import AccessRequest, Device, Record, User
from app.models.record import RecordType
from app.models.user import UserRole
from app.services import audit_service, chain_service, context_service, risk_service, storage_service, token_service
from app.services.chain_service import ChainClient
from tests.conftest import PINNED_NOW, auth


def _chains_up() -> bool:
    async def check():
        return await ChainClient().status() == {"layer1": "ok", "layer2": "ok"}
    try:
        return asyncio.run(check())
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _chains_up(), reason="Hardhat nodes not running / contracts not deployed")

CSV = b"roll_no,subject,marks\n23CSE001,Maths,91\n"


@pytest_asyncio.fixture
def chain(monkeypatch):
    """Overrides the fake chain from conftest with the real one."""
    real = ChainClient()
    chain_service.set_chain(real)
    monkeypatch.setattr(context_service, "now_utc", lambda: PINNED_NOW)
    monkeypatch.setattr(risk_service, "load_model", lambda: None)  # predictable scores
    yield real
    chain_service.set_chain(None)


async def _onchain_decision(chain: ChainClient, session, request_id: str) -> int:
    """Read the entry back from the AuditLedger contract and check it matches the database row."""
    row = await session.get(AccessRequest, uuid.UUID(request_id))
    log = await chain.get_access_log(row.id)
    assert log is not None, "no Layer 2 entry for this request"
    assert log["matches_chain"], "AccessLogged event does not match the hash stored by logAccess"
    assert log["subject_ref"] == (await session.get(User, row.user_id)).chain_ref
    assert row.l2_tx_hash, "database row has no Layer 2 tx hash"
    return log["decision"]


async def test_done_when_on_real_chains(client, session, chain, make_user, make_student, dept):
    keys = []
    try:
        exam_cell = await make_user(UserRole.exam_cell, "Examinations")
        admin = await make_user(UserRole.admin)
        advisor = await make_user(UserRole.advisor, dept)
        faculty = await make_user(UserRole.faculty, dept)
        outsider = await make_user(UserRole.faculty, dept + "-other")
        student = await make_student(dept, advisor=advisor)

        async def upload(record_type, who):
            r = await client.post("/records/upload", headers=auth(who),
                                  data={"student_id": str(student.id), "type": record_type},
                                  files={"file": (f"{record_type}.csv", CSV, "text/csv")})
            assert r.status_code == 201, r.text
            keys.append(r.json()["s3_key"])
            return r.json()

        marks, personal = await upload("marks", exam_cell), await upload("personal", admin)
        ref = chain_service.record_ref(student.id, RecordType.marks)
        assert await chain.get_commitment(ref, 1) == marks["ciphertext_sha256"]  # committed on Layer 2

        # ALLOW
        r = await client.get(f"/records/{marks['id']}", headers=auth(faculty))
        assert r.status_code == 200 and r.content == CSV
        assert await _onchain_decision(chain, session, r.headers["x-request-id"]) == DECISION_CODES["allow"]

        # DENY by Layer 1 (other department)
        r = await client.get(f"/records/{marks['id']}", headers=auth(outsider))
        assert r.status_code == 404
        row = (await session.execute(
            AccessRequest.__table__.select().where(AccessRequest.user_id == outsider.id))).first()
        assert row.l1_reason == "wrong_department"
        assert await _onchain_decision(chain, session, str(row.id)) == DECISION_CODES["deny"]

        # STEP-UP (unknown device + high-sensitivity record), then allowed with an elevated token
        session.add(Device(user_id=advisor.id, fingerprint="known-laptop", first_seen=PINNED_NOW - timedelta(days=30)))
        await session.flush()
        r = await client.get(f"/records/{personal['id']}", headers=auth(advisor))
        assert r.status_code == 401 and r.json()["detail"] == "step_up_required"
        assert await _onchain_decision(chain, session, r.json()["request_id"]) == DECISION_CODES["step_up"]
        elevated = token_service.create_token(advisor.id, "advisor", token_service.ACCESS, 5, mfa_level=2)
        r = await client.get(f"/records/{personal['id']}", headers={**auth(advisor), "X-Step-Up-Token": elevated})
        assert r.status_code == 200
        assert await _onchain_decision(chain, session, r.headers["x-request-id"]) == DECISION_CODES["allow"]

        # GRANT then REVOKE on Layer 1
        r = await client.post("/grants", headers=auth(admin), json={
            "user_id": str(outsider.id), "student_id": str(student.id), "record_type": "marks", "expires_in_hours": 24})
        assert r.status_code == 201
        grant_id = r.json()["grant_id"]
        assert (await client.get(f"/records/{marks['id']}", headers=auth(outsider))).status_code == 200
        assert (await client.delete(f"/grants/{grant_id}", headers=auth(admin))).status_code == 200
        r = await client.get(f"/records/{marks['id']}", headers=auth(outsider))
        assert r.status_code == 403 and "revoked" in r.json()["detail"]
        assert await _onchain_decision(chain, session, r.json()["request_id"]) == DECISION_CODES["deny"]

        # BATCHED: a routine low-sensitivity read is anchored in a Merkle batch and its proof
        # verifies inside the AuditLedger contract (OpenZeppelin MerkleProof)
        attendance = await upload("attendance", exam_cell)
        r = await client.get(f"/records/{attendance['id']}", headers=auth(exam_cell))
        assert r.status_code == 200 and r.headers["x-audit-mode"] == "pending"
        batch = await audit_service.flush(session, force=True)
        assert batch.tx_hash.startswith("0x")
        v = (await client.get(f"/audit/entries/{r.headers['x-request-id']}/verify", headers=auth(admin))).json()
        assert v["verified"] is True, v

        # TAMPERED file
        record = await session.get(Record, uuid.UUID(marks["id"]))
        blob = bytearray(await storage_service.get_object(record.s3_key))
        blob[5] ^= 0x01
        await storage_service.put_object(record.s3_key, bytes(blob))
        r = await client.get(f"/records/{marks['id']}", headers=auth(faculty))
        assert r.status_code == 409
        assert await _onchain_decision(chain, session, r.json()["request_id"]) == DECISION_CODES["deny"]
    finally:
        for key in keys:
            await storage_service.delete_object(key)
