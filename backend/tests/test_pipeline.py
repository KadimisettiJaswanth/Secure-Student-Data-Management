"""The Part 7 access pipeline: GET /records/{id}.

"Done when" from the plan: allow, step-up, deny, revoked access and a tampered file can all be
shown, and each one leaves a Layer 2 transaction. Uses the fake chain from conftest.
"""
import uuid
from datetime import timedelta

import pytest_asyncio
from sqlalchemy import select

from app.chain_codes import AUDIT_DELETE, DECISION_CODES
from app.models import AccessRequest, Alert, Device, LoginEvent, Record
from app.models.user import UserRole
from app.services import integrity_service, storage_service, token_service
from tests.conftest import PINNED_NOW, auth

CSV = b"roll_no,subject,marks\n23CSE001,Maths,91\n"


@pytest_asyncio.fixture
async def stored_keys():
    keys: list[str] = []
    yield keys
    for key in keys:
        await storage_service.delete_object(key)


@pytest_asyncio.fixture
async def setup(make_user, make_student, dept, client, stored_keys):
    """A CSE-like department with faculty, an advisor, a student with marks + personal records."""
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    admin = await make_user(UserRole.admin)
    advisor = await make_user(UserRole.advisor, dept)
    student = await make_student(dept, advisor=advisor)

    async def upload(record_type, uploader):
        r = await client.post("/records/upload", headers=auth(uploader),
                              data={"student_id": str(student.id), "type": record_type},
                              files={"file": (f"{record_type}.csv", CSV, "text/csv")})
        assert r.status_code == 201, r.text
        stored_keys.append(r.json()["s3_key"])
        return r.json()

    return {
        "admin": admin, "exam_cell": exam_cell, "advisor": advisor, "student": student,
        "faculty": await make_user(UserRole.faculty, dept),
        "other_faculty": await make_user(UserRole.faculty, dept + "-other"),
        "marks": await upload("marks", exam_cell),
        "personal": await upload("personal", admin),
    }


async def _row(session, request_id: str) -> AccessRequest:
    return await session.get(AccessRequest, uuid.UUID(request_id))


async def test_upload_commits_hash_to_layer2_and_grants_owner(setup, chain):
    marks = setup["marks"]
    assert marks["l2_tx_hash"].startswith("0x")
    assert marks["ciphertext_sha256"] in chain.commitments.values()
    student_ref = setup["student"].user.chain_ref
    assert any(g["subject_ref"] == student_ref and g["expires_at"] == 0 for g in chain.grants.values())


async def test_allow_returns_file_and_leaves_layer2_entry(client, session, setup, chain):
    r = await client.get(f"/records/{setup['marks']['id']}", headers=auth(setup["faculty"]))
    assert r.status_code == 200
    assert r.content == CSV
    assert r.headers["x-l2-tx"].startswith("0x")
    assert float(r.headers["x-risk-score"]) < 0.3

    row = await _row(session, r.headers["x-request-id"])
    assert row.decision.value == "allow" and row.l1_check and row.l1_reason == "allowed"
    assert row.l2_tx_hash == r.headers["x-l2-tx"] and row.latency_ms > 0
    assert chain.logs[-1]["decision"] == DECISION_CODES["allow"]
    assert chain.logs[-1]["request_id"] == row.id  # same id on-chain and in the database


async def test_student_reads_own_record_via_owner_grant(client, setup):
    r = await client.get(f"/records/{setup['marks']['id']}", headers=auth(setup["student"].user))
    assert r.status_code == 200 and r.content == CSV


async def test_layer1_denials_are_logged_on_chain(client, session, setup, chain, make_student, dept):
    # Faculty of another department: wrong department on Layer 1, and not even told the record exists
    r = await client.get(f"/records/{setup['marks']['id']}", headers=auth(setup["other_faculty"]))
    assert r.status_code == 404
    assert chain.logs[-1]["decision"] == DECISION_CODES["deny"]
    row = await session.scalar(select(AccessRequest).where(AccessRequest.user_id == setup["other_faculty"].id))
    assert row.decision.value == "deny" and row.l1_reason == "wrong_department" and row.l2_tx_hash

    # Faculty cannot read personal records at all (role policy)
    r = await client.get(f"/records/{setup['personal']['id']}", headers=auth(setup["faculty"]))
    assert r.status_code == 404
    assert chain.logs[-1]["decision"] == DECISION_CODES["deny"]

    # Another student cannot read this student's record
    classmate = await make_student(dept)
    await session.refresh(classmate, ["user"])
    r = await client.get(f"/records/{setup['marks']['id']}", headers=auth(classmate.user))
    assert r.status_code == 404


async def test_advisor_needs_to_be_the_students_advisor(client, setup, make_user, dept):
    assert (await client.get(f"/records/{setup['personal']['id']}", headers=auth(setup["advisor"]))).status_code in (200, 401)
    stranger = await make_user(UserRole.advisor, dept)  # same role, not this student's advisor
    r = await client.get(f"/records/{setup['personal']['id']}", headers=auth(stranger))
    assert r.status_code == 404


async def _new_device_for(session, user):
    """The user normally signs in from another device, so this request comes from an unknown one."""
    session.add(Device(user_id=user.id, fingerprint="known-laptop", first_seen=PINNED_NOW - timedelta(days=30)))
    await session.flush()


async def test_medium_risk_requires_step_up(client, session, setup, chain):
    advisor = setup["advisor"]
    await _new_device_for(session, advisor)  # +0.25, high-sensitivity record +0.15 => 0.40

    r = await client.get(f"/records/{setup['personal']['id']}", headers=auth(advisor))
    assert r.status_code == 401
    body = r.json()
    assert body["detail"] == "step_up_required" and body["decision"] == "step_up"
    assert 0.3 <= body["risk_score"] < 0.7
    assert any("device" in reason for reason in body["reasons"])
    assert body["l2_tx_hash"] and chain.logs[-1]["decision"] == DECISION_CODES["step_up"]

    # A normal (mfa_level 1) token does not count as step-up
    weak = token_service.create_token(advisor.id, "advisor", token_service.ACCESS, 5, mfa_level=1)
    r = await client.get(f"/records/{setup['personal']['id']}", headers={**auth(advisor), "X-Step-Up-Token": weak})
    assert r.status_code == 401

    # Someone else's elevated token does not count either
    other = token_service.create_token(setup["admin"].id, "admin", token_service.ACCESS, 5, mfa_level=2)
    r = await client.get(f"/records/{setup['personal']['id']}", headers={**auth(advisor), "X-Step-Up-Token": other})
    assert r.status_code == 401

    elevated = token_service.create_token(advisor.id, "advisor", token_service.ACCESS, 5, mfa_level=2)
    r = await client.get(f"/records/{setup['personal']['id']}", headers={**auth(advisor), "X-Step-Up-Token": elevated})
    assert r.status_code == 200 and r.content == CSV
    row = await _row(session, r.headers["x-request-id"])
    assert row.decision.value == "allow" and "after step-up" in row.purpose


async def test_high_risk_is_denied_and_admin_alerted(client, session, setup, chain):
    advisor = setup["advisor"]
    await _new_device_for(session, advisor)                                   # +0.25
    session.add(LoginEvent(user_id=advisor.id, ip="10.9.9.9", success=True,   # +0.15 different network
                           created_at=PINNED_NOW - timedelta(minutes=5)))
    for _ in range(3):                                                        # +0.20 failed sign-ins
        session.add(LoginEvent(user_id=advisor.id, ip="10.9.9.9", success=False,
                               created_at=PINNED_NOW - timedelta(hours=1)))
    await session.flush()                                                     # + high sensitivity 0.15

    r = await client.get(f"/records/{setup['personal']['id']}", headers=auth(advisor))
    assert r.status_code == 403
    body = r.json()
    assert body["decision"] == "deny" and body["risk_score"] >= 0.7 and len(body["reasons"]) >= 3
    assert chain.logs[-1]["decision"] == DECISION_CODES["deny"] and chain.logs[-1]["risk_bucket"] == 2

    alert = await session.scalar(select(Alert).where(Alert.kind == "high_risk", Alert.user_id == advisor.id))
    assert alert.severity == "high" and alert.details["risk_score"] == body["risk_score"]

    # Even a valid step-up does not unlock a high-risk request
    elevated = token_service.create_token(advisor.id, "advisor", token_service.ACCESS, 5, mfa_level=2)
    r = await client.get(f"/records/{setup['personal']['id']}", headers={**auth(advisor), "X-Step-Up-Token": elevated})
    assert r.status_code == 403


async def test_grant_then_revoke(client, setup, chain):
    outsider = setup["other_faculty"]
    url = f"/records/{setup['marks']['id']}"
    assert (await client.get(url, headers=auth(outsider))).status_code == 404

    r = await client.post("/grants", headers=auth(setup["admin"]), json={
        "user_id": str(outsider.id), "student_id": str(setup["student"].id),
        "record_type": "marks", "expires_in_hours": 24})
    assert r.status_code == 201
    grant = r.json()
    assert grant["active"] and grant["tx_hash"].startswith("0x") and grant["expires_at"]

    r = await client.get(url, headers=auth(outsider))
    assert r.status_code == 200 and r.content == CSV

    r = await client.delete(f"/grants/{grant['grant_id']}", headers=auth(setup["admin"]))
    assert r.status_code == 200 and r.json()["revoked"]

    r = await client.get(url, headers=auth(outsider))
    assert r.status_code == 403
    assert "revoked" in r.json()["detail"] and r.json()["l2_tx_hash"]


async def test_students_share_only_their_own_records(client, session, setup, make_student, dept):
    student = setup["student"]
    await session.refresh(student, ["user"])
    body = {"user_id": str(setup["other_faculty"].id), "student_id": str(student.id),
            "record_type": "marks", "expires_in_hours": 168}

    r = await client.post("/grants", headers=auth(student.user), json=body)
    assert r.status_code == 201
    listed = (await client.get("/grants", headers=auth(student.user))).json()
    assert [g["grant_id"] for g in listed] == [r.json()["grant_id"]]  # owner grants are not listed
    assert listed[0]["grantee"]["id"] == str(setup["other_faculty"].id)

    classmate = await make_student(dept)
    await session.refresh(classmate, ["user"])
    r = await client.post("/grants", headers=auth(classmate.user), json=body)
    assert r.status_code == 403
    r = await client.post("/grants", headers=auth(student.user), json={**body, "expires_in_hours": None})
    assert r.status_code == 400  # students must set an expiry
    r = await client.post("/grants", headers=auth(setup["faculty"]), json=body)
    assert r.status_code == 403  # staff cannot hand out access


async def test_tampered_file_is_blocked_alerted_and_logged(client, session, setup, chain):
    record = await session.get(Record, uuid.UUID(setup["marks"]["id"]))
    blob = bytearray(await storage_service.get_object(record.s3_key))
    blob[7] ^= 0x01
    await storage_service.put_object(record.s3_key, bytes(blob))

    r = await client.get(f"/records/{record.id}", headers=auth(setup["faculty"]))
    assert r.status_code == 409
    assert "Layer 2 commitment" in r.json()["problem"] and r.json()["l2_tx_hash"]
    assert chain.logs[-1]["decision"] == DECISION_CODES["deny"]
    alert = await session.scalar(select(Alert).where(Alert.kind == "tamper", Alert.record_id == record.id))
    assert alert.severity == "critical"


async def test_altered_database_hash_is_caught_by_layer2(client, session, setup):
    record = await session.get(Record, uuid.UUID(setup["marks"]["id"]))
    record.ciphertext_sha256 = "0" * 64
    await session.flush()
    r = await client.get(f"/records/{record.id}", headers=auth(setup["faculty"]))
    assert r.status_code == 409 and "database" in r.json()["problem"]


async def test_chain_outage_fails_closed(client, setup, chain):
    chain.down = True
    r = await client.get(f"/records/{setup['marks']['id']}", headers=auth(setup["faculty"]))
    assert r.status_code == 503
    assert r.content != CSV


async def test_upload_needs_layer1_write_and_layer2(client, setup, chain):
    r = await client.post("/records/upload", headers=auth(setup["faculty"]),
                          data={"student_id": str(setup["student"].id), "type": "marks"},
                          files={"file": ("m.csv", CSV, "text/csv")})
    assert r.status_code == 403

    chain.down = True
    r = await client.post("/records/upload", headers=auth(setup["exam_cell"]),
                          data={"student_id": str(setup["student"].id), "type": "marks"},
                          files={"file": ("m.csv", CSV, "text/csv")})
    assert r.status_code == 503  # nothing stored without a Layer 2 commitment


async def test_shred_is_logged_on_layer2(client, setup, chain):
    r = await client.delete(f"/records/{setup['marks']['id']}", params={"reason": "GDPR request"},
                            headers=auth(setup["admin"]))
    assert r.status_code == 200
    assert chain.logs[-1]["action"] == AUDIT_DELETE


async def test_integrity_job_finds_tampering_nobody_opened(session, setup):
    record = await session.get(Record, uuid.UUID(setup["personal"]["id"]))
    blob = bytearray(await storage_service.get_object(record.s3_key))
    blob[0] ^= 0xFF
    await storage_service.put_object(record.s3_key, bytes(blob))

    result = await integrity_service.run_check(session)
    assert result["status"] == "problems found"
    assert [p["record_id"] for p in result["problems"]] == [str(record.id)]
    assert await session.scalar(select(Alert).where(Alert.record_id == record.id, Alert.kind == "tamper"))

    # Running again does not pile up duplicate alerts
    await integrity_service.run_check(session)
    alerts = list(await session.scalars(select(Alert).where(Alert.record_id == record.id)))
    assert len(alerts) == 1


async def test_alerts_api_is_admin_only(client, setup):
    assert (await client.get("/alerts", headers=auth(setup["faculty"]))).status_code == 403
    assert (await client.get("/alerts", headers=auth(setup["admin"]))).status_code == 200


async def test_upload_skips_versions_already_on_layer2(client, chain, make_user, make_student, dept, stored_keys):
    """If the database lost rows (e.g. a reset) but Layer 2 kept its commitments, a new upload
    must not collide with them: Layer 2 history is never overwritten."""
    from app.models.record import RecordType
    from app.services.chain_service import record_ref

    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    student = await make_student(dept)
    ref = record_ref(student.id, RecordType.marks)
    chain.commitments[(ref, 1)] = "a" * 64
    chain.commitments[(ref, 2)] = "b" * 64

    r = await client.post("/records/upload", headers=auth(exam_cell),
                          data={"student_id": str(student.id), "type": "marks"},
                          files={"file": ("m.csv", CSV, "text/csv")})
    assert r.status_code == 201
    stored_keys.append(r.json()["s3_key"])
    assert r.json()["version"] == 3
    assert chain.commitments[(ref, 1)] == "a" * 64  # history untouched
