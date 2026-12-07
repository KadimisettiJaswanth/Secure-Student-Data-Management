"""Part 9 back end: access requests with a purpose, the student's access log, the Layer 1
policy page and the security centre stats. Uses the fake chain from conftest."""
import pytest_asyncio
from sqlalchemy import select

from app.models import Alert, User
from app.models.user import UserRole
from app.services import storage_service, token_service
from tests.conftest import auth

CSV = b"roll_no,subject,marks\n23CSE001,Maths,91\n"
PURPOSE = "Reviewing marks for the placement shortlist"


def elevated(user: User) -> dict:
    token = token_service.create_token(user.id, user.role.value, token_service.ACCESS, 5, mfa_level=2)
    return auth(user) | {"X-Step-Up-Token": token}


@pytest_asyncio.fixture
async def setup(make_user, make_student, dept, client, session):
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    student = await make_student(dept)
    r = await client.post("/records/upload", headers=auth(exam_cell),
                          data={"student_id": str(student.id), "type": "marks"},
                          files={"file": ("marks.csv", CSV, "text/csv")})
    assert r.status_code == 201, r.text
    marks = r.json()
    yield {
        "admin": await make_user(UserRole.admin),
        "exam_cell": exam_cell,
        "student": student,
        "student_user": await session.get(User, student.user_id),
        "other_student_user": await session.get(User, (await make_student(dept)).user_id),
        "faculty": await make_user(UserRole.faculty, dept),
        "outsider": await make_user(UserRole.faculty, dept + "-other"),
        "advisor": await make_user(UserRole.advisor, dept),
        "marks": marks,
    }
    await storage_service.delete_object(marks["s3_key"])


async def _request(client, user, student, record_type="marks", purpose=PURPOSE):
    return await client.post("/share-requests", headers=auth(user), json={
        "roll_no": student.roll_no.lower(), "record_type": record_type, "purpose": purpose, "duration_hours": 48})


async def _listed_ids(client, user) -> set[str]:
    r = await client.get("/records", headers=auth(user))
    assert r.status_code == 200, r.text
    return {item["id"] for item in r.json()["items"]}


# ------------------------------------------------------------------
# Access requests
# ------------------------------------------------------------------

async def test_request_approve_open_then_revoke(setup, client, chain):
    s, outsider, marks = setup, setup["outsider"], setup["marks"]

    # Another department's faculty can't see or open the record yet
    assert marks["id"] not in await _listed_ids(client, outsider)
    assert (await client.get(f"/records/{marks['id']}", headers=auth(outsider))).status_code == 404

    r = await _request(client, outsider, s["student"])
    assert r.status_code == 201, r.text
    request = r.json()
    assert request["status"] == "pending" and request["purpose"] == PURPOSE
    assert request["requester"]["name"] == outsider.name

    # The student sees the request with its purpose and approves it
    incoming = (await client.get("/share-requests", headers=auth(s["student_user"]))).json()
    assert [i["id"] for i in incoming] == [request["id"]]
    r = await client.post(f"/share-requests/{request['id']}/approve", headers=auth(s["student_user"]))
    assert r.status_code == 200, r.text
    approved = r.json()
    assert approved["status"] == "approved" and approved["grant_id"] and approved["grant_tx"].startswith("0x")
    grant = chain.grants[approved["grant_id"]]
    assert grant["subject_ref"] == outsider.chain_ref and grant["expires_at"] > 0

    # Now listed and readable through the Layer 1 grant
    assert marks["id"] in await _listed_ids(client, outsider)
    r = await client.get(f"/records/{marks['id']}", headers=auth(outsider), params={"purpose": PURPOSE})
    assert r.status_code == 200, r.text
    assert r.content == CSV

    # The student revokes it from their sharing list; it stops at once
    shared = (await client.get("/grants", headers=auth(s["student_user"]))).json()
    assert [g["grant_id"] for g in shared if g["active"]] == [approved["grant_id"]]
    assert (await client.delete(f"/grants/{approved['grant_id']}", headers=auth(s["student_user"]))).status_code == 200
    assert marks["id"] not in await _listed_ids(client, outsider)
    assert (await client.get(f"/records/{marks['id']}", headers=auth(outsider))).status_code == 403


async def test_request_rules(setup, client):
    s = setup
    # Too short a purpose
    assert (await _request(client, s["outsider"], s["student"], purpose="need it")).status_code == 422
    # Unknown roll number
    r = await client.post("/share-requests", headers=auth(s["outsider"]), json={
        "roll_no": "NO-SUCH-ROLL", "record_type": "marks", "purpose": PURPOSE})
    assert r.status_code == 404
    # The role already covers it: same-department faculty reading marks
    r = await _request(client, s["faculty"], s["student"])
    assert r.status_code == 400 and "already" in r.json()["detail"]
    # Students and admins don't request
    assert (await _request(client, s["other_student_user"], s["student"])).status_code == 403
    assert (await _request(client, s["admin"], s["student"])).status_code == 400
    # One pending request at a time
    assert (await _request(client, s["outsider"], s["student"])).status_code == 201
    assert (await _request(client, s["outsider"], s["student"])).status_code == 409


async def test_only_the_owner_decides_and_the_requester_cancels(setup, client):
    s = setup
    request = (await _request(client, s["outsider"], s["student"], "attendance")).json()

    for user in (s["other_student_user"], s["outsider"], s["admin"]):
        r = await client.post(f"/share-requests/{request['id']}/approve", headers=auth(user))
        assert r.status_code == 404, user.role
    # Other students don't see it; the requester sees their own
    assert (await client.get("/share-requests", headers=auth(s["other_student_user"]))).json() == []
    assert [i["id"] for i in (await client.get("/share-requests", headers=auth(s["outsider"]))).json()] == [request["id"]]

    r = await client.post(f"/share-requests/{request['id']}/cancel", headers=auth(s["outsider"]))
    assert r.json()["status"] == "cancelled"
    r = await client.post(f"/share-requests/{request['id']}/approve", headers=auth(s["student_user"]))
    assert r.status_code == 409

    second = (await _request(client, s["outsider"], s["student"], "attendance")).json()
    r = await client.post(f"/share-requests/{second['id']}/decline", headers=auth(s["student_user"]))
    assert r.json()["status"] == "declined" and r.json()["grant_id"] is None


# ------------------------------------------------------------------
# Who accessed my data
# ------------------------------------------------------------------

async def test_student_access_log_and_verify(setup, client):
    s, marks = setup, setup["marks"]
    r = await client.get(f"/records/{marks['id']}", headers=auth(s["faculty"]), params={"purpose": "Mid-term moderation"})
    assert r.status_code == 200, r.text

    r = await client.get("/me/access-log", headers=auth(s["student_user"]))
    assert r.status_code == 200, r.text
    reads = [e for e in r.json()["items"] if e["action"] == "read"]
    assert len(reads) == 1
    entry = reads[0]
    assert entry["user_name"] == s["faculty"].name and entry["user_role"] == "faculty"
    assert entry["purpose"] == "Mid-term moderation" and entry["decision"] == "allow" and not entry["is_me"]
    assert entry["note"] is None
    upload = next(e for e in r.json()["items"] if e["action"] == "write")
    assert upload["purpose"] is None and upload["note"] is None  # internal "upload v1" not shown

    # A blocked attempt explains why in plain words, and keeps the stated purpose
    r = await client.get(f"/records/{marks['id']}", headers=auth(s["outsider"]), params={"purpose": "Just curious"})
    assert r.status_code == 404
    blocked = (await client.get("/me/access-log", headers=auth(s["student_user"]))).json()["items"][0]
    assert blocked["decision"] == "deny" and blocked["purpose"] == "Just curious"
    assert blocked["note"] == "this record belongs to another department"

    # The student can check their own entry against Layer 2; others cannot
    r = await client.get(f"/audit/entries/{entry['id']}/verify", headers=auth(s["student_user"]))
    assert r.status_code == 200 and r.json()["verified"] is True
    for user in (s["other_student_user"], s["faculty"]):
        assert (await client.get(f"/audit/entries/{entry['id']}/verify", headers=auth(user))).status_code == 404

    # Another student's log doesn't include it; staff have no access log endpoint
    other = (await client.get("/me/access-log", headers=auth(s["other_student_user"]))).json()
    assert other["total"] == 0
    assert (await client.get("/me/access-log", headers=auth(s["faculty"]))).status_code == 403


async def test_staff_directory(setup, client):
    s = setup
    r = await client.get("/directory/staff", headers=auth(s["student_user"]), params={"q": s["outsider"].name[-8:]})
    assert r.status_code == 200
    assert [u["id"] for u in r.json()] == [str(s["outsider"].id)]
    assert set(r.json()[0]) == {"id", "name", "role", "department"}  # no emails
    # Students are not listed
    r = await client.get("/directory/staff", headers=auth(s["faculty"]), params={"q": s["student_user"].name[-8:]})
    assert r.json() == []


# ------------------------------------------------------------------
# Policies on Layer 1
# ------------------------------------------------------------------

async def test_policies_read_and_change_with_step_up(setup, client, chain, session):
    s = setup
    r = await client.get("/policies", headers=auth(s["faculty"]))
    assert r.status_code == 200
    by_key = {(p["role"], p["record_type"]): p for p in r.json()}
    assert len(by_key) == 12
    assert by_key[("faculty", "marks")] == {"role": "faculty", "record_type": "marks", "actions": ["read"],
                                            "same_department": True, "editable": True, "tx_hashes": None}
    assert by_key[("admin", "personal")]["actions"] == ["read", "write", "share"]
    assert not by_key[("admin", "personal")]["editable"]

    url = "/policies/faculty/marks"
    body = {"actions": []}
    assert (await client.put(url, headers=auth(s["faculty"]), json=body)).status_code == 403
    r = await client.put(url, headers=auth(s["admin"]), json=body)
    assert r.status_code == 401 and r.json()["detail"] == "step_up_required"
    assert (await client.put("/policies/admin/marks", headers=elevated(s["admin"]), json=body)).status_code == 400

    # Same-department faculty lose marks: the list drops it and Layer 1 denies opening it
    assert s["marks"]["id"] in await _listed_ids(client, s["faculty"])
    r = await client.put(url, headers=elevated(s["admin"]), json=body)
    assert r.status_code == 200, r.text
    assert r.json()["actions"] == [] and len(r.json()["tx_hashes"]) == 1
    assert s["marks"]["id"] not in await _listed_ids(client, s["faculty"])
    assert (await client.get(f"/records/{s['marks']['id']}", headers=auth(s["faculty"]))).status_code == 404

    alert = await session.scalar(select(Alert).where(Alert.kind == "policy_change", Alert.user_id == s["admin"].id))
    assert alert is not None and "read -> none" in alert.message

    # Restore; unchanged policies send no transaction
    r = await client.put(url, headers=elevated(s["admin"]), json={"actions": ["read"]})
    assert len(r.json()["tx_hashes"]) == 1 and r.json()["same_department"] is True
    assert s["marks"]["id"] in await _listed_ids(client, s["faculty"])
    r = await client.put(url, headers=elevated(s["admin"]), json={"actions": ["read"]})
    assert r.json()["tx_hashes"] == []


# ------------------------------------------------------------------
# Security centre
# ------------------------------------------------------------------

async def test_security_stats(setup, client):
    s = setup
    assert (await client.get(f"/records/{s['marks']['id']}", headers=auth(s["faculty"]))).status_code == 200
    assert (await client.get(f"/records/{s['marks']['id']}", headers=auth(s["advisor"]))).status_code == 404  # denied

    assert (await client.get("/security/stats", headers=auth(s["faculty"]))).status_code == 403
    r = await client.get("/security/stats", headers=auth(s["admin"]), params={"days": 7})
    assert r.status_code == 200, r.text
    stats = r.json()
    assert stats["totals"]["allow"] >= 1 and stats["totals"]["deny"] >= 1
    assert len(stats["per_day"]) == 7 and len(stats["risk_histogram"]) == 10
    roles = {row["role"]: row for row in stats["per_role"]}
    assert roles["faculty"]["allow"] >= 1 and roles["advisor"]["deny"] >= 1
    assert stats["latency_ms"]["samples"] >= 1
