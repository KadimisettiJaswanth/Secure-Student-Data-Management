from app.models.record import RecordType
from app.models.user import UserRole
from tests.conftest import auth


def types_seen(response) -> set[str]:
    return {item["type"] for item in response.json()["items"]}


async def _student_with_all_records(make_user, make_student, make_record, dept, advisor=None):
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    student = await make_student(dept, advisor=advisor)
    for record_type in RecordType:
        await make_record(student, exam_cell, record_type)
    return student


async def test_faculty_sees_marks_in_own_department_only(client, make_user, make_student, make_record, dept):
    faculty = await make_user(UserRole.faculty, dept)
    mine = await _student_with_all_records(make_user, make_student, make_record, dept)
    other = await _student_with_all_records(make_user, make_student, make_record, dept + "-other")

    r = await client.get("/records", params={"student_id": str(mine.id)}, headers=auth(faculty))
    assert types_seen(r) == {"marks"}

    r = await client.get("/records", params={"student_id": str(other.id)}, headers=auth(faculty))
    assert r.json()["total"] == 0


async def test_advisor_sees_attendance_and_personal_of_advisees(client, make_user, make_student, make_record, dept):
    advisor = await make_user(UserRole.advisor, dept)
    advisee = await _student_with_all_records(make_user, make_student, make_record, dept, advisor=advisor)

    r = await client.get("/records", params={"student_id": str(advisee.id)}, headers=auth(advisor))
    assert types_seen(r) == {"attendance", "personal"}


async def test_student_sees_all_own_records_and_nobody_elses(client, session, make_user, make_student, make_record, dept):
    me = await _student_with_all_records(make_user, make_student, make_record, dept)
    classmate = await _student_with_all_records(make_user, make_student, make_record, dept)
    await session.refresh(me, ["user"])

    r = await client.get("/records", headers=auth(me.user))
    assert types_seen(r) == {"marks", "attendance", "personal"}
    assert {item["student_id"] for item in r.json()["items"]} == {str(me.id)}

    r = await client.get("/records", params={"student_id": str(classmate.id)}, headers=auth(me.user))
    assert r.json()["total"] == 0


async def test_metadata_hides_storage_secrets(client, make_user, make_student, make_record, dept):
    admin = await make_user(UserRole.admin)
    student = await make_student(dept)
    record = await make_record(student, admin, RecordType.marks)

    r = await client.get(f"/records/{record.id}/metadata", headers=auth(admin))
    assert r.status_code == 200
    body = r.json()
    for secret in ("s3_key", "wrapped_dek", "nonce"):
        assert secret not in body


async def test_out_of_scope_record_is_404(client, make_user, make_student, make_record, dept):
    admin = await make_user(UserRole.admin)
    faculty = await make_user(UserRole.faculty, dept)
    student = await make_student(dept)
    attendance = await make_record(student, admin, RecordType.attendance)

    # Same department, but faculty cannot see attendance records
    r = await client.get(f"/records/{attendance.id}/metadata", headers=auth(faculty))
    assert r.status_code == 404


async def test_sensitivity_change_permissions(client, make_user, make_student, make_record, dept):
    exam_cell = await make_user(UserRole.exam_cell, "Examinations")
    faculty = await make_user(UserRole.faculty, dept)
    student = await make_student(dept)
    record = await make_record(student, exam_cell, RecordType.marks)

    r = await client.patch(f"/records/{record.id}", json={"sensitivity": "high"}, headers=auth(exam_cell))
    assert r.status_code == 200 and r.json()["sensitivity"] == "high"

    r = await client.patch(f"/records/{record.id}", json={"sensitivity": "low"}, headers=auth(faculty))
    assert r.status_code == 403
