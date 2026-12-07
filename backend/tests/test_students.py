import uuid

from app.models.user import UserRole
from tests.conftest import auth


def ids(response) -> set[str]:
    return {item["id"] for item in response.json()["items"]}


async def test_faculty_sees_only_own_department(client, make_user, make_student, dept):
    other_dept = dept + "-other"
    faculty = await make_user(UserRole.faculty, dept)
    mine = await make_student(dept)
    theirs = await make_student(other_dept)

    r = await client.get("/students", headers=auth(faculty))
    assert str(mine.id) in ids(r)
    assert str(theirs.id) not in ids(r)

    # Out-of-scope students look missing rather than forbidden
    assert (await client.get(f"/students/{theirs.id}", headers=auth(faculty))).status_code == 404
    assert (await client.get(f"/students/{mine.id}", headers=auth(faculty))).status_code == 200


async def test_advisor_sees_only_advisees(client, make_user, make_student, dept):
    advisor = await make_user(UserRole.advisor, dept)
    advisee = await make_student(dept, advisor=advisor)
    same_dept_not_advisee = await make_student(dept)

    r = await client.get("/students", headers=auth(advisor))
    assert ids(r) == {str(advisee.id)}
    assert r.json()["items"][0]["advisor_name"] == advisor.name
    assert (await client.get(f"/students/{same_dept_not_advisee.id}", headers=auth(advisor))).status_code == 404


async def test_student_sees_only_self(client, session, make_student, dept):
    me = await make_student(dept)
    classmate = await make_student(dept)
    await session.refresh(me, ["user"])

    r = await client.get("/students", headers=auth(me.user))
    assert ids(r) == {str(me.id)}
    assert (await client.get(f"/students/{classmate.id}", headers=auth(me.user))).status_code == 404

    r = await client.get("/students/me", headers=auth(me.user))
    assert r.status_code == 200 and r.json()["roll_no"] == me.roll_no


async def test_admin_filters_and_search(client, make_user, make_student, dept):
    admin = await make_user(UserRole.admin)
    first = await make_student(dept, year=1)
    await make_student(dept, year=2)

    r = await client.get("/students", params={"department": dept}, headers=auth(admin))
    assert r.json()["total"] == 2
    r = await client.get("/students", params={"department": dept, "year": 1}, headers=auth(admin))
    assert ids(r) == {str(first.id)}
    r = await client.get("/students", params={"q": first.roll_no.lower()}, headers=auth(admin))
    assert ids(r) == {str(first.id)}


async def test_admin_creates_student_with_account(client, make_user, dept):
    admin = await make_user(UserRole.admin)
    advisor = await make_user(UserRole.advisor, dept)
    roll = f"r{uuid.uuid4().hex[:8]}"
    body = {"name": "New Student", "email": f"{roll}@tests.college.edu", "password": "longenough1",
            "roll_no": roll, "department": dept, "year": 2, "advisor_id": str(advisor.id)}

    r = await client.post("/students", json=body, headers=auth(admin))
    assert r.status_code == 201
    created = r.json()
    assert created["roll_no"] == roll.upper()
    assert created["advisor_name"] == advisor.name

    # The login account exists with the student role
    r = await client.get(f"/users/{created['user_id']}", headers=auth(admin))
    assert r.json()["role"] == "student"

    r = await client.post("/students", json={**body, "email": f"x{roll}@tests.college.edu"}, headers=auth(admin))
    assert r.status_code == 409  # duplicate roll number


async def test_create_student_rejects_non_advisor(client, make_user, dept):
    admin = await make_user(UserRole.admin)
    faculty = await make_user(UserRole.faculty, dept)
    r = await client.post("/students", headers=auth(admin), json={
        "name": "S", "email": f"{uuid.uuid4().hex[:8]}@tests.college.edu", "password": "longenough1",
        "roll_no": uuid.uuid4().hex[:8], "department": dept, "year": 1, "advisor_id": str(faculty.id),
    })
    assert r.status_code == 400


async def test_department_change_updates_account(client, make_user, make_student, dept):
    admin = await make_user(UserRole.admin)
    student = await make_student(dept)
    new_dept = dept + "-new"

    r = await client.patch(f"/students/{student.id}", json={"department": new_dept}, headers=auth(admin))
    assert r.status_code == 200 and r.json()["department"] == new_dept

    r = await client.get(f"/users/{student.user_id}", headers=auth(admin))
    assert r.json()["department"] == new_dept


async def test_only_admin_can_edit_students(client, make_user, make_student, dept):
    faculty = await make_user(UserRole.faculty, dept)
    student = await make_student(dept)
    r = await client.patch(f"/students/{student.id}", json={"year": 3}, headers=auth(faculty))
    assert r.status_code == 403
