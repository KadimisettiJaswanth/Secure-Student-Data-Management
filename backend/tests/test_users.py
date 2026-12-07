from app.models.user import UserRole
from tests.conftest import auth


async def test_requires_sign_in(client):
    assert (await client.get("/users")).status_code == 401


async def test_non_admin_is_forbidden(client, make_user):
    for role in (UserRole.faculty, UserRole.advisor, UserRole.exam_cell, UserRole.student):
        user = await make_user(role)
        assert (await client.get("/users", headers=auth(user))).status_code == 403


async def test_create_and_list_user(client, make_user, dept):
    admin = await make_user(UserRole.admin)
    body = {"name": "New Faculty", "email": "New.Faculty@Tests.College.edu", "role": "faculty",
            "department": dept, "password": "longenough1"}

    r = await client.post("/users", json=body, headers=auth(admin))
    assert r.status_code == 201
    created = r.json()
    assert created["email"] == "new.faculty@tests.college.edu"
    assert created["chain_ref"].startswith("0x")
    assert "password_hash" not in created and "mfa_secret_enc" not in created

    r = await client.post("/users", json=body, headers=auth(admin))
    assert r.status_code == 409

    r = await client.get("/users", params={"department": dept}, headers=auth(admin))
    assert r.json()["total"] == 1
    assert r.json()["items"][0]["id"] == created["id"]


async def test_create_user_validates_input(client, make_user):
    admin = await make_user(UserRole.admin)
    r = await client.post("/users", headers=auth(admin), json={
        "name": "X", "email": "not-an-email", "role": "faculty", "department": "CSE", "password": "short",
    })
    assert r.status_code == 422


async def test_admin_cannot_disable_or_demote_self(client, make_user):
    admin = await make_user(UserRole.admin)
    for change in ({"status": "disabled"}, {"role": "faculty"}):
        r = await client.patch(f"/users/{admin.id}", json=change, headers=auth(admin))
        assert r.status_code == 400


async def test_disabled_user_is_blocked_immediately(client, make_user):
    admin = await make_user(UserRole.admin)
    faculty = await make_user(UserRole.faculty)
    headers = auth(faculty)
    assert (await client.get("/auth/me", headers=headers)).status_code == 200

    r = await client.patch(f"/users/{faculty.id}", json={"status": "disabled"}, headers=auth(admin))
    assert r.status_code == 200

    # Same, still unexpired token: Zero Trust re-checks the account on every request
    assert (await client.get("/auth/me", headers=headers)).status_code == 403


async def test_cannot_switch_to_or_from_student_role(client, make_user):
    admin = await make_user(UserRole.admin)
    faculty = await make_user(UserRole.faculty)
    r = await client.patch(f"/users/{faculty.id}", json={"role": "student"}, headers=auth(admin))
    assert r.status_code == 400


async def test_reset_mfa(client, session, make_user):
    admin = await make_user(UserRole.admin)
    user = await make_user(UserRole.faculty)
    user.mfa_enabled = True
    user.mfa_secret_enc = "x"
    user.failed_attempts = 3

    r = await client.post(f"/users/{user.id}/reset-mfa", headers=auth(admin))
    assert r.status_code == 200
    assert r.json()["mfa_enabled"] is False
    await session.refresh(user)
    assert user.mfa_secret_enc is None and user.failed_attempts == 0


async def test_unknown_user_is_404(client, make_user):
    admin = await make_user(UserRole.admin)
    r = await client.get("/users/00000000-0000-0000-0000-000000000000", headers=auth(admin))
    assert r.status_code == 404
