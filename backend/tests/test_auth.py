import pyotp

from app.config import settings
from app.models.user import UserRole
from app.services import token_service
from app.services.auth_service import hash_password
from tests.conftest import auth

PASSWORD = "correct-horse-1"


async def _user_with_password(make_user):
    user = await make_user(UserRole.faculty)
    user.password_hash = hash_password(PASSWORD)
    return user


async def _enrol(client, user) -> str:
    """Run first sign-in with MFA enrolment; returns the TOTP secret."""
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    setup = {"Authorization": f"Bearer {r.json()['setup_token']}"}
    secret = (await client.post("/auth/mfa/setup", headers=setup)).json()["secret"]
    r = await client.post("/auth/mfa/enable", json={"code": pyotp.TOTP(secret).now()}, headers=setup)
    assert r.status_code == 200
    return secret


async def test_first_login_requires_mfa_enrolment(client, make_user):
    user = await _user_with_password(make_user)
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 200 and r.json()["mfa_setup_required"]

    # The limited setup token is not a session
    setup_token = r.json()["setup_token"]
    r = await client.get("/auth/me", headers={"Authorization": f"Bearer {setup_token}"})
    assert r.status_code == 401


async def test_login_with_password_and_totp(client, make_user):
    user = await _user_with_password(make_user)
    secret = await _enrol(client, user)

    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    mfa_token = r.json()["mfa_token"]
    assert (await client.post("/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "000000"})).status_code == 401

    r = await client.post("/auth/mfa/verify", json={"mfa_token": mfa_token, "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200
    me = await client.get("/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"})
    assert me.json()["email"] == user.email


async def test_password_alone_is_not_a_session(client, make_user):
    user = await _user_with_password(make_user)
    await _enrol(client, user)
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    r = await client.get("/auth/me", headers={"Authorization": f"Bearer {r.json()['mfa_token']}"})
    assert r.status_code == 401


async def test_tampered_and_garbage_tokens_rejected(client, make_user):
    user = await make_user(UserRole.faculty)
    token = auth(user)["Authorization"].removeprefix("Bearer ")
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    for bad in (tampered, "not-a-jwt"):
        assert (await client.get("/auth/me", headers={"Authorization": f"Bearer {bad}"})).status_code == 401


async def test_lockout_after_repeated_failures(client, make_user):
    user = await _user_with_password(make_user)
    for _ in range(settings.MAX_FAILED_LOGINS):
        r = await client.post("/auth/login", json={"email": user.email, "password": "wrong"})
        assert r.status_code == 401
    # Even the right password is refused while locked
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    assert r.status_code == 423


async def test_unknown_email_looks_like_wrong_password(client):
    r = await client.post("/auth/login", json={"email": "nobody@tests.college.edu", "password": "x"})
    assert r.status_code == 401 and r.json()["detail"] == "Incorrect email or password."


async def test_refresh_rotation_and_reuse_detection(client, make_user):
    user = await _user_with_password(make_user)
    secret = await _enrol(client, user)
    r = await client.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    r = await client.post("/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"], "code": pyotp.TOTP(secret).now()})
    first = r.json()["refresh_token"]

    r = await client.post("/auth/refresh", json={"refresh_token": first})
    assert r.status_code == 200
    second = r.json()["refresh_token"]

    # Replaying the old token ends every session, including the newest one
    assert (await client.post("/auth/refresh", json={"refresh_token": first})).status_code == 401
    assert (await client.post("/auth/refresh", json={"refresh_token": second})).status_code == 401


async def test_step_up_issues_elevated_token(client, make_user):
    user = await _user_with_password(make_user)
    secret = await _enrol(client, user)
    r = await client.post("/auth/step-up", json={"code": pyotp.TOTP(secret).now()}, headers=auth(user))
    assert r.status_code == 200 and r.json()["elevated_token"]
    assert (await client.post("/auth/step-up", json={"code": "000000"}, headers=auth(user))).status_code == 401


async def test_expired_token_rejected(client, make_user):
    user = await make_user(UserRole.faculty)
    expired = token_service.create_token(user.id, user.role.value, token_service.ACCESS, minutes=-1, mfa_level=1)
    r = await client.get("/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert r.status_code == 401
