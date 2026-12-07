"""Authentication security: each attack from the build plan (and a few more) is attempted
against the real API. Every one must be blocked."""
import base64
import json
import uuid

import pyotp
from jose import jwt

from app.config import settings
from app.database import async_session
from app.models import User
from app.models.user import UserRole, UserStatus
from app.services import token_service
from app.services.crypto_service import encrypt_field
from evaluation import common

PASSWORD = "Eval-Correct-Horse-42"


async def _mfa_user(name: str, role: UserRole = UserRole.faculty) -> tuple[User, str]:
    secret = pyotp.random_base32()
    async with async_session() as s:
        user = await common.make_user(s, role, "EVAL-S", name, password=PASSWORD)
        row = await s.get(User, user.id)
        row.mfa_secret_enc = encrypt_field(secret, f"mfa:{row.id}")
        row.mfa_enabled = True
        await s.commit()
        return row, secret


async def _sign_in(api, user: User, secret: str) -> dict:
    r = await api.post("/auth/login", json={"email": user.email, "password": PASSWORD})
    r.raise_for_status()
    r = await api.post("/auth/mfa/verify", json={"mfa_token": r.json()["mfa_token"], "code": pyotp.TOTP(secret).now()})
    r.raise_for_status()
    return r.json()


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


async def run() -> dict:
    results = []

    def record(attack: str, blocked: bool, detail: str):
        results.append({"attack": attack, "blocked": blocked, "detail": detail})

    ip = iter(f"10.3.0.{i}" for i in range(1, 250))

    # 1. Brute force: wrong passwords lock the account; then even the right password fails
    user, secret = await _mfa_user("Eval Brute Force Target")
    async with common.client(next(ip)) as api:
        codes = [(await api.post("/auth/login", json={"email": user.email, "password": f"guess-{i}"})).status_code
                 for i in range(settings.MAX_FAILED_LOGINS)]
        r = await api.post("/auth/login", json={"email": user.email, "password": PASSWORD})
        record("Password brute force (account lockout)", r.status_code != 200 and "mfa_token" not in r.text,
               f"{len(codes)} wrong passwords -> {codes[-1]}; correct password afterwards -> {r.status_code} "
               f"({r.json().get('detail', '')})")

    # 2. Rate limiting of the login endpoint per IP
    async with common.client(next(ip)) as api:
        codes = [(await api.post("/auth/login", json={"email": f"nobody-{i}@{common.EVAL_DOMAIN}",
                                                      "password": "x"})).status_code for i in range(15)]
        record("Login flooding from one IP (rate limit)", 429 in codes,
               f"15 attempts in a row: first 429 at attempt {codes.index(429) + 1 if 429 in codes else '-'}")

    # 3. Password only, no MFA: the half-signed-in token must not open anything
    user, secret = await _mfa_user("Eval MFA Target")
    async with common.client(next(ip)) as api:
        r = await api.post("/auth/login", json={"email": user.email, "password": PASSWORD})
        mfa_token = r.json()["mfa_token"]
        codes = [(await api.get(path, headers={"Authorization": f"Bearer {mfa_token}"})).status_code
                 for path in ("/auth/me", "/records", "/students")]
        record("Login without MFA (using the password-step token)", all(c == 401 for c in codes),
               f"/auth/me, /records, /students -> {codes}")

        # 4. Wrong TOTP code
        r = await api.post("/auth/mfa/verify", json={"mfa_token": mfa_token, "code": "000000"
                                                      if pyotp.TOTP(secret).now() != "000000" else "111111"})
        record("Wrong 2-step code", r.status_code == 401, f"-> {r.status_code}")

    # 5-8. Forged and expired access tokens
    async with async_session() as s:
        student_user = await common.make_user(s, UserRole.student, "EVAL-S", "Eval Token Victim")
    valid = common.token(student_user)
    header, payload, signature = valid.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
    forged = ".".join([header, _b64(claims | {"role": "admin"}), signature])
    wrong_key = jwt.encode(claims | {"role": "admin"}, "not-the-server-key-" + uuid.uuid4().hex, algorithm="HS256")
    alg_none = ".".join([_b64({"alg": "none", "typ": "JWT"}), _b64(claims | {"role": "admin"}), ""])
    expired = token_service.create_token(student_user.id, "student", token_service.ACCESS, -1, mfa_level=1)
    async with common.client(next(ip)) as api:
        for attack, bad in (("Tampered JWT (role changed to admin, old signature)", forged),
                            ("JWT signed with a different key", wrong_key),
                            ("Unsigned JWT (alg: none)", alg_none),
                            ("Replay of an expired access token", expired)):
            r = await api.get("/users", headers={"Authorization": f"Bearer {bad}"})
            record(attack, r.status_code == 401, f"GET /users -> {r.status_code}")
        # sanity: the genuine token works where a student may go, and not where they may not
        ok = (await api.get("/auth/me", headers={"Authorization": f"Bearer {valid}"})).status_code
        r = await api.get("/users", headers={"Authorization": f"Bearer {valid}"})
        record("Privilege escalation (student calling an admin API)", r.status_code == 403,
               f"/auth/me -> {ok}; GET /users -> {r.status_code}")

    # 9. Refresh-token replay: reusing a rotated refresh token revokes the whole session family
    user, secret = await _mfa_user("Eval Refresh Target")
    async with common.client(next(ip)) as api:
        first = await _sign_in(api, user, secret)
        second = (await api.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})).json()
        replay = await api.post("/auth/refresh", json={"refresh_token": first["refresh_token"]})
        after = await api.post("/auth/refresh", json={"refresh_token": second["refresh_token"]})
        record("Replay of a used refresh token", replay.status_code == 401 and after.status_code == 401,
               f"replayed old token -> {replay.status_code}; newest token after the replay -> {after.status_code} "
               "(whole session revoked)")

        # 10. Refresh after logout
        third = await _sign_in(api, user, secret)
        await api.post("/auth/logout", json={"refresh_token": third["refresh_token"]})
        r = await api.post("/auth/refresh", json={"refresh_token": third["refresh_token"]})
        record("Refresh token used after sign-out", r.status_code == 401, f"-> {r.status_code}")

    # 11. Missing / borrowed step-up on a sensitive action (changing a Layer 1 policy)
    async with async_session() as s:
        admin = await common.make_user(s, UserRole.admin, "ADMIN", "Eval Step-up Admin")
        other_admin = await common.make_user(s, UserRole.admin, "ADMIN", "Eval Other Admin")
    async with common.client(next(ip)) as api:
        policy = next(p for p in (await api.get("/policies", headers=common.auth(admin))).json()
                      if p["role"] == "faculty" and p["record_type"] == "marks")
        body = {"actions": policy["actions"]}  # unchanged, so a successful call changes nothing
        url = "/policies/faculty/marks"
        none = await api.put(url, headers=common.auth(admin), json=body)
        borrowed = await api.put(url, json=body, headers=common.auth(admin) | {
            "X-Step-Up-Token": common.token(other_admin, minutes=5, mfa_level=2)})
        level1 = await api.put(url, json=body, headers=common.auth(admin) | {
            "X-Step-Up-Token": common.token(admin, minutes=5)})
        own = await api.put(url, json=body, headers=common.auth(admin) | {
            "X-Step-Up-Token": common.token(admin, minutes=5, mfa_level=2)})
        record("Sensitive action without step-up / with someone else's / a normal token as step-up",
               none.status_code == borrowed.status_code == level1.status_code == 401 and own.status_code == 200,
               f"none -> {none.status_code}, other admin's -> {borrowed.status_code}, "
               f"ordinary token -> {level1.status_code}; own fresh step-up -> {own.status_code}")

    # 12. A disabled account's still-valid token is refused (Zero Trust: checked on every request)
    async with async_session() as s:
        victim = await common.make_user(s, UserRole.faculty, "EVAL-S", "Eval Disabled User")
        live_token = common.token(victim)
        row = await s.get(User, victim.id)
        row.status = UserStatus.disabled
        await s.commit()
    async with common.client(next(ip)) as api:
        r = await api.get("/auth/me", headers={"Authorization": f"Bearer {live_token}"})
        record("Token of an account disabled after sign-in", r.status_code in (401, 403), f"-> {r.status_code}")

    common.write_csv("eval_auth_security.csv", results)
    return {"attacks": len(results), "blocked": sum(r["blocked"] for r in results),
            "all_blocked": all(r["blocked"] for r in results), "results": results}
