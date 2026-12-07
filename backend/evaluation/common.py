"""Shared set-up for the evaluation: temporary users and records on the real chains, an
in-process API client, and clean-up.

Everything the evaluation creates uses e-mail addresses under EVAL_DOMAIN, so `cleanup()` can
remove it all (users, records, stored objects, audit rows, alerts, batches) afterwards. The
on-chain entries stay on the chain: they are salted hashes and point at nothing once the
database rows are gone.
"""
import csv
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from sqlalchemy import select, text

from app.database import async_session, engine
from app.main import app
from app.models import Student, User
from app.models.record import RecordType
from app.models.user import UserRole
from app.services import context_service, record_service, token_service
from app.services.auth_service import hash_password
from app.services.chain_service import ensure_identity, get_chain
from app.services.crypto_service import compute_chain_ref

EVAL_DOMAIN = "eval.college.edu"
RESULTS = Path(__file__).resolve().parents[2] / "docs" / "results"
TMP = RESULTS / "tmp"
CSV_BODY = b"subject,marks\nMaths,88\nPhysics,79\n"


def pin_working_hours() -> None:
    """Score every request as if it came on a weekday at 11:00 campus time, so the time of day
    the evaluation happens to run at doesn't push requests into step-up. Risk behaviour itself
    is measured on the held-out test set (Part 8)."""
    today = datetime.now(timezone.utc).date()
    while today.weekday() == 6:  # not a Sunday
        today -= timedelta(days=1)
    pinned = datetime(today.year, today.month, today.day, 5, 30, tzinfo=timezone.utc)  # 11:00 IST
    context_service.now_utc = lambda: pinned


def client(ip: str = "10.0.0.1") -> httpx.AsyncClient:
    """The real app in-process. Each client has its own IP, so per-IP rate limits of one test
    don't affect another."""
    transport = httpx.ASGITransport(app=app, client=(ip, 50000))
    return httpx.AsyncClient(transport=transport, base_url="http://eval", timeout=60)


def token(user: User, minutes: int = 120, mfa_level: int = 1) -> str:
    return token_service.create_token(user.id, user.role.value, token_service.ACCESS, minutes, mfa_level=mfa_level)


def auth(user: User, **kwargs) -> dict:
    return {"Authorization": f"Bearer {token(user, **kwargs)}", "X-Device-Id": f"eval-{user.id}"}


async def make_user(session, role: UserRole, department: str, name: str, password: str | None = None) -> User:
    tag = uuid.uuid4().hex[:8]
    user = User(name=name, email=f"{role.value}-{tag}@{EVAL_DOMAIN}", role=role, department=department,
                password_hash=hash_password(password or uuid.uuid4().hex))
    session.add(user)
    await session.flush()
    user.chain_ref = compute_chain_ref(str(user.id))
    await session.commit()
    await ensure_identity(user)
    return user


async def make_student(session, department: str, name: str, advisor: User | None = None) -> Student:
    user = await make_user(session, UserRole.student, department, name)
    student = Student(user_id=user.id, roll_no=f"EV{uuid.uuid4().hex[:8].upper()}", department=department,
                      year=2, advisor_id=advisor.id if advisor else None)
    session.add(student)
    await session.commit()
    return student


async def upload(session, uploader: User, student: Student, record_type: RecordType):
    record = await record_service.upload_record(
        session, uploader, student_id=student.id, record_type=record_type, sensitivity=None,
        filename=f"eval-{record_type.value}.csv", content=CSV_BODY,
    )
    await session.commit()
    return record


def write_csv(name: str, rows: list[dict]) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / name
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return path


def save_json(name: str, data) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / name
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    return path


async def eval_user_ids(session) -> list[uuid.UUID]:
    return list(await session.scalars(select(User.id).where(User.email.like(f"%@{EVAL_DOMAIN}"))))


async def cleanup() -> dict:
    """Remove everything the evaluation created (stored objects first, then the rows)."""
    from app.models import Record
    from app.services import storage_service

    async with async_session() as s:
        ids = await eval_user_ids(s)
        records = list(await s.scalars(select(Record).join(Student).where(Student.user_id.in_(ids))))
        for r in records:
            await storage_service.delete_object(r.s3_key)
        rids = [r.id for r in records]
        params = {"r": rids, "u": ids}
        batch_ids = [b for (b,) in (await s.execute(text(
            "select distinct batch_id from access_requests where (record_id = any(:r) or user_id = any(:u)) "
            "and batch_id is not null"), params)).all()]
        for sql in (
            "delete from alerts where record_id = any(:r) or user_id = any(:u)",
            "delete from access_requests where record_id = any(:r) or user_id = any(:u)",
            "delete from records where id = any(:r)",
            "delete from login_events where user_id = any(:u)",
            "delete from devices where user_id = any(:u)",
            "delete from refresh_tokens where user_id = any(:u)",
            "delete from users where id = any(:u)",  # students and share requests cascade
        ):
            await s.execute(text(sql), params)
        await s.execute(text("delete from audit_batches where id = any(:b)"), {"b": batch_ids})
        await s.commit()
    return {"users": len(ids), "records": len(rids), "batches": len(batch_ids)}


async def close() -> None:
    await engine.dispose()
    await get_chain().close()
