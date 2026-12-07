"""Explicit grants on Layer 1: extra, time-limited access beyond what a role allows,
e.g. a student letting a placement officer read their marks for 7 days.

Grants live only on-chain. They are listed by reading AccessGranted events (no loops over
arrays in the contract) and checking each grant's current state.
"""
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.chain_codes import ACTION_READ
from app.models import Student, User
from app.models.record import RecordType
from app.models.user import UserRole, UserStatus
from app.services.chain_service import ensure_identity, get_chain, record_ref
from app.services.errors import ServiceError, not_found


def _now_ts() -> int:
    return int(datetime.now(timezone.utc).timestamp())


async def _ensure_registered(user: User) -> None:
    if not await get_chain().identity_exists(user.chain_ref):
        await ensure_identity(user)


async def ensure_owner_grant(student: Student, record_type: RecordType) -> None:
    """Students have no role-wide policy on Layer 1 (it would expose every student's records),
    so each student holds a permanent read grant on their own records."""
    chain = get_chain()
    subject, ref = student.user.chain_ref, record_ref(student.id, record_type)
    grant_id = await chain.active_grant_id(subject, ref)
    if grant_id:
        grant = await chain.get_grant(grant_id)
        if grant and not grant["revoked"] and grant["expires_at"] == 0 and grant["actions"] & ACTION_READ:
            return
    await _ensure_registered(student.user)
    await chain.grant_access(subject, ref, ACTION_READ, 0)


async def _own_student(session: AsyncSession, actor: User) -> Student:
    student = await session.scalar(select(Student).where(Student.user_id == actor.id))
    if student is None:
        raise ServiceError(403, "Only students can share their own records.")
    return student


async def create_grant(session: AsyncSession, actor: User, *, grantee_id: uuid.UUID, student_id: uuid.UUID,
                       record_type: RecordType, expires_in_hours: int | None) -> dict:
    if actor.role == UserRole.student:
        own = await _own_student(session, actor)
        if own.id != student_id:
            raise ServiceError(403, "You can only share your own records.")
        if expires_in_hours is None:
            raise ServiceError(400, "Access you share must have an expiry.")
    elif actor.role != UserRole.admin:
        raise ServiceError(403, "Only administrators and students can grant access.")

    grantee = await session.get(User, grantee_id)
    if grantee is None or grantee.status != UserStatus.active:
        raise not_found("User")
    if grantee.id == actor.id:
        raise ServiceError(400, "You cannot grant access to yourself.")
    student = await session.scalar(
        select(Student).options(selectinload(Student.user)).where(Student.id == student_id))
    if student is None:
        raise not_found("Student")

    await _ensure_registered(grantee)
    expires_at = _now_ts() + expires_in_hours * 3600 if expires_in_hours else 0
    grant_id, tx = await get_chain().grant_access(grantee.chain_ref, record_ref(student.id, record_type), ACTION_READ, expires_at)
    return {
        "grant_id": grant_id, "tx_hash": tx.tx_hash, "gas_used": tx.gas_used,
        "grantee": {"id": grantee.id, "name": grantee.name, "role": grantee.role.value},
        "student": {"id": student.id, "name": student.user.name, "roll_no": student.roll_no},
        "record_type": record_type, "actions": ["read"],
        "expires_at": datetime.fromtimestamp(expires_at, timezone.utc) if expires_at else None,
        "revoked": False, "active": True,
    }


async def _ref_map(session: AsyncSession, student_ids: list[uuid.UUID] | None) -> dict[str, tuple[Student, RecordType]]:
    """Record refs are one-way hashes, so map them back by hashing the candidate students."""
    query = select(Student).options(selectinload(Student.user))
    if student_ids is not None:
        query = query.where(Student.id.in_(student_ids))
    return {record_ref(s.id, t): (s, t) for s in await session.scalars(query) for t in RecordType}


async def revoke_grant(session: AsyncSession, actor: User, grant_id: int) -> dict:
    chain = get_chain()
    grant, refs = await chain.get_grant(grant_id), await chain.grant_refs(grant_id)
    if grant is None or refs is None:
        raise not_found("Grant")
    if actor.role == UserRole.student:
        own = await _own_student(session, actor)
        if refs["record_ref"] not in await _ref_map(session, [own.id]):
            raise not_found("Grant")
        if refs["subject_ref"] == actor.chain_ref:
            raise ServiceError(400, "You cannot revoke your own access to your records.")
    elif actor.role != UserRole.admin:
        raise ServiceError(403, "Only administrators and students can revoke access.")
    if grant["revoked"]:
        raise ServiceError(409, "This grant is already revoked.")
    tx = await chain.revoke_access(grant_id)
    return {"grant_id": grant_id, "revoked": True, "tx_hash": tx.tx_hash}


async def list_grants(session: AsyncSession, actor: User, *, student_id: uuid.UUID | None = None,
                      user_id: uuid.UUID | None = None) -> list[dict]:
    if actor.role == UserRole.student:
        student_id, user_id = (await _own_student(session, actor)).id, None
    elif actor.role != UserRole.admin:
        user_id = actor.id  # staff see grants given to them

    refs = await _ref_map(session, [student_id] if student_id else None)
    subject = None
    if user_id:
        grantee = await session.get(User, user_id)
        if grantee is None:
            return []
        subject = grantee.chain_ref

    chain = get_chain()
    events = await chain.granted_events(subject_ref=subject)
    users = {u.chain_ref: u for u in await session.scalars(select(User).where(User.chain_ref.is_not(None)))}
    now, out = _now_ts(), []
    for event in events:
        if event["record_ref"] not in refs:
            continue
        grant = await chain.get_grant(event["grant_id"])
        if grant is None:
            continue
        student, record_type = refs[event["record_ref"]]
        grantee = users.get(event["subject_ref"])
        if student.user_id == (grantee.id if grantee else None):
            continue  # owner grants are internal plumbing, not shown as "shared"
        expired = grant["expires_at"] != 0 and grant["expires_at"] < now
        out.append({
            "grant_id": grant["grant_id"], "tx_hash": event["tx_hash"], "gas_used": None,
            "grantee": {"id": grantee.id, "name": grantee.name, "role": grantee.role.value} if grantee else None,
            "student": {"id": student.id, "name": student.user.name, "roll_no": student.roll_no},
            "record_type": record_type, "actions": ["read"],
            "expires_at": datetime.fromtimestamp(grant["expires_at"], timezone.utc) if grant["expires_at"] else None,
            "revoked": grant["revoked"], "active": not grant["revoked"] and not expired,
        })
    return sorted(out, key=lambda g: g["grant_id"], reverse=True)


async def granted_pairs(session: AsyncSession, actor: User) -> set[tuple[uuid.UUID, RecordType]]:
    """(student, record type) pairs a staff member holds an active grant on, for record listings.
    Empty if Layer 1 is down: listings then show only the role scope."""
    try:
        grants = await list_grants(session, actor, user_id=actor.id)
    except ServiceError:
        return set()
    return {(g["student"]["id"], g["record_type"]) for g in grants if g["active"]}
