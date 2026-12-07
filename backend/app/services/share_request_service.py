"""Access requests: a staff member asks a student for access to one type of their records and
says why. The student approves (a time-limited grant is written to Layer 1) or declines.

The purpose is kept with the request, so the student sees why someone wanted their data, and
the grant it produced can be revoked later from the student's sharing list.
"""
import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import ShareRequest, Student, User
from app.models.record import RecordType
from app.models.user import UserRole
from app.services import grant_service, policy_service
from app.services.errors import ServiceError, not_found
from app.services.student_service import student_scope

REQUESTER_ROLES = (UserRole.faculty, UserRole.advisor, UserRole.exam_cell)
MIN_PURPOSE = 10


def _query():
    return select(ShareRequest).options(
        selectinload(ShareRequest.requester),
        selectinload(ShareRequest.student).selectinload(Student.user),
    )


def to_out(row: ShareRequest) -> dict:
    return {
        "id": row.id, "status": row.status, "record_type": row.record_type, "purpose": row.purpose,
        "duration_hours": row.duration_hours, "created_at": row.created_at, "decided_at": row.decided_at,
        "grant_id": row.grant_id, "grant_tx": row.grant_tx,
        "requester": {"id": row.requester.id, "name": row.requester.name, "role": row.requester.role.value,
                      "department": row.requester.department},
        "student": {"id": row.student.id, "name": row.student.user.name, "roll_no": row.student.roll_no},
    }


async def _own_student(session: AsyncSession, actor: User) -> Student | None:
    return await session.scalar(select(Student).where(Student.user_id == actor.id))


async def create(session: AsyncSession, actor: User, *, roll_no: str, record_type: RecordType,
                 purpose: str, duration_hours: int) -> ShareRequest:
    if actor.role == UserRole.admin:
        raise ServiceError(400, "Administrators can grant access directly; no request is needed.")
    if actor.role not in REQUESTER_ROLES:
        raise ServiceError(403, "Only staff can request access to a student's records.")
    purpose = " ".join(purpose.split())
    if len(purpose) < MIN_PURPOSE:
        raise ServiceError(400, f"Describe the purpose in at least {MIN_PURPOSE} characters.")

    student = await session.scalar(select(Student).where(func.upper(Student.roll_no) == roll_no.strip().upper()))
    if student is None:
        raise ServiceError(404, "No student has that roll number.")

    in_role_scope = await session.scalar(select(Student.id).where(Student.id == student.id, student_scope(actor)))
    types = await policy_service.visible_types(actor.role)
    if in_role_scope and types is not None and record_type in types:
        raise ServiceError(400, "Your role already lets you open these records; no request is needed.")
    if (student.id, record_type) in await grant_service.granted_pairs(session, actor):
        raise ServiceError(400, "You already have access to these records through an earlier approval.")

    duplicate = await session.scalar(select(ShareRequest.id).where(
        ShareRequest.requester_id == actor.id, ShareRequest.student_id == student.id,
        ShareRequest.record_type == record_type, ShareRequest.status == "pending"))
    if duplicate:
        raise ServiceError(409, "You already have a pending request for these records.")

    row = ShareRequest(requester_id=actor.id, student_id=student.id, record_type=record_type,
                       purpose=purpose, duration_hours=duration_hours)
    session.add(row)
    await session.flush()
    return await session.scalar(_query().where(ShareRequest.id == row.id))


async def list_requests(session: AsyncSession, actor: User, *, status: str | None) -> list[ShareRequest]:
    """Students see requests for their records, staff the requests they made, admins all."""
    query = _query()
    if actor.role == UserRole.student:
        own = await _own_student(session, actor)
        if own is None:
            return []
        query = query.where(ShareRequest.student_id == own.id)
    elif actor.role != UserRole.admin:
        query = query.where(ShareRequest.requester_id == actor.id)
    if status:
        query = query.where(ShareRequest.status == status)
    return list(await session.scalars(query.order_by(ShareRequest.created_at.desc()).limit(200)))


async def _pending(session: AsyncSession, request_id: uuid.UUID) -> ShareRequest:
    row = await session.scalar(_query().where(ShareRequest.id == request_id))
    if row is None:
        raise not_found("Request")
    if row.status != "pending":
        raise ServiceError(409, f"This request was already {row.status}.")
    return row


async def _owned_pending(session: AsyncSession, actor: User, request_id: uuid.UUID) -> ShareRequest:
    row = await _pending(session, request_id)
    own = await _own_student(session, actor)
    if own is None or own.id != row.student_id:
        raise not_found("Request")
    return row


async def approve(session: AsyncSession, actor: User, request_id: uuid.UUID) -> ShareRequest:
    row = await _owned_pending(session, actor, request_id)
    grant = await grant_service.create_grant(
        session, actor, grantee_id=row.requester_id, student_id=row.student_id,
        record_type=row.record_type, expires_in_hours=row.duration_hours,
    )
    row.status, row.decided_at = "approved", datetime.now(timezone.utc)
    row.grant_id, row.grant_tx = grant["grant_id"], grant["tx_hash"]
    return row


async def decline(session: AsyncSession, actor: User, request_id: uuid.UUID) -> ShareRequest:
    row = await _owned_pending(session, actor, request_id)
    row.status, row.decided_at = "declined", datetime.now(timezone.utc)
    return row


async def cancel(session: AsyncSession, actor: User, request_id: uuid.UUID) -> ShareRequest:
    row = await _pending(session, request_id)
    if row.requester_id != actor.id:
        raise not_found("Request")
    row.status, row.decided_at = "cancelled", datetime.now(timezone.utc)
    return row
