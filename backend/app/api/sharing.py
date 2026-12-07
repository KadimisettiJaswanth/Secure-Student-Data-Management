import uuid

from fastapi import APIRouter, Depends, Header, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.chain_codes import REASON_MESSAGES
from app.database import get_session
from app.models import Student, User
from app.models.record import RecordType
from app.models.user import UserRole, UserStatus
from app.schemas.common import Page
from app.schemas.security import (
    DirectoryUser, MyAccessEntry, PolicyOut, PolicyUpdate, ShareRequestCreate, ShareRequestOut,
)
from app.services import audit_service, policy_engine, policy_service, share_request_service
from app.services.errors import ServiceError

# ------------------------------------------------------------------
# Access requests (staff ask, the student decides)
# ------------------------------------------------------------------

share_requests = APIRouter(prefix="/share-requests", tags=["Access requests"])


@share_requests.post("", response_model=ShareRequestOut, status_code=201)
async def create_share_request(
    body: ShareRequestCreate,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Staff ask a student for access to one type of their records, stating the purpose."""
    row = await share_request_service.create(
        session, actor, roll_no=body.roll_no, record_type=body.record_type,
        purpose=body.purpose, duration_hours=body.duration_hours,
    )
    return share_request_service.to_out(row)


@share_requests.get("", response_model=list[ShareRequestOut])
async def list_share_requests(
    status: str | None = Query(default=None, pattern="^(pending|approved|declined|cancelled)$"),
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Students: requests for their records. Staff: requests they made. Admins: all."""
    rows = await share_request_service.list_requests(session, actor, status=status)
    return [share_request_service.to_out(r) for r in rows]


@share_requests.post("/{request_id}/approve", response_model=ShareRequestOut)
async def approve_share_request(
    request_id: uuid.UUID,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """The student approves: a time-limited read grant is written to Layer 1."""
    return share_request_service.to_out(await share_request_service.approve(session, actor, request_id))


@share_requests.post("/{request_id}/decline", response_model=ShareRequestOut)
async def decline_share_request(
    request_id: uuid.UUID,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    return share_request_service.to_out(await share_request_service.decline(session, actor, request_id))


@share_requests.post("/{request_id}/cancel", response_model=ShareRequestOut)
async def cancel_share_request(
    request_id: uuid.UUID,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """The requester withdraws a pending request."""
    return share_request_service.to_out(await share_request_service.cancel(session, actor, request_id))


# ------------------------------------------------------------------
# For students: who accessed my data, and whom can I share with
# ------------------------------------------------------------------

me = APIRouter(prefix="/me", tags=["My data"])

NOTES = {"high risk": "the request looked too risky", "after step-up": "confirmed with a 2-step code"}


def _explain(row) -> tuple[str | None, str | None]:
    """Split the stored purpose into what the requester wrote and the pipeline's note, in plain words."""
    if row.action == "write":
        return None, None
    if row.action == "delete":
        return None, (row.purpose or "").replace("crypto-shred: ", "erased: ") or None
    *stated, last = (row.purpose or "").split(" | ")
    if last.startswith("layer 1: "):
        reason = last.removeprefix("layer 1: ")
        note = REASON_MESSAGES.get(reason, "this person is not responsible for your records"
                                   if reason == "out_of_scope" else reason)
    elif last.startswith("integrity: "):
        note = "the stored file failed its integrity check, so it was not shown"
    elif last in NOTES:
        note = NOTES[last]
    else:
        return row.purpose, None
    return " | ".join(stated) or None, note


@me.get("/access-log", response_model=Page[MyAccessEntry])
async def my_access_log(
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    actor: User = Depends(require_roles(UserRole.student)),
    session: AsyncSession = Depends(get_session),
):
    """Every request for one of my records: who, when, why, the decision, and its Layer 2 entry.
    Each entry can be checked against Layer 2 with GET /audit/entries/{id}/verify."""
    student = await session.scalar(select(Student).where(Student.user_id == actor.id))
    if student is None:
        return {"items": [], "total": 0, "limit": limit, "offset": offset}
    rows, total = await audit_service.list_entries(session, student_id=student.id, limit=limit, offset=offset)
    items = [{
        **dict(zip(("purpose", "note"), _explain(r))),
        "id": r.id, "created_at": r.created_at, "user_name": r.user.name, "user_role": r.user.role.value,
        "is_me": r.user_id == actor.id, "record_type": r.record.type,
        "record_label": f"{r.record.type.value} v{r.record.version}", "action": r.action,
        "decision": r.decision.value, "l2_mode": r.l2_mode, "l2_tx_hash": r.l2_tx_hash,
    } for r in rows]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


directory = APIRouter(prefix="/directory", tags=["My data"])


@directory.get("/staff", response_model=list[DirectoryUser])
async def search_staff(
    q: str = Query(min_length=2, max_length=100, description="Part of a name or department"),
    _: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Find a staff member to share records with. Only names, roles and departments are shown."""
    pattern = f"%{q.strip()}%"
    rows = await session.scalars(
        select(User).where(
            User.role.in_([UserRole.faculty, UserRole.advisor, UserRole.exam_cell]),
            User.status == UserStatus.active,
            or_(User.name.ilike(pattern), User.department.ilike(pattern)),
        ).order_by(func.lower(User.name)).limit(10)
    )
    return [{"id": u.id, "name": u.name, "role": u.role.value, "department": u.department} for u in rows]


# ------------------------------------------------------------------
# Role policies on Layer 1
# ------------------------------------------------------------------

policies = APIRouter(prefix="/policies", tags=["Policies (Layer 1)"])


@policies.get("", response_model=list[PolicyOut])
async def list_policies(_: User = Depends(get_current_user)):
    """The live role policies, read from the Layer 1 contract."""
    return await policy_service.list_policies()


@policies.put("/{role}/{record_type}", response_model=PolicyOut)
async def update_policy(
    role: UserRole,
    record_type: RecordType,
    body: PolicyUpdate,
    x_step_up_token: str | None = Header(default=None),
    actor: User = Depends(require_roles(UserRole.admin)),
    session: AsyncSession = Depends(get_session),
):
    """Change which actions a role has on a record type, on Layer 1. A sensitive action, so it
    needs a fresh 2-step code."""
    if not policy_engine.valid_step_up(x_step_up_token, actor):
        raise ServiceError(401, "step_up_required", {
            "risk_score": None, "reasons": ["changing an access policy affects every user with this role"]})
    return await policy_service.update_policy(
        session, actor, role=role, record_type=record_type,
        actions=body.actions,
    )
