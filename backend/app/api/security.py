import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.database import get_session
from app.models import User
from app.models.user import UserRole
from app.schemas.common import Page
from app.schemas.security import (
    AlertOut, AuditBatchOut, AuditEntryOut, AuditVerifyOut, GrantCreate, GrantOut, IntegrityRun, RevokeOut,
)
from app.services import alert_service, audit_service, grant_service, integrity_service, stats_service
from app.services.errors import not_found

admin_only = require_roles(UserRole.admin)

grants = APIRouter(prefix="/grants", tags=["Grants (Layer 1)"])


@grants.post("", response_model=GrantOut, status_code=201)
async def create_grant(
    body: GrantCreate,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Give someone time-limited read access to one student's records of one type, written to
    Layer 1. Admins can grant for any student; students only for their own records."""
    return await grant_service.create_grant(
        session, actor, grantee_id=body.user_id, student_id=body.student_id,
        record_type=body.record_type, expires_in_hours=body.expires_in_hours,
    )


@grants.get("", response_model=list[GrantOut])
async def list_grants(
    student_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Read from Layer 1 events. Students see grants on their own records; staff see grants given
    to them; admins can filter by student or grantee."""
    return await grant_service.list_grants(session, actor, student_id=student_id, user_id=user_id)


@grants.delete("/{grant_id}", response_model=RevokeOut)
async def revoke_grant(
    grant_id: int,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Revoke on Layer 1; it takes effect on the very next request."""
    return await grant_service.revoke_grant(session, actor, grant_id)


security = APIRouter(tags=["Security"])


@security.get("/alerts", response_model=Page[AlertOut])
async def list_alerts(
    resolved: bool | None = Query(default=False, description="false = open alerts, true = resolved, empty = all"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    items, total = await alert_service.list_alerts(session, resolved=resolved, limit=limit, offset=offset)
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@security.post("/alerts/{alert_id}/resolve", response_model=AlertOut)
async def resolve_alert(
    alert_id: uuid.UUID,
    actor: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    return await alert_service.resolve(session, actor, alert_id)


@security.get("/security/stats")
async def security_stats(
    days: int = Query(default=14, ge=1, le=90),
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    """Charts for the security centre: decisions per day and per role, the risk distribution,
    the most common risk reasons, latency and how entries reached Layer 2."""
    return await stats_service.security_stats(session, days)


@security.get("/integrity", response_model=IntegrityRun | None)
async def last_integrity_run(_: User = Depends(admin_only)):
    """Result of the latest background integrity check (null until the first run)."""
    return integrity_service.last_run


@security.post("/integrity/run", response_model=IntegrityRun)
async def run_integrity_now(_: User = Depends(admin_only)):
    """Re-hash every stored file against Layer 2 now instead of waiting for the schedule."""
    return await integrity_service.run_check()


audit = APIRouter(prefix="/audit", tags=["Audit (Layer 2)"])


def _entry(row) -> dict:
    record = row.record
    return {
        "id": row.id, "created_at": row.created_at, "user_name": row.user.name, "user_role": row.user.role.value,
        "record_id": record.id, "record_label": f"{record.type.value} v{record.version} of {record.student.roll_no}",
        "action": row.action, "decision": row.decision.value, "risk_score": row.risk_score,
        "l1_reason": row.l1_reason, "purpose": row.purpose, "l2_mode": row.l2_mode,
        "l2_tx_hash": row.l2_tx_hash, "latency_ms": row.latency_ms,
    }


@audit.get("/entries", response_model=Page[AuditEntryOut])
async def list_audit_entries(
    mode: str | None = Query(default=None, pattern="^(individual|pending|batched)$"),
    decision: str | None = Query(default=None, pattern="^(allow|step_up|deny)$"),
    user_id: uuid.UUID | None = None,
    record_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    """Every access and how it reached Layer 2: individually, pending in a batch, or anchored in a batch."""
    rows, total = await audit_service.list_entries(
        session, mode=mode, decision=decision, user_id=user_id, record_id=record_id, limit=limit, offset=offset)
    return {"items": [_entry(r) for r in rows], "total": total, "limit": limit, "offset": offset}


@audit.get("/entries/{request_id}/verify", response_model=AuditVerifyOut)
async def verify_audit_entry(
    request_id: uuid.UUID,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Batched entries: re-hash the row and check its Merkle proof on-chain (verifyBatchEntry).
    Individual entries: compare the row with the entry stored by logAccess.
    Admins can verify any entry; students the entries about their own records."""
    if actor.role != UserRole.admin and not await audit_service.is_about_own_record(session, actor, request_id):
        raise not_found("Audit entry")
    return await audit_service.verify_entry(session, request_id)


@audit.get("/batches", response_model=list[AuditBatchOut])
async def list_audit_batches(
    limit: int = Query(default=20, ge=1, le=200),
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    return await audit_service.list_batches(session, limit)


@audit.post("/batches/flush", response_model=AuditBatchOut | None)
async def anchor_now(
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    """Anchor all pending entries now instead of waiting for the batch size or the time limit."""
    return await audit_service.flush(session, force=True)
