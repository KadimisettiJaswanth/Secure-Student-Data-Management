import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, User
from app.services.errors import not_found


async def raise_alert(session: AsyncSession, *, kind: str, severity: str, message: str,
                      user_id: uuid.UUID | None = None, record_id: uuid.UUID | None = None,
                      details: dict | None = None, dedupe: bool = False) -> Alert | None:
    """Create an alert for the admin. With dedupe, skip it if the same kind of alert for the
    same record is still open (so the integrity job doesn't repeat itself every 10 minutes)."""
    if dedupe and record_id:
        open_alert = await session.scalar(select(Alert.id).where(
            Alert.kind == kind, Alert.record_id == record_id, Alert.resolved_at.is_(None)))
        if open_alert:
            return None
    alert = Alert(kind=kind, severity=severity, message=message[:500], user_id=user_id,
                  record_id=record_id, details=details)
    session.add(alert)
    return alert


async def list_alerts(session: AsyncSession, *, resolved: bool | None, limit: int, offset: int):
    query = select(Alert)
    if resolved is not None:
        query = query.where(Alert.resolved_at.is_not(None) if resolved else Alert.resolved_at.is_(None))
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.scalars(query.order_by(Alert.created_at.desc()).limit(limit).offset(offset))
    return list(rows), total


async def resolve(session: AsyncSession, actor: User, alert_id: uuid.UUID) -> Alert:
    alert = await session.get(Alert, alert_id)
    if alert is None:
        raise not_found("Alert")
    if alert.resolved_at is None:
        alert.resolved_at = datetime.now(timezone.utc)
        alert.resolved_by = actor.id
    return alert
