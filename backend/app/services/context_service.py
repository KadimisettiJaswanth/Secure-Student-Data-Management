"""Collects the context of a record request into the feature dict the risk engine scores.

Feature names match ml/README.md so the Part 8 model can be trained on the same fields.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AccessRequest, Device, LoginEvent, Record, User
from app.models.record import AccessDecision, Sensitivity
from app.models.user import UserRole
from app.services.auth_service import ClientContext

CAMPUS_UTC_OFFSET = timedelta(hours=5, minutes=30)  # working hours are judged in campus time
WORK_START_HOUR, WORK_END_HOUR = 8, 19  # 08:00-19:00, Monday to Saturday

SENSITIVITY_CODES = {Sensitivity.low: 0, Sensitivity.medium: 1, Sensitivity.high: 2}


def now_utc() -> datetime:
    """Kept separate so tests can pin the clock."""
    return datetime.now(timezone.utc)


async def _count(session: AsyncSession, query) -> int:
    return (await session.scalar(query)) or 0


async def build_features(session: AsyncSession, user: User, record: Record, ctx: ClientContext,
                         role_type_match: bool) -> dict:
    now = now_utc()
    local = now + CAMPUS_UTC_OFFSET
    hour_ago, day_ago, week_ago = now - timedelta(hours=1), now - timedelta(days=1), now - timedelta(days=7)

    # New device: this device was first seen in the last 24 h (or never, e.g. a stolen token
    # replayed elsewhere) AND the user has an older device. Signing in registers the device, so
    # "unknown" alone would miss an attacker who logged in; a brand-new user is not flagged.
    devices = list(await session.scalars(select(Device).where(Device.user_id == user.id)))
    current = next((d for d in devices if d.fingerprint == ctx.device_fingerprint), None)
    recently_new = current is None or current.first_seen >= day_ago
    has_older = any(d.fingerprint != ctx.device_fingerprint and d.first_seen < day_ago for d in devices)
    new_device = recently_new and has_older

    logins = list(await session.scalars(
        select(LoginEvent)
        .where(LoginEvent.user_id == user.id, LoginEvent.success.is_(True))
        .order_by(LoginEvent.created_at.desc())
        .limit(2)
    ))
    # The latest login is usually this session's, so also compare with the one before it
    location_changed = any(login.ip != ctx.ip for login in logins)
    # The latest login is usually this session; the one before tells how long the account sat unused
    previous_login = logins[1].created_at if len(logins) > 1 else None
    days_since_last_login = (now - previous_login).days if previous_login else 0

    failed_24h = await _count(session, select(func.count()).select_from(LoginEvent).where(
        LoginEvent.user_id == user.id, LoginEvent.success.is_(False), LoginEvent.created_at >= day_ago))

    mine = (AccessRequest.user_id == user.id) & (AccessRequest.action == "read")
    requests_1h = await _count(session, select(func.count()).select_from(AccessRequest).where(
        mine, AccessRequest.created_at >= hour_ago)) + 1  # include this request
    requests_week = await _count(session, select(func.count()).select_from(AccessRequest).where(
        mine, AccessRequest.created_at >= week_ago))
    hourly_avg = max(requests_week / (7 * 24), 1.0)

    students_1h = set(await session.scalars(
        select(distinct(Record.student_id)).join(AccessRequest, AccessRequest.record_id == Record.id)
        .where(mine, AccessRequest.created_at >= hour_ago)
    ))
    students_1h.add(record.student_id)

    denials_24h = await _count(session, select(func.count()).select_from(AccessRequest).where(
        AccessRequest.user_id == user.id, AccessRequest.decision == AccessDecision.deny,
        AccessRequest.created_at >= day_ago))

    off_hours = local.hour < WORK_START_HOUR or local.hour >= WORK_END_HOUR or local.weekday() == 6

    return {
        "new_device": new_device,
        "hour_of_day": local.hour,
        "off_hours": off_hours,
        "location_changed": location_changed,
        "failed_attempts_24h": failed_24h,
        "requests_last_1h": requests_1h,
        "request_ratio": round(requests_1h / hourly_avg, 2),
        "record_sensitivity": SENSITIVITY_CODES[record.sensitivity],
        "role_record_type_match": role_type_match,
        "distinct_students_1h": len(students_1h),
        "previous_denials_24h": denials_24h,
        "days_since_last_login": days_since_last_login,
        "role": user.role.value if isinstance(user.role, UserRole) else user.role,
    }
