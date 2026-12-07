import uuid
from datetime import datetime, timezone

from sqlalchemy import func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import RefreshToken, User
from app.models.user import UserRole, UserStatus
from app.schemas.users import UserCreate, UserUpdate
from app.services.auth_service import hash_password
from app.services.chain_service import sync_identity_best_effort
from app.services.crypto_service import compute_chain_ref
from app.services.errors import ServiceError, not_found


async def list_users(
    session: AsyncSession,
    *,
    role: UserRole | None = None,
    department: str | None = None,
    status: UserStatus | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[User], int]:
    query = select(User)
    if role:
        query = query.where(User.role == role)
    if department:
        query = query.where(User.department == department)
    if status:
        query = query.where(User.status == status)
    if q:
        pattern = f"%{q.strip()}%"
        query = query.where(or_(User.name.ilike(pattern), User.email.ilike(pattern)))

    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.scalars(query.order_by(User.role, User.name).limit(limit).offset(offset))
    return list(rows), total


async def get_user(session: AsyncSession, user_id: uuid.UUID) -> User:
    user = await session.get(User, user_id)
    if user is None:
        raise not_found("User")
    return user


async def create_user(session: AsyncSession, data: UserCreate) -> User:
    email = data.email.lower()
    if await session.scalar(select(User.id).where(User.email == email)):
        raise ServiceError(409, "A user with this email already exists.")

    user = User(
        name=data.name.strip(),
        email=email,
        role=data.role,
        department=data.department.strip(),
        password_hash=hash_password(data.password),
    )
    session.add(user)
    await session.flush()  # assigns user.id
    user.chain_ref = compute_chain_ref(str(user.id))
    await sync_identity_best_effort(user)
    return user


async def _revoke_sessions(session: AsyncSession, user_id: uuid.UUID) -> None:
    await session.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=datetime.now(timezone.utc))
    )


async def update_user(session: AsyncSession, actor: User, user_id: uuid.UUID, data: UserUpdate) -> User:
    user = await get_user(session, user_id)
    changes = data.model_dump(exclude_unset=True)

    if user.id == actor.id and (
        ("role" in changes and changes["role"] != user.role)
        or ("status" in changes and changes["status"] != UserStatus.active)
    ):
        raise ServiceError(400, "You cannot change your own role or disable your own account.")

    if "role" in changes and changes["role"] != user.role and UserRole.student in (changes["role"], user.role):
        # Student accounts have a student profile; manage those through /students
        raise ServiceError(400, "Accounts cannot be switched to or from the student role.")

    for field, value in changes.items():
        setattr(user, field, value.strip() if isinstance(value, str) else value)

    if changes.get("status") in (UserStatus.disabled, UserStatus.locked):
        await _revoke_sessions(session, user.id)
    if "role" in changes or "department" in changes:
        await sync_identity_best_effort(user)  # Layer 1 checks use the registered role + department
    return user


async def reset_mfa(session: AsyncSession, user_id: uuid.UUID) -> User:
    """For a lost phone: the user enrols MFA again at next sign-in. Also clears a lockout."""
    user = await get_user(session, user_id)
    user.mfa_enabled = False
    user.mfa_secret_enc = None
    user.failed_attempts = 0
    user.locked_until = None
    await _revoke_sessions(session, user.id)
    return user
