import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_roles
from app.database import get_session
from app.models import User
from app.models.user import UserRole, UserStatus
from app.schemas.common import Page
from app.schemas.users import UserAdminOut, UserCreate, UserUpdate
from app.services import user_service

router = APIRouter(prefix="/users", tags=["Users"])

admin_only = require_roles(UserRole.admin)


@router.get("", response_model=Page[UserAdminOut])
async def list_users(
    role: UserRole | None = None,
    department: str | None = None,
    status: UserStatus | None = None,
    q: str | None = Query(default=None, description="Search name or email"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    items, total = await user_service.list_users(
        session, role=role, department=department, status=status, q=q, limit=limit, offset=offset
    )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.post("", response_model=UserAdminOut, status_code=201)
async def create_user(
    body: UserCreate,
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    """Create a staff account. Students are created through POST /students."""
    return await user_service.create_user(session, body)


@router.get("/{user_id}", response_model=UserAdminOut)
async def get_user(
    user_id: uuid.UUID,
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    return await user_service.get_user(session, user_id)


@router.patch("/{user_id}", response_model=UserAdminOut)
async def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    actor: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    """Change name, role, department or status. Disabling a user ends their sessions at once."""
    return await user_service.update_user(session, actor, user_id, body)


@router.post("/{user_id}/reset-mfa", response_model=UserAdminOut)
async def reset_mfa(
    user_id: uuid.UUID,
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    """For a lost phone: the user sets up MFA again at next sign-in. Also clears a lockout."""
    return await user_service.reset_mfa(session, user_id)
