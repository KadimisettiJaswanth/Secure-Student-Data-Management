import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.database import get_session
from app.models import User
from app.models.user import UserRole
from app.schemas.common import Page
from app.schemas.students import StudentCreate, StudentOut, StudentUpdate
from app.services import student_service
from app.services.student_service import to_out

router = APIRouter(prefix="/students", tags=["Students"])

admin_only = require_roles(UserRole.admin)


@router.get("", response_model=Page[StudentOut])
async def list_students(
    department: str | None = None,
    year: int | None = Query(default=None, ge=1, le=6),
    q: str | None = Query(default=None, description="Search name or roll number"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Admin and exam cell see everyone, faculty their department, advisors their advisees,
    students only themselves."""
    items, total = await student_service.list_students(
        session, actor, department=department, year=year, q=q, limit=limit, offset=offset
    )
    return {"items": [to_out(s) for s in items], "total": total, "limit": limit, "offset": offset}


@router.post("", response_model=StudentOut, status_code=201)
async def create_student(
    body: StudentCreate,
    _: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    """Create the student's login account and profile together."""
    return to_out(await student_service.create_student(session, body))


@router.get("/me", response_model=StudentOut)
async def my_profile(
    actor: User = Depends(require_roles(UserRole.student)),
    session: AsyncSession = Depends(get_session),
):
    return to_out(await student_service.get_own_profile(session, actor))


@router.get("/{student_id}", response_model=StudentOut)
async def get_student(
    student_id: uuid.UUID,
    actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    return to_out(await student_service.get_student(session, actor, student_id))


@router.patch("/{student_id}", response_model=StudentOut)
async def update_student(
    student_id: uuid.UUID,
    body: StudentUpdate,
    actor: User = Depends(admin_only),
    session: AsyncSession = Depends(get_session),
):
    return to_out(await student_service.update_student(session, actor, student_id, body))
