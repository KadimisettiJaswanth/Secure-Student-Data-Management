import uuid

from sqlalchemy import func, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models import Student, User
from app.models.user import UserRole
from app.schemas.students import StudentCreate, StudentUpdate
from app.schemas.users import UserCreate
from app.services import user_service
from app.services.chain_service import sync_identity_best_effort
from app.services.errors import ServiceError, not_found


def student_scope(actor: User):
    """Which students a user may look up.

      admin, exam cell  all students
      faculty           students in their own department
      advisor           their own advisees
      student           only themselves

    This only filters lists and lookups. Opening a record's contents still goes through
    the full access pipeline (Layer 1 check + risk score) in Part 7.
    """
    if actor.role in (UserRole.admin, UserRole.exam_cell):
        return true()
    if actor.role == UserRole.faculty:
        return Student.department == actor.department
    if actor.role == UserRole.advisor:
        return Student.advisor_id == actor.id
    return Student.user_id == actor.id


def to_out(student: Student) -> dict:
    return {
        "id": student.id,
        "user_id": student.user_id,
        "name": student.user.name,
        "email": student.user.email,
        "roll_no": student.roll_no,
        "department": student.department,
        "year": student.year,
        "advisor_id": student.advisor_id,
        "advisor_name": student.advisor.name if student.advisor else None,
    }


def _with_people(query):
    return query.options(selectinload(Student.user), selectinload(Student.advisor))


async def list_students(
    session: AsyncSession,
    actor: User,
    *,
    department: str | None = None,
    year: int | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Student], int]:
    query = select(Student).join(Student.user).where(student_scope(actor))
    if department:
        query = query.where(Student.department == department)
    if year:
        query = query.where(Student.year == year)
    if q:
        pattern = f"%{q.strip()}%"
        query = query.where(or_(User.name.ilike(pattern), Student.roll_no.ilike(pattern)))

    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.scalars(_with_people(query).order_by(Student.roll_no).limit(limit).offset(offset))
    return list(rows), total


async def get_student(session: AsyncSession, actor: User, student_id: uuid.UUID) -> Student:
    # Out-of-scope students look the same as missing ones, so IDs can't be probed
    student = await session.scalar(
        _with_people(select(Student)).where(Student.id == student_id, student_scope(actor))
    )
    if student is None:
        raise not_found("Student")
    return student


async def get_own_profile(session: AsyncSession, actor: User) -> Student:
    student = await session.scalar(_with_people(select(Student)).where(Student.user_id == actor.id))
    if student is None:
        raise not_found("Student profile")
    return student


async def _check_advisor(session: AsyncSession, advisor_id: uuid.UUID | None) -> None:
    if advisor_id is None:
        return
    advisor = await session.get(User, advisor_id)
    if advisor is None or advisor.role != UserRole.advisor:
        raise ServiceError(400, "advisor_id must belong to a user with the advisor role.")


async def _check_roll_no(session: AsyncSession, roll_no: str, exclude_id: uuid.UUID | None = None) -> None:
    query = select(Student.id).where(Student.roll_no == roll_no)
    if exclude_id:
        query = query.where(Student.id != exclude_id)
    if await session.scalar(query):
        raise ServiceError(409, "A student with this roll number already exists.")


async def create_student(session: AsyncSession, data: StudentCreate) -> Student:
    roll_no = data.roll_no.strip().upper()
    await _check_roll_no(session, roll_no)
    await _check_advisor(session, data.advisor_id)

    user = await user_service.create_user(session, UserCreate(
        name=data.name,
        email=data.email,
        role=UserRole.student,
        department=data.department,
        password=data.password,
    ))
    student = Student(
        user_id=user.id,
        roll_no=roll_no,
        department=user.department,
        year=data.year,
        advisor_id=data.advisor_id,
    )
    session.add(student)
    await session.flush()
    return await get_own_profile(session, user)


async def update_student(session: AsyncSession, actor: User, student_id: uuid.UUID, data: StudentUpdate) -> Student:
    student = await get_student(session, actor, student_id)
    changes = data.model_dump(exclude_unset=True)

    if "roll_no" in changes:
        changes["roll_no"] = changes["roll_no"].strip().upper()
        await _check_roll_no(session, changes["roll_no"], exclude_id=student.id)
    if "advisor_id" in changes:
        await _check_advisor(session, changes["advisor_id"])
    if "department" in changes:
        # The account's department drives the ABAC check on Layer 1, so keep both in sync
        changes["department"] = changes["department"].strip()
        student.user.department = changes["department"]
        await sync_identity_best_effort(student.user)

    for field, value in changes.items():
        setattr(student, field, value)
    await session.flush()
    await session.refresh(student, ["advisor"])
    return student
