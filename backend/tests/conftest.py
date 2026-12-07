"""Test fixtures.

Tests need the Postgres container running and migrations applied (alembic upgrade head).
Each test runs inside a transaction that is rolled back afterwards, so no data is kept.
"""
import uuid
from datetime import datetime, timezone

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings
from app.database import get_session
from app.main import app
from app.models import Record, Student, User
from app.models.record import RecordType, Sensitivity
from app.models.user import UserRole
from app.rate_limit import limiter
from app.services import chain_service, context_service, risk_service, token_service
from app.services.crypto_service import compute_chain_ref
from tests.fake_chain import FakeChain

limiter.enabled = False

# Wednesday 11:00 campus time, so "off-hours" never depends on when the tests run
PINNED_NOW = datetime(2026, 11, 4, 5, 30, tzinfo=timezone.utc)


@pytest_asyncio.fixture(autouse=True)
def chain(monkeypatch):
    """Every test gets a fresh in-memory chain, a pinned clock, and the rule-based risk scorer
    (so pipeline tests don't depend on a trained model; tests/test_risk_model.py tests the model)."""
    fake = FakeChain()
    chain_service.set_chain(fake)
    monkeypatch.setattr(context_service, "now_utc", lambda: PINNED_NOW)
    monkeypatch.setattr(risk_service, "load_model", lambda: None)
    yield fake
    chain_service.set_chain(None)


@pytest_asyncio.fixture
async def session():
    engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    async with engine.connect() as conn:
        outer = await conn.begin()
        # Commits inside the app become savepoints, so the outer rollback undoes everything
        db = AsyncSession(bind=conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
        yield db
        await db.close()
        await outer.rollback()
    await engine.dispose()


@pytest_asyncio.fixture
async def client(session):
    async def override_session():
        yield session

    app.dependency_overrides[get_session] = override_session
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
def dept():
    """A department name no seeded data uses, so counts in tests are predictable."""
    return f"T-{uuid.uuid4().hex[:8]}"


@pytest_asyncio.fixture
def make_user(session):
    async def _make(role: UserRole, department: str = "CSE", name: str | None = None) -> User:
        tag = uuid.uuid4().hex[:8]
        user = User(
            name=name or f"Test {role.value} {tag}",
            email=f"{role.value}-{tag}@tests.college.edu",
            role=role,
            department=department,
            password_hash="not-used",
        )
        session.add(user)
        await session.flush()
        user.chain_ref = compute_chain_ref(str(user.id))
        return user

    return _make


@pytest_asyncio.fixture
def make_student(session, make_user):
    async def _make(department: str, advisor: User | None = None, year: int = 1) -> Student:
        user = await make_user(UserRole.student, department)
        student = Student(
            user_id=user.id,
            roll_no=f"R{uuid.uuid4().hex[:10].upper()}",
            department=department,
            year=year,
            advisor_id=advisor.id if advisor else None,
        )
        session.add(student)
        await session.flush()
        return student

    return _make


@pytest_asyncio.fixture
def make_record(session):
    async def _make(student: Student, creator: User, record_type: RecordType) -> Record:
        record = Record(
            student_id=student.id,
            type=record_type,
            sensitivity=Sensitivity.medium,
            s3_key=f"records/{uuid.uuid4()}",
            ciphertext_sha256="0" * 64,
            wrapped_dek="secret-wrapped-key",
            nonce="secret-nonce",
            created_by=creator.id,
        )
        session.add(record)
        await session.flush()
        return record

    return _make


def auth(user: User) -> dict:
    """Headers for a signed-in user (MFA already completed)."""
    token = token_service.create_token(user.id, user.role.value, token_service.ACCESS, 15, mfa_level=1)
    return {"Authorization": f"Bearer {token}"}
