import os
import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import and_, func, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.chain_codes import ACTION_WRITE, AUDIT_DELETE, DECISION_CODES, REASON_MESSAGES, REASONS
from app.config import settings
from app.models import AccessRequest, Record, Student, User
from app.models.record import AccessDecision, RecordType, Sensitivity
from app.models.user import UserRole
from app.services import crypto_service, grant_service, policy_service, storage_service
from app.services.chain_service import dept_hash, ensure_identity, get_chain, record_ref
from app.services.errors import ServiceError, not_found
from app.services.student_service import student_scope

# Used by the upload API when no sensitivity is given
DEFAULT_SENSITIVITY = {
    RecordType.attendance: Sensitivity.low,
    RecordType.marks: Sensitivity.medium,
    RecordType.personal: Sensitivity.high,
}

# Which record types each role may upload. Mirrors the WRITE policies on Layer 1.
UPLOAD_TYPES: dict[UserRole, set[RecordType]] = {
    UserRole.admin: set(RecordType),
    UserRole.exam_cell: {RecordType.marks, RecordType.attendance},
}

# Allowed file types, decided by extension; the client's content type is not trusted
ALLOWED_FILES = {
    ".pdf": "application/pdf",
    ".csv": "text/csv",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".txt": "text/plain",
    ".json": "application/json",
}


async def _role_scope(actor: User):
    """Records the actor's role covers: their students (see student_scope) and the record types
    their role may read under the live Layer 1 policy."""
    types = await policy_service.visible_types(actor.role)
    return and_(student_scope(actor), Record.type.in_(types) if types is not None else true())


async def _scope(session: AsyncSession, actor: User):
    """Role scope plus records shared with the actor through an active Layer 1 grant."""
    scope = await _role_scope(actor)
    if actor.role in (UserRole.admin, UserRole.student):
        return scope
    shared = await grant_service.granted_pairs(session, actor)
    if not shared:
        return scope
    return or_(scope, *(and_(Record.student_id == sid, Record.type == rtype) for sid, rtype in shared))


def _query(scope):
    return (
        select(Record)
        .join(Record.student)
        .where(scope)
        .options(selectinload(Record.student).selectinload(Student.user))
    )


async def list_records(
    session: AsyncSession,
    actor: User,
    *,
    student_id: uuid.UUID | None = None,
    record_type: RecordType | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Record], int]:
    query = _query(await _scope(session, actor))
    if student_id:
        query = query.where(Record.student_id == student_id)
    if record_type:
        query = query.where(Record.type == record_type)

    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.scalars(
        query.order_by(Student.roll_no, Record.type, Record.version.desc()).limit(limit).offset(offset)
    )
    return list(rows), total


async def is_in_scope(session: AsyncSession, actor: User, record_id: uuid.UUID) -> bool:
    """Role scope only; the access pipeline checks grants on Layer 1 itself."""
    found = await session.scalar(
        select(Record.id).join(Record.student).where(await _role_scope(actor), Record.id == record_id)
    )
    return found is not None


async def get_record(session: AsyncSession, actor: User, record_id: uuid.UUID) -> Record:
    record = await session.scalar(_query(await _scope(session, actor)).where(Record.id == record_id))
    if record is None:
        raise not_found("Record")
    return record


async def update_sensitivity(session: AsyncSession, actor: User, record_id: uuid.UUID, sensitivity: Sensitivity) -> Record:
    record = await get_record(session, actor, record_id)
    record.sensitivity = sensitivity
    return record


# ------------------------------------------------------------------
# Encrypted files
# ------------------------------------------------------------------

def _log(session: AsyncSession, actor: User, record: Record, action: str, decision: AccessDecision,
         purpose: str, started: float, *, l1_check: bool = False, l2_tx_hash: str | None = None) -> None:
    """Write a non-read event (upload, erase) to access_requests. Reads are logged by the policy engine."""
    session.add(AccessRequest(
        user_id=actor.id,
        record_id=record.id,
        action=action,
        purpose=purpose[:1024],
        decision=decision,
        l1_check=l1_check,
        l2_tx_hash=l2_tx_hash,
        latency_ms=round((time.perf_counter() - started) * 1000, 2),
    ))


def _clean_filename(filename: str | None) -> tuple[str, str]:
    """Returns (safe file name, extension). Rejects file types that are not allowed."""
    name = os.path.basename((filename or "").replace("\\", "/")).strip()[:255]
    ext = os.path.splitext(name)[1].lower()
    if ext not in ALLOWED_FILES:
        allowed = ", ".join(sorted(ALLOWED_FILES))
        raise ServiceError(400, f"File type not allowed. Use one of: {allowed}.")
    return name, ext


async def upload_record(
    session: AsyncSession,
    actor: User,
    *,
    student_id: uuid.UUID,
    record_type: RecordType,
    sensitivity: Sensitivity | None,
    filename: str | None,
    content: bytes,
) -> Record:
    """Encrypt a file under a fresh data key and store only ciphertext. Each upload is a new version.

    Also: Layer 1 must allow WRITE, the ciphertext hash is committed to Layer 2, and the student
    gets a read grant on Layer 1 for their own record. If a chain is down nothing is stored.
    """
    started = time.perf_counter()
    if record_type not in UPLOAD_TYPES.get(actor.role, set()):
        raise ServiceError(403, f"Your role cannot upload {record_type.value} records.")
    if not content:
        raise ServiceError(400, "The file is empty.")
    if len(content) > settings.MAX_UPLOAD_MB * 1024 * 1024:
        raise ServiceError(413, f"The file is larger than {settings.MAX_UPLOAD_MB} MB.")
    name, ext = _clean_filename(filename)

    student = await session.scalar(
        select(Student).options(selectinload(Student.user)).where(Student.id == student_id)
    )
    if student is None:
        raise not_found("Student")

    chain = get_chain()
    rec_ref = record_ref(student_id, record_type)
    allowed, code = await chain.check_access(actor.chain_ref, rec_ref, record_type, dept_hash(student.department), ACTION_WRITE)
    if REASONS[code] == "identity_not_found":
        await ensure_identity(actor)
        allowed, code = await chain.check_access(actor.chain_ref, rec_ref, record_type, dept_hash(student.department), ACTION_WRITE)
    if not allowed:
        raise ServiceError(403, f"Upload denied by Layer 1: {REASON_MESSAGES.get(REASONS[code], REASONS[code])}.")

    latest = await session.scalar(
        select(func.max(Record.version)).where(Record.student_id == student_id, Record.type == record_type)
    )
    version = (latest or 0) + 1

    # Layer 2 is append-only: if the database was reset (or rows deleted) while the chain kept
    # its commitments, skip versions that are already taken on-chain
    while await chain.get_commitment(rec_ref, version) is not None:
        version += 1

    record_id = uuid.uuid4()
    encrypted = crypto_service.encrypt_record(
        content, crypto_service.record_aad(record_id, student_id, version)
    )
    s3_key = storage_service.new_object_key()
    await storage_service.put_object(s3_key, encrypted.ciphertext)
    try:
        commit_tx = await chain.commit_record(rec_ref, version, encrypted.ciphertext_sha256)
        await grant_service.ensure_owner_grant(student, record_type)
    except Exception:
        await storage_service.delete_object(s3_key)
        raise

    record = Record(
        id=record_id,
        student_id=student_id,
        type=record_type,
        sensitivity=sensitivity or DEFAULT_SENSITIVITY[record_type],
        s3_key=s3_key,
        ciphertext_sha256=encrypted.ciphertext_sha256,
        wrapped_dek=crypto_service.b64(encrypted.wrapped_dek),
        nonce=crypto_service.b64(encrypted.nonce),
        version=version,
        filename=name,
        content_type=ALLOWED_FILES[ext],
        size_bytes=len(content),
        created_by=actor.id,
        l2_commit_tx=commit_tx.tx_hash,
    )
    record.student = student
    session.add(record)
    try:
        await session.flush()
    except Exception:
        # Don't leave an orphaned blob behind if the database insert fails
        await storage_service.delete_object(s3_key)
        raise
    _log(session, actor, record, "write", AccessDecision.allow, f"upload v{version}", started,
         l1_check=True, l2_tx_hash=commit_tx.tx_hash)
    return record


async def shred_record(session: AsyncSession, actor: User, record_id: uuid.UUID, reason: str) -> Record:
    """Crypto-shred (GDPR erasure): delete the wrapped key and the stored object.

    The metadata row stays so the access history still refers to it, but the content can
    never be recovered, not even from a backup of the bucket, because the key is gone.
    """
    started = time.perf_counter()
    record = await get_record(session, actor, record_id)
    if record.shredded_at is not None:
        raise ServiceError(409, "This record is already deleted.")

    # Layer 2 entry first: if the audit chain is down, nothing is erased
    request_id = uuid.uuid4()
    tx = await get_chain().log_access(
        request_id, actor.chain_ref, record_ref(record.student_id, record.type),
        AUDIT_DELETE, DECISION_CODES["allow"], 0,
    )
    record.wrapped_dek = None
    record.shredded_at = datetime.now(timezone.utc)
    await storage_service.delete_object(record.s3_key)
    _log(session, actor, record, "delete", AccessDecision.allow, f"crypto-shred: {reason}", started, l2_tx_hash=tx.tx_hash)
    return record
