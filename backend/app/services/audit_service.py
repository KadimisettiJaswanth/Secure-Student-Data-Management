"""Layer 2 audit trail: individual entries, Merkle batching and verification.

Allowed reads of low-sensitivity records are not sent to Layer 2 one by one. They are stored as
"pending" with a leaf hash and anchored in batches: when AUDIT_BATCH_SIZE are waiting or the
oldest has waited AUDIT_BATCH_MAX_WAIT_SECONDS, one anchorBatch(root, count) transaction covers
them all, and each entry keeps its Merkle proof. Everything else (denials, step-ups, tampering,
medium/high-sensitivity reads, uploads, erasures) is still logged individually and immediately.

Pending entries live in Postgres, so a crash or a Layer 2 outage only delays anchoring.

Verification recomputes the leaf from the database row as it is now. If anyone edited the
logged entry (who, which record, decision, risk, time), it no longer matches what was anchored.
"""
import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.chain_codes import ACTION_READ, AUDIT_DELETE, DECISION_CODES, RISK_BUCKET_CODES
from app.config import settings
from app.database import async_session
from app.models import AccessRequest, AuditBatch, Record, Student
from app.models.record import AccessDecision, Sensitivity
from app.services import merkle
from app.services.chain_service import get_chain, record_ref, request_ref
from app.services.errors import ServiceError, not_found

logger = logging.getLogger("app.audit")

BATCHED_SENSITIVITY = {Sensitivity.low}
LEAF_TYPES = ["bytes32", "bytes32", "bytes32", "uint8", "uint8", "uint8", "uint256"]
ACTION_CODES = {"read": ACTION_READ, "delete": AUDIT_DELETE}
_flush_lock = asyncio.Lock()


def batching_enabled() -> bool:
    return settings.AUDIT_BATCH_SIZE > 0


def should_batch(decision: str, risk_bucket: str, stepped_up: bool, record: Record) -> bool:
    """Only routine reads: allowed, low risk, no step-up needed, low-sensitivity record."""
    return (batching_enabled() and decision == "allow" and risk_bucket == "low" and not stepped_up
            and record.sensitivity in BATCHED_SENSITIVITY)


def compute_leaf(row: AccessRequest, subject_ref: str, rec_ref: str) -> str:
    """The leaf commits to every field of the log entry, including the time to the second."""
    return merkle.leaf_hash(LEAF_TYPES, [
        request_ref(row.id), subject_ref, rec_ref,
        ACTION_CODES.get(row.action, ACTION_READ), DECISION_CODES[AccessDecision(row.decision).value],
        RISK_BUCKET_CODES["low"], int(row.created_at.timestamp()),  # only low-risk reads are batched
    ])


# ------------------------------------------------------------------
# Anchoring
# ------------------------------------------------------------------

async def flush(session: AsyncSession | None = None, *, force: bool = False) -> AuditBatch | None:
    """Anchor pending entries if there are enough (or they waited long enough, or force=True)."""
    if session is None:
        async with async_session() as own:
            return await flush(own, force=force)
    async with _flush_lock:
        pending = list(await session.scalars(
            select(AccessRequest).where(AccessRequest.l2_mode == "pending")
            .order_by(AccessRequest.created_at, AccessRequest.id)
        ))
        if not pending:
            return None
        oldest_wait = datetime.now(timezone.utc) - pending[0].created_at
        due = len(pending) >= settings.AUDIT_BATCH_SIZE or oldest_wait >= timedelta(
            seconds=settings.AUDIT_BATCH_MAX_WAIT_SECONDS)
        if not (force or due):
            return None

        levels = merkle.build([row.leaf_hash for row in pending])
        root = merkle.root(levels)
        chain_batch_id, tx = await get_chain().anchor_batch(root, len(pending))
        batch = AuditBatch(chain_batch_id=chain_batch_id, merkle_root=root, count=len(pending),
                           tx_hash=tx.tx_hash, gas_used=tx.gas_used)
        session.add(batch)
        await session.flush()
        for index, row in enumerate(pending):
            row.l2_mode = "batched"
            row.batch_id = batch.id
            row.l2_tx_hash = tx.tx_hash
            row.merkle_proof = merkle.proof(levels, index)
        await session.commit()
        logger.info("Anchored %d audit entries as Layer 2 batch %d (%s)", len(pending), chain_batch_id, tx.tx_hash)
        return batch


async def run_forever() -> None:
    while True:
        await asyncio.sleep(15)
        try:
            await flush()
        except ServiceError as exc:  # Layer 2 down: entries stay pending and are retried
            logger.warning("Audit batch not anchored yet: %s", exc.detail)
        except Exception:
            logger.exception("Audit batching crashed")


# ------------------------------------------------------------------
# Listing and verification (audit explorer)
# ------------------------------------------------------------------

async def list_entries(session: AsyncSession, *, mode: str | None = None, decision: str | None = None,
                       user_id: uuid.UUID | None = None, record_id: uuid.UUID | None = None,
                       student_id: uuid.UUID | None = None, limit: int = 50, offset: int = 0):
    query = select(AccessRequest).options(
        selectinload(AccessRequest.user), selectinload(AccessRequest.record).selectinload(Record.student))
    if mode:
        query = query.where(AccessRequest.l2_mode == mode)
    if decision:
        query = query.where(AccessRequest.decision == decision)
    if user_id:
        query = query.where(AccessRequest.user_id == user_id)
    if record_id:
        query = query.where(AccessRequest.record_id == record_id)
    if student_id:
        query = query.where(AccessRequest.record.has(Record.student_id == student_id))
    total = await session.scalar(select(func.count()).select_from(query.subquery()))
    rows = await session.scalars(query.order_by(AccessRequest.created_at.desc()).limit(limit).offset(offset))
    return list(rows), total


async def is_about_own_record(session: AsyncSession, actor, request_id: uuid.UUID) -> bool:
    """True if the entry concerns one of the actor's own records (students verifying their log)."""
    found = await session.scalar(
        select(AccessRequest.id).join(Record, AccessRequest.record_id == Record.id)
        .join(Student, Record.student_id == Student.id)
        .where(AccessRequest.id == request_id, Student.user_id == actor.id))
    return found is not None


async def list_batches(session: AsyncSession, limit: int) -> list[AuditBatch]:
    return list(await session.scalars(select(AuditBatch).order_by(AuditBatch.anchored_at.desc()).limit(limit)))


async def verify_entry(session: AsyncSession, request_id: uuid.UUID) -> dict:
    row = await session.scalar(
        select(AccessRequest).options(selectinload(AccessRequest.user), selectinload(AccessRequest.record))
        .where(AccessRequest.id == request_id))
    if row is None:
        raise not_found("Audit entry")
    chain = get_chain()
    subject = row.user.chain_ref
    rec_ref = record_ref(row.record.student_id, row.record.type)
    result = {"request_id": row.id, "mode": row.l2_mode, "l2_tx_hash": row.l2_tx_hash}

    if row.l2_mode == "pending":
        return result | {"verified": None, "explanation": "Waiting for the next Merkle batch; not on Layer 2 yet."}

    if row.l2_mode == "batched":
        batch = await session.get(AuditBatch, row.batch_id)
        leaf_now = compute_leaf(row, subject, rec_ref)
        unchanged = leaf_now == row.leaf_hash
        on_chain = await chain.verify_batch_entry(batch.chain_batch_id, leaf_now, row.merkle_proof)
        return result | {
            "verified": unchanged and on_chain,
            "leaf": leaf_now, "proof": row.merkle_proof, "merkle_root": batch.merkle_root,
            "chain_batch_id": batch.chain_batch_id, "batch_size": batch.count,
            "explanation": (
                "The entry, hashed as it is in the database now, is part of the Merkle root anchored on Layer 2."
                if unchanged and on_chain else
                "The entry in the database no longer matches what was anchored on Layer 2: it was altered."),
        }

    # Individually logged: compare the database row with the entry stored by logAccess
    logged = await chain.get_access_log(row.id) if row.action == "read" else None
    if row.action != "read":
        return result | {"verified": None, "explanation": "Uploads and erasures are recorded on Layer 2 by their transaction."}
    expected = {"subject_ref": subject, "record_ref": rec_ref, "decision": DECISION_CODES[AccessDecision(row.decision).value]}
    matches = logged is not None and logged["matches_chain"] and all(logged[k] == v for k, v in expected.items())
    return result | {
        "verified": matches,
        "explanation": ("The database entry matches the entry stored on Layer 2." if matches else
                        "No matching entry on Layer 2 (the database entry was altered, or the chain was reset)."),
    }
