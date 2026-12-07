"""Background integrity job: every INTEGRITY_JOB_MINUTES, re-hash every stored object and
compare it with its Layer 2 commitment. Mismatches become tamper alerts for the admin.

Catching tampering here means it is found even for records nobody opens.
"""
import asyncio
import logging
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.config import settings
from app.database import async_session
from app.models import Record, Student
from app.services import alert_service, crypto_service, storage_service
from app.services.chain_service import get_chain, record_ref
from app.services.errors import ServiceError

logger = logging.getLogger("app.integrity")

last_run: dict | None = None
_running = asyncio.Lock()


def hash_problem(record: Record, ciphertext: bytes | None, committed: str | None) -> str | None:
    """Shared by the access pipeline and this job. None means the stored file is intact."""
    if ciphertext is None:
        return "the stored file is missing"
    if committed is None:
        return "there is no Layer 2 commitment for this version"
    if crypto_service.sha256_bytes(ciphertext) != committed:
        return "the stored file does not match its Layer 2 commitment"
    if record.ciphertext_sha256 != committed:
        return "the hash in the database was altered (it no longer matches Layer 2)"
    return None


async def run_check(session: AsyncSession | None = None) -> dict:
    """Check every live record once. Safe to call while a scheduled run is going (it waits)."""
    global last_run
    if session is None:
        async with async_session() as own_session:
            return await run_check(own_session)
    async with _running:
        started = datetime.now(timezone.utc)
        chain = get_chain()
        problems: list[dict] = []
        checked = 0
        try:
            records = list(await session.scalars(
                select(Record).options(selectinload(Record.student).selectinload(Student.user))
                .where(Record.shredded_at.is_(None))
            ))
            for record in records:
                ciphertext = await storage_service.get_object(record.s3_key)
                committed = await chain.get_commitment(record_ref(record.student_id, record.type), record.version)
                checked += 1
                problem = hash_problem(record, ciphertext, committed)
                if problem:
                    label = f"{record.type.value} v{record.version} of {record.student.roll_no}"
                    problems.append({"record_id": str(record.id), "record": label, "problem": problem})
                    await alert_service.raise_alert(
                        session, kind="tamper", severity="critical", record_id=record.id, dedupe=True,
                        message=f"Integrity job: {label}: {problem}",
                        details={"source": "integrity_job"},
                    )
            await session.commit()
            status = "ok" if not problems else "problems found"
        except ServiceError as exc:
            status = f"failed: {exc.detail}"
        last_run = {
            "started_at": started,
            "finished_at": datetime.now(timezone.utc),
            "status": status,
            "checked": checked,
            "problems": problems,
        }
        logger.info("Integrity check: %s, %d checked, %d problems", status, checked, len(problems))
        return last_run


async def run_forever() -> None:
    await asyncio.sleep(30)  # let the app finish starting
    while True:
        try:
            await run_check()
        except Exception:  # never let the scheduler die
            logger.exception("Integrity check crashed")
        await asyncio.sleep(settings.INTEGRITY_JOB_MINUTES * 60)
