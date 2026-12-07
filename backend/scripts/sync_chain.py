"""Rebuild on-chain state from the database after the Hardhat nodes were restarted.

Local Hardhat nodes forget everything when they stop. After restarting them and running the
deploy scripts, run:

    cd backend
    python -m scripts.sync_chain

It is safe to run any time (it skips what is already there):
  - registers every user's identity (role + department) on Layer 1
  - gives each student a read grant on their own records on Layer 1
  - commits the hash of every stored record version to Layer 2 if it is missing

Note: re-committing hashes trusts the database as it is now. On a persistent chain (the
final demo on Besu/Ganache with a data directory) this script is never needed.
"""
import asyncio

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.database import async_session, engine
from app.models import Record, Student, User
from app.models.user import UserStatus
from app.services import grant_service
from app.services.chain_service import ensure_identity, get_chain, record_ref


async def sync() -> None:
    chain = get_chain()
    status = await chain.status()
    if status != {"layer1": "ok", "layer2": "ok"}:
        print(f"Chains are not ready: {status}")
        print("Start them (npm run node:l1 / node:l2 in contracts/) and deploy (npm run deploy:l1 / deploy:l2).")
        return

    async with async_session() as session:
        users = list(await session.scalars(select(User).where(User.status == UserStatus.active)))
        for user in users:
            await ensure_identity(user)
        print(f"Layer 1: registered {len(users)} identities")

        records = list(await session.scalars(
            select(Record).options(selectinload(Record.student).selectinload(Student.user))
            .where(Record.shredded_at.is_(None))
        ))
        committed = 0
        for record in records:
            ref = record_ref(record.student_id, record.type)
            await grant_service.ensure_owner_grant(record.student, record.type)
            if await chain.get_commitment(ref, record.version) is None:
                tx = await chain.commit_record(ref, record.version, record.ciphertext_sha256)
                record.l2_commit_tx = tx.tx_hash
                committed += 1
        await session.commit()
        print(f"Layer 1: owner grants checked for {len(records)} records")
        print(f"Layer 2: committed {committed} missing hashes ({len(records) - committed} were already there)")
    await engine.dispose()
    await chain.close()


if __name__ == "__main__":
    asyncio.run(sync())
