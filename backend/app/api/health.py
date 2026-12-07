import asyncio
from datetime import datetime, timezone

import boto3
from botocore.config import Config
from fastapi import APIRouter
from sqlalchemy import text

from app.config import settings
from app.database import engine
from app.services import storage_service
from app.services.chain_service import get_chain
from app.services.risk_service import model_status

router = APIRouter(tags=["Health"])

CHECK_TIMEOUT_S = 3


async def _check_database() -> str:
    async with engine.connect() as conn:
        await conn.execute(text("SELECT 1"))
    return "ok"


def _check_storage() -> str:
    options = storage_service.client_options() | {
        "config": Config(connect_timeout=2, read_timeout=2, retries={"max_attempts": 0})}
    s3 = boto3.client("s3", **options)
    s3.head_bucket(Bucket=settings.S3_BUCKET)
    return "ok"


async def _run(check) -> str:
    """Run one check and turn any failure into a short status string."""
    try:
        if asyncio.iscoroutine(check):
            return await asyncio.wait_for(check, CHECK_TIMEOUT_S)
        return await asyncio.wait_for(asyncio.to_thread(*check), CHECK_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001 - report any failure as "down"
        return f"down: {type(exc).__name__}"


async def _chains() -> dict[str, str]:
    """Also reports whether the contracts are deployed (a restarted Hardhat node has none)."""
    try:
        return await asyncio.wait_for(get_chain().status(), CHECK_TIMEOUT_S + 1)
    except Exception as exc:  # noqa: BLE001
        return {"layer1": f"down: {type(exc).__name__}", "layer2": f"down: {type(exc).__name__}"}


@router.get("/health")
async def health_check():
    database, storage, chains = await asyncio.gather(
        _run(_check_database()),
        _run((_check_storage,)),
        _chains(),
    )
    layer1, layer2 = chains["layer1"], chains["layer2"]
    return {
        "status": "healthy",
        "service": settings.APP_NAME,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks": {
            "database": database,
            "storage": storage,
            "layer1": layer1,
            "layer2": layer2,
            "risk_model": model_status(),
        },
    }
