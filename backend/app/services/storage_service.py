"""Object storage (MinIO locally, AWS S3 in the cloud; same API).

Objects only ever hold ciphertext, under random keys like records/<uuid> with no names in them.
boto3 is synchronous, so calls run in a worker thread to keep the event loop free.

AWS S3: leave S3_ENDPOINT_URL empty and set S3_REGION. Without S3_ACCESS_KEY / S3_SECRET_KEY,
boto3 uses the standard AWS credential chain (environment, profile or IAM role). A bucket created
here gets all public access blocked, and S3_SSE adds server-side encryption at rest.
"""
import asyncio
import uuid
from functools import lru_cache

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from app.config import settings
from app.services.errors import ServiceError

_bucket_checked = False


def is_aws() -> bool:
    return not settings.S3_ENDPOINT_URL


def client_options() -> dict:
    options = {
        "region_name": settings.S3_REGION,
        "config": Config(connect_timeout=5, read_timeout=30, retries={"max_attempts": 3}),
    }
    if not is_aws():
        options["endpoint_url"] = settings.S3_ENDPOINT_URL
    if settings.S3_ACCESS_KEY and settings.S3_SECRET_KEY:
        options["aws_access_key_id"] = settings.S3_ACCESS_KEY
        options["aws_secret_access_key"] = settings.S3_SECRET_KEY
    return options


def put_options() -> dict:
    """Server-side encryption for put_object (a second layer under the backend's AES-256-GCM)."""
    if settings.S3_SSE == "AES256":
        return {"ServerSideEncryption": "AES256"}
    if settings.S3_SSE == "aws:kms":
        options = {"ServerSideEncryption": "aws:kms"}
        if settings.S3_SSE_KMS_KEY_ID:
            options["SSEKMSKeyId"] = settings.S3_SSE_KMS_KEY_ID
        return options
    if settings.S3_SSE:
        raise ValueError(f"S3_SSE must be empty, AES256 or aws:kms (got {settings.S3_SSE!r})")
    return {}


@lru_cache
def _client():
    return boto3.client("s3", **client_options())


def _ensure_bucket() -> None:
    """Create the private bucket on first use."""
    global _bucket_checked
    if _bucket_checked:
        return
    try:
        _client().head_bucket(Bucket=settings.S3_BUCKET)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("404", "NoSuchBucket"):
            raise
        create = {"Bucket": settings.S3_BUCKET}
        if settings.S3_REGION != "us-east-1":  # AWS rejects an explicit us-east-1 constraint
            create["CreateBucketConfiguration"] = {"LocationConstraint": settings.S3_REGION}
        _client().create_bucket(**create)
        if is_aws():
            _client().put_public_access_block(Bucket=settings.S3_BUCKET, PublicAccessBlockConfiguration={
                "BlockPublicAcls": True, "IgnorePublicAcls": True,
                "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
            })
    _bucket_checked = True


def new_object_key() -> str:
    return f"records/{uuid.uuid4()}"


def _put(key: str, data: bytes) -> None:
    _ensure_bucket()
    _client().put_object(
        Bucket=settings.S3_BUCKET, Key=key, Body=data, ContentType="application/octet-stream",
        **put_options(),
    )


def _get(key: str) -> bytes | None:
    try:
        return _client().get_object(Bucket=settings.S3_BUCKET, Key=key)["Body"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("NoSuchKey", "404"):
            return None
        raise


def _delete(key: str) -> None:
    _client().delete_object(Bucket=settings.S3_BUCKET, Key=key)


async def _run(fn, *args):
    try:
        return await asyncio.to_thread(fn, *args)
    except (ClientError, OSError) as exc:
        raise ServiceError(503, "File storage is unavailable. Check that MinIO (or S3) is reachable.") from exc


async def put_object(key: str, data: bytes) -> None:
    await _run(_put, key, data)


async def get_object(key: str) -> bytes | None:
    """Returns None if the object does not exist."""
    return await _run(_get, key)


async def delete_object(key: str) -> None:
    await _run(_delete, key)
