import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.record import RecordType, Sensitivity


class RecordOut(BaseModel):
    """Record metadata only. The storage key, wrapped key and nonce stay server-side."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    student_id: uuid.UUID
    student_roll_no: str
    student_name: str
    type: RecordType
    sensitivity: Sensitivity
    version: int
    ciphertext_sha256: str
    filename: str | None
    content_type: str | None
    size_bytes: int | None
    created_by: uuid.UUID
    created_at: datetime
    shredded_at: datetime | None
    l2_commit_tx: str | None = None


class RecordUploadOut(RecordOut):
    """Returned to the uploader so the upload screen can show where the ciphertext went and
    the Layer 2 transaction that committed its hash."""

    s3_key: str
    l2_tx_hash: str | None = None


class RecordUpdate(BaseModel):
    sensitivity: Sensitivity
