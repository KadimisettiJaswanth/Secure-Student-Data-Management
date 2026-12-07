import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.record import RecordType


class GrantCreate(BaseModel):
    user_id: uuid.UUID = Field(description="Who receives access")
    student_id: uuid.UUID
    record_type: RecordType
    expires_in_hours: int | None = Field(default=168, ge=1, le=24 * 365,
                                         description="Default 7 days. Null = no expiry (admins only)")


class PersonRef(BaseModel):
    id: uuid.UUID
    name: str
    role: str | None = None
    roll_no: str | None = None
    department: str | None = None


class GrantOut(BaseModel):
    grant_id: int
    grantee: PersonRef | None
    student: PersonRef
    record_type: RecordType
    actions: list[str]
    expires_at: datetime | None
    revoked: bool
    active: bool
    tx_hash: str
    gas_used: int | None = None


class RevokeOut(BaseModel):
    grant_id: int
    revoked: bool
    tx_hash: str


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    kind: str
    severity: str
    message: str
    details: dict | None
    user_id: uuid.UUID | None
    record_id: uuid.UUID | None
    created_at: datetime
    resolved_at: datetime | None


class IntegrityProblem(BaseModel):
    record_id: str
    record: str
    problem: str


class IntegrityRun(BaseModel):
    started_at: datetime
    finished_at: datetime
    status: str
    checked: int
    problems: list[IntegrityProblem]


class AuditEntryOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    user_name: str
    user_role: str
    record_id: uuid.UUID
    record_label: str
    action: str
    decision: str
    risk_score: float | None
    l1_reason: str | None
    purpose: str | None
    l2_mode: str
    l2_tx_hash: str | None
    latency_ms: float | None


class AuditBatchOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    chain_batch_id: int
    merkle_root: str
    count: int
    tx_hash: str
    gas_used: int
    anchored_at: datetime


class AuditVerifyOut(BaseModel):
    request_id: uuid.UUID
    mode: str
    verified: bool | None
    explanation: str
    l2_tx_hash: str | None
    leaf: str | None = None
    proof: list[str] | None = None
    merkle_root: str | None = None
    chain_batch_id: int | None = None
    batch_size: int | None = None


class ShareRequestCreate(BaseModel):
    roll_no: str = Field(min_length=1, max_length=50, description="The student's roll number")
    record_type: RecordType
    purpose: str = Field(min_length=10, max_length=500, description="Why you need access; the student sees this")
    duration_hours: int = Field(default=168, ge=1, le=24 * 30, description="How long access lasts if approved")


class ShareRequestOut(BaseModel):
    id: uuid.UUID
    status: str
    record_type: RecordType
    purpose: str
    duration_hours: int
    created_at: datetime
    decided_at: datetime | None
    grant_id: int | None
    grant_tx: str | None
    requester: PersonRef
    student: PersonRef


class DirectoryUser(BaseModel):
    id: uuid.UUID
    name: str
    role: str
    department: str | None


class MyAccessEntry(BaseModel):
    id: uuid.UUID
    created_at: datetime
    user_name: str
    user_role: str
    is_me: bool
    record_type: RecordType
    record_label: str
    action: str
    decision: str
    purpose: str | None = Field(description="What the requester wrote")
    note: str | None = Field(description="The pipeline's explanation, e.g. why it was blocked")
    l2_mode: str
    l2_tx_hash: str | None


class PolicyOut(BaseModel):
    role: str
    record_type: RecordType
    actions: list[str]
    same_department: bool
    editable: bool
    tx_hashes: list[str] | None = None


class PolicyUpdate(BaseModel):
    actions: list[str] = Field(description="Any of read, write, share")
