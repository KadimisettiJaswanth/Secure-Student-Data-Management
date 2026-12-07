import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, String, Enum, DateTime, ForeignKey, Float, Boolean, Integer, Index
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


class RecordType(str, enum.Enum):
    marks = "marks"
    attendance = "attendance"
    personal = "personal"


class Sensitivity(str, enum.Enum):
    low = "low"
    medium = "medium"
    high = "high"


class AccessDecision(str, enum.Enum):
    allow = "allow"
    step_up = "step_up"
    deny = "deny"


class Record(Base):
    __tablename__ = "records"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    student_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("students.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    type: Mapped[RecordType] = mapped_column(
        Enum(RecordType, name="record_type", create_constraint=True),
        nullable=False,
    )
    sensitivity: Mapped[Sensitivity] = mapped_column(
        Enum(Sensitivity, name="sensitivity_level", create_constraint=True),
        nullable=False,
    )
    s3_key: Mapped[str] = mapped_column(String(1024), nullable=False)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    # Wrapped data key. Set to NULL by crypto-shredding, after which the file can never be decrypted.
    wrapped_dek: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    content_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    shredded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    # Layer 2 transaction that committed ciphertext_sha256 for this version
    l2_commit_tx: Mapped[str | None] = mapped_column(String(66), nullable=True)
    created_by: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    student: Mapped["Student"] = relationship(
        "Student",
        back_populates="records",
    )
    creator: Mapped["User"] = relationship(
        "User",
        foreign_keys=[created_by],
    )
    access_requests: Mapped[list["AccessRequest"]] = relationship(
        "AccessRequest",
        back_populates="record",
    )

    __table_args__ = (
        Index("ix_records_student_type", "student_id", "type"),
        # Versions only ever grow; two uploads can never claim the same version
        Index("uq_records_student_type_version", "student_id", "type", "version", unique=True),
    )

    # For API responses; need `student` and `student.user` loaded (record_service does this)
    @property
    def student_roll_no(self) -> str:
        return self.student.roll_no

    @property
    def student_name(self) -> str:
        return self.student.user.name

    def __repr__(self) -> str:
        return f"<Record id={self.id} type={self.type} version={self.version}>"


class AccessRequest(Base):
    __tablename__ = "access_requests"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    record_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("records.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    purpose: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    decision: Mapped[AccessDecision] = mapped_column(
        Enum(AccessDecision, name="access_decision", create_constraint=True),
        nullable=False,
    )
    l1_check: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    l1_reason: Mapped[str | None] = mapped_column(String(50), nullable=True)
    risk_reasons: Mapped[list | None] = mapped_column(JSON, nullable=True)
    l2_tx_hash: Mapped[str | None] = mapped_column(String(66), nullable=True)
    # How this entry reached Layer 2: "individual" (own logAccess tx), "pending" (waiting for the
    # next Merkle batch) or "batched" (anchored; l2_tx_hash is the batch's anchor tx)
    l2_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="individual", server_default="individual")
    leaf_hash: Mapped[str | None] = mapped_column(String(66), nullable=True)
    batch_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("audit_batches.id", ondelete="SET NULL"), nullable=True, index=True
    )
    merkle_proof: Mapped[list | None] = mapped_column(JSON, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )

    # Relationships
    user: Mapped["User"] = relationship(
        "User",
        foreign_keys=[user_id],
    )
    record: Mapped["Record"] = relationship(
        "Record",
        back_populates="access_requests",
    )

    __table_args__ = (
        Index("ix_access_requests_user_record", "user_id", "record_id"),
    )

    def __repr__(self) -> str:
        return f"<AccessRequest id={self.id} decision={self.decision}>"
