import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class AuditBatch(Base):
    """One Merkle root anchored on Layer 2 with AuditLedger.anchorBatch(root, count)."""

    __tablename__ = "audit_batches"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    # The contract's own batch number (restarts if the chain is redeployed, hence the separate id)
    chain_batch_id: Mapped[int] = mapped_column(Integer, nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(66), nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False)
    tx_hash: Mapped[str] = mapped_column(String(66), nullable=False)
    gas_used: Mapped[int] = mapped_column(Integer, nullable=False)
    anchored_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc)
    )
