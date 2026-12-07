import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.user import UserRole, UserStatus


class UserCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    email: EmailStr
    role: UserRole
    department: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=8, max_length=256)


class UserUpdate(BaseModel):
    """All fields optional; only the ones sent are changed."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    role: UserRole | None = None
    department: str | None = Field(default=None, min_length=1, max_length=255)
    status: UserStatus | None = None


class UserAdminOut(BaseModel):
    """What an administrator sees. Secrets (password hash, MFA secret) are never returned."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    email: str
    role: UserRole
    department: str
    status: UserStatus
    mfa_enabled: bool
    locked_until: datetime | None
    chain_ref: str | None
    created_at: datetime
