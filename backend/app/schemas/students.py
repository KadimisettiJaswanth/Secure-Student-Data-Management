import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class StudentCreate(BaseModel):
    """Creates the login account and the student profile together."""

    name: str = Field(min_length=1, max_length=255)
    email: EmailStr
    password: str = Field(min_length=8, max_length=256)
    roll_no: str = Field(min_length=1, max_length=50)
    department: str = Field(min_length=1, max_length=255)
    year: int = Field(ge=1, le=6)
    advisor_id: uuid.UUID | None = None


class StudentUpdate(BaseModel):
    roll_no: str | None = Field(default=None, min_length=1, max_length=50)
    department: str | None = Field(default=None, min_length=1, max_length=255)
    year: int | None = Field(default=None, ge=1, le=6)
    advisor_id: uuid.UUID | None = None


class StudentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    name: str
    email: str
    roll_no: str
    department: str
    year: int
    advisor_id: uuid.UUID | None
    advisor_name: str | None
