from pydantic import BaseModel, Field

TotpCode = Field(pattern=r"^\d{6}$", description="6-digit code from the authenticator app")


class LoginRequest(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=256)


class LoginResponse(BaseModel):
    mfa_required: bool = False
    mfa_token: str | None = None
    mfa_setup_required: bool = False
    setup_token: str | None = None


class MfaVerifyRequest(BaseModel):
    mfa_token: str
    code: str = TotpCode


class CodeRequest(BaseModel):
    code: str = TotpCode


class MfaSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str


class RefreshRequest(BaseModel):
    refresh_token: str


class UserOut(BaseModel):
    id: str
    name: str
    email: str
    role: str
    department: str
    mfa_enabled: bool


class SessionResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str
    expires_in: int
    user: UserOut


class StepUpResponse(BaseModel):
    elevated_token: str
    expires_in: int
