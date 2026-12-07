from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import bearer_claims, client_context, get_current_user
from app.database import get_session
from app.models import User
from app.rate_limit import limiter
from app.schemas.auth import (
    CodeRequest,
    LoginRequest,
    LoginResponse,
    MfaSetupResponse,
    MfaVerifyRequest,
    RefreshRequest,
    SessionResponse,
    StepUpResponse,
    UserOut,
)
from app.services import auth_service, token_service
from app.services.auth_service import AuthError

router = APIRouter(prefix="/auth", tags=["Auth"])


async def _call(coro):
    """Translate service errors into HTTP errors."""
    try:
        return await coro
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


@router.post("/login", response_model=LoginResponse)
@limiter.limit("10/minute")
async def login(request: Request, body: LoginRequest, session: AsyncSession = Depends(get_session)):
    """Step 1: check the password. Returns a token for the MFA step."""
    return await _call(auth_service.login_with_password(
        session, body.email, body.password, client_context(request)
    ))


@router.post("/mfa/verify", response_model=SessionResponse)
@limiter.limit("10/minute")
async def mfa_verify(request: Request, body: MfaVerifyRequest, session: AsyncSession = Depends(get_session)):
    """Step 2: check the TOTP code and start the session."""
    try:
        claims = token_service.decode_token(body.mfa_token, token_service.MFA_PENDING)
    except token_service.InvalidToken:
        raise HTTPException(status_code=401, detail="Sign-in timed out. Please enter your password again.")
    return await _call(auth_service.verify_mfa(session, claims["sub"], body.code, client_context(request)))


@router.post("/mfa/setup", response_model=MfaSetupResponse)
async def mfa_setup(
    claims: dict = Depends(bearer_claims(token_service.MFA_SETUP)),
    session: AsyncSession = Depends(get_session),
):
    """First sign-in only: create a TOTP secret to scan into an authenticator app."""
    return await _call(auth_service.start_mfa_setup(session, claims["sub"]))


@router.post("/mfa/enable", response_model=SessionResponse)
@limiter.limit("10/minute")
async def mfa_enable(
    request: Request,
    body: CodeRequest,
    claims: dict = Depends(bearer_claims(token_service.MFA_SETUP)),
    session: AsyncSession = Depends(get_session),
):
    """Confirm the first code; MFA is only switched on once this succeeds."""
    return await _call(auth_service.enable_mfa(session, claims["sub"], body.code, client_context(request)))


@router.post("/refresh", response_model=SessionResponse)
@limiter.limit("30/minute")
async def refresh(request: Request, body: RefreshRequest, session: AsyncSession = Depends(get_session)):
    """Swap a refresh token for a new access + refresh pair. The old refresh token stops working."""
    return await _call(auth_service.refresh_session(session, body.refresh_token))


@router.post("/logout", status_code=204)
async def logout(body: RefreshRequest, session: AsyncSession = Depends(get_session)):
    await auth_service.logout(session, body.refresh_token)


@router.post("/step-up", response_model=StepUpResponse)
@limiter.limit("10/minute")
async def step_up(
    request: Request,
    body: CodeRequest,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    """Re-check TOTP and return a 5-minute elevated token for high-risk actions."""
    return await _call(auth_service.step_up(session, user, body.code, client_context(request)))


@router.get("/me", response_model=UserOut)
async def me(user: User = Depends(get_current_user)):
    return auth_service.user_public(user)
