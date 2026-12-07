"""Login, MFA, refresh-token rotation, lockout and step-up.

Flow:
  1. POST /auth/login with email + password
       -> mfa_token   (user has MFA)        -> POST /auth/mfa/verify
       -> setup_token (user has no MFA yet) -> POST /auth/mfa/setup, then /auth/mfa/enable
  2. Both end in a session: 15-minute access token + 7-day rotating refresh token.

Failed passwords and failed TOTP codes share one counter; reaching MAX_FAILED_LOGINS
locks the account for LOCKOUT_MINUTES. Every attempt is written to login_events.
"""
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.models import Device, LoginEvent, RefreshToken, User
from app.models.user import UserStatus
from app.services import token_service
from app.services.crypto_service import decrypt_field, encrypt_field, sha256_hex
from app.services.errors import ServiceError

_hasher = PasswordHasher()
# Verified against when the email is unknown, so response time doesn't reveal valid emails
_DUMMY_HASH = _hasher.hash("timing-equaliser")


class AuthError(ServiceError):
    pass


@dataclass
class ClientContext:
    ip: str
    user_agent: str
    device_fingerprint: str


def _now() -> datetime:
    return datetime.now(timezone.utc)


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def _verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def _mfa_context(user: User) -> str:
    return f"mfa:{user.id}"


def _verify_totp(user: User, code: str) -> bool:
    if not user.mfa_secret_enc:
        return False
    secret = decrypt_field(user.mfa_secret_enc, _mfa_context(user))
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def user_public(user: User) -> dict:
    return {
        "id": str(user.id),
        "name": user.name,
        "email": user.email,
        "role": user.role.value,
        "department": user.department,
        "mfa_enabled": user.mfa_enabled,
    }


# ------------------------------------------------------------------
# Lockout + login events
# ------------------------------------------------------------------

def _ensure_can_sign_in(user: User) -> None:
    if user.status != UserStatus.active:
        raise AuthError(403, "This account is disabled. Contact the administrator.")
    if user.locked_until and user.locked_until > _now():
        minutes = max(1, int((user.locked_until - _now()).total_seconds() // 60) + 1)
        raise AuthError(423, f"Too many failed attempts. Try again in {minutes} minute(s).")


def _log_attempt(session: AsyncSession, user: User, ctx: ClientContext, success: bool) -> None:
    session.add(LoginEvent(
        user_id=user.id,
        ip=ctx.ip,
        device_fingerprint=ctx.device_fingerprint,
        success=success,
    ))


async def _fail(session: AsyncSession, user: User, ctx: ClientContext, detail: str) -> AuthError:
    """Count a failed attempt, lock if needed, and commit before the error is raised
    (the request session rolls back on errors, which would otherwise lose the count)."""
    user.failed_attempts += 1
    if user.failed_attempts >= settings.MAX_FAILED_LOGINS:
        user.locked_until = _now() + timedelta(minutes=settings.LOCKOUT_MINUTES)
        user.failed_attempts = 0
        detail = f"Too many failed attempts. Account locked for {settings.LOCKOUT_MINUTES} minutes."
    _log_attempt(session, user, ctx, success=False)
    await session.commit()
    return AuthError(401, detail)


async def load_active_user(session: AsyncSession, user_id: str) -> User:
    user = await session.get(User, uuid.UUID(user_id))
    if user is None:
        raise AuthError(401, "Session is no longer valid. Please sign in again.")
    _ensure_can_sign_in(user)
    return user


# ------------------------------------------------------------------
# Sessions
# ------------------------------------------------------------------

async def _new_refresh_token(session: AsyncSession, user: User) -> str:
    raw = secrets.token_urlsafe(48)
    session.add(RefreshToken(
        user_id=user.id,
        token_hash=sha256_hex(raw),
        expires_at=_now() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    ))
    return raw


async def _remember_device(session: AsyncSession, user: User, ctx: ClientContext) -> None:
    device = await session.scalar(
        select(Device).where(Device.user_id == user.id, Device.fingerprint == ctx.device_fingerprint)
    )
    if device:
        device.last_seen = _now()
    else:
        session.add(Device(user_id=user.id, fingerprint=ctx.device_fingerprint))


async def _issue_session(session: AsyncSession, user: User, ctx: ClientContext) -> dict:
    user.failed_attempts = 0
    user.locked_until = None
    _log_attempt(session, user, ctx, success=True)
    await _remember_device(session, user, ctx)
    access = token_service.create_token(
        user.id, user.role.value, token_service.ACCESS,
        settings.ACCESS_TOKEN_EXPIRE_MINUTES, mfa_level=1,
    )
    return {
        "access_token": access,
        "refresh_token": await _new_refresh_token(session, user),
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": user_public(user),
    }


# ------------------------------------------------------------------
# Public operations (called by the routes)
# ------------------------------------------------------------------

async def login_with_password(session: AsyncSession, email: str, password: str, ctx: ClientContext) -> dict:
    user = await session.scalar(select(User).where(User.email == email.strip().lower()))
    if user is None:
        _verify_password(_DUMMY_HASH, password)
        raise AuthError(401, "Incorrect email or password.")

    _ensure_can_sign_in(user)
    if not _verify_password(user.password_hash, password):
        raise await _fail(session, user, ctx, "Incorrect email or password.")

    if user.mfa_enabled:
        token = token_service.create_token(
            user.id, user.role.value, token_service.MFA_PENDING, settings.MFA_TOKEN_EXPIRE_MINUTES
        )
        return {"mfa_required": True, "mfa_token": token}

    # No MFA yet: a limited token that can only be used to enrol
    token = token_service.create_token(user.id, user.role.value, token_service.MFA_SETUP, 10)
    return {"mfa_setup_required": True, "setup_token": token}


async def verify_mfa(session: AsyncSession, user_id: str, code: str, ctx: ClientContext) -> dict:
    user = await load_active_user(session, user_id)
    if not user.mfa_enabled:
        raise AuthError(400, "MFA is not set up for this account.")
    if not _verify_totp(user, code):
        raise await _fail(session, user, ctx, "That code is not valid. Use the latest code from your app.")
    return await _issue_session(session, user, ctx)


async def start_mfa_setup(session: AsyncSession, user_id: str) -> dict:
    user = await load_active_user(session, user_id)
    if user.mfa_enabled:
        raise AuthError(409, "MFA is already set up for this account.")
    secret = pyotp.random_base32()
    user.mfa_secret_enc = encrypt_field(secret, _mfa_context(user))
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=settings.APP_NAME)
    return {"secret": secret, "otpauth_uri": uri}


async def enable_mfa(session: AsyncSession, user_id: str, code: str, ctx: ClientContext) -> dict:
    user = await load_active_user(session, user_id)
    if user.mfa_enabled:
        raise AuthError(409, "MFA is already set up for this account.")
    if not user.mfa_secret_enc:
        raise AuthError(400, "Start MFA setup first.")
    if not _verify_totp(user, code):
        raise await _fail(session, user, ctx, "That code is not valid. Check the time on your phone and try again.")
    user.mfa_enabled = True
    return await _issue_session(session, user, ctx)


async def refresh_session(session: AsyncSession, raw_token: str) -> dict:
    stored = await session.scalar(select(RefreshToken).where(RefreshToken.token_hash == sha256_hex(raw_token)))
    if stored is None or stored.expires_at <= _now():
        raise AuthError(401, "Session expired. Please sign in again.")

    if stored.revoked_at is not None:
        # A rotated token was used again: assume it was stolen and end every session
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == stored.user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=_now())
        )
        await session.commit()
        raise AuthError(401, "Session expired. Please sign in again.")

    user = await load_active_user(session, str(stored.user_id))
    stored.revoked_at = _now()
    access = token_service.create_token(
        user.id, user.role.value, token_service.ACCESS,
        settings.ACCESS_TOKEN_EXPIRE_MINUTES, mfa_level=1,
    )
    return {
        "access_token": access,
        "refresh_token": await _new_refresh_token(session, user),
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        "user": user_public(user),
    }


async def logout(session: AsyncSession, raw_token: str) -> None:
    stored = await session.scalar(select(RefreshToken).where(RefreshToken.token_hash == sha256_hex(raw_token)))
    if stored and stored.revoked_at is None:
        stored.revoked_at = _now()


async def step_up(session: AsyncSession, user: User, code: str, ctx: ClientContext) -> dict:
    """Re-check TOTP and issue a short-lived elevated token for high-risk actions."""
    if not _verify_totp(user, code):
        raise await _fail(session, user, ctx, "That code is not valid. Use the latest code from your app.")
    token = token_service.create_token(
        user.id, user.role.value, token_service.ACCESS,
        settings.STEP_UP_TOKEN_EXPIRE_MINUTES, mfa_level=2,
    )
    return {"elevated_token": token, "expires_in": settings.STEP_UP_TOKEN_EXPIRE_MINUTES * 60}
