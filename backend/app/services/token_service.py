"""JWT issuing and validation.

Token types:
  mfa_pending  password accepted, TOTP code still required (short-lived)
  mfa_setup    password accepted, user has no MFA yet; only allows MFA enrolment
  access       full session token; mfa_level 1 = normal login, 2 = fresh step-up
"""
import uuid
from datetime import datetime, timedelta, timezone

from jose import JWTError, jwt

from app.config import settings

MFA_PENDING = "mfa_pending"
MFA_SETUP = "mfa_setup"
ACCESS = "access"


class InvalidToken(Exception):
    pass


def create_token(user_id: uuid.UUID, role: str, token_type: str, minutes: int, mfa_level: int = 0) -> str:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": str(user_id),
        "role": role,
        "type": token_type,
        "mfa_level": mfa_level,
        "iat": now,
        "exp": now + timedelta(minutes=minutes),
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_token(token: str, expected_type: str) -> dict:
    """Validate signature, expiry and token type. Raises InvalidToken on any problem."""
    try:
        claims = jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])
    except JWTError as exc:
        raise InvalidToken(str(exc)) from exc
    if claims.get("type") != expected_type:
        raise InvalidToken("wrong token type")
    return claims
