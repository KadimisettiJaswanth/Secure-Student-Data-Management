from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_session
from app.models import User
from app.models.user import UserRole
from app.services import auth_service, token_service
from app.services.auth_service import AuthError, ClientContext

_bearer = HTTPBearer(auto_error=False)


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def bearer_claims(token_type: str):
    """Dependency factory: require a valid bearer token of the given type, return its claims."""

    async def dependency(creds: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> dict:
        if creds is None:
            raise _unauthorized("Not signed in.")
        try:
            return token_service.decode_token(creds.credentials, token_type)
        except token_service.InvalidToken:
            raise _unauthorized("Session is invalid or has expired. Please sign in again.")

    return dependency


async def get_current_user(
    claims: dict = Depends(bearer_claims(token_service.ACCESS)),
    session: AsyncSession = Depends(get_session),
) -> User:
    """Zero Trust: the user is re-loaded and re-checked on every request."""
    if claims.get("mfa_level", 0) < 1:
        raise _unauthorized("MFA is required.")
    try:
        return await auth_service.load_active_user(session, claims["sub"])
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


def client_context(request: Request) -> ClientContext:
    return ClientContext(
        ip=request.state.client_ip,
        user_agent=request.state.user_agent,
        device_fingerprint=request.state.device_fingerprint,
    )


def require_roles(*roles: UserRole):
    """Dependency factory: the signed-in user must have one of the given roles."""

    async def dependency(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="You do not have permission to do this.")
        return user

    return dependency
