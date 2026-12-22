import os
import secrets
from typing import Optional

from fastapi import Header, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer_scheme = HTTPBearer(auto_error=False)


def require_admin_api_key(
    credentials: Optional[HTTPAuthorizationCredentials] = Security(_bearer_scheme),
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> None:
    """
    Protects private threat-database read endpoints (threats, campaigns, stats).
    Reads VIGILO_ADMIN_API_KEY from the server environment and fails closed if unset.
    Accepts either `Authorization: Bearer <key>` or `X-API-Key: <key>`.
    Uses constant-time comparison to prevent timing side-channels.
    """
    configured_key = os.getenv("VIGILO_ADMIN_API_KEY", "").strip()
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrative API access is disabled (server key not configured).",
        )

    provided_key = ""
    if credentials is not None and credentials.scheme.lower() == "bearer":
        provided_key = credentials.credentials.strip()
    elif x_api_key:
        provided_key = x_api_key.strip()

    if not provided_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not secrets.compare_digest(provided_key.encode("utf-8"), configured_key.encode("utf-8")):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid administrative API key.",
        )
