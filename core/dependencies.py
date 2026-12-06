"""
Authentication, RBAC and Data Ownership Dependencies for YemenScan.

Provides:
- JWT token validation and current active user extraction (get_current_user).
- Role-Based Access Control dependency factory (RoleChecker).
- Strict Ownership Isolation (Deny by Default; admins are not exempt from per-user data isolation).
"""

from typing import List, Optional
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
import jwt
from sqlalchemy.orm import Session

from database import get_db
from models.user import User, UserRole
from core.security import decode_token

# OAuth2 Password Bearer scheme configured to point to the login endpoint
oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/api/auth/login",
    auto_error=False
)


def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> User:
    """
    FastAPI dependency that extracts and validates the JWT Bearer token from headers,
    retrieves the authenticated user from the database, and verifies account active status.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_token(token)
        token_type = payload.get("type")
        if token_type != "access":
            # Refresh tokens must not be permitted for general API access
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type: Expected access token",
                headers={"WWW-Authenticate": "Bearer"},
            )

        username: Optional[str] = payload.get("sub")
        if not username:
            raise credentials_exception

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired. Please refresh your session.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except jwt.PyJWTError:
        raise credentials_exception

    # Query the user in the database
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is deactivated. Contact an administrator."
        )

    return user


class RoleChecker:
    """
    RBAC dependency factory for endpoint-level authorization.
    Enforces allowed roles (admin, analyst, viewer).
    """

    def __init__(self, allowed_roles: List[str]):
        self.allowed_roles = [
            r.value if hasattr(r, "value") else str(r) for r in allowed_roles
        ]

    def __call__(self, current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in self.allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied: Role '{current_user.role}' is not authorized "
                    f"for this action. Required: {', '.join(self.allowed_roles)}"
                )
            )
        return current_user


def verify_ownership(resource_owner_id: Optional[int], current_user: User) -> bool:
    """
    Enforces strict Data Ownership Isolation (Deny by Default).
    - Only the exact owner (resource_owner_id == current_user.id) is permitted.
    - Administrators are NOT exempt: admin role governs global reference/system
      operations only and never grants access to other users' private data.
    - Legacy unowned resources (resource_owner_id is None) are isolated/quarantined:
      nobody can read them through normal endpoints, and they are never auto-assigned.
    Raises HTTP 403 Forbidden otherwise.
    """
    if current_user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if resource_owner_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Access denied: legacy unowned resource is isolated under the "
                "Deny-by-Default policy."
            ),
        )

    if resource_owner_id == current_user.id:
        return True

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail=(
            "Access denied: Cross-user access is strictly prohibited, "
            "including for administrators."
        ),
    )


def get_optional_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> Optional[User]:
    """
    Extracts the authenticated user when an Authorization Bearer token is present.
    Returns None ONLY when no token was supplied; rejects invalid or expired tokens
    with HTTP 401 so bad credentials are never silently downgraded.
    """
    if not token:
        return None
    return get_current_user(token=token, db=db)


def verify_strict_scan_ownership(
    resource_owner_id: Optional[int],
    current_user: Optional[User],
) -> bool:
    """
    Strict per-user isolation for private scan findings and scan enrichment
    (Deny by Default, no anonymous exception, no environment escape hatch):
      - Anonymous access                                   -> HTTP 401 Unauthorized.
      - Legacy unowned scan (resource_owner_id is None)    -> HTTP 403 Forbidden
        (isolated; never readable and never auto-assigned to any user).
      - Any user whose id != resource_owner_id (INCLUDING admin) -> HTTP 403 Forbidden.
      - Exact owner                                        -> allowed.
    """
    if current_user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required to access scan data.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if resource_owner_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Access denied: legacy unowned scan session is isolated under the "
                "Deny-by-Default policy."
            ),
        )
    if current_user.id != resource_owner_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: Cross-user scan access is strictly prohibited.",
        )
    return True


def filter_by_ownership(query, model, current_user: User):
    """
    Scope SQLAlchemy queries strictly to the current user's own data for EVERY role.
    Rows with owner_id IS NULL (legacy) and other users' rows are always excluded.
    """
    return query.filter(model.owner_id == current_user.id)
