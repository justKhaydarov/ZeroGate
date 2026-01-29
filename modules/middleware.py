"""
ZeroGate - Middleware Module
Continuous verification and access logging
"""

from datetime import datetime
from typing import Callable, Optional

from fastapi import Request, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from modules.database import SessionLocal
from modules.models import User, AccessLog, Device
from modules.auth import decode_token, calculate_trust_score, evaluate_access

security = HTTPBearer()


def get_client_ip(request: Request) -> str:
    """Extract client IP from request"""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_device_fingerprint(request: Request) -> str:
    """Generate device fingerprint from request headers"""
    user_agent = request.headers.get("User-Agent", "")
    accept_lang = request.headers.get("Accept-Language", "")
    return f"{user_agent[:50]}:{accept_lang[:20]}"


def log_access(
    db: Session,
    user_id: Optional[int],
    request: Request,
    status_code: int,
    access_granted: bool,
    denial_reason: Optional[str] = None
):
    """Log all access attempts for audit"""
    log_entry = AccessLog(
        user_id=user_id,
        endpoint=str(request.url.path),
        method=request.method,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("User-Agent", "")[:500],
        status_code=status_code,
        access_granted=access_granted,
        denial_reason=denial_reason,
        timestamp=datetime.utcnow()
    )
    db.add(log_entry)
    db.commit()


async def verify_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials
) -> dict:
    """
    Verify JWT token and perform continuous verification
    Zero Trust: Never trust, always verify
    Returns user data dict to avoid session issues
    """
    db = SessionLocal()
    try:
        token = credentials.credentials
        token_data = decode_token(token)
        
        if token_data is None:
            log_access(db, None, request, 401, False, "Invalid token")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
                headers={"WWW-Authenticate": "Bearer"}
            )
        
        # Get user from database - continuous verification
        user = db.query(User).filter(User.id == token_data.user_id).first()
        
        if user is None:
            log_access(db, None, request, 401, False, "User not found")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found"
            )
        
        if not user.is_active:
            log_access(db, user.id, request, 403, False, "User deactivated")
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="User account is deactivated"
            )
        
        # Device trust scoring
        ip_address = get_client_ip(request)
        device_fp = get_device_fingerprint(request)
        
        device = db.query(Device).filter(
            Device.user_id == user.id,
            Device.device_fingerprint == device_fp
        ).first()
        
        trust_score = calculate_trust_score(
            device=device,
            ip_address=ip_address,
            is_known_device=device is not None
        )
        
        # Build user data dict to avoid session issues
        user_data = {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "is_active": user.is_active,
            "is_admin": user.is_admin,
            "role_name": user.role.name if user.role else None,
            "mfa_enabled": user.mfa_enabled,
            "created_at": user.created_at
        }
        
        # Store trust score in request state for route handlers
        request.state.trust_score = trust_score
        request.state.user = user_data
        request.state.token_data = token_data
        
        return user_data
        
    finally:
        db.close()


def require_permission(permission: str):
    """Decorator factory for permission-based access control"""
    def decorator(func: Callable):
        async def wrapper(request: Request, *args, **kwargs):
            token_data = getattr(request.state, "token_data", None)
            if not token_data:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Authentication required"
                )
            
            permissions = token_data.permissions or []
            if "admin:all" not in permissions and permission not in permissions:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Permission '{permission}' required"
                )
            
            return await func(request, *args, **kwargs)
        return wrapper
    return decorator


def require_trust_level(level: str = "medium"):
    """Decorator factory for trust-level access control"""
    def decorator(func: Callable):
        async def wrapper(request: Request, *args, **kwargs):
            trust_score = getattr(request.state, "trust_score", 0)
            
            if not evaluate_access(trust_score, level):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Insufficient trust score for {level} security resources"
                )
            
            return await func(request, *args, **kwargs)
        return wrapper
    return decorator
