"""
ZeroGate - Authentication Module
JWT handling, password hashing, and trust scoring
"""

import os
import json
import secrets
import bcrypt
from datetime import datetime, timedelta
from typing import Optional

from jose import JWTError, jwt
from sqlalchemy.orm import Session

from modules.models import User, Device, Role
from modules.schemas import TokenData

# Configuration
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_hex(32))
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify password against hash"""
    return bcrypt.checkpw(
        plain_password.encode('utf-8'), 
        hashed_password.encode('utf-8')
    )


def get_password_hash(password: str) -> str:
    """Hash password"""
    return bcrypt.hashpw(
        password.encode('utf-8'), 
        bcrypt.gensalt()
    ).decode('utf-8')


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create JWT access token"""
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire, "iat": datetime.utcnow()})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def decode_token(token: str) -> Optional[TokenData]:
    """Decode and validate JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        user_id: int = payload.get("user_id")
        role: str = payload.get("role")
        permissions: list = payload.get("permissions", [])
        
        if username is None:
            return None
            
        return TokenData(
            username=username,
            user_id=user_id,
            role=role,
            permissions=permissions
        )
    except JWTError:
        return None


def authenticate_user(db: Session, username: str, password: str) -> Optional[User]:
    """Authenticate user with credentials"""
    user = db.query(User).filter(User.username == username).first()
    if not user or not verify_password(password, user.hashed_password):
        return None
    if not user.is_active:
        return None
    return user


def calculate_trust_score(
    device: Device,
    ip_address: str,
    is_known_device: bool,
    failed_attempts: int = 0
) -> float:
    """
    Calculate device trust score based on multiple factors
    Score range: 0-100
    """
    score = 50.0  # Base score
    
    # Known device bonus
    if is_known_device:
        score += 20.0
    
    # Same IP as last seen
    if device and device.ip_address == ip_address:
        score += 10.0
    
    # Trusted device flag
    if device and device.is_trusted:
        score += 15.0
    
    # Failed attempts penalty
    score -= (failed_attempts * 10)
    
    # Ensure score is within bounds
    return max(0.0, min(100.0, score))


def get_user_permissions(user: User) -> list:
    """Get user permissions from role"""
    if user.role and user.role.permissions:
        try:
            return json.loads(user.role.permissions)
        except json.JSONDecodeError:
            return []
    return []


def check_permission(required_permission: str, user_permissions: list) -> bool:
    """Check if user has required permission"""
    if "admin:all" in user_permissions:
        return True
    return required_permission in user_permissions


# Trust score thresholds
TRUST_THRESHOLD_LOW = 30.0
TRUST_THRESHOLD_MEDIUM = 60.0
TRUST_THRESHOLD_HIGH = 80.0


def evaluate_access(trust_score: float, required_level: str = "medium") -> bool:
    """
    Evaluate if access should be granted based on trust score
    Zero Trust: Continuously verify based on context
    """
    thresholds = {
        "low": TRUST_THRESHOLD_LOW,
        "medium": TRUST_THRESHOLD_MEDIUM,
        "high": TRUST_THRESHOLD_HIGH
    }
    required_threshold = thresholds.get(required_level, TRUST_THRESHOLD_MEDIUM)
    return trust_score >= required_threshold
