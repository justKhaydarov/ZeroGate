"""
ZeroGate - Pydantic Schemas
Request/Response validation schemas
"""

from pydantic import BaseModel, EmailStr, Field
from typing import Optional, List
from datetime import datetime


# Auth Schemas
class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(..., min_length=8)
    role_id: Optional[int] = None


class UserLogin(BaseModel):
    username: str
    password: str
    device_fingerprint: Optional[str] = None


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class TokenData(BaseModel):
    username: Optional[str] = None
    user_id: Optional[int] = None
    role: Optional[str] = None
    permissions: Optional[List[str]] = None


# User Schemas
class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    is_active: bool
    is_admin: bool
    role_name: Optional[str] = None
    mfa_enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True


# Role Schemas
class RoleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=50)
    permissions: List[str]


class RoleResponse(BaseModel):
    id: int
    name: str
    permissions: str
    created_at: datetime

    class Config:
        from_attributes = True


# Device Schemas
class DeviceResponse(BaseModel):
    id: int
    device_fingerprint: str
    device_name: Optional[str]
    ip_address: str
    trust_score: float
    is_trusted: bool
    last_seen: datetime

    class Config:
        from_attributes = True


# Access Log Schemas
class AccessLogResponse(BaseModel):
    id: int
    user_id: Optional[int]
    endpoint: str
    method: str
    ip_address: str
    status_code: int
    access_granted: bool
    denial_reason: Optional[str]
    timestamp: datetime

    class Config:
        from_attributes = True


# MFA Schemas
class MFASetup(BaseModel):
    secret: str
    qr_code: str


class MFAVerify(BaseModel):
    code: str
