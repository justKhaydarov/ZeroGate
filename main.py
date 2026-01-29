"""
ZeroGate - Zero Trust Authentication and Authorization Framework
Main FastAPI Application
"""

import json
from datetime import datetime, timedelta
from typing import List
from pathlib import Path

from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from modules.database import get_db, init_db
from modules.models import User, Role, Device, AccessLog
from modules.schemas import (
    UserCreate, UserLogin, UserResponse, Token,
    RoleCreate, RoleResponse, DeviceResponse, AccessLogResponse
)
from modules.auth import (
    get_password_hash, authenticate_user, create_access_token,
    get_user_permissions, ACCESS_TOKEN_EXPIRE_MINUTES, check_permission
)
from modules.middleware import (
    verify_token, log_access, get_client_ip, get_device_fingerprint, security
)

# Paths
BASE_DIR = Path(__file__).resolve().parent

# Initialize FastAPI app
app = FastAPI(
    title="ZeroGate",
    description="Zero Trust Authentication and Authorization Framework",
    version="1.0.0"
)

# Mount static files and templates
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")

@app.on_event("startup")
async def startup():
    """Initialize database and create default roles"""
    init_db()
    db = next(get_db())
    
    # Create default roles if they don't exist
    default_roles = [
        {"name": "admin", "permissions": json.dumps(["admin:all"])},
        {"name": "user", "permissions": json.dumps(["read:self", "write:self"])},
        {"name": "viewer", "permissions": json.dumps(["read:self"])}
    ]
    
    for role_data in default_roles:
        existing = db.query(Role).filter(Role.name == role_data["name"]).first()
        if not existing:
            db.add(Role(**role_data))
    
    db.commit()
    db.close()


# =============================================================================
# HTML Page Routes
# =============================================================================

@app.get("/", response_class=HTMLResponse)
async def index_page(request: Request):
    """Home page"""
    return templates.TemplateResponse("index.html", {"request": request, "user": None})


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Login page"""
    return templates.TemplateResponse("login.html", {"request": request, "user": None})


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    """Register page"""
    return templates.TemplateResponse("register.html", {"request": request, "user": None})


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard_page(request: Request):
    """Dashboard page"""
    return templates.TemplateResponse("dashboard.html", {"request": request, "user": None})


@app.get("/admin", response_class=HTMLResponse)
async def admin_page(request: Request):
    """Admin panel page"""
    return templates.TemplateResponse("admin.html", {"request": request, "user": None})


@app.get("/logout")
async def logout():
    """Logout - redirect to home"""
    return RedirectResponse(url="/", status_code=302)


# =============================================================================
# API Health Check
# =============================================================================

@app.get("/api/health")
async def health_check():
    """API Health check endpoint"""
    return {
        "service": "ZeroGate",
        "status": "operational",
        "principle": "Never Trust, Always Verify"
    }


# =============================================================================
# Auth API Routes
# =============================================================================@app.post("/auth/register", response_model=UserResponse)
async def register(user_data: UserCreate, db: Session = Depends(get_db)):
    """Register a new user"""
    # Check existing user
    if db.query(User).filter(User.username == user_data.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    
    if db.query(User).filter(User.email == user_data.email).first():
        raise HTTPException(status_code=400, detail="Email already exists")
    
    # Assign default role if not specified
    role_id = user_data.role_id
    if not role_id:
        default_role = db.query(Role).filter(Role.name == "user").first()
        role_id = default_role.id if default_role else None
    
    # Create user
    user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=get_password_hash(user_data.password),
        role_id=role_id
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        is_active=user.is_active,
        is_admin=user.is_admin,
        role_name=user.role.name if user.role else None,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at
    )


@app.post("/auth/login", response_model=Token)
async def login(
    request: Request,
    login_data: UserLogin,
    db: Session = Depends(get_db)
):
    """Authenticate user and issue JWT token"""
    user = authenticate_user(db, login_data.username, login_data.password)
    
    if not user:
        log_access(db, None, request, 401, False, "Invalid credentials")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password"
        )
    
    # Update last login
    user.last_login = datetime.utcnow()
    
    # Register/update device
    ip_address = get_client_ip(request)
    device_fp = login_data.device_fingerprint or get_device_fingerprint(request)
    
    device = db.query(Device).filter(
        Device.user_id == user.id,
        Device.device_fingerprint == device_fp
    ).first()
    
    if device:
        device.last_seen = datetime.utcnow()
        device.ip_address = ip_address
    else:
        device = Device(
            user_id=user.id,
            device_fingerprint=device_fp,
            device_name=request.headers.get("User-Agent", "Unknown")[:100],
            ip_address=ip_address
        )
        db.add(device)
    
    db.commit()
    
    # Generate token with role and permissions
    permissions = get_user_permissions(user)
    token_data = {
        "sub": user.username,
        "user_id": user.id,
        "role": user.role.name if user.role else None,
        "permissions": permissions
    }
    
    access_token = create_access_token(
        data=token_data,
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    
    log_access(db, user.id, request, 200, True)
    
    return Token(
        access_token=access_token,
        token_type="bearer",
        expires_in=ACCESS_TOKEN_EXPIRE_MINUTES * 60
    )


# =============================================================================
# Protected Routes - Require Authentication
# =============================================================================

@app.get("/auth/me", response_model=UserResponse)
async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    """Get current authenticated user profile"""
    user = await verify_token(request, credentials)
    
    return UserResponse(
        id=user["id"],
        username=user["username"],
        email=user["email"],
        is_active=user["is_active"],
        is_admin=user["is_admin"],
        role_name=user["role_name"],
        mfa_enabled=user["mfa_enabled"],
        created_at=user["created_at"]
    )


@app.get("/auth/verify")
async def verify_session(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Verify current session and return trust score"""
    user = await verify_token(request, credentials)
    trust_score = getattr(request.state, "trust_score", 0)
    
    return {
        "valid": True,
        "user_id": user["id"],
        "username": user["username"],
        "trust_score": trust_score,
        "trust_level": (
            "high" if trust_score >= 80 else
            "medium" if trust_score >= 60 else
            "low" if trust_score >= 30 else
            "untrusted"
        )
    }


# =============================================================================
# Admin Routes - Require Admin Permission
# =============================================================================

@app.get("/admin/users", response_model=List[UserResponse])
async def list_users(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    """List all users (admin only)"""
    user = await verify_token(request, credentials)
    token_data = request.state.token_data
    
    if not check_permission("admin:all", token_data.permissions or []):
        log_access(db, user["id"], request, 403, False, "Admin permission required")
        raise HTTPException(status_code=403, detail="Admin permission required")
    
    users = db.query(User).all()
    log_access(db, user["id"], request, 200, True)
    
    return [
        UserResponse(
            id=u.id,
            username=u.username,
            email=u.email,
            is_active=u.is_active,
            is_admin=u.is_admin,
            role_name=u.role.name if u.role else None,
            mfa_enabled=u.mfa_enabled,
            created_at=u.created_at
        ) for u in users
    ]


@app.get("/admin/logs", response_model=List[AccessLogResponse])
async def get_access_logs(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Get access logs (admin only)"""
    user = await verify_token(request, credentials)
    token_data = request.state.token_data
    
    if not check_permission("admin:all", token_data.permissions or []):
        raise HTTPException(status_code=403, detail="Admin permission required")
    
    logs = db.query(AccessLog).order_by(AccessLog.timestamp.desc()).limit(limit).all()
    
    return [
        AccessLogResponse(
            id=log.id,
            user_id=log.user_id,
            endpoint=log.endpoint,
            method=log.method,
            ip_address=log.ip_address,
            status_code=log.status_code,
            access_granted=log.access_granted,
            denial_reason=log.denial_reason,
            timestamp=log.timestamp
        ) for log in logs
    ]


@app.get("/admin/roles", response_model=List[RoleResponse])
async def list_roles(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    """List all roles (admin only)"""
    user = await verify_token(request, credentials)
    token_data = request.state.token_data
    
    if not check_permission("admin:all", token_data.permissions or []):
        raise HTTPException(status_code=403, detail="Admin permission required")
    
    roles = db.query(Role).all()
    return roles


@app.post("/admin/roles", response_model=RoleResponse)
async def create_role(
    request: Request,
    role_data: RoleCreate,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    """Create a new role (admin only)"""
    user = await verify_token(request, credentials)
    token_data = request.state.token_data
    
    if not check_permission("admin:all", token_data.permissions or []):
        raise HTTPException(status_code=403, detail="Admin permission required")
    
    if db.query(Role).filter(Role.name == role_data.name).first():
        raise HTTPException(status_code=400, detail="Role already exists")
    
    role = Role(
        name=role_data.name,
        permissions=json.dumps(role_data.permissions)
    )
    db.add(role)
    db.commit()
    db.refresh(role)
    
    return role


@app.put("/admin/users/{user_id}/activate")
async def toggle_user_status(
    user_id: int,
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    """Activate/deactivate a user (admin only)"""
    admin = await verify_token(request, credentials)
    token_data = request.state.token_data
    
    if not check_permission("admin:all", token_data.permissions or []):
        raise HTTPException(status_code=403, detail="Admin permission required")
    
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    
    user.is_active = not user.is_active
    db.commit()
    
    return {"message": f"User {'activated' if user.is_active else 'deactivated'}", "is_active": user.is_active}


# =============================================================================
# Device Management
# =============================================================================

@app.get("/devices", response_model=List[DeviceResponse])
async def list_my_devices(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    """List current user's registered devices"""
    user = await verify_token(request, credentials)
    devices = db.query(Device).filter(Device.user_id == user["id"]).all()
    return devices


@app.put("/devices/{device_id}/trust")
async def toggle_device_trust(
    device_id: int,
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    """Toggle device trusted status"""
    user = await verify_token(request, credentials)
    
    device = db.query(Device).filter(
        Device.id == device_id,
        Device.user_id == user["id"]
    ).first()
    
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    
    device.is_trusted = not device.is_trusted
    db.commit()
    
    return {"message": f"Device {'trusted' if device.is_trusted else 'untrusted'}", "is_trusted": device.is_trusted}


# =============================================================================
# Run Application
# =============================================================================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
