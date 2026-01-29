# ZeroGate

Zero Trust Authentication and Authorization Framework

## Principle

**Never Trust, Always Verify**

## Features

- JWT Authentication
- Role-Based Access Control (RBAC)
- Continuous Verification
- Device Trust Scoring
- Access Logging & Audit Trail

## Setup

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Run server
python main.py
```

## API Endpoints

### Public
- `GET /` - Health check
- `POST /auth/register` - Register user
- `POST /auth/login` - Login and get JWT

### Protected
- `GET /auth/me` - Get current user
- `GET /auth/verify` - Verify session & trust score
- `GET /devices` - List user devices
- `PUT /devices/{id}/trust` - Toggle device trust

### Admin
- `GET /admin/users` - List all users
- `GET /admin/logs` - Access logs
- `GET /admin/roles` - List roles
- `POST /admin/roles` - Create role
- `PUT /admin/users/{id}/activate` - Toggle user status

## License

MIT
