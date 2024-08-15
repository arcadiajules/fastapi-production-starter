# FastAPI Production Starter

A batteries-included FastAPI boilerplate with authentication, API key management, rate limiting, audit logging, and SQLite — ready for production.

## Features

- **JWT-style Auth** — Register, login, token-based authentication with HMAC signing
- **API Key Management** — Generate and manage API keys for programmatic access
- **Rate Limiting** — Per-IP, per-tier rate limiting (auth, API, default)
- **Role-Based Access** — User/admin roles with decorator-based enforcement
- **Audit Logging** — Track all auth events and admin actions
- **SQLite + WAL** — Zero-config database with write-ahead logging for performance
- **CORS Configured** — Production-ready CORS middleware
- **Health Endpoint** — `/health` for monitoring and load balancers

## Quick Start

```bash
pip install fastapi uvicorn pydantic
python main.py
```

Open `http://localhost:8000/docs` for interactive API docs.

## API

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/auth/register` | POST | No | Create account |
| `/auth/login` | POST | No | Get auth token |
| `/auth/api-keys` | POST | Yes | Generate API key |
| `/auth/api-keys` | GET | Yes | List your API keys |
| `/users/me` | GET | Yes | Get your profile |
| `/users` | GET | Admin | List all users |
| `/audit` | GET | Admin | View audit log |
| `/health` | GET | No | Health check |

## Auth

```bash
# Register
curl -X POST http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","username":"demo","password":"securepass123"}'

# Use token
curl http://localhost:8000/users/me \
  -H "Authorization: Bearer <token>"

# Or use API key
curl http://localhost:8000/users/me \
  -H "Authorization: ApiKey sk_<your_key>"
```

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | Random | HMAC signing key |
| `CORS_ORIGINS` | `*` | Allowed origins (comma-separated) |
