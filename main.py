# fastapi starter with auth, rate limiting, the works
# ripped out the stuff I kept copy-pasting between projects

from fastapi import FastAPI, HTTPException, Depends, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, Field
from typing import Optional
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import wraps
from pathlib import Path

# ── App Setup ──

app = FastAPI(
    title="FastAPI Production Starter",
    version="2.0.0",
    description="Production-ready FastAPI boilerplate with auth, rate limiting, and SQLite",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=os.getenv("CORS_ORIGINS", "*").split(","),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = Path("data/app.db")
DB_PATH.parent.mkdir(exist_ok=True)
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_hex(32))  # obviously set this in prod


# ── Database ──

def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    db = get_db()
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            is_active INTEGER DEFAULT 1,
            created_at TEXT DEFAULT (datetime('now')),
            updated_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            key_hash TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            last_used TEXT,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS rate_limits (
            key TEXT PRIMARY KEY,
            count INTEGER DEFAULT 0,
            window_start TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            resource TEXT,
            ip_address TEXT,
            details TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
        CREATE INDEX IF NOT EXISTS idx_audit_log_user ON audit_log(user_id);
    """)
    db.close()


@app.on_event("startup")
async def startup():
    init_db()


# ── Auth Utilities ──

def hash_password(password: str) -> str:
    # pbkdf2 with 100k iterations. not bcrypt but still solid
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    return f"{salt}:{h.hex()}"


def verify_password(password: str, password_hash: str) -> bool:
    salt, h = password_hash.split(":")
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    return hmac.compare_digest(check.hex(), h)


def create_token(user_id: int, role: str, expires_hours: int = 24) -> str:
    payload = {
        "user_id": user_id,
        "role": role,
        "exp": (datetime.utcnow() + timedelta(hours=expires_hours)).isoformat(),
        "nonce": secrets.token_hex(8),
    }
    data = json.dumps(payload, separators=(",", ":"))
    sig = hmac.new(SECRET_KEY.encode(), data.encode(), hashlib.sha256).hexdigest()
    return f"{data}|{sig}"


def decode_token(token: str) -> dict:
    try:
        data, sig = token.rsplit("|", 1)
        expected = hmac.new(SECRET_KEY.encode(), data.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError("Invalid signature")
        payload = json.loads(data)
        if datetime.fromisoformat(payload["exp"]) < datetime.utcnow():
            raise ValueError("Token expired")
        return payload
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")


# ── Dependencies ──

async def get_current_user(request: Request):
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        payload = decode_token(auth[7:])
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE id = ? AND is_active = 1", (payload["user_id"],)).fetchone()
        db.close()
        if not user:
            raise HTTPException(401, "User not found or inactive")
        return dict(user)

    if auth.startswith("ApiKey "):
        key = auth[7:]
        key_hash = hashlib.sha256(key.encode()).hexdigest()
        db = get_db()
        api_key = db.execute(
            "SELECT ak.*, u.* FROM api_keys ak JOIN users u ON ak.user_id = u.id WHERE ak.key_hash = ?",
            (key_hash,)
        ).fetchone()
        if api_key:
            db.execute("UPDATE api_keys SET last_used = datetime('now') WHERE key_hash = ?", (key_hash,))
            db.commit()
            db.close()
            return dict(api_key)
        db.close()

    raise HTTPException(401, "Missing or invalid authentication")


def require_role(role: str):
    async def checker(user=Depends(get_current_user)):
        if user.get("role") != role and user.get("role") != "admin":
            raise HTTPException(403, f"Requires role: {role}")
        return user
    return checker


# ── Rate Limiting ──

# requests per window, window in seconds
RATE_LIMITS = {"default": (60, 60), "auth": (10, 60), "api": (100, 60)}


async def rate_limit(request: Request, tier: str = "default"):
    max_requests, window_seconds = RATE_LIMITS.get(tier, RATE_LIMITS["default"])
    key = f"{tier}:{request.client.host}"
    db = get_db()
    row = db.execute("SELECT count, window_start FROM rate_limits WHERE key = ?", (key,)).fetchone()
    now = datetime.utcnow()

    if row:
        window_start = datetime.fromisoformat(row["window_start"])
        if (now - window_start).total_seconds() > window_seconds:
            db.execute("UPDATE rate_limits SET count = 1, window_start = ? WHERE key = ?", (now.isoformat(), key))
        elif row["count"] >= max_requests:
            db.close()
            raise HTTPException(429, "Rate limit exceeded")
        else:
            db.execute("UPDATE rate_limits SET count = count + 1 WHERE key = ?", (key,))
    else:
        db.execute("INSERT INTO rate_limits (key, count, window_start) VALUES (?, 1, ?)", (key, now.isoformat()))

    db.commit()
    db.close()


# ── Audit Logging ──

def audit(user_id, action, resource=None, ip=None, details=None):
    db = get_db()
    db.execute(
        "INSERT INTO audit_log (user_id, action, resource, ip_address, details) VALUES (?,?,?,?,?)",
        (user_id, action, resource, ip, json.dumps(details) if details else None)
    )
    db.commit()
    db.close()


# ── Models ──

class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5)
    username: str = Field(..., min_length=3, max_length=30)
    password: str = Field(..., min_length=8)

class LoginRequest(BaseModel):
    email: str
    password: str

class CreateApiKeyRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=50)


# ── Auth Routes ──

@app.post("/auth/register", status_code=201)
async def register(req: RegisterRequest, request: Request):
    await rate_limit(request, "auth")
    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ? OR username = ?", (req.email, req.username)).fetchone()
    if existing:
        db.close()
        raise HTTPException(409, "Email or username already exists")

    password_hash = hash_password(req.password)
    cursor = db.execute(
        "INSERT INTO users (email, username, password_hash) VALUES (?, ?, ?)",
        (req.email, req.username, password_hash)
    )
    db.commit()
    user_id = cursor.lastrowid
    audit(user_id, "register", ip=request.client.host)
    token = create_token(user_id, "user")
    db.close()
    return {"token": token, "user_id": user_id, "username": req.username}


@app.post("/auth/login")
async def login(req: LoginRequest, request: Request):
    await rate_limit(request, "auth")
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (req.email,)).fetchone()
    db.close()
    if not user or not verify_password(req.password, user["password_hash"]):
        raise HTTPException(401, "Invalid credentials")
    if not user["is_active"]:
        raise HTTPException(403, "Account disabled")
    audit(user["id"], "login", ip=request.client.host)
    token = create_token(user["id"], user["role"])
    return {"token": token, "user_id": user["id"], "username": user["username"], "role": user["role"]}


# ── API Key Management ──

@app.post("/auth/api-keys")
async def create_api_key(req: CreateApiKeyRequest, user=Depends(get_current_user)):
    raw_key = f"sk_{secrets.token_hex(24)}"
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    db = get_db()
    db.execute("INSERT INTO api_keys (user_id, key_hash, name) VALUES (?, ?, ?)", (user["id"], key_hash, req.name))
    db.commit()
    db.close()
    return {"key": raw_key, "name": req.name, "note": "Save this now, you won't see it again."}


@app.get("/auth/api-keys")
async def list_api_keys(user=Depends(get_current_user)):
    db = get_db()
    keys = db.execute("SELECT id, name, last_used, created_at FROM api_keys WHERE user_id = ?", (user["id"],)).fetchall()
    db.close()
    return [dict(k) for k in keys]


# ── User Routes ──

@app.get("/users/me")
async def get_me(user=Depends(get_current_user)):
    return {k: user[k] for k in ["id", "email", "username", "role", "created_at"] if k in user}


@app.get("/users", dependencies=[Depends(require_role("admin"))])
async def list_users(page: int = 1, per_page: int = 20):
    db = get_db()
    offset = (page - 1) * per_page
    users = db.execute(
        "SELECT id, email, username, role, is_active, created_at FROM users ORDER BY id LIMIT ? OFFSET ?",
        (per_page, offset)
    ).fetchall()
    total = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    db.close()
    return {"users": [dict(u) for u in users], "total": total, "page": page, "pages": (total + per_page - 1) // per_page}


# ── Health & Meta ──

@app.get("/health")
async def health():
    try:
        db = get_db()
        db.execute("SELECT 1")  # the world's lamest query
        db.close()
        return {"status": "healthy", "db": "connected", "timestamp": datetime.utcnow().isoformat()}
    except Exception as e:
        return JSONResponse({"status": "unhealthy", "error": str(e)}, status_code=503)


@app.get("/audit", dependencies=[Depends(require_role("admin"))])
async def get_audit_log(limit: int = 100):
    db = get_db()
    logs = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    db.close()
    return [dict(l) for l in logs]


# ── Error Handlers ──

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    # TODO: send these to sentry or something instead of just swallowing them
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "type": type(exc).__name__}
    )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
