from fastapi import FastAPI, Request, Form, Depends, HTTPException, status, File, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy import create_engine, Column, Integer, String, Text, Boolean
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session
import sqlite3
import os
import subprocess
import json
import hashlib
import base64
from typing import Optional
import secrets
from passlib.context import CryptContext

# Initialize FastAPI app
app = FastAPI(title="Vulnerable Web App - DAST Demo", version="1.0.0")

# Security context
security = HTTPBasic()
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Database setup
SQLALCHEMY_DATABASE_URL = "sqlite:///./vulnerable_app.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

# Templates
templates = Jinja2Templates(directory="templates")

# Mount static files
app.mount("/static", StaticFiles(directory="static"), name="static")

# Database Models
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    is_admin = Column(Boolean, default=False)

class Post(Base):
    __tablename__ = "posts"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    content = Column(Text)
    author_id = Column(Integer)

# Create tables
Base.metadata.create_all(bind=engine)

# Database dependency
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Helper functions
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_current_user(credentials: HTTPBasicCredentials = Depends(security), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == credentials.username).first()
    if not user or not verify_password(credentials.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Basic"},
        )
    return user

# Initialize with some data
def init_db():
    db = SessionLocal()
    if db.query(User).count() == 0:
        admin_user = User(
            username="admin",
            email="admin@vulnerable.com",
            hashed_password=get_password_hash("admin123"),
            is_admin=True
        )
        db.add(admin_user)
        db.commit()
    db.close()

init_db()

# ============================================================================
# VULNERABLE ENDPOINTS FOR DAST TESTING
# ============================================================================

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Home page - vulnerable to XSS"""
    return templates.TemplateResponse("index.html", {"request": request})

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    """Login page"""
    return templates.TemplateResponse("login.html", {"request": request})

@app.post("/login")
async def login(
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db)
):
    """Vulnerable login - SQL Injection possible"""
    # VULNERABILITY: SQL Injection
    query = f"SELECT * FROM users WHERE username = '{username}' AND hashed_password = '{password}'"
    try:
        result = db.execute(query)
        user = result.fetchone()
        if user:
            return {"message": "Login successful", "user": username}
        else:
            return {"message": "Login failed"}
    except Exception as e:
        return {"error": str(e)}

@app.get("/search")
async def search(q: str):
    """Vulnerable search - XSS and SQL Injection"""
    # VULNERABILITY: XSS and SQL Injection
    return {"query": q, "results": f"Search results for: {q}"}

@app.get("/user/{user_id}")
async def get_user(user_id: int, db: Session = Depends(get_db)):
    """Vulnerable user endpoint - IDOR"""
    # VULNERABILITY: Insecure Direct Object Reference (IDOR)
    user = db.query(User).filter(User.id == user_id).first()
    if user:
        return {
            "id": user.id,
            "username": user.username,
            "email": user.email,
            "is_admin": user.is_admin
        }
    return {"error": "User not found"}

@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    """Vulnerable file upload - Path Traversal and File Upload"""
    # VULNERABILITY: Path Traversal and Unsafe File Upload
    filename = file.filename
    file_path = f"uploads/{filename}"
    
    # Create uploads directory if it doesn't exist
    os.makedirs("uploads", exist_ok=True)
    
    with open(file_path, "wb") as buffer:
        content = await file.read()
        buffer.write(content)
    
    return {"message": f"File uploaded: {filename}", "path": file_path}

@app.get("/admin")
async def admin_panel(request: Request, current_user: User = Depends(get_current_user)):
    """Admin panel - Access Control"""
    # VULNERABILITY: Missing access control check
    return templates.TemplateResponse("admin.html", {"request": request, "user": current_user})

@app.get("/api/users")
async def get_users(db: Session = Depends(get_db)):
    """Vulnerable API - Information Disclosure"""
    # VULNERABILITY: Information Disclosure - returns all users
    users = db.query(User).all()
    return [{"id": user.id, "username": user.username, "email": user.email} for user in users]

@app.post("/api/execute")
async def execute_command(command: str = Form(...)):
    """Vulnerable command execution - RCE"""
    # VULNERABILITY: Remote Code Execution
    try:
        result = subprocess.run(command, shell=True, capture_output=True, text=True)
        return {"output": result.stdout, "error": result.stderr}
    except Exception as e:
        return {"error": str(e)}

@app.get("/api/config")
async def get_config():
    """Vulnerable config endpoint - Information Disclosure"""
    # VULNERABILITY: Information Disclosure
    config = {
        "database_url": SQLALCHEMY_DATABASE_URL,
        "secret_key": "super_secret_key_123",
        "admin_password": "admin123",
        "debug_mode": True
    }
    return config

@app.post("/api/reflected-xss")
async def reflected_xss(name: str = Form(...)):
    """Vulnerable endpoint - Reflected XSS"""
    # VULNERABILITY: Reflected XSS
    return {"message": f"Hello {name}!"}

@app.get("/api/stored-xss")
async def stored_xss_get(db: Session = Depends(get_db)):
    """Get stored XSS content"""
    # VULNERABILITY: Stored XSS
    posts = db.query(Post).all()
    return [{"id": post.id, "title": post.title, "content": post.content} for post in posts]

@app.post("/api/stored-xss")
async def stored_xss_post(
    title: str = Form(...),
    content: str = Form(...),
    db: Session = Depends(get_db)
):
    """Store XSS content"""
    # VULNERABILITY: Stored XSS
    post = Post(title=title, content=content, author_id=1)
    db.add(post)
    db.commit()
    return {"message": "Post created"}

@app.get("/api/ssrf")
async def ssrf_proxy(url: str):
    """Vulnerable SSRF endpoint"""
    # VULNERABILITY: Server-Side Request Forgery
    import requests
    try:
        response = requests.get(url, timeout=5)  # Add timeout to prevent hanging
        return {"status": response.status_code, "content": response.text[:500]}
    except Exception as e:
        return {"error": str(e)}

@app.get("/api/xxe")
async def xxe_endpoint():
    """Vulnerable XXE endpoint"""
    # VULNERABILITY: XML External Entity
    return {"message": "XXE endpoint - send XML with external entities"}

@app.get("/api/weak-auth")
async def weak_auth(username: str, password: str):
    """Weak authentication"""
    # VULNERABILITY: Weak authentication
    if username == "admin" and password == "admin":
        return {"authenticated": True, "role": "admin"}
    return {"authenticated": False}

@app.get("/api/sensitive-data")
async def sensitive_data():
    """Sensitive data exposure"""
    # VULNERABILITY: Sensitive data exposure
    return {
        "credit_cards": ["4111-1111-1111-1111", "5555-5555-5555-4444"],
        "ssn": "123-45-6789",
        "api_keys": ["sk-1234567890abcdef", "pk_test_1234567890"],
        "passwords": ["password123", "admin123"]
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8080) 