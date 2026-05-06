from fastapi import FastAPI, APIRouter, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, EmailStr
from typing import List, Optional
from datetime import datetime, timedelta
import uuid
import jwt
import hashlib

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Auth config
SECRET_KEY = os.environ.get('JWT_SECRET', 'bespoke-construction-secret-2026')
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24

# Hardcoded admin credentials (MOCKED simple admin for MVP)
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD_HASH = hashlib.sha256("bespoke2026".encode()).hexdigest()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/admin/login", auto_error=False)

# App
app = FastAPI(title="Bespoke Construction API")
api_router = APIRouter(prefix="/api")


# ---------- Models ----------
def now_iso():
    return datetime.utcnow().isoformat()


class Lead(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    company: Optional[str] = ""
    email: EmailStr
    phone: Optional[str] = ""
    service: Optional[str] = ""
    budget: Optional[str] = ""
    message: str
    created_at: str = Field(default_factory=now_iso)
    status: str = "new"  # new | contacted | won | lost


class LeadCreate(BaseModel):
    name: str
    company: Optional[str] = ""
    email: EmailStr
    phone: Optional[str] = ""
    service: Optional[str] = ""
    budget: Optional[str] = ""
    message: str


class Subscriber(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    email: EmailStr
    created_at: str = Field(default_factory=now_iso)


class SubscriberCreate(BaseModel):
    email: EmailStr


class Application(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str
    email: EmailStr
    phone: Optional[str] = ""
    role: Optional[str] = ""
    cover: str
    created_at: str = Field(default_factory=now_iso)


class ApplicationCreate(BaseModel):
    name: str
    email: EmailStr
    phone: Optional[str] = ""
    role: Optional[str] = ""
    cover: str


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class StatusUpdate(BaseModel):
    status: str


# ---------- Auth helpers ----------
def create_token(username: str) -> str:
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode({"sub": username, "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)


def get_current_admin(token: Optional[str] = Depends(oauth2_scheme)):
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated")
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload.get("sub")
        if username != ADMIN_USERNAME:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token")
        return username
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token")


# ---------- Public Routes ----------
@api_router.get("/")
async def root():
    return {"message": "Bespoke Construction API", "status": "ok"}


@api_router.post("/leads", response_model=Lead, status_code=201)
async def create_lead(payload: LeadCreate):
    lead = Lead(**payload.model_dump())
    await db.leads.insert_one(lead.model_dump())
    return lead


@api_router.post("/subscribers", response_model=Subscriber, status_code=201)
async def create_subscriber(payload: SubscriberCreate):
    existing = await db.subscribers.find_one({"email": payload.email})
    if existing:
        return Subscriber(**existing)
    sub = Subscriber(email=payload.email)
    await db.subscribers.insert_one(sub.model_dump())
    return sub


@api_router.post("/applications", response_model=Application, status_code=201)
async def create_application(payload: ApplicationCreate):
    app_doc = Application(**payload.model_dump())
    await db.applications.insert_one(app_doc.model_dump())
    return app_doc


# ---------- Admin Auth ----------
@api_router.post("/admin/login", response_model=TokenResponse)
async def admin_login(payload: LoginRequest):
    if payload.username != ADMIN_USERNAME:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    if hashlib.sha256(payload.password.encode()).hexdigest() != ADMIN_PASSWORD_HASH:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials")
    token = create_token(payload.username)
    return TokenResponse(access_token=token)


@api_router.get("/admin/me")
async def admin_me(user: str = Depends(get_current_admin)):
    return {"username": user, "role": "admin"}


# ---------- Admin protected ----------
@api_router.get("/admin/leads", response_model=List[Lead])
async def list_leads(_: str = Depends(get_current_admin)):
    docs = await db.leads.find().sort("created_at", -1).to_list(500)
    return [Lead(**{k: v for k, v in d.items() if k != "_id"}) for d in docs]


@api_router.patch("/admin/leads/{lead_id}", response_model=Lead)
async def update_lead_status(lead_id: str, payload: StatusUpdate, _: str = Depends(get_current_admin)):
    if payload.status not in {"new", "contacted", "won", "lost"}:
        raise HTTPException(400, "Invalid status")
    res = await db.leads.find_one_and_update(
        {"id": lead_id}, {"$set": {"status": payload.status}}, return_document=True
    )
    if not res:
        raise HTTPException(404, "Lead not found")
    return Lead(**{k: v for k, v in res.items() if k != "_id"})


@api_router.delete("/admin/leads/{lead_id}", status_code=204)
async def delete_lead(lead_id: str, _: str = Depends(get_current_admin)):
    res = await db.leads.delete_one({"id": lead_id})
    if res.deleted_count == 0:
        raise HTTPException(404, "Lead not found")
    return None


@api_router.get("/admin/subscribers", response_model=List[Subscriber])
async def list_subscribers(_: str = Depends(get_current_admin)):
    docs = await db.subscribers.find().sort("created_at", -1).to_list(1000)
    return [Subscriber(**{k: v for k, v in d.items() if k != "_id"}) for d in docs]


@api_router.get("/admin/applications", response_model=List[Application])
async def list_applications(_: str = Depends(get_current_admin)):
    docs = await db.applications.find().sort("created_at", -1).to_list(500)
    return [Application(**{k: v for k, v in d.items() if k != "_id"}) for d in docs]


@api_router.get("/admin/stats")
async def admin_stats(_: str = Depends(get_current_admin)):
    leads_total = await db.leads.count_documents({})
    leads_new = await db.leads.count_documents({"status": "new"})
    leads_won = await db.leads.count_documents({"status": "won"})
    subs = await db.subscribers.count_documents({})
    apps = await db.applications.count_documents({})
    return {
        "leads_total": leads_total,
        "leads_new": leads_new,
        "leads_won": leads_won,
        "subscribers": subs,
        "applications": apps,
    }


app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
