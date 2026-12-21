import os
import secrets
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from typing import Any
from zoneinfo import ZoneInfo

import jwt
import psycopg
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from passlib.context import CryptContext
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

VENDO_ID = "JPTech_Vendo_01"
PH_TIMEZONE = ZoneInfo("Asia/Manila")
DATABASE_URL = os.getenv("DATABASE_URL", "")
JWT_SECRET = os.getenv("JWT_SECRET", "")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
bearer = HTTPBearer(auto_error=False)
app = FastAPI(title="JPTech PisoWiFi Cloud API", version="1.0.0")
origins = {x.strip().rstrip("/") for x in os.getenv("FRONTEND_URL", "").split(",") if x.strip()}
origins.add("http://localhost:5173")
app.add_middleware(CORSMiddleware, allow_origins=sorted(origins), allow_origin_regex=r"https://.*\.vercel\.app", allow_credentials=True, allow_methods=["*"], allow_headers=["*"])

@app.middleware("http")
async def prevent_api_caching(request, call_next):
    response=await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"]="no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"]="no-cache"
        response.headers["Expires"]="0"
    return response

def db():
    if not DATABASE_URL: raise HTTPException(503, "DATABASE_URL is not configured")
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=10)

def initialize():
    if not DATABASE_URL: return
    sql = """
    CREATE TABLE IF NOT EXISTS vendo_transactions (vendo_id TEXT NOT NULL, local_id TEXT NOT NULL, user_id TEXT, amount NUMERIC NOT NULL DEFAULT 0, minutes INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT NOW()::text, PRIMARY KEY(vendo_id,local_id));
    CREATE TABLE IF NOT EXISTS vendo_users (vendo_id TEXT NOT NULL, mac_address TEXT NOT NULL, time_balance INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active', plan TEXT, updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(vendo_id,mac_address));
    CREATE TABLE IF NOT EXISTS vendo_vouchers (vendo_id TEXT NOT NULL, code TEXT NOT NULL, time_minutes INTEGER NOT NULL DEFAULT 0, is_used BOOLEAN NOT NULL DEFAULT FALSE, used_by TEXT, expires_at TEXT, PRIMARY KEY(vendo_id,code));
    CREATE TABLE IF NOT EXISTS vendo_telemetry (vendo_id TEXT PRIMARY KEY, ping_ms INTEGER, wan_online BOOLEAN, sd_used_gb NUMERIC, sd_total_gb NUMERIC, sd_used_percent NUMERIC, sd_health_status TEXT, neon_db_size_mb NUMERIC, cpu_temp_c NUMERIC, ram_used_percent NUMERIC, uptime_seconds BIGINT, last_heartbeat TIMESTAMPTZ DEFAULT NOW());
    CREATE TABLE IF NOT EXISTS vendo_commands (id BIGSERIAL PRIMARY KEY, vendo_id TEXT NOT NULL, action TEXT NOT NULL, payload JSONB NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING', created_at TIMESTAMPTZ DEFAULT NOW(), executed_at TIMESTAMPTZ);
    CREATE INDEX IF NOT EXISTS vendo_commands_vendo_created_idx ON vendo_commands(vendo_id,created_at DESC);
    """
    with psycopg.connect(DATABASE_URL) as c: c.execute(sql)

@app.on_event("startup")
def startup(): initialize()

def auth(creds: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if not JWT_SECRET: raise HTTPException(503, "JWT_SECRET is not configured")
    if not creds: raise HTTPException(401, "Authentication required")
    try:
        claims = jwt.decode(creds.credentials, JWT_SECRET, algorithms=["HS256"])
        if claims.get("sub") != ADMIN_USERNAME: raise ValueError()
    except Exception: raise HTTPException(401, "Invalid or expired token")

def query(sql: str, params: tuple = ()):
    with db() as c: return c.execute(sql, params).fetchall()

def scalar(sql: str, params: tuple = ()):
    rows=query(sql,params); return next(iter(rows[0].values())) if rows else None

def parse_datetime(value):
    if isinstance(value, datetime): return value if value.tzinfo else value.replace(tzinfo=PH_TIMEZONE)
    if not value: return None
    try:
        parsed=datetime.fromisoformat(str(value).replace("Z","+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=PH_TIMEZONE)
    except ValueError: return None

def enqueue(c, action: str, payload: dict):
    c.execute("INSERT INTO vendo_commands(vendo_id,action,payload) VALUES(%s,%s,%s)", (VENDO_ID, action, psycopg.types.json.Jsonb(payload)))

class Login(BaseModel): username: str; password: str
class Action(BaseModel): action: str; minutes: int | None = Field(default=None, ge=1, le=525600)
class VoucherBatch(BaseModel): count: int = Field(ge=1, le=500); minutes: int = Field(gt=0, le=525600); expires_at: datetime | None = None

@app.get("/health")
def health(): return {"ok": True}

@app.get("/api/health/db")
def health_db():
    names=("vendo_transactions","vendo_users","vendo_vouchers","vendo_telemetry")
    with db() as c:
        counts={name:c.execute(f"SELECT COUNT(*) AS count FROM {name} WHERE vendo_id=%s",(VENDO_ID,)).fetchone()["count"] for name in names}
    return {"ok":True,"vendo_id":VENDO_ID,"counts":counts}

@app.post("/api/auth/login")
def login(data: Login):
    if not JWT_SECRET or not ADMIN_PASSWORD: raise HTTPException(503, "Admin/JWT environment is not configured")
    valid = secrets.compare_digest(data.username, ADMIN_USERNAME)
    try:
        valid = valid and (pwd.verify(data.password, ADMIN_PASSWORD) if ADMIN_PASSWORD.startswith("$2") else secrets.compare_digest(data.password, ADMIN_PASSWORD))
    except Exception: valid = False
    if not valid: raise HTTPException(401, "Invalid username or password")
    token=jwt.encode({"sub": ADMIN_USERNAME, "iat": datetime.now(timezone.utc), "exp": datetime.now(timezone.utc)+timedelta(hours=12)}, JWT_SECRET, algorithm="HS256")
    return {"access_token": token, "token_type": "bearer"}

@app.get("/api/dashboard/overview", dependencies=[Depends(auth)])
def overview():
    now=datetime.now(timezone.utc); start=now.replace(hour=0,minute=0,second=0,microsecond=0)
    week=start-timedelta(days=start.weekday()); month=start.replace(day=1)
    sales=query("SELECT COALESCE(SUM(amount) FILTER(WHERE NULLIF(created_at::text,'')::timestamptz >= %s),0) AS today, COALESCE(SUM(amount) FILTER(WHERE NULLIF(created_at::text,'')::timestamptz >= %s),0) AS week, COALESCE(SUM(amount) FILTER(WHERE NULLIF(created_at::text,'')::timestamptz >= %s),0) AS month_total, COALESCE(SUM(amount),0) AS all_time FROM vendo_transactions WHERE vendo_id=%s",(start,week,month,VENDO_ID))[0]
    chart=query('SELECT d::date AS "day", COALESCE(SUM(t.amount),0) AS sales FROM generate_series((CURRENT_DATE-13)::timestamp,CURRENT_DATE::timestamp,\'1 day\') d LEFT JOIN vendo_transactions t ON t.vendo_id=%s AND NULLIF(t.created_at::text,\'\')::timestamptz >= d AND NULLIF(t.created_at::text,\'\')::timestamptz < d+interval \'1 day\' GROUP BY d ORDER BY d',(VENDO_ID,))
    counts=query("SELECT COUNT(*) FILTER(WHERE lower(status)='active' AND time_balance>0) active, COUNT(*) FILTER(WHERE lower(status)='paused') paused, COUNT(*) total FROM vendo_users WHERE vendo_id=%s",(VENDO_ID,))[0]
    heartbeat_sql="CASE WHEN NULLIF(last_heartbeat::text,'') IS NULL THEN NULL WHEN last_heartbeat::text ~ '(Z|[+-][0-9]{2}(:[0-9]{2})?)$' THEN last_heartbeat::text::timestamptz ELSE last_heartbeat::text::timestamp AT TIME ZONE 'Asia/Manila' END"
    tel=query(f"SELECT *, (EXTRACT(EPOCH FROM (NOW() - ({heartbeat_sql}))) < 180) AS is_online FROM vendo_telemetry WHERE vendo_id=%s",(VENDO_ID,)); t=tel[0] if tel else {}
    heartbeat=parse_datetime(t.get("last_heartbeat")); fresh=bool(t.get("is_online"))
    db_size=scalar("SELECT ROUND((pg_database_size(current_database()) / 1048576.0)::numeric, 2)") or 0
    return {"sales":{"today":sales["today"],"week":sales["week"],"month":sales["month_total"],"all_time":sales["all_time"],"daily":chart},"users":counts,"connection":{"ping_ms":t.get("ping_ms") or 0,"is_online":fresh,"wan_online":bool(t.get("wan_online")) and fresh,"quality":("Waiting for first telemetry sync" if not t else "Offline" if not fresh or not t.get("wan_online") else "Excellent" if (t.get("ping_ms") or 999)<=50 else "Good" if t["ping_ms"]<=120 else "Lag"),"last_heartbeat":heartbeat.isoformat() if heartbeat else None},"storage":{"neon_db_size_mb":float(db_size),"neon_percent":round(float(db_size)/512*100,1),"sd_used_gb":t.get("sd_used_gb") or 0,"sd_total_gb":t.get("sd_total_gb") or 0,"sd_used_percent":t.get("sd_used_percent") or 0,"sd_health_status":t.get("sd_health_status") or "Waiting for first telemetry sync","cpu_temp_c":t.get("cpu_temp_c") or 0,"ram_used_percent":t.get("ram_used_percent") or 0,"uptime_seconds":t.get("uptime_seconds") or 0}}

@app.get("/api/users", dependencies=[Depends(auth)])
def users(search: str = "", status: str = Query("all", pattern="^(all|active|paused|expired)$")):
    clauses=["vendo_id=%s"]; args=[VENDO_ID]
    if search: clauses.append("mac_address ILIKE %s"); args.append(f"%{search}%")
    if status=="expired": clauses.append("time_balance<=0")
    elif status!="all": clauses.append("lower(status)=%s"); args.append(status)
    return query("SELECT mac_address,time_balance,status,plan,updated_at FROM vendo_users WHERE "+" AND ".join(clauses)+" ORDER BY updated_at DESC",tuple(args))

@app.delete("/api/users/{mac_address}", dependencies=[Depends(auth)])
def delete_user(mac_address: str):
    with db() as c:
        c.execute("DELETE FROM vendo_users WHERE vendo_id=%s AND mac_address=%s",(VENDO_ID,mac_address)); enqueue(c,"DELETE_USER",{"mac_address":mac_address})
    return {"ok":True,"queued":True}

@app.post("/api/users/{mac_address}/action", dependencies=[Depends(auth)])
def user_action(mac_address: str, data: Action):
    act=data.action.upper()
    if act not in ("ADD_TIME","PAUSE_USER","RESUME_USER"): raise HTTPException(400,"Unsupported action")
    if act=="ADD_TIME" and not data.minutes: raise HTTPException(400,"minutes is required")
    with db() as c:
        if act=="ADD_TIME": c.execute("UPDATE vendo_users SET time_balance=time_balance+%s,updated_at=NOW() WHERE vendo_id=%s AND mac_address=%s",(data.minutes,VENDO_ID,mac_address)); payload={"mac_address":mac_address,"minutes":data.minutes}
        else:
            status="paused" if act=="PAUSE_USER" else "active"
            c.execute("UPDATE vendo_users SET status=%s,updated_at=NOW() WHERE vendo_id=%s AND mac_address=%s",(status,VENDO_ID,mac_address)); payload={"mac_address":mac_address}
        enqueue(c,act,payload)
    return {"ok":True,"queued":True}

@app.get("/api/vouchers", dependencies=[Depends(auth)])
def vouchers(search: str="", used: str="all"):
    sql="SELECT code,time_minutes,is_used,used_by,expires_at FROM vendo_vouchers WHERE vendo_id=%s"; args=[VENDO_ID]
    if used in ("used","unused"): sql+=" AND is_used=%s"; args.append(used=="used")
    if search: sql+=" AND code ILIKE %s"; args.append(f"%{search}%")
    return query(sql+" ORDER BY code",tuple(args))

@app.post("/api/vouchers", dependencies=[Depends(auth)])
def create_vouchers(data: VoucherBatch):
    import string
    codes=[]
    with db() as c:
        for _ in range(data.count):
            code="".join(secrets.choice(string.ascii_uppercase+string.digits) for _ in range(10))
            expiry=data.expires_at.isoformat() if data.expires_at else None
            c.execute("INSERT INTO vendo_vouchers(vendo_id,code,time_minutes,expires_at) VALUES(%s,%s,%s,%s) ON CONFLICT DO NOTHING",(VENDO_ID,code,data.minutes,expiry)); enqueue(c,"CREATE_VOUCHER",{"code":code,"minutes":data.minutes,"expires_at":expiry}); codes.append(code)
    return {"codes":codes}

@app.delete("/api/vouchers/{code}", dependencies=[Depends(auth)])
def delete_voucher(code: str):
    with db() as c: c.execute("DELETE FROM vendo_vouchers WHERE vendo_id=%s AND code=%s",(VENDO_ID,code)); enqueue(c,"DELETE_VOUCHER",{"code":code})
    return {"ok":True,"queued":True}

@app.delete("/api/vouchers", dependencies=[Depends(auth)])
def delete_all_vouchers():
    with db() as c:
        codes=c.execute("SELECT code FROM vendo_vouchers WHERE vendo_id=%s",(VENDO_ID,)).fetchall()
        c.execute("DELETE FROM vendo_vouchers WHERE vendo_id=%s",(VENDO_ID,))
        for row in codes: enqueue(c,"DELETE_VOUCHER",{"code":row["code"]})
    return {"ok":True,"deleted":len(codes),"queued":True}

@app.get("/api/transactions", dependencies=[Depends(auth)])
def transactions(limit:int=Query(50,ge=1,le=500), offset:int=Query(0,ge=0), start:date|None=None, end:date|None=None):
    clauses=["vendo_id=%s"]; args: list[Any]=[VENDO_ID]
    if start: clauses.append("NULLIF(created_at::text,'')::timestamptz >= %s"); args.append(start)
    if end: clauses.append("NULLIF(created_at::text,'')::timestamptz < %s"); args.append(end+timedelta(days=1))
    where=" AND ".join(clauses)
    rows=query(f"SELECT local_id,user_id,amount,minutes,created_at FROM vendo_transactions WHERE {where} ORDER BY NULLIF(created_at::text,'')::timestamptz DESC NULLS LAST LIMIT %s OFFSET %s",tuple(args+[limit,offset]))
    total=scalar(f"SELECT COUNT(*) FROM vendo_transactions WHERE {where}",tuple(args))
    return {"items":rows,"total":total,"limit":limit,"offset":offset}

@app.get("/api/commands", dependencies=[Depends(auth)])
def commands(limit:int=Query(100,ge=1,le=500)):
    return query("SELECT id,action,payload,status,created_at,executed_at FROM vendo_commands WHERE vendo_id=%s ORDER BY created_at DESC LIMIT %s",(VENDO_ID,limit))
