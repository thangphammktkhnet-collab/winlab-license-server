import os, sqlite3, secrets, hashlib, hmac, time, html
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

APP_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv("LICENSE_DB_PATH", str(APP_DIR / "data" / "license.db")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "winlabadmin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
TOKEN_TTL_DAYS = 30

app = FastAPI(title="WINLAB License Server", docs_url=None, redoc_url=None)

@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'active',
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sessions(
          token_hash TEXT PRIMARY KEY,
          user_id INTEGER NOT NULL,
          created_at TEXT NOT NULL,
          last_seen TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS devices(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          device_id TEXT NOT NULL,
          device_name TEXT,
          first_seen TEXT NOT NULL,
          last_seen TEXT NOT NULL,
          UNIQUE(user_id, device_id),
          FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS admin_sessions(
          token_hash TEXT PRIMARY KEY,
          created_at TEXT NOT NULL
        );
        """)
init_db()

def utcnow():
    return datetime.now(timezone.utc)

def iso(dt):
    return dt.astimezone(timezone.utc).isoformat()

def password_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310000)
    return salt.hex() + "$" + digest.hex()

def password_verify(password, stored):
    try:
        salt_hex, digest_hex = stored.split("$", 1)
        return hmac.compare_digest(password_hash(password, bytes.fromhex(salt_hex)).split("$",1)[1], digest_hex)
    except Exception:
        return False

def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()

class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=200)
    device_id: str = Field(min_length=16, max_length=128)
    device_name: str = Field(default="Unknown device", max_length=150)

class ValidateIn(BaseModel):
    device_id: str = Field(min_length=16, max_length=128)

class AdminLoginIn(BaseModel):
    username: str
    password: str

class UserCreateIn(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=8, max_length=200)
    days: int = Field(default=30, ge=1, le=3650)

class UserActionIn(BaseModel):
    days: int = Field(default=30, ge=1, le=3650)

def require_admin(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Admin chưa đăng nhập.")
    token = authorization[7:]
    with db() as c:
        row = c.execute("SELECT token_hash FROM admin_sessions WHERE token_hash=?", (token_hash(token),)).fetchone()
    if not row:
        raise HTTPException(401, "Phiên admin hết hạn. Hãy đăng nhập lại.")
    return True

def current_user(authorization: str = Header(default="")):
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Vui lòng đăng nhập lại.")
    token = authorization[7:]
    with db() as c:
        row = c.execute("""
          SELECT s.token_hash,u.id,u.username,u.status,u.expires_at
          FROM sessions s JOIN users u ON u.id=s.user_id
          WHERE s.token_hash=?
        """, (token_hash(token),)).fetchone()
        if not row:
            raise HTTPException(401, "Phiên đăng nhập không hợp lệ.")
        if row["status"] != "active":
            c.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))
            raise HTTPException(403, "Tài khoản đã bị khóa.")
        if datetime.fromisoformat(row["expires_at"]) <= utcnow():
            c.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(token),))
            raise HTTPException(403, "License đã hết hạn. Liên hệ quản trị viên để gia hạn.")
        return row

@app.get("/")
def health():
    return {"service":"WINLAB License Server","status":"online"}

@app.post("/api/license/login")
def license_login(data: LoginIn):
    with db() as c:
        user = c.execute("SELECT * FROM users WHERE username=?", (data.username,)).fetchone()
        if not user or not password_verify(data.password, user["password_hash"]):
            raise HTTPException(401, "Tên đăng nhập hoặc mật khẩu không đúng.")
        if user["status"] != "active":
            raise HTTPException(403, "Tài khoản đã bị quản trị viên khóa.")
        expires = datetime.fromisoformat(user["expires_at"])
        if expires <= utcnow():
            raise HTTPException(403, "Tài khoản đã hết hạn 30 ngày. Vui lòng liên hệ WINLAB.")
        token = secrets.token_urlsafe(40)
        now = iso(utcnow())
        c.execute("INSERT INTO sessions(token_hash,user_id,created_at,last_seen) VALUES(?,?,?,?)",
                  (token_hash(token), user["id"], now, now))
        c.execute("""
          INSERT INTO devices(user_id,device_id,device_name,first_seen,last_seen)
          VALUES(?,?,?,?,?)
          ON CONFLICT(user_id,device_id) DO UPDATE SET device_name=excluded.device_name,last_seen=excluded.last_seen
        """, (user["id"], data.device_id, data.device_name, now, now))
        return {"token":token,"username":user["username"],"expires_at":user["expires_at"]}

@app.post("/api/license/validate")
def license_validate(data: ValidateIn, user=Depends(current_user), authorization: str = Header(default="")):
    token = authorization[7:]
    now = iso(utcnow())
    with db() as c:
        c.execute("UPDATE sessions SET last_seen=? WHERE token_hash=?", (now, token_hash(token)))
        c.execute("""
          INSERT INTO devices(user_id,device_id,device_name,first_seen,last_seen)
          VALUES(?,?,?,?,?)
          ON CONFLICT(user_id,device_id) DO UPDATE SET last_seen=excluded.last_seen
        """, (user["id"], data.device_id, "Device", now, now))
    return {"valid":True,"username":user["username"],"expires_at":user["expires_at"]}

@app.post("/api/license/logout")
def license_logout(authorization: str = Header(default="")):
    if authorization.startswith("Bearer "):
        with db() as c:
            c.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash(authorization[7:]),))
    return {"ok":True}

@app.post("/api/admin/login")
def admin_login(data: AdminLoginIn):
    if not ADMIN_PASSWORD:
        raise HTTPException(503, "Chưa cấu hình ADMIN_PASSWORD trên máy chủ.")
    if not hmac.compare_digest(data.username, ADMIN_USERNAME) or not hmac.compare_digest(data.password, ADMIN_PASSWORD):
        raise HTTPException(401, "Thông tin quản trị không đúng.")
    token = secrets.token_urlsafe(40)
    with db() as c:
        c.execute("INSERT INTO admin_sessions(token_hash,created_at) VALUES(?,?)",
                  (token_hash(token), iso(utcnow())))
    return {"token":token}

@app.get("/api/admin/users", dependencies=[Depends(require_admin)])
def admin_users():
    with db() as c:
        rows = c.execute("""
          SELECT u.id,u.username,u.status,u.created_at,u.expires_at,
          (SELECT COUNT(*) FROM devices d WHERE d.user_id=u.id) device_count
          FROM users u ORDER BY u.id DESC
        """).fetchall()
    return {"users":[dict(r) for r in rows]}

@app.post("/api/admin/users", dependencies=[Depends(require_admin)])
def create_user(data: UserCreateIn):
    now = utcnow()
    expiry = now + timedelta(days=data.days)
    try:
        with db() as c:
            cur = c.execute(
                "INSERT INTO users(username,password_hash,status,created_at,expires_at) VALUES(?,?,?,?,?)",
                (data.username.strip(), password_hash(data.password), "active", iso(now), iso(expiry))
            )
            user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Username đã tồn tại.")
    return {"id":user_id,"username":data.username,"status":"active","expires_at":iso(expiry)}

@app.post("/api/admin/users/{user_id}/lock", dependencies=[Depends(require_admin)])
def lock_user(user_id: int):
    with db() as c:
        cur = c.execute("UPDATE users SET status='locked' WHERE id=?", (user_id,))
        c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        if cur.rowcount == 0: raise HTTPException(404, "Không tìm thấy tài khoản.")
    return {"ok":True}

@app.post("/api/admin/users/{user_id}/unlock", dependencies=[Depends(require_admin)])
def unlock_user(user_id: int):
    with db() as c:
        cur = c.execute("UPDATE users SET status='active' WHERE id=?", (user_id,))
        if cur.rowcount == 0: raise HTTPException(404, "Không tìm thấy tài khoản.")
    return {"ok":True}

@app.post("/api/admin/users/{user_id}/extend", dependencies=[Depends(require_admin)])
def extend_user(user_id: int, data: UserActionIn):
    with db() as c:
        row = c.execute("SELECT expires_at FROM users WHERE id=?", (user_id,)).fetchone()
        if not row: raise HTTPException(404, "Không tìm thấy tài khoản.")
        current = datetime.fromisoformat(row["expires_at"])
        start = max(current, utcnow())
        expiry = start + timedelta(days=data.days)
        c.execute("UPDATE users SET expires_at=? WHERE id=?", (iso(expiry), user_id))
    return {"ok":True,"expires_at":iso(expiry)}

@app.delete("/api/admin/users/{user_id}", dependencies=[Depends(require_admin)])
def delete_user(user_id: int):
    with db() as c:
        c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        c.execute("DELETE FROM devices WHERE user_id=?", (user_id,))
        cur = c.execute("DELETE FROM users WHERE id=?", (user_id,))
        if cur.rowcount == 0: raise HTTPException(404, "Không tìm thấy tài khoản.")
    return {"ok":True}

@app.get("/admin", response_class=HTMLResponse)
def admin_page():
    return HTMLResponse(ADMIN_HTML)

ADMIN_HTML = r"""<!doctype html><html lang="vi"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>WINLAB LICENSE ADMIN</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#f8fafc;font:15px Arial,sans-serif}.wrap{max-width:1100px;margin:36px auto;padding:20px}.card{background:#111d32;border:1px solid #385276;border-radius:14px;padding:20px;margin:14px 0}h1{margin:0 0 8px;color:#fff}.muted{color:#bfd0e6}input,button{padding:11px 13px;border-radius:8px;border:1px solid #526b8e;font-size:14px}input{background:#0c1729;color:white}button{background:#2563eb;color:white;font-weight:bold;cursor:pointer}button.danger{background:#b91c1c}button.gray{background:#475569}.row{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}.row input{flex:1;min-width:150px}table{width:100%;border-collapse:collapse;margin-top:12px}th,td{padding:10px;border-bottom:1px solid #33465f;text-align:left}th{color:#bfdbfe}.status{font-weight:bold}.active{color:#4ade80}.locked{color:#f87171}.hidden{display:none}.actions{display:flex;gap:6px;flex-wrap:wrap}.actions button{padding:7px 9px;font-size:12px}.stats{display:flex;gap:12px}.stat{background:#0c1729;border-radius:10px;padding:14px;flex:1}.stat b{font-size:26px;display:block}
</style></head><body><div class="wrap"><h1>WINLAB LICENSE ADMIN</h1><div class="muted">Quản lý tài khoản, thời hạn và thiết bị sử dụng</div>
<div id="login" class="card"><h3>Đăng nhập quản trị</h3><div class="row"><input id="au" placeholder="Admin username"><input id="ap" type="password" placeholder="Admin password"><button onclick="adminLogin()">Đăng nhập</button></div><div id="loginmsg" class="muted"></div></div>
<div id="panel" class="hidden">
<div class="stats"><div class="stat">Tổng tài khoản<b id="total">0</b></div><div class="stat">Đang hoạt động<b id="active">0</b></div><div class="stat">Đã khóa / hết hạn<b id="locked">0</b></div></div>
<div class="card"><h3>Tạo tài khoản mới – 30 ngày</h3><div class="row"><input id="nu" placeholder="Username"><input id="np" type="password" placeholder="Mật khẩu (ít nhất 8 ký tự)"><input id="nd" type="number" min="1" max="3650" value="30" style="max-width:120px"><button onclick="createUser()">Tạo tài khoản</button></div><div id="createmsg" class="muted"></div></div>
<div class="card"><h3>Danh sách tài khoản</h3><button class="gray" onclick="loadUsers()">Làm mới</button><div style="overflow:auto"><table><thead><tr><th>User</th><th>Trạng thái</th><th>Hết hạn</th><th>Thiết bị</th><th>Thao tác</th></tr></thead><tbody id="users"></tbody></table></div></div>
</div></div>
<script>
let adminToken='';
async function req(path,method='GET',body=null){let r=await fetch(path,{method,headers:{'Content-Type':'application/json','Authorization':'Bearer '+adminToken},body:body?JSON.stringify(body):null});let d=await r.json();if(!r.ok)throw Error(d.detail||'Có lỗi');return d}
async function adminLogin(){try{let r=await fetch('/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:au.value,password:ap.value})});let d=await r.json();if(!r.ok)throw Error(d.detail||'Đăng nhập thất bại');adminToken=d.token;loginBox();await loadUsers()}catch(e){loginmsg.textContent=e.message}}
function loginBox(){document.getElementById('login').classList.add('hidden');document.getElementById('panel').classList.remove('hidden')}
async function createUser(){try{let d=await req('/api/admin/users','POST',{username:nu.value,password:np.value,days:Number(nd.value||30)});createmsg.textContent='Đã tạo '+d.username+' – hết hạn '+new Date(d.expires_at).toLocaleString();nu.value='';np.value='';await loadUsers()}catch(e){createmsg.textContent=e.message}}
async function act(id,action){try{let days=30;if(action==='extend'){days=Number(prompt('Gia hạn thêm bao nhiêu ngày?', '30'));if(!days)return}if(action==='delete'&&!confirm('Xóa tài khoản này?'))return;await req('/api/admin/users/'+id+'/'+action,action==='delete'?'DELETE':'POST',action==='extend'?{days}:{});await loadUsers()}catch(e){alert(e.message)}}
async function loadUsers(){try{let d=await req('/api/admin/users');let rows=d.users;total.textContent=rows.length;active.textContent=rows.filter(x=>x.status==='active'&&new Date(x.expires_at)>new Date()).length;locked.textContent=rows.length-Number(active.textContent);users.innerHTML=rows.map(u=>`<tr><td>${esc(u.username)}</td><td class="status ${u.status}">${u.status==='active'?'Active':'Locked'}</td><td>${new Date(u.expires_at).toLocaleString()}</td><td>${u.device_count}</td><td><div class="actions">${u.status==='active'?`<button class="danger" onclick="act(${u.id},'lock')">Khóa</button>`:`<button onclick="act(${u.id},'unlock')">Mở</button>`}<button class="gray" onclick="act(${u.id},'extend')">Gia hạn</button><button class="danger" onclick="act(${u.id},'delete')">Xóa</button></div></td></tr>`).join('')}catch(e){alert(e.message)}}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
</script></body></html>"""
