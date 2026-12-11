import os, sqlite3, secrets, json, time, urllib.request
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl, Field
from firebase_admin import credentials, initialize_app, messaging, get_app

DB = Path(os.getenv("NEXA_DB", "nexa.db"))
ADMIN_KEY = os.getenv("NEXA_ADMIN_KEY", "")
app = FastAPI(title="NEXA VPN API", version="0.3.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://h73128149-cpu.github.io"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-Admin-Key"],
)

DEFAULT_SETTINGS = {
    "auto_select": True,
    "auto_reconnect": True,
    "dns_mode": "system",
    "health_check_interval": 60,
    "max_retries": 5,
    "maintenance_mode": False,
    "support_url": ""
}

def connect_db():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c

with connect_db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS subscriptions(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        label TEXT NOT NULL, url TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS settings(
        key TEXT PRIMARY KEY, value TEXT NOT NULL
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS app_installs(
        install_id TEXT PRIMARY KEY,
        version_name TEXT NOT NULL DEFAULT '',
        first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
        last_seen TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS website_downloads(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source TEXT NOT NULL DEFAULT 'website',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )""")
    for k, v in DEFAULT_SETTINGS.items():
        c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)", (k, str(v).lower() if isinstance(v,bool) else str(v)))

def check_admin(key):
    if not ADMIN_KEY:
        raise HTTPException(503, "Set NEXA_ADMIN_KEY first")
    if not key or not secrets.compare_digest(key, ADMIN_KEY):
        raise HTTPException(401, "Invalid admin key")

class Subscription(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    url: HttpUrl
    enabled: bool = True

class InstallEvent(BaseModel):
    install_id: str = Field(min_length=16, max_length=128)
    version_name: str = Field(default="", max_length=32)

class DownloadEvent(BaseModel):
    source: str = Field(default="website", min_length=1, max_length=40)

class AdminNotification(BaseModel):
    title: str = Field(min_length=1, max_length=100)
    body: str = Field(min_length=1, max_length=500)
    topic: str = Field(default="nexa_all_users", pattern=r"^[a-zA-Z0-9_-]{1,80}$")

class SettingsUpdate(BaseModel):
    auto_select: bool
    auto_reconnect: bool
    dns_mode: str
    health_check_interval: int = Field(ge=15, le=3600)
    max_retries: int = Field(ge=0, le=20)
    maintenance_mode: bool
    support_url: str = Field(default="", max_length=300)


GITHUB_REPO = os.getenv("NEXA_GITHUB_REPO", "h73128149-cpu/nexa-vpn")
_GITHUB_DOWNLOAD_CACHE = {"at": 0.0, "value": None}

def get_github_apk_downloads():
    """Sum public GitHub Release APK download_count values, including update downloads."""
    now = time.monotonic()
    if now - _GITHUB_DOWNLOAD_CACHE["at"] < 300:
        return _GITHUB_DOWNLOAD_CACHE["value"]

    total = 0
    page = 1
    try:
        while True:
            url = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=100&page={page}"
            request = urllib.request.Request(
                url,
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "NEXA-VPN-Admin-Dashboard",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            with urllib.request.urlopen(request, timeout=6) as response:
                releases = json.loads(response.read().decode("utf-8"))

            if not isinstance(releases, list):
                raise ValueError("Unexpected GitHub releases response")

            for release in releases:
                if release.get("draft"):
                    continue
                for asset in release.get("assets", []):
                    if str(asset.get("name", "")).lower().endswith(".apk"):
                        total += int(asset.get("download_count", 0) or 0)

            if len(releases) < 100:
                break
            page += 1

        _GITHUB_DOWNLOAD_CACHE.update({"at": now, "value": total})
        return total
    except Exception:
        # Keep the last successful value; None means GitHub could not be reached yet.
        return _GITHUB_DOWNLOAD_CACHE["value"]

@app.get("/health")
def health():
    return {"ok": True, "service": "nexa-api", "version": "0.2.0"}

@app.post("/v1/install")
def register_install(item: InstallEvent):
    with connect_db() as c:
        c.execute("""INSERT INTO app_installs(install_id,version_name) VALUES(?,?)
            ON CONFLICT(install_id) DO UPDATE SET version_name=excluded.version_name,
            last_seen=CURRENT_TIMESTAMP""", (item.install_id, item.version_name))
    return {"registered": True}

@app.post("/v1/download-event")
def register_download(item: DownloadEvent):
    with connect_db() as c:
        c.execute("INSERT INTO website_downloads(source) VALUES(?)", (item.source,))
    return {"recorded": True}

@app.get("/v1/bootstrap")
def bootstrap():
    with connect_db() as c:
        count = c.execute("SELECT COUNT(*) FROM subscriptions WHERE enabled=1").fetchone()[0]
        settings = {r["key"]: r["value"] for r in c.execute("SELECT key,value FROM settings")}
    return {"app": "NEXA VPN", "guest_access": True, "subscriptions_available": count,
            "maintenance_mode": settings.get("maintenance_mode", "false") == "true"}

@app.get("/admin", response_class=HTMLResponse)
def admin_page():
    admin_file = Path(__file__).with_name("admin.html")
    if not admin_file.is_file():
        raise HTTPException(500, "Admin interface file is missing")
    return HTMLResponse(admin_file.read_text(encoding="utf-8"))

@app.get("/admin/api/overview")
def overview(x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    with connect_db() as c:
        total = c.execute("SELECT COUNT(*) FROM subscriptions").fetchone()[0]
        active = c.execute("SELECT COUNT(*) FROM subscriptions WHERE enabled=1").fetchone()[0]
    with connect_db() as c:
        installs = c.execute("SELECT COUNT(*) FROM app_installs").fetchone()[0]
        downloads = c.execute("SELECT COUNT(*) FROM website_downloads").fetchone()[0]
        version_rows = c.execute("""SELECT version_name, COUNT(*) AS installs
            FROM app_installs GROUP BY version_name ORDER BY installs DESC, version_name""").fetchall()
    return {"total_subscriptions": total, "active_subscriptions": active,
            "inactive_subscriptions": total-active, "registered_installs": installs,
            "website_downloads": downloads,
            "github_apk_downloads": get_github_apk_downloads(),
            "download_based_installs": get_github_apk_downloads(),
            "installs_by_version": [dict(row) for row in version_rows],
            "api_status": "online"}

@app.get("/admin/api/settings")
def get_settings(x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    with connect_db() as c:
        data = {r["key"]: r["value"] for r in c.execute("SELECT key,value FROM settings")}
    for k in ("auto_select","auto_reconnect","maintenance_mode"):
        data[k] = data.get(k, "false") == "true"
    for k in ("health_check_interval","max_retries"):
        data[k] = int(data.get(k, "0"))
    return data

@app.put("/admin/api/settings")
def save_settings(item: SettingsUpdate, x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    if item.dns_mode not in ("system", "cloudflare", "google"):
        raise HTTPException(400, "Invalid DNS mode")
    with connect_db() as c:
        for k, v in item.model_dump().items():
            value = str(v).lower() if isinstance(v, bool) else str(v)
            c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k,value))
    return {"saved": True}

@app.post("/admin/api/notifications")
def send_notification(item: AdminNotification, x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    service_account = os.getenv("GOOGLE_APPLICATION_CREDENTIALS", "")
    if not service_account or not Path(service_account).is_file():
        raise HTTPException(503, "Firebase Admin service account is not configured on the server")
    try:
        try:
            firebase_app = get_app()
        except ValueError:
            firebase_app = initialize_app(credentials.Certificate(service_account))
        message = messaging.Message(
            notification=messaging.Notification(title=item.title, body=item.body),
            topic=item.topic
        )
        message_id = messaging.send(message, app=firebase_app)
        return {"sent": True, "message_id": message_id, "topic": item.topic}
    except Exception as exc:
        raise HTTPException(502, f"Firebase send failed: {type(exc).__name__}")

@app.get("/admin/api/subscriptions")
def list_subscriptions(x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    with connect_db() as c:
        rows = c.execute("SELECT id,label,enabled,created_at FROM subscriptions ORDER BY id DESC").fetchall()
    return [dict(row) for row in rows]

@app.post("/admin/api/subscriptions")
def add_subscription(item: Subscription, x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    with connect_db() as c:
        cur = c.execute("INSERT INTO subscriptions(label,url,enabled) VALUES(?,?,?)",
                        (item.label.strip(), str(item.url), int(item.enabled)))
        return {"id": cur.lastrowid, "created": True}

@app.put("/admin/api/subscriptions/{sub_id}")
def edit_subscription(sub_id: int, item: Subscription, x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    with connect_db() as c:
        cur = c.execute("UPDATE subscriptions SET label=?,url=?,enabled=? WHERE id=?",
                        (item.label.strip(), str(item.url), int(item.enabled), sub_id))
        if not cur.rowcount: raise HTTPException(404, "Subscription not found")
    return {"updated": True}

@app.patch("/admin/api/subscriptions/{sub_id}")
def toggle_subscription(sub_id: int, enabled: bool, x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    with connect_db() as c:
        cur = c.execute("UPDATE subscriptions SET enabled=? WHERE id=?", (int(enabled), sub_id))
        if not cur.rowcount: raise HTTPException(404, "Subscription not found")
    return {"updated": True}

@app.delete("/admin/api/subscriptions/{sub_id}")
def delete_subscription(sub_id: int, x_admin_key: str = Header(default="")):
    check_admin(x_admin_key)
    with connect_db() as c:
        cur = c.execute("DELETE FROM subscriptions WHERE id=?", (sub_id,))
        if not cur.rowcount: raise HTTPException(404, "Subscription not found")
    return {"deleted": True}

ADMIN_HTML = r"""<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NEXA Control Center</title>
<style>
:root{--bg:#080d19;--panel:#101b2e;--panel2:#0c1628;--line:#243653;--text:#eef4ff;--muted:#91a4c0;--blue:#2784ef;--cyan:#42d7e8;--green:#32c995;--red:#ff667a}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 80% 0%,#142849 0,transparent 38%),var(--bg);color:var(--text);font-family:Tahoma,Arial,sans-serif}
.layout{display:grid;grid-template-columns:245px 1fr;min-height:100vh}.side{background:#0b1425;border-left:1px solid var(--line);padding:26px 18px;position:sticky;top:0;height:100vh}
.brand{font-size:23px;font-weight:900;letter-spacing:1px;margin:6px 10px 34px}.brand span{color:var(--cyan)}.nav button{display:block;width:100%;text-align:right;background:transparent;border:0;color:var(--muted);padding:14px 15px;margin:6px 0;border-radius:12px;font:inherit;cursor:pointer}.nav button.active,.nav button:hover{background:#172a46;color:white}
.main{padding:34px;max-width:1450px;width:100%;margin:auto}.top{display:flex;justify-content:space-between;align-items:center;gap:15px;margin-bottom:25px}.top h1{font-size:25px;margin:0 0 7px}.muted{color:var(--muted);font-size:13px}.pill{border:1px solid #1d5e51;background:#0d2b2b;color:#69e0ba;border-radius:30px;padding:8px 13px;font-size:12px}
.card{background:linear-gradient(145deg,rgba(19,34,56,.96),rgba(12,23,40,.96));border:1px solid var(--line);border-radius:18px;padding:22px;box-shadow:0 12px 35px #0002;margin-bottom:18px}
.login{max-width:570px;margin:70px auto}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:15px}.stat{padding:20px}.stat .num{font-size:30px;font-weight:bold;margin:13px 0 5px}.stat .ico{color:var(--cyan);font-size:20px}
h2{font-size:18px;margin:0 0 18px}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}input,select{background:#091426;color:white;border:1px solid #30445f;border-radius:10px;padding:12px 13px;font:inherit;min-width:0}input:focus,select:focus{outline:1px solid var(--blue);border-color:var(--blue)}.grow{flex:1;min-width:180px}
button.primary{background:linear-gradient(135deg,#237ce0,#1762b8);border:0;color:white;border-radius:10px;padding:12px 18px;font:inherit;cursor:pointer}button.ghost{background:#14243b;border:1px solid #30445f;color:#dce9ff;border-radius:9px;padding:9px 12px;cursor:pointer;font:inherit}button.danger{background:#3a1c2a;border:1px solid #71364b;color:#ff9dad;border-radius:9px;padding:9px 12px;cursor:pointer;font:inherit}
table{width:100%;border-collapse:collapse;text-align:right}th,td{padding:14px 10px;border-bottom:1px solid #263850;font-size:13px}th{color:#9fb4d2;font-weight:normal}.status{border-radius:20px;padding:5px 10px;font-size:11px}.on{background:#123a34;color:#65dfb9}.off{background:#39202b;color:#ff9eae}
.section{display:none}.section.show{display:block}.field{display:flex;flex-direction:column;gap:8px;min-width:220px;flex:1}.fields{display:flex;gap:15px;flex-wrap:wrap}.check{display:flex;align-items:center;gap:10px;background:#0b1729;padding:14px;border:1px solid #263850;border-radius:11px;min-width:220px}.check input{min-width:auto;accent-color:var(--blue)}
.note{border:1px solid #5b4b28;background:#2b2415;color:#e8ce8a;padding:13px 15px;border-radius:12px;font-size:12px;line-height:1.9;margin-top:16px}
#msg{font-size:12px;color:var(--cyan);margin-top:12px}.empty{text-align:center;color:var(--muted);padding:25px}
.integration-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.integration-card{background:#0b1729;border:1px solid #263850;border-radius:15px;padding:20px;min-width:0}.integration-card h3{margin:0 0 10px;font-size:16px}.integration-card p{color:var(--muted);font-size:12px;line-height:1.9}.integration-card a{display:inline-flex;margin:5px 5px 0 0;text-decoration:none}
@media(max-width:900px){.layout{grid-template-columns:1fr}.side{height:auto;position:relative;padding:15px}.brand{margin:5px 8px 15px}.nav{display:flex;overflow:auto}.nav button{white-space:nowrap;width:auto}.main{padding:18px}.grid{grid-template-columns:repeat(2,1fr)}}
@media(max-width:520px){.integration-grid{grid-template-columns:1fr}.grid{grid-template-columns:1fr 1fr}.top{align-items:flex-start;flex-direction:column}table{min-width:600px}.tablewrap{overflow:auto}}
</style></head><body>
<div id="login" class="login card"><div class="brand">NEXA <span>✦</span> ADMIN</div><h2>ورود به مرکز مدیریت</h2><p class="muted">برای دسترسی به تنظیمات، کلید مدیر را وارد کنید.</p><div class="row"><input class="grow" id="key" type="password" placeholder="کلید مدیریت"><button class="primary" onclick="login()">ورود امن</button></div><div id="loginmsg"></div></div>
<div id="app" class="layout" style="display:none"><aside class="side"><div class="brand">NEXA <span>✦</span></div><div class="nav">
<button class="active" onclick="tab('dashboard',this)">▦　داشبورد</button><button onclick="tab('subs',this)">◈　اشتراک‌ها</button><button onclick="tab('notifications',this)">✉　ارسال پیام</button><button onclick="tab('integrations',this)">◎　Firebase و GitHub</button><button onclick="tab('settings',this)">⚙　تنظیمات برنامه</button><button onclick="tab('security',this)">⬡　امنیت و راهنما</button></div></aside>
<main class="main"><div class="top"><div><h1 id="pagetitle">داشبورد مدیریتی</h1><div class="muted">مرکز کنترل NEXA VPN</div></div><span class="pill">● پنل محلی فعال</span></div>
<section id="dashboard" class="section show"><div class="grid">
<div class="card stat"><div class="ico">◈</div><div class="num" id="total">—</div><div class="muted">کل اشتراک‌ها</div></div>
<div class="card stat"><div class="ico">✓</div><div class="num" id="active">—</div><div class="muted">اشتراک فعال</div></div>
<div class="card stat"><div class="ico">Ⅱ</div><div class="num" id="inactive">—</div><div class="muted">اشتراک غیرفعال</div></div>
<div class="card stat"><div class="ico">⌁</div><div class="num" style="font-size:20px">آنلاین</div><div class="muted">وضعیت API محلی</div></div><div class="card stat"><div class="ico">↓</div><div class="num" id="downloads">—</div><div class="muted">کلیک دانلود ثبت‌شده در سایت</div></div><div class="card stat"><div class="ico">⇩</div><div class="num" id="githubDownloads">—</div><div class="muted">نصب تخمینی بر اساس دانلود APK (شامل آپدیت‌ها)</div></div><div class="card stat"><div class="ico">▣</div><div class="num" id="installs">—</div><div class="muted">نصب ثبت‌شده و تأییدشده</div></div></div>
<div class="card"><h2>وضعیت سامانه</h2><p class="muted">دانلودهای APK از تمام GitHub Releaseهای عمومی جمع زده می‌شوند؛ دانلود نسخه جدید برای آپدیت هم یک دانلود جدید محسوب می‌شود. این عدد تخمین نصب است و نصب موفق را اثبات نمی‌کند.</p><button class="ghost" onclick="refreshAll()">↻　به‌روزرسانی اطلاعات</button></div>
<div class="card"><h2>نصب‌ها بر اساس نسخه</h2><div class="tablewrap"><table><thead><tr><th>نسخه برنامه</th><th>تعداد نصب ثبت‌شده</th></tr></thead><tbody id="versionRows"><tr><td colspan="2" class="empty">هنوز داده‌ای ثبت نشده است.</td></tr></tbody></table></div></div></section>
<section id="subs" class="section"><div class="card"><h2>افزودن اشتراک جدید</h2><div class="row"><input class="grow" id="label" placeholder="نام یا عنوان اشتراک"><input class="grow" id="url" placeholder="https://..."><button class="primary" onclick="addSub()">＋ افزودن اشتراک</button></div></div>
<div class="card"><div class="top"><h2>فهرست اشتراک‌ها</h2><button class="ghost" onclick="loadSubs()">↻ تازه‌سازی</button></div><div class="tablewrap"><table><thead><tr><th>شناسه</th><th>عنوان</th><th>وضعیت</th><th>تاریخ ایجاد</th><th>عملیات</th></tr></thead><tbody id="rows"><tr><td colspan="5" class="empty">برای مشاهده وارد شوید.</td></tr></tbody></table></div></div></section>
<section id="notifications" class="section"><div class="card"><h2>ارسال اعلان همگانی</h2><p class="muted">پیام برای دستگاه‌هایی ارسال می‌شود که عضو موضوع nexa_all_users هستند.</p><div class="fields"><label class="field">عنوان اعلان<input id="notification_title" maxlength="100" placeholder="Server maintenance completed"></label><label class="field">متن پیام<input id="notification_body" maxlength="500" placeholder="All servers are now available."></label></div><div style="margin-top:18px"><button class="primary" onclick="sendNotification()">ارسال به همه کاربران</button></div><div class="note">برای ارسال واقعی، فایل Service Account فایربیس را فقط روی سرور تنظیم کنید؛ هرگز آن را داخل APK یا ZIP عمومی قرار ندهید.</div></div></section>
<section id="settings" class="section"><div class="card"><h2>رفتار اتصال در اپ</h2><div class="fields">
<label class="check"><input type="checkbox" id="auto_select"> انتخاب خودکار سرور</label><label class="check"><input type="checkbox" id="auto_reconnect"> اتصال مجدد خودکار</label><label class="check"><input type="checkbox" id="maintenance_mode"> حالت تعمیر و نگهداری</label></div></div>
<div class="card"><h2>شبکه و پایداری</h2><div class="fields"><label class="field">DNS پیش‌فرض<select id="dns_mode"><option value="system">DNS سیستم</option><option value="cloudflare">Cloudflare (1.1.1.1)</option><option value="google">Google (8.8.8.8)</option></select></label><label class="field">فاصله بررسی سلامت (ثانیه)<input id="health_check_interval" type="number" min="15" max="3600"></label><label class="field">حداکثر تلاش مجدد<input id="max_retries" type="number" min="0" max="20"></label><label class="field">لینک پشتیبانی<input id="support_url" placeholder="https://..."></label></div><div style="margin-top:18px"><button class="primary" onclick="saveSettings()">ذخیره تنظیمات</button></div><div class="note">این مقادیر در پایگاه داده ذخیره می‌شوند تا اپ اندروید در مرحله اتصال به API از آن‌ها استفاده کند. در حال حاضر به‌تنهایی پینگ‌گیری، تغییر DNS دستگاه یا انتخاب واقعی سرور را اجرا نمی‌کنند.</div></div></section>
<section id="integrations" class="section">
<div class="integration-grid">
<div class="integration-card"><h3>Firebase Console</h3><p>مدیریت پروژه Firebase، تنظیمات Cloud Messaging و مشاهده وضعیت سرویس‌های متصل.</p><a class="primary" href="https://console.firebase.google.com/project/nexa-vpn-e02b/overview" target="_blank" rel="noopener">باز کردن Firebase</a><a class="ghost" href="https://console.firebase.google.com/project/nexa-vpn-e02b/messaging" target="_blank" rel="noopener">Cloud Messaging</a><p>ارسال اعلان همگانی از طریق همین پنل مدیریت و کلید امن Service Account سمت سرور انجام می‌شود.</p></div>
<div class="integration-card"><h3>GitHub Repository</h3><p>مشاهده کد منبع، انتشار نسخه جدید و مدیریت Releaseهای NEXA.</p><a class="primary" href="https://github.com/h73128149-cpu/nexa-vpn" target="_blank" rel="noopener">باز کردن Repository</a><a class="ghost" href="https://github.com/h73128149-cpu/nexa-vpn/releases" target="_blank" rel="noopener">مدیریت Releases</a><p id="githubStatus">در حال بررسی آخرین نسخه…</p><div id="githubLatest" class="muted"></div></div>
</div>
<div class="card"><h2>سیاست به‌روزرسانی اجباری</h2><p class="muted">نسخه جدیدی که به‌صورت GitHub Release عمومی منتشر شود، در اپلیکیشن قدیمی‌تر به‌صورت اجباری نمایش داده می‌شود و گزینه Later ندارد. در صورت قطع دسترسی به GitHub، برنامه برای جلوگیری از قفل‌شدن کاربران، بررسی آپدیت را نادیده می‌گیرد.</p></div>
</section>
<section id="security" class="section"><div class="card"><h2>امنیت و وضعیت توسعه</h2><p class="muted">این نسخه برای توسعه و اجرای محلی طراحی شده است.</p><ul class="muted" style="line-height:2.2"><li>کلید مدیر از متغیر محیطی NEXA_ADMIN_KEY خوانده می‌شود.</li><li>آدرس‌های اشتراک در SQLite ذخیره می‌شوند؛ برای انتشار عمومی باید رمزگذاری شوند.</li><li>قبل از استفاده عمومی، HTTPS، محدودیت نرخ درخواست، ثبت رویداد و پشتیبان‌گیری اضافه شود.</li><li>کلید مدیر را با دیگران به اشتراک نگذارید و مقدار آزمایشی را عوض کنید.</li></ul></div></section>
<div id="msg"></div></main></div>
<script>
const $=id=>document.getElementById(id);const key=()=> $('key').value;
async function api(path,opts={}){opts.headers={...(opts.headers||{}),'X-Admin-Key':key(),'Content-Type':'application/json'};let r=await fetch(path,opts);let d=await r.json();if(!r.ok)throw Error(d.detail||'خطای درخواست');return d}
async function login(){try{await api('/admin/api/overview');$('login').style.display='none';$('app').style.display='grid';await refreshAll()}catch(e){$('loginmsg').textContent=e.message}}
function tab(id,btn){document.querySelectorAll('.section').forEach(x=>x.classList.remove('show'));$(id).classList.add('show');document.querySelectorAll('.nav button').forEach(x=>x.classList.remove('active'));btn.classList.add('active');$('pagetitle').textContent={dashboard:'داشبورد مدیریتی',subs:'مدیریت اشتراک‌ها',notifications:'ارسال پیام',integrations:'اتصال‌های Firebase و GitHub',settings:'تنظیمات برنامه',security:'امنیت و راهنما'}[id]}
async function refreshAll(){await Promise.all([loadOverview(),loadSubs(),loadSettings(),loadGithub()])}
async function loadGithub(){try{const r=await fetch('https://api.github.com/repos/h73128149-cpu/nexa-vpn/releases/latest',{headers:{Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}});if(!r.ok){$('githubStatus').textContent=r.status===404?'مخزن خالی است یا هنوز Release عمومی منتشر نشده است.':'دریافت اطلاعات GitHub ممکن نشد.';$('githubLatest').textContent='';return}const d=await r.json();$('githubStatus').textContent='آخرین نسخه منتشرشده: '+(d.tag_name||'نامشخص');$('githubLatest').textContent=(d.name||'')+' · '+(d.published_at||'');}catch(e){$('githubStatus').textContent='ارتباط با GitHub برقرار نشد.';$('githubLatest').textContent=''}}
async function loadOverview(){let d=await api('/admin/api/overview');$('total').textContent=d.total_subscriptions;$('active').textContent=d.active_subscriptions;$('inactive').textContent=d.inactive_subscriptions;$('downloads').textContent=d.website_downloads??0;$('githubDownloads').textContent=d.github_apk_downloads??'—';$('installs').textContent=d.registered_installs??0;const versions=d.installs_by_version||[];$('versionRows').innerHTML=versions.length?versions.map(x=>`<tr><td>${esc(x.version_name||'نامشخص')}</td><td>${x.installs}</td></tr>`).join(''):'<tr><td colspan="2" class="empty">هنوز داده‌ای ثبت نشده است.</td></tr>'}
function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function loadSubs(){let a=await api('/admin/api/subscriptions');$('rows').innerHTML=a.length?a.map(x=>`<tr><td>${x.id}</td><td>${esc(x.label)}</td><td><span class="status ${x.enabled?'on':'off'}">${x.enabled?'فعال':'غیرفعال'}</span></td><td>${esc(x.created_at||'—')}</td><td><button class="ghost" onclick="toggleSub(${x.id},${!x.enabled})">${x.enabled?'غیرفعال‌سازی':'فعال‌سازی'}</button> <button class="danger" onclick="deleteSub(${x.id})">حذف</button></td></tr>`).join(''):'<tr><td colspan="5" class="empty">هنوز اشتراکی اضافه نشده است.</td></tr>'}
async function addSub(){try{await api('/admin/api/subscriptions',{method:'POST',body:JSON.stringify({label:$('label').value,url:$('url').value,enabled:true})});$('label').value='';$('url').value='';await refreshAll();$('msg').textContent='اشتراک با موفقیت اضافه شد.'}catch(e){$('msg').textContent=e.message}}
async function toggleSub(id,v){try{await api(`/admin/api/subscriptions/${id}?enabled=${v}`,{method:'PATCH'});await refreshAll()}catch(e){$('msg').textContent=e.message}}
async function deleteSub(id){if(confirm('این اشتراک حذف شود؟')){try{await api(`/admin/api/subscriptions/${id}`,{method:'DELETE'});await refreshAll()}catch(e){$('msg').textContent=e.message}}}
async function sendNotification(){try{const title=$('notification_title').value.trim(),body=$('notification_body').value.trim();if(!title||!body)throw Error('عنوان و متن پیام را وارد کنید.');await api('/admin/api/notifications',{method:'POST',body:JSON.stringify({title,body,topic:'nexa_all_users'})});$('msg').textContent='اعلان با موفقیت ارسال شد.';$('notification_title').value='';$('notification_body').value=''}catch(e){$('msg').textContent=e.message}}
async function loadSettings(){let d=await api('/admin/api/settings');['auto_select','auto_reconnect','maintenance_mode'].forEach(k=>$(k).checked=d[k]);['dns_mode','health_check_interval','max_retries','support_url'].forEach(k=>$(k).value=d[k]??'')}
async function saveSettings(){try{let d={auto_select:$('auto_select').checked,auto_reconnect:$('auto_reconnect').checked,maintenance_mode:$('maintenance_mode').checked,dns_mode:$('dns_mode').value,health_check_interval:Number($('health_check_interval').value),max_retries:Number($('max_retries').value),support_url:$('support_url').value};await api('/admin/api/settings',{method:'PUT',body:JSON.stringify(d)});$('msg').textContent='تنظیمات ذخیره شد.'}catch(e){$('msg').textContent=e.message}}
</script></body></html>"""
