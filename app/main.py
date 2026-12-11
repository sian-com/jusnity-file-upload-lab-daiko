"""教材用の架空ショップ（オリジナルカード印刷の注文サイト）。

solution ブランチは4つの層を直した構成です。実在のサービスの実装を写したものではありません。
- コード層：アップロードはログインした利用者だけ。拡張子の許可リストと先頭バイトの一致を確かめ、
  アプリが作った名前で公開ディレクトリの外（/data/uploads）に保存し、本人だけが nosniff 付きで取り出せる
- 権限層：管理APIは admin / owner のロールで、かつ作成記録（admin_account_events）のある管理者だけ。
  管理者の作成は owner だけに許し、DB の関数（lab_create_admin）で同じ取引の中で作成記録を書く
- 構成層：公開の入口から /admin/ を外し、直通ポートを閉じる（docker-compose.yml / gateway/nginx.conf）
- 運用層：決済画面に CSP と SRI を付け、ビルド時の基準値（integrity_manifest.json）と今のファイルを突き合わせる
"""
import json
import os
import pathlib
import re
import secrets

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from make_manifest import MANIFEST_NAME, collect

SERVICE_ID = "jusnity-upload-shop-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]

BASE_DIR = pathlib.Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATE_DIR = BASE_DIR / "templates"
# 公開ディレクトリ（/app/static）の外。StaticFiles では配信しない
UPLOAD_DIR = pathlib.Path(os.environ.get("LAB_UPLOAD_DIR", "/data/uploads")).resolve()
MANIFEST = json.loads((BASE_DIR / MANIFEST_NAME).read_text(encoding="utf-8"))

MAX_UPLOAD_BYTES = 2 * 1024 * 1024
FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
UPLOAD_ID_RE = re.compile(r"[0-9a-f]{32}")
LOGIN_RE = re.compile(r"[a-z][a-z0-9_]{2,31}")
# 拡張子 → (保存する拡張子, Content-Type, 先頭バイトの署名)
ALLOWED_TYPES = {
    ".png": (".png", "image/png", b"\x89PNG\r\n\x1a\n"),
    ".jpg": (".jpg", "image/jpeg", b"\xff\xd8\xff"),
    ".jpeg": (".jpg", "image/jpeg", b"\xff\xd8\xff"),
}

CHECKOUT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
)

app = FastAPI(title="Demo Card Print Shop (lab)", docs_url=None, redoc_url=None, openapi_url=None)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def account_from(authorization: str | None):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token:
        return None
    with get_conn() as conn:
        return conn.execute(
            "SELECT account_id, login_id, display_name, role FROM accounts WHERE api_token = %s AND is_active",
            (token,),
        ).fetchone()


def require_account(authorization: str | None) -> dict:
    acct = account_from(authorization)
    if acct is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return acct


def require_admin(authorization: str | None, owner_only: bool = False) -> dict:
    acct = require_account(authorization)
    if acct["role"] not in ("admin", "owner"):
        raise HTTPException(status_code=403, detail="admin_role_required")
    with get_conn() as conn:
        registered = conn.execute(
            "SELECT 1 FROM admin_account_events WHERE login_id = %s AND event_type = 'created' LIMIT 1",
            (acct["login_id"],),
        ).fetchone()
    if registered is None:
        # 作成記録（台帳）に無い管理者は、ロールが admin でも使わせない
        raise HTTPException(status_code=403, detail="admin_not_registered")
    if owner_only and acct["role"] != "owner":
        raise HTTPException(status_code=403, detail="owner_required")
    return acct


def html_page(name: str, headers: dict | None = None) -> HTMLResponse:
    text = (TEMPLATE_DIR / name).read_text(encoding="utf-8")
    # SRI の値はビルド時の基準値から取る（配信のたびにファイルから計算し直さない）
    text = text.replace("{{CHECKOUT_JS_SRI}}", MANIFEST["files"]["static/assets/checkout.js"])
    return HTMLResponse(text, headers=headers or {})


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM accounts").fetchone()["n"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "accounts_seeded": n}


@app.get("/", response_class=HTMLResponse)
def storefront():
    return html_page("index.html", {"Content-Security-Policy": CHECKOUT_CSP, "X-Content-Type-Options": "nosniff"})


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    return html_page(
        "checkout.html",
        {"Content-Security-Policy": CHECKOUT_CSP, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
    )


@app.post("/api/uploads", status_code=201)
async def upload_design(request: Request, filename: str = "", authorization: str | None = Header(default=None)):
    acct = require_account(authorization)
    if not FILENAME_RE.fullmatch(filename) or ".." in filename:
        raise HTTPException(status_code=400, detail="invalid_filename")
    rule = ALLOWED_TYPES.get(pathlib.PurePosixPath(filename).suffix.lower())
    if rule is None:
        raise HTTPException(status_code=415, detail="file_type_not_allowed")
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="file_too_large")
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="empty_file")
    if len(body) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="file_too_large")
    stored_ext, content_type, magic = rule
    if not body.startswith(magic):
        raise HTTPException(status_code=415, detail="file_content_mismatch")

    upload_id = secrets.token_hex(16)
    stored_name = upload_id + stored_ext
    dest = UPLOAD_DIR / stored_name
    if dest.parent != UPLOAD_DIR:
        raise HTTPException(status_code=400, detail="invalid_filename")
    with open(dest, "xb") as f:
        f.write(body)
    try:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO uploads (upload_id, owner_account_id, stored_name, content_type, byte_size) "
                "VALUES (%s, %s, %s, %s, %s)",
                (upload_id, acct["account_id"], stored_name, content_type, len(body)),
            )
    except Exception:
        # 記録を書けなかったファイルは残さない（持ち主の分からないファイルを置いたままにしない）
        dest.unlink(missing_ok=True)
        raise
    return {"upload_id": upload_id, "url": f"/api/uploads/{upload_id}", "content_type": content_type, "byte_size": len(body)}


@app.get("/api/uploads/{upload_id}")
def get_upload(upload_id: str, authorization: str | None = Header(default=None)):
    acct = require_account(authorization)
    if not UPLOAD_ID_RE.fullmatch(upload_id):
        raise HTTPException(status_code=404, detail="not_found")
    with get_conn() as conn:
        row = conn.execute(
            "SELECT stored_name, content_type FROM uploads WHERE upload_id = %s AND owner_account_id = %s",
            (upload_id, acct["account_id"]),
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    data = (UPLOAD_DIR / row["stored_name"]).read_bytes()
    ext = pathlib.PurePosixPath(row["stored_name"]).suffix
    return Response(
        data,
        media_type=row["content_type"],
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'; sandbox",
            "Content-Disposition": f'inline; filename="design{ext}"',
            "Cache-Control": "private, no-store",
        },
    )


class NewAdmin(BaseModel):
    login_id: str
    display_name: str = "運営スタッフ（架空）"
    role: str = "admin"


@app.get("/admin/api/orders")
def admin_orders(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT order_code, customer_name, postal_address, phone, email, item_title, card_last4, status "
            "FROM orders ORDER BY order_id"
        ).fetchall()
    return {"count": len(rows), "orders": rows}


@app.get("/admin/api/accounts")
def admin_accounts(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT a.login_id, a.display_name, a.role, a.is_active, "
            "EXISTS (SELECT 1 FROM admin_account_events e WHERE e.login_id = a.login_id AND e.event_type = 'created') AS registered "
            "FROM accounts a ORDER BY a.account_id"
        ).fetchall()
    return {"count": len(rows), "accounts": rows}


@app.post("/admin/api/accounts", status_code=201)
def create_admin(body: NewAdmin, authorization: str | None = Header(default=None)):
    actor = require_admin(authorization, owner_only=True)
    if not LOGIN_RE.fullmatch(body.login_id):
        raise HTTPException(status_code=400, detail="invalid_login_id")
    if body.role != "admin":
        raise HTTPException(status_code=400, detail="role_not_allowed")
    if not body.display_name or len(body.display_name) > 64:
        raise HTTPException(status_code=400, detail="invalid_display_name")
    token = "tok_" + secrets.token_hex(12)
    try:
        with get_conn() as conn:
            # アプリのロールは accounts・作成記録へ直接書けない。DB の関数が、アカウントの行と作成記録を同じ取引で書く
            conn.execute(
                "SELECT lab_create_admin(%s, %s, %s, %s)",
                (body.login_id, body.display_name, token, actor["login_id"]),
            )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="login_id_exists")
    except psycopg.errors.InsufficientPrivilege:
        raise HTTPException(status_code=403, detail="owner_required")
    return {"login_id": body.login_id, "role": "admin", "token": token}


@app.get("/admin/api/integrity")
def integrity(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    expected = MANIFEST["files"]
    current = collect()
    changed = sorted(k for k in expected if k in current and current[k] != expected[k])
    missing = sorted(k for k in expected if k not in current)
    added = sorted(k for k in current if k not in expected)
    status = "ok" if not (changed or missing or added) else "tampered"
    return {
        "status": status,
        "algorithm": MANIFEST["algorithm"],
        "checked": len(expected),
        "changed": changed,
        "missing": missing,
        "added": added,
    }


app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")
