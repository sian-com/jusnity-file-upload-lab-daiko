"""教材用の架空ショップ（オリジナルカード印刷の注文サイト）。

main ブランチは「脆弱性のある構成」です。実在のサービスの実装を写したものではありません。
- コード層：アップロード機能が認証なし・種類と中身の検査なし・指定されたファイル名のまま公開ディレクトリへ保存する
- 権限層：管理APIがロールも作成記録も確かめず、ログインできる人なら誰でも管理者アカウントを作れる
- 構成層：管理APIが公開の入口から届き、アプリへの直通ポートも開いている（docker-compose.yml / gateway/nginx.conf）
- 運用層：決済画面のスクリプトが置き換わっても気づく仕組みが無い（CSP・SRI・ファイルの基準値が無い）
"""
import os
import pathlib
import secrets

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

SERVICE_ID = "jusnity-upload-shop-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

BASE_DIR = pathlib.Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
TEMPLATE_DIR = BASE_DIR / "templates"
# 脆弱性（コード層）：アップロード先が公開ディレクトリ（/app/static）の中にある
UPLOAD_DIR = STATIC_DIR / "uploads"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="Demo Card Print Shop (lab)")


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


@app.get("/ready")
def ready():
    with get_conn() as conn:
        n = conn.execute("SELECT count(*) AS n FROM accounts").fetchone()["n"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "accounts_seeded": n}


@app.get("/", response_class=HTMLResponse)
def storefront():
    return (TEMPLATE_DIR / "index.html").read_text(encoding="utf-8")


@app.get("/checkout", response_class=HTMLResponse)
def checkout():
    # 脆弱性（運用層）：Content-Security-Policy も Subresource Integrity も無い
    return (TEMPLATE_DIR / "checkout.html").read_text(encoding="utf-8")


@app.post("/api/uploads")
async def upload_design(request: Request, filename: str):
    # 脆弱性（コード層・CWE-434 に当たる構造）：
    #   認証なし／拡張子と中身の検査なし／利用者が指定したファイル名のまま（../ も通る）公開ディレクトリへ保存
    body = await request.body()
    dest = UPLOAD_DIR / filename
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(body)
    return {"stored_as": filename, "url": f"/uploads/{filename}", "byte_size": len(body)}


class NewAdmin(BaseModel):
    login_id: str
    display_name: str = "運営スタッフ（架空）"
    role: str = "admin"


@app.get("/admin/api/orders")
def admin_orders(authorization: str | None = Header(default=None)):
    # 脆弱性（権限層）：ログインできれば顧客でも通る。管理者の作成記録とも突き合わせない
    require_account(authorization)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT order_code, customer_name, postal_address, phone, email, item_title, card_last4, status "
            "FROM orders ORDER BY order_id"
        ).fetchall()
    return {"count": len(rows), "orders": rows}


@app.get("/admin/api/accounts")
def admin_accounts(authorization: str | None = Header(default=None)):
    require_account(authorization)
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT login_id, display_name, role, is_active FROM accounts ORDER BY account_id"
        ).fetchall()
    return {"count": len(rows), "accounts": rows}


@app.post("/admin/api/accounts", status_code=201)
def create_admin(body: NewAdmin, authorization: str | None = Header(default=None)):
    # 脆弱性（権限層）：作る人のロールを確かめず、作成の記録（admin_account_events）も残さない
    require_account(authorization)
    token = "tok_" + secrets.token_hex(12)
    try:
        with get_conn() as conn:
            conn.execute(
                "INSERT INTO accounts (login_id, display_name, role, api_token) VALUES (%s, %s, %s, %s)",
                (body.login_id, body.display_name, body.role, token),
            )
    except psycopg.errors.UniqueViolation:
        raise HTTPException(status_code=409, detail="login_id_exists")
    except psycopg.errors.CheckViolation:
        raise HTTPException(status_code=400, detail="invalid_role")
    return {"login_id": body.login_id, "role": body.role, "token": token}


@app.get("/admin/api/integrity")
def integrity(authorization: str | None = Header(default=None)):
    # 脆弱性（運用層）：配信しているファイルの基準値が無く、置き換わっても検知できない
    require_account(authorization)
    return {"status": "unchecked", "detail": "file_baseline_not_configured"}


app.mount("/assets", StaticFiles(directory=STATIC_DIR / "assets"), name="assets")
app.mount("/uploads", StaticFiles(directory=UPLOAD_DIR), name="uploads")
