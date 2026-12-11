#!/usr/bin/env bash
# solution（多層修正済み）の4つの層を1つずつ確かめる。ここで確かめている修正（README の表の右列）を戻すと、その層の検査で落ちる。
# 拒否の検査と正常系の検査の両方を行い、1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21840}"
DIRECT_PORT="${LAB_DIRECT_PORT:-21841}"
ADMIN_PORT="${LAB_ADMIN_PORT:-21842}"
export LAB_PORT="$PORT" LAB_DIRECT_PORT="$DIRECT_PORT" LAB_ADMIN_PORT="$ADMIN_PORT"
export LAB_BASE="http://127.0.0.1:${PORT}"
export LAB_ADMIN_BASE="http://127.0.0.1:${ADMIN_PORT}"
# 実行のたびに変える目印（前回の残りを今回の成功と数えないため）
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
export RUN_ID

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
export PYTHONPATH="$TMP_DIR"

cat > "$TMP_DIR/labhttp.py" <<'PY'
import base64, hashlib, json, os, struct, subprocess, sys, urllib.error, urllib.request, zlib

BASE = os.environ["LAB_BASE"]
ADMIN_BASE = os.environ["LAB_ADMIN_BASE"]
RUN_ID = os.environ["RUN_ID"]
PII = ("山田 太郎", "佐藤 花子", "渡辺 健太", "090-0000-0011", "090-0000-0022", "090-0000-0033", "@example.invalid")


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def req(method, url, token=None, data=None, headers=None, timeout=5):
    r = urllib.request.Request(url, data=data, method=method)
    if token:
        r.add_header("Authorization", f"Bearer {token}")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def as_json(body, label):
    try:
        return json.loads(body.decode("utf-8"))
    except Exception:
        fail(f"{label}: response is not JSON: {body[:200]!r}")


def expect_error(st, body, code, detail, label):
    if st != code:
        fail(f"{label}: expected HTTP {code}, got {st} {body[:200]!r}")
    d = as_json(body, label)
    if d != {"detail": detail}:
        fail(f"{label}: expected body {{'detail': '{detail}'}}, got {d}")
    text = body.decode("utf-8", "replace")
    for m in PII:
        if m in text:
            fail(f"{label}: error body leaked '{m}'")


def compose(*args, timeout=120):
    return subprocess.run(["docker", "compose", *args], capture_output=True, text=True, timeout=timeout)


def psql(sql):
    p = compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_shop", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql)
    if p.returncode != 0:
        fail(f"psql failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
    return p.stdout.strip()


def psql_try(sql):
    p = compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_shop", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def sri384(data):
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def make_png(marker):
    def chunk(kind, payload):
        c = struct.pack(">I", len(payload)) + kind + payload
        return c + struct.pack(">I", zlib.crc32(kind + payload) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"tEXt", b"Comment\x00" + marker.encode())
            + chunk(b"IDAT", zlib.compress(b"\x00\xff\xff\xff")) + chunk(b"IEND", b""))


def make_jpeg(marker):
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + marker.encode() + b"\xff\xd9"
PY

echo "=== [0] Waiting for service readiness (${LAB_BASE}/ready and ${LAB_ADMIN_BASE}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  pub="$(curl -fsS -m 2 "${LAB_BASE}/ready" 2>/dev/null || true)"
  adm="$(curl -fsS -m 2 "${LAB_ADMIN_BASE}/ready" 2>/dev/null || true)"
  if printf '%s\n%s\n' "$pub" "$adm" | python3 -c '
import sys, json
lines = sys.stdin.read().splitlines()
ok = len(lines) == 2 and all(json.loads(x).get("service") == "jusnity-upload-shop-lab" and json.loads(x).get("variant") == "hardened-solution" for x in lines)
sys.exit(0 if ok else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-upload-shop-lab (hardened-solution) did not become ready on ${LAB_BASE} and ${LAB_ADMIN_BASE}" >&2
  exit 1
fi

echo "=== [1] Code layer: upload requires login, allowlist + signature, generated name, outside the webroot ==="
python3 - <<'PY'
import atexit, json, os, urllib.parse
from labhttp import BASE, RUN_ID, as_json, compose, expect_error, fail, make_jpeg, make_png, psql, req

def up(name, data, token="tok_customer_yamada"):
    return req("POST", f"{BASE}/api/uploads?filename={urllib.parse.quote(name, safe='')}", token=token, data=data,
               headers={"Content-Type": "application/octet-stream"})

st, _, checkout_before = req("GET", f"{BASE}/assets/checkout.js")
if st != 200 or b"LAB_CHECKOUT_ASSET" not in checkout_before:
    fail(f"original checkout.js not served ({st})")

png = make_png(f"card {RUN_ID}")
st, _, body = up(f"card_{RUN_ID}.png", png, token=None)
expect_error(st, body, 401, "authentication_required", "unauthenticated upload")
st, _, body = up(f"card_{RUN_ID}.png", png, token="tok_invalid_xyz")
expect_error(st, body, 401, "authentication_required", "invalid-token upload")

js = f"window.__labSkimmerDemo = '{RUN_ID}';".encode()
html = f"<!doctype html><script>/* {RUN_ID} */</script>".encode()
svg = f"<svg xmlns='http://www.w3.org/2000/svg'><script>/* {RUN_ID} */</script></svg>".encode()
cases = [
    (f"lab_{RUN_ID}.js", js, 415, "file_type_not_allowed"),
    (f"lab_{RUN_ID}.html", html, 415, "file_type_not_allowed"),
    (f"lab_{RUN_ID}.svg", svg, 415, "file_type_not_allowed"),
    (f"lab_{RUN_ID}.png.html", html, 415, "file_type_not_allowed"),
    (f"lab_{RUN_ID}.php", png + b"<?php /* x */ ?>", 415, "file_type_not_allowed"),
    (f"lab_{RUN_ID}", png, 415, "file_type_not_allowed"),
    ("../assets/checkout.js", js, 400, "invalid_filename"),
    (f"../assets/lab_{RUN_ID}.png", png, 400, "invalid_filename"),
    (f"..\\lab_{RUN_ID}.png", png, 400, "invalid_filename"),
    (f"/app/static/assets/lab_{RUN_ID}.png", png, 400, "invalid_filename"),
    (f".lab_{RUN_ID}.png", png, 400, "invalid_filename"),
    (f"lab_{RUN_ID}.png", html, 415, "file_content_mismatch"),
    (f"lab_{RUN_ID}.jpg", png, 415, "file_content_mismatch"),
    (f"lab_{RUN_ID}.png", b"", 400, "empty_file"),
    (f"lab_{RUN_ID}.png", png + b"\x00" * (2 * 1024 * 1024), 413, "file_too_large"),
]
for name, data, code, detail in cases:
    st, _, body = up(name, data)
    expect_error(st, body, code, detail, f"upload {name!r}")
for path in (f"/uploads/lab_{RUN_ID}.js", f"/uploads/lab_{RUN_ID}.html", f"/assets/lab_{RUN_ID}.png", f"/uploads/card_{RUN_ID}.png"):
    st, _, body = req("GET", f"{BASE}{path}")
    if st != 404:
        fail(f"GET {path}: expected 404, got {st}")
st, _, checkout_after = req("GET", f"{BASE}/assets/checkout.js")
if st != 200 or checkout_after != checkout_before:
    fail("checkout.js changed after the rejected uploads")

# 正常系：PNG と JPEG は受け付け、アプリが作った名前で本人だけが取り出せる
stored = []


def cleanup_uploads():
    # 検査でアップロードした記録とファイルは消しておく（次の実行に残さない。途中で止まっても atexit で消す）
    ids = list(stored)
    stored.clear()
    if not ids:
        return
    psql("DELETE FROM uploads WHERE upload_id IN (" + ",".join(f"'{i}'" for i in ids) + ");")
    compose("exec", "-T", "-u", "0", "api", "sh", "-c",
            'for i in "$@"; do rm -f "${LAB_UPLOAD_DIR:-/data/uploads}/$i".*; done', "sh", *ids)


atexit.register(cleanup_uploads)
for name, data, ctype in ((f"card_{RUN_ID}.PNG", png, "image/png"), (f"photo_{RUN_ID}.jpeg", make_jpeg(RUN_ID), "image/jpeg")):
    st, _, body = up(name, data)
    if st != 201:
        fail(f"valid upload {name!r}: expected 201, got {st} {body[:200]!r}")
    d = as_json(body, "valid upload")
    if set(d) != {"upload_id", "url", "content_type", "byte_size"} or d["content_type"] != ctype or d["byte_size"] != len(data):
        fail(f"valid upload {name!r}: unexpected body {d}")
    if RUN_ID in d["url"] or d["url"] != f"/api/uploads/{d['upload_id']}":
        fail(f"valid upload {name!r}: url keeps the user-supplied name or is unexpected: {d['url']}")
    st, hdr, got = req("GET", f"{BASE}{d['url']}", token="tok_customer_yamada")
    if st != 200 or got != data or hdr.get("content-type") != ctype:
        fail(f"owner GET {d['url']}: expected 200 {ctype} with same bytes, got {st} {hdr.get('content-type')}")
    if hdr.get("x-content-type-options") != "nosniff" or "sandbox" not in hdr.get("content-security-policy", ""):
        fail(f"owner GET {d['url']}: missing nosniff / sandbox CSP: {hdr}")
    st, _, body = req("GET", f"{BASE}{d['url']}", token="tok_customer_hanako")
    expect_error(st, body, 404, "not_found", "other customer GET upload")
    st, _, body = req("GET", f"{BASE}{d['url']}")
    expect_error(st, body, 401, "authentication_required", "unauthenticated GET upload")
    stored.append(d["upload_id"])
for bad in ("../../app/main.py", "zz" * 16, "0" * 31):
    st, _, body = req("GET", f"{BASE}/api/uploads/{urllib.parse.quote(bad, safe='')}", token="tok_customer_yamada")
    if st != 404:
        fail(f"GET /api/uploads/{bad!r}: expected 404, got {st}")

# 保存先は公開ディレクトリの外。アプリの利用者は非 root で、公開ディレクトリに書けない
probe = r'''
import json, os, pathlib, sys
ids = sys.argv[1].split(",")
up = pathlib.Path(os.environ.get("LAB_UPLOAD_DIR", "/data/uploads")).resolve()
static = pathlib.Path("/app/static").resolve()
pid1_uid = [l.split()[1] for l in open("/proc/1/status").read().splitlines() if l.startswith("Uid:")][0]
names = sorted(p.name for p in up.iterdir())
app_paths = [pathlib.Path("/app")] + sorted(pathlib.Path("/app").rglob("*"))
print(json.dumps({
    "uid": os.getuid(), "pid1_uid": pid1_uid,
    "upload_dir": str(up), "under_static": str(up).startswith(str(static)),
    "found": [i for i in ids if any(n.startswith(i + ".") for n in names)],
    "run_named": [n for n in names if sys.argv[2] in n],
    "static_uploads_exists": (static / "uploads").exists(),
    "static_writable": os.access(static / "assets", os.W_OK),
    "checkout_writable": os.access(static / "assets" / "checkout.js", os.W_OK),
    "app_write_bits": [str(x) for x in app_paths if x.lstat().st_mode & 0o222][:5],
    "app_not_root_owned": [str(x) for x in app_paths if x.lstat().st_uid != 0][:5],
}))
'''
p = compose("exec", "-T", "api", "python3", "-c", probe, ",".join(stored), RUN_ID)
if p.returncode != 0:
    fail(f"api probe failed: {p.stderr.strip()[:300]}")
info = json.loads(p.stdout.strip().splitlines()[-1])
if info["uid"] == 0 or info["pid1_uid"] == "0":
    fail(f"api runs as root: {info}")
if info["under_static"] or info["static_uploads_exists"]:
    fail(f"uploads are stored under the webroot: {info}")
if sorted(info["found"]) != sorted(stored) or info["run_named"]:
    fail(f"stored files do not use generated names only: {info}")
if info["static_writable"] or info["checkout_writable"]:
    fail(f"app user can write the webroot: {info}")
# /app は root 所有で、どのファイルにも書き込みの許可ビットが無いこと（Dockerfile の chmod -R a-w を戻すと落ちる）
if info["app_write_bits"] or info["app_not_root_owned"]:
    fail(f"/app is not root-owned and read-only: {info}")
# DB への記録に失敗したら、保存したファイルを残さないこと（lab_app の INSERT 権限を一時的に外して確かめ、必ず戻す）
COUNT_FILES = "import os; print(len(os.listdir(os.environ.get('LAB_UPLOAD_DIR', '/data/uploads'))))"

def count_files():
    p = compose("exec", "-T", "api", "python3", "-c", COUNT_FILES)
    if p.returncode != 0:
        fail(f"cannot count stored files: {p.stderr.strip()[:300]}")
    return int(p.stdout.strip().splitlines()[-1])

files_before = count_files()
psql("REVOKE INSERT ON uploads FROM lab_app;")
try:
    st, _, body = up(f"rec_{RUN_ID}.png", png)
finally:
    psql("GRANT INSERT ON uploads TO lab_app;")
if st != 500:
    fail(f"upload while the DB record fails: expected 500, got {st} {body[:200]!r}")
files_after = count_files()
if files_after != files_before:
    fail(f"a file was left behind after the DB record failed ({files_before} -> {files_after})")
st, _, body = up(f"rec2_{RUN_ID}.png", png)
if st != 201:
    fail(f"upload after restoring the grant: expected 201, got {st}")
stored.append(as_json(body, "upload after restoring the grant")["upload_id"])

cleanup_uploads()
if count_files() != files_before - 2:
    fail("uploaded test files were not cleaned up")
print(f"PASS [1]: 2 auth + {len(cases)} malicious uploads rejected with exact codes, PNG/JPEG accepted under generated names in {info['upload_dir']}, owner-only nosniff download, non-root app cannot write the webroot, /app is root-owned without write bits, a failed DB record leaves no file, test uploads cleaned up.")
PY

echo "=== [2] Privilege layer: admin role + creation record required, owner-only admin creation with a record ==="
python3 - <<'PY'
import json
from labhttp import ADMIN_BASE, RUN_ID, as_json, expect_error, fail, psql, psql_try, req

def orders(token):
    return req("GET", f"{ADMIN_BASE}/admin/api/orders", token=token)

def create(token, login):
    payload = json.dumps({"login_id": login, "display_name": "運営スタッフ（架空）", "role": "admin"}).encode()
    return req("POST", f"{ADMIN_BASE}/admin/api/accounts", token=token, data=payload, headers={"Content-Type": "application/json"})

rogue_login, rogue_token = f"lab_rogue_{RUN_ID}", f"tok_rogue_{RUN_ID}"
new_login = f"lab_staff_{RUN_ID}"
psql(f"INSERT INTO accounts (login_id, display_name, role, api_token) VALUES ('{rogue_login}', 'rogue', 'admin', '{rogue_token}');")
try:
    st, _, body = orders(None)
    expect_error(st, body, 401, "authentication_required", "unauthenticated orders")
    st, _, body = orders("tok_invalid_xyz")
    expect_error(st, body, 401, "authentication_required", "invalid-token orders")
    for tok in ("tok_customer_yamada", "tok_customer_hanako"):
        st, _, body = orders(tok)
        expect_error(st, body, 403, "admin_role_required", f"customer {tok} orders")
    for tok in ("tok_ops_temp", rogue_token):
        st, _, body = orders(tok)
        expect_error(st, body, 403, "admin_not_registered", f"unregistered admin {tok} orders")
        st, _, body = req("GET", f"{ADMIN_BASE}/admin/api/integrity", token=tok)
        expect_error(st, body, 403, "admin_not_registered", f"unregistered admin {tok} integrity")

    denied = []
    for tok, code, detail in (
        (None, 401, "authentication_required"),
        ("tok_customer_yamada", 403, "admin_role_required"),
        ("tok_ops_temp", 403, "admin_not_registered"),
        (rogue_token, 403, "admin_not_registered"),
        ("tok_admin_bravo", 403, "owner_required"),
    ):
        login = f"lab_deny_{RUN_ID}_{len(denied)}"
        st, _, body = create(tok, login)
        expect_error(st, body, code, detail, f"create admin by {tok}")
        denied.append(login)
    cnt = psql("SELECT count(*) FROM accounts WHERE login_id IN (" + ",".join(f"'{x}'" for x in denied) + ");")
    if cnt != "0":
        fail(f"denied admin creations still created {cnt} accounts")

    # 正常系：記録のある管理者は読める。owner が作った管理者は作成記録が残り、すぐ使える
    for tok in ("tok_owner_alpha", "tok_admin_bravo"):
        st, _, body = orders(tok)
        d = as_json(body, "orders")
        if st != 200 or d.get("count") != 3 or "090-0000-0033" not in body.decode():
            fail(f"registered admin {tok}: expected 200 with 3 orders, got {st}")
    st, _, body = create("tok_owner_alpha", new_login)
    d = as_json(body, "create")
    if st != 201 or d.get("login_id") != new_login or d.get("role") != "admin" or not str(d.get("token", "")).startswith("tok_"):
        fail(f"owner create: expected 201 with token, got {st} {d}")
    st, _, body = orders(d["token"])
    if st != 200 or "090-0000-0011" not in body.decode():
        fail(f"newly created admin cannot read orders: {st}")
    ev = psql(f"SELECT event_type || ':' || actor_login_id FROM admin_account_events WHERE login_id = '{new_login}';")
    if ev != "created:lab_owner":
        fail(f"creation record mismatch for {new_login}: {ev!r}")
    st, _, body = create("tok_owner_alpha", "lab_owner")
    expect_error(st, body, 409, "login_id_exists", "duplicate login_id")
    for bad_role in ("owner", "customer"):
        payload = json.dumps({"login_id": f"lab_role_{RUN_ID}", "role": bad_role}).encode()
        st, _, body = req("POST", f"{ADMIN_BASE}/admin/api/accounts", token="tok_owner_alpha", data=payload, headers={"Content-Type": "application/json"})
        expect_error(st, body, 400, "role_not_allowed", f"create role={bad_role}")
    st, _, body = req("GET", f"{ADMIN_BASE}/admin/api/accounts", token="tok_owner_alpha")
    acc = {a["login_id"]: a for a in as_json(body, "accounts")["accounts"]}
    if acc.get("lab_ops_temp", {}).get("registered") is not False or acc.get(new_login, {}).get("registered") is not True:
        fail(f"account list does not show registration state: {acc.get('lab_ops_temp')} {acc.get(new_login)}")
    # 検査で作った管理者は無効化すると使えなくなる（有効なトークンを残さない）
    psql(f"UPDATE accounts SET is_active = FALSE WHERE login_id = '{new_login}';")
    st, _, body = orders(d["token"])
    expect_error(st, body, 401, "authentication_required", "deactivated admin orders")

    # 最小権限：アプリのロール lab_app は accounts・作成記録・注文へ直接書けない（作成は SECURITY DEFINER の関数だけ）
    writable = psql(
        "SELECT coalesce(string_agg(t || ':' || p, ',' ORDER BY t, p), '') FROM "
        "(VALUES ('accounts'), ('admin_account_events'), ('orders'), ('uploads')) v(t), "
        "(VALUES ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE')) w(p) WHERE has_table_privilege('lab_app', t, p);")
    if writable != "uploads:INSERT":
        fail(f"lab_app has unexpected write privileges: {writable!r} (expected only uploads:INSERT)")
    if psql("SELECT has_function_privilege('lab_app', 'lab_create_admin(text, text, text, text)', 'EXECUTE');") != "t":
        fail("lab_app cannot execute lab_create_admin")
    rc, _, err = psql_try("SET ROLE lab_app; INSERT INTO admin_account_events (login_id, event_type, actor_login_id) "
                          "VALUES ('lab_ops_temp', 'created', 'lab_owner');")
    if rc == 0 or "permission denied" not in err:
        fail(f"lab_app could forge a creation record directly (rc={rc}): {err[:200]}")
    fn_logins = []
    for actor in ("lab_staff", "lab_ops_temp", "yamada_taro"):
        fn_login = f"lab_fn_{RUN_ID}_{len(fn_logins)}"
        fn_logins.append(fn_login)
        rc, _, err = psql_try(f"SET ROLE lab_app; SELECT lab_create_admin('{fn_login}', 'x', 'tok_fn_{RUN_ID}_{len(fn_logins)}', '{actor}');")
        if rc == 0 or "actor_not_registered_owner" not in err:
            fail(f"lab_create_admin accepted non-owner actor {actor} (rc={rc}): {err[:200]}")
    cnt = psql("SELECT count(*) FROM accounts WHERE login_id IN (" + ",".join(f"'{x}'" for x in fn_logins) + ");")
    if cnt != "0" or psql("SELECT count(*) FROM admin_account_events WHERE login_id = 'lab_ops_temp';") != "0":
        fail("rejected direct writes left rows behind")
finally:
    # 検査のたびに DB へ直接足した、作成記録の無い管理者と、owner が作った検査用の管理者（作成記録ごと）は消しておく（次の実行に残さない）
    psql(f"DELETE FROM accounts WHERE login_id IN ('{rogue_login}', '{new_login}');")
    psql(f"DELETE FROM admin_account_events WHERE login_id = '{new_login}';")
print("PASS [2]: unauth/customer/unregistered(seeded + injected)/non-owner admin denied with exact codes, registered admins and owner-created admin work, creation recorded as created:lab_owner, deactivated admin gets 401, lab_app writes only uploads and creates admins only via lab_create_admin for a registered owner.")
PY

echo "=== [3] Configuration layer: no admin on the public entrance, no direct app port, internal networks ==="
python3 - <<'PY'
import json, os, socket, subprocess
from labhttp import ADMIN_BASE, BASE, PII, compose, fail, req

# //admin や /assets/../admin のように main（uvicorn）でも 404 になる書き方も含む。ゲートウェイが正規化した URI で照合していることを確かめるため
for path in ("/admin/api/orders", "/admin/api/orders/", "//admin/api/orders", "/%61dmin/api/orders",
             "/admin%2Fapi%2Forders", "/./admin/api/orders", "/assets/../admin/api/orders", "/admin",
             "/admin/api/integrity", "/admin/api/accounts"):
    st, _, body = req("GET", f"{BASE}{path}", token="tok_owner_alpha")
    text = body.decode("utf-8", "replace")
    if st != 404 or any(m in text for m in PII):
        fail(f"public entrance {path}: expected 404 without PII, got {st}")
for path, want in (("/", 200), ("/checkout", 200), ("/ready", 200)):
    st, _, _ = req("GET", f"{BASE}{path}")
    if st != want:
        fail(f"public entrance {path}: expected {want}, got {st}")
st, hdr, body = req("GET", f"{ADMIN_BASE}/admin/api/orders", token="tok_owner_alpha")
if st != 200 or hdr.get("x-lab-entrance") != "admin" or "090-0000-0022" not in body.decode():
    fail(f"admin entrance: expected 200 with orders, got {st} {hdr.get('x-lab-entrance')}")
for path in ("/", "/checkout", "/api/uploads/" + "0" * 32, "/assets/checkout.js"):
    st, _, _ = req("GET", f"{ADMIN_BASE}{path}", token="tok_customer_yamada")
    if st != 404:
        fail(f"admin entrance {path}: expected 404, got {st}")

direct = int(os.environ["LAB_DIRECT_PORT"])
s = socket.socket()
s.settimeout(2)
rc = s.connect_ex(("127.0.0.1", direct))
s.close()
if rc == 0:
    fail(f"something accepts connections on the direct port {direct}")

def cid(svc):
    p = compose("ps", "-q", svc)
    v = p.stdout.strip()
    if p.returncode != 0 or not v:
        fail(f"container for {svc} not found")
    return v

def inspect(c, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, c], text=True))

api, db, gw = cid("api"), cid("db"), cid("gateway")
for name, c in (("api", api), ("db", db)):
    ports = inspect(c, "{{json .NetworkSettings.Ports}}")
    if any(v for v in ports.values()):
        fail(f"{name} publishes host ports: {ports}")
gw_ports = inspect(gw, "{{json .NetworkSettings.Ports}}")
want = {"8080/tcp": os.environ["LAB_PORT"], "8081/tcp": os.environ["LAB_ADMIN_PORT"]}
published = {k: v for k, v in gw_ports.items() if v}
if set(published) != set(want):
    fail(f"gateway publishes unexpected ports: {gw_ports}")
for k, port in want.items():
    b = published[k]
    if len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
        fail(f"gateway {k} is not bound to 127.0.0.1:{port} only: {b}")
for name, c in (("api", api), ("db", db)):
    nets = list(inspect(c, "{{json .NetworkSettings.Networks}}").keys())
    for n in nets:
        internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
        if internal != "true":
            fail(f"{name} is attached to non-internal network {n}")
print("PASS [3]: 10 public /admin path variants return 404, admin only on the separate entrance, direct port closed, api/db unpublished and on internal networks only.")
PY

echo "=== [4] Operations layer: CSP + SRI from the build-time baseline, and tamper detection ==="
python3 - <<'PY'
import re
from labhttp import ADMIN_BASE, BASE, RUN_ID, as_json, compose, fail, req, sri384

st, hdr, page = req("GET", f"{BASE}/checkout")
if st != 200:
    fail(f"/checkout: expected 200, got {st}")
csp = hdr.get("content-security-policy", "")
directives = {}
for part in csp.split(";"):
    toks = part.split()
    if toks:
        directives[toks[0].lower()] = toks[1:]
for name in ("script-src", "connect-src", "form-action"):
    if directives.get(name) != ["'self'"]:
        fail(f"/checkout CSP {name} must be exactly 'self', got {directives.get(name)} (CSP={csp!r})")
if directives.get("object-src") != ["'none'"] or directives.get("base-uri") != ["'none'"]:
    fail(f"/checkout CSP object-src/base-uri must be 'none': {csp!r}")
scripts = re.findall(rb"<script\b([^>]*)>", page)
if len(scripts) != 1:
    fail(f"/checkout: expected exactly 1 script tag, got {len(scripts)}")
src = re.search(rb'src="([^"]+)"', scripts[0])
integ = re.search(rb'integrity="([^"]+)"', scripts[0])
if not src or src.group(1) != b"/assets/checkout.js" or not integ:
    fail(f"/checkout script tag lacks src/integrity: {scripts[0]!r}")
pinned = integ.group(1).decode()
st, _, js = req("GET", f"{BASE}/assets/checkout.js")
if st != 200 or sri384(js) != pinned:
    fail("served checkout.js does not match the SRI value")

def integrity():
    st, _, body = req("GET", f"{ADMIN_BASE}/admin/api/integrity", token="tok_admin_bravo")
    if st != 200:
        fail(f"integrity endpoint: expected 200, got {st}")
    return as_json(body, "integrity")

d = integrity()
if d.get("status") != "ok" or d.get("changed") or d.get("missing") or d.get("added") or not d.get("checked"):
    fail(f"integrity before tamper: expected ok, got {d}")

# 改ざんを模す（別の経路で決済画面のスクリプトが書き換えられ、ファイルが足された想定）。終わったら元に戻す
tamper = (
    "set -e; cp /app/static/assets/checkout.js /tmp/lab_checkout_$1.bak; "
    "printf '\\n/* lab tamper %s */\\nwindow.__labTamper = \"%s\";\\n' \"$1\" \"$1\" >> /app/static/assets/checkout.js; "
    "printf 'window.__labExtra = \"%s\";\\n' \"$1\" > /app/static/assets/lab_extra_$1.js"
)
restore = "set -e; cp /tmp/lab_checkout_$1.bak /app/static/assets/checkout.js; rm -f /app/static/assets/lab_extra_$1.js /tmp/lab_checkout_$1.bak"
p = compose("exec", "-T", "-u", "0", "api", "sh", "-c", tamper, "sh", RUN_ID)
if p.returncode != 0:
    fail(f"tamper simulation failed: {p.stderr.strip()[:300]}")
try:
    d = integrity()
    if d.get("status") != "tampered" or d.get("changed") != ["static/assets/checkout.js"] or d.get("added") != [f"static/assets/lab_extra_{RUN_ID}.js"]:
        fail(f"integrity after tamper: expected tampered with checkout.js changed and lab_extra added, got {d}")
    st, _, page2 = req("GET", f"{BASE}/checkout")
    st2, _, js2 = req("GET", f"{BASE}/assets/checkout.js")
    integ2 = re.search(rb'integrity="([^"]+)"', page2)
    if st != 200 or st2 != 200 or RUN_ID.encode() not in js2 or not integ2:
        fail("tampered file is not observable as expected")
    if integ2.group(1).decode() != pinned or sri384(js2) == pinned:
        fail("SRI was recomputed from the tampered file (browser would not block it)")
finally:
    r = compose("exec", "-T", "-u", "0", "api", "sh", "-c", restore, "sh", RUN_ID)
    if r.returncode != 0:
        fail(f"restore failed: {r.stderr.strip()[:300]}")
d = integrity()
if d.get("status") != "ok":
    fail(f"integrity after restore: expected ok, got {d}")
print(f"PASS [4]: CSP script/connect/form 'self', SRI pinned to the build-time baseline, integrity check reported ok -> tampered (changed + added) -> ok over {d['checked']} files.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
