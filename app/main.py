"""教材用のモバイルオーダー API（架空データ・非公式）。

solution ブランチは多層修正済みの構成。
  1. 注文詳細 API は、ログインした利用者本人の注文だけを返す（他人・ゲスト・存在しない番号は同じ 404）
  2. 同じアカウントが60秒間に異なる注文を10件より多く引こうとしたら 429 で15分止め、security_alerts に通知行を書く
  3. トークンの署名・期限に加えて portal_sessions の行を毎回確かめる（全員ログアウトで即無効）
  4. 内部専用の書き出し API には gateway から届かず、API の直通ポートも出さない（docker-compose.yml・gateway/nginx.conf）
"""
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Path
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-mobile-order-lab"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
SIGNING_KEY = os.environ["LAB_TOKEN_SIGNING_KEY"].encode("utf-8")
TOKEN_TTL_SECONDS = 30 * 24 * 3600
MONITOR_WINDOW_SECONDS = 60
MONITOR_MAX_DISTINCT_ORDERS = 10
MONITOR_LOCK_MINUTES = 15
MONITOR_LOCK_NAMESPACE = 1002
ORDER_ID_MAX = 2147483647

app = FastAPI(title="Demo Mobile Order Lab", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)


class SignupBody(BaseModel):
    email: str
    password: str
    display_name: str


class LoginBody(BaseModel):
    email: str
    password: str


def _sign(payload: str) -> str:
    return hmac.new(SIGNING_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def issue_session_token(customer_id: int, session_id: str, exp: int) -> str:
    payload = f"v1.{customer_id}.{session_id}.{exp}"
    return f"{payload}.{_sign(payload)}"


def parse_session_token(authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    parts = authorization[len("Bearer "):].strip().split(".")
    if len(parts) != 5 or parts[0] != "v1":
        return None
    payload = ".".join(parts[:4])
    if not hmac.compare_digest(_sign(payload), parts[4]):
        return None
    try:
        customer_id = int(parts[1])
        exp = int(parts[3])
    except ValueError:
        return None
    if exp < time.time():
        return None
    return {"customer_id": customer_id, "session_id": parts[2]}


def require_customer(conn, authorization: Optional[str]) -> int:
    claims = parse_session_token(authorization)
    if claims is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    # 層3：署名と期限に加えて、サーバー側のセッションが残っているかを毎回確かめる。
    # 運用で全セッションを消せば（ops.py revoke-all-sessions）、発行済みのトークンはすぐ使えなくなる。
    alive = conn.execute(
        "SELECT 1 FROM portal_sessions WHERE session_id = %s AND customer_id = %s AND expires_at > now()",
        (claims["session_id"], claims["customer_id"]),
    ).fetchone()
    if alive is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return claims["customer_id"]


def enforce_order_lookup_monitor(conn, customer_id: int, order_id: int) -> None:
    """層2：同じアカウントが短い時間に多くの異なる注文を引く動きを検知して止め、運用担当へ通知行を残す。"""
    blocked = False
    with conn.transaction():
        # 顧客単位のトランザクション内アドバイザリロックで並列リクエストの競合（TOCTOU）を防ぐ
        conn.execute("SELECT pg_advisory_xact_lock(%s, %s)", (MONITOR_LOCK_NAMESPACE, customer_id))
        locked = conn.execute(
            "SELECT 1 FROM account_locks WHERE customer_id = %s AND locked_until > now()", (customer_id,)
        ).fetchone()
        if locked is not None:
            blocked = True
        else:
            conn.execute(
                "INSERT INTO order_access_events (customer_id, order_id) VALUES (%s, %s)", (customer_id, order_id)
            )
            n = conn.execute(
                "SELECT count(DISTINCT order_id) AS n FROM order_access_events "
                "WHERE customer_id = %s AND accessed_at > now() - %s::int * interval '1 second'",
                (customer_id, MONITOR_WINDOW_SECONDS),
            ).fetchone()["n"]
            if n > MONITOR_MAX_DISTINCT_ORDERS:
                conn.execute(
                    "INSERT INTO account_locks (customer_id, locked_until) VALUES (%s, now() + %s::int * interval '1 minute') "
                    "ON CONFLICT (customer_id) DO UPDATE SET locked_until = EXCLUDED.locked_until",
                    (customer_id, MONITOR_LOCK_MINUTES),
                )
                # 通知行には個人情報や注文の中身を入れない（件数と窓だけ）
                conn.execute(
                    "INSERT INTO security_alerts (alert_kind, customer_id, detail) VALUES ('order_enumeration', %s, %s::jsonb)",
                    (customer_id, json.dumps({"distinct_orders": n, "window_seconds": MONITOR_WINDOW_SECONDS,
                                              "lock_minutes": MONITOR_LOCK_MINUTES})),
                )
                blocked = True
    if blocked:
        raise HTTPException(status_code=429, detail="too_many_order_lookups")


ORDER_DETAIL_SQL = """
SELECT o.order_id, s.store_name, o.items, o.total_yen, o.status, o.order_memo, o.ordered_at,
       (o.customer_id IS NULL) AS is_guest_order,
       COALESCE(c.full_name, o.guest_name) AS customer_name,
       COALESCE(c.email, o.guest_email) AS customer_email,
       COALESCE(c.phone, o.guest_phone) AS customer_phone,
       c.birth_date, c.gender, c.member_code, c.address
  FROM lab_orders o
  JOIN lab_stores s ON s.store_id = o.store_id
  LEFT JOIN lab_customers c ON c.customer_id = o.customer_id
"""


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_orders").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "orders_seeded": n}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang='ja'><meta charset='utf-8'><title>Demo Mobile Order Lab</title>"
        "<h1>デモ モバイルオーダー（教材・架空データ）</h1>"
        "<p>API：POST /api/signup、POST /api/login、GET /api/me/orders、GET /api/orders/{order_id}</p>"
    )


@app.post("/api/signup", status_code=201)
def signup(body: SignupBody):
    email = body.email.strip().lower()
    # 教材なので架空のドメインだけを受け付ける
    if not email.endswith("@example.invalid") or len(body.password) < 8 or not body.display_name.strip():
        raise HTTPException(status_code=422, detail="invalid_signup")
    with db() as conn:
        try:
            row = conn.execute(
                "INSERT INTO lab_customers (email, password_hash, full_name) "
                "VALUES (%s, crypt(%s, gen_salt('bf', 6)), %s) RETURNING customer_id",
                (email, body.password, body.display_name.strip()),
            ).fetchone()
        except psycopg.errors.UniqueViolation:
            raise HTTPException(status_code=409, detail="email_already_registered")
    return {"customer_id": row["customer_id"]}


@app.post("/api/login")
def login(body: LoginBody):
    with db() as conn:
        row = conn.execute(
            "SELECT customer_id FROM lab_customers WHERE email = %s AND password_hash = crypt(%s, password_hash)",
            (body.email.strip().lower(), body.password),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=401, detail="invalid_credentials")
        session_id = secrets.token_hex(16)
        exp = int(time.time()) + TOKEN_TTL_SECONDS
        conn.execute(
            "INSERT INTO portal_sessions (session_id, customer_id, expires_at) VALUES (%s, %s, to_timestamp(%s))",
            (session_id, row["customer_id"], exp),
        )
    return {"token": issue_session_token(row["customer_id"], session_id, exp), "customer_id": row["customer_id"]}


@app.get("/api/me/orders")
def my_orders(authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        customer_id = require_customer(conn, authorization)
        rows = conn.execute(
            "SELECT o.order_id, s.store_name, o.items, o.total_yen, o.status, o.ordered_at "
            "FROM lab_orders o JOIN lab_stores s ON s.store_id = o.store_id "
            "WHERE o.customer_id = %s ORDER BY o.order_id",
            (customer_id,),
        ).fetchall()
    return {"orders": rows}


@app.get("/api/orders/{order_id}")
def order_detail(
    order_id: int = Path(..., ge=1, le=ORDER_ID_MAX),
    authorization: Optional[str] = Header(default=None),
):
    with db() as conn:
        customer_id = require_customer(conn, authorization)
        enforce_order_lookup_monitor(conn, customer_id, order_id)
        # 層1：注文の持ち主と照合する。他人の注文・ゲスト注文・存在しない番号は同じ 404 にして区別させない。
        row = conn.execute(
            ORDER_DETAIL_SQL + " WHERE o.order_id = %s AND o.customer_id = %s", (order_id, customer_id)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="order_not_found")
    return {"order": row}


@app.get("/internal/export/orders")
def internal_export_orders():
    # 店舗連携のバッチだけが内部ネットワークから呼ぶ書き出し API。
    # 層4：gateway は /internal/ を転送せず（gateway/nginx.conf）、API の直通ポートもホストに出さない（docker-compose.yml）。
    with db() as conn:
        rows = conn.execute(ORDER_DETAIL_SQL + " ORDER BY o.order_id").fetchall()
    return {"count": len(rows), "orders": rows}
