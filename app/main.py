"""教材用のモバイルオーダー API（架空データ・非公式）。

main ブランチは脆弱性のある構成。次の4点が意図的に欠けている。
  1. 注文詳細 API が、ログインした利用者の注文かどうかを確かめない
  2. 1人が短い時間に大量の注文を引く動きを、検知も遮断もしない
  3. 運用の「全員ログアウト」をしても、発行済みのトークンが使え続ける
  4. 内部ネットワーク専用の書き出し API に、外の入口から届く（docker-compose.yml・gateway/nginx.conf）
"""
import hashlib
import hmac
import os
import secrets
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from psycopg.rows import dict_row
from pydantic import BaseModel

SERVICE_ID = "jusnity-mobile-order-lab"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
SIGNING_KEY = os.environ["LAB_TOKEN_SIGNING_KEY"].encode("utf-8")
TOKEN_TTL_SECONDS = 30 * 24 * 3600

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
    # 脆弱性（層3）：署名と期限だけを見ている。portal_sessions に行が残っているかを確かめないため、
    # 運用で全セッションを消しても（ops.py revoke-all-sessions）、発行済みのトークンは期限まで使える。
    return claims["customer_id"]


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
def order_detail(order_id: int, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        customer_id = require_customer(conn, authorization)
        # 脆弱性（層2）：同じ利用者が短い時間に何件の注文を引いたかを数えず、通知も遮断もしない。
        # 脆弱性（層1）：ログインしているかだけを見て、注文の持ち主（customer_id）と照合しない。
        #   注文番号は連番なので、ほかの会員やゲスト注文の氏名・連絡先・注文メモまで順番に引ける。
        _ = customer_id
        row = conn.execute(ORDER_DETAIL_SQL + " WHERE o.order_id = %s", (order_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="order_not_found")
    return {"order": row}


@app.get("/internal/export/orders")
def internal_export_orders():
    # 店舗連携のバッチだけが内部ネットワークから呼ぶ前提の書き出し API。認証は付けていない。
    # 脆弱性（層4）：gateway が全パスを転送し、API の直通ポートもホストに出ているため、外の入口から届く。
    with db() as conn:
        rows = conn.execute(ORDER_DETAIL_SQL + " ORDER BY o.order_id").fetchall()
    return {"count": len(rows), "orders": rows}
