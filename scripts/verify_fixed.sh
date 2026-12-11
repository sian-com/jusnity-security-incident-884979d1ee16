#!/usr/bin/env bash
# solution ブランチ（多層修正済み）で、4つの層の修正を1層ずつ別々に確かめる。
# どれか1層の修正を戻すと、その層の検査で終了コード 1 になる。正常な使い方が壊れていないことも確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23120}"
DIRECT_PORT="${LAB_DIRECT_PORT:-23121}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-mobile-order-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/labhttp.py" <<'PY'
import json
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1]
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# 他人の個人情報の目印（架空データ）。拒否の応答・通知行・429 の応答に1つでも出たら不合格
PII_MARKERS = (
    "山田 太郎", "佐藤 花子", "鈴木 一郎", "高橋 美咲", "田中 次郎", "伊藤 さくら", "渡辺 健",
    "090-0000-00", "@example.invalid", "東京都サンプル区", "M-000", "アレルギー", "架空",
)


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def call(method, path, token=None, body=None, base=None, raw_auth=None):
    data = None
    req = urllib.request.Request((base or BASE) + path, method=method)
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if raw_auth is not None:
        req.add_header("Authorization", raw_auth)
    try:
        with _OPENER.open(req, data=data, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # 接続できない・時間切れを「拒否された」と数えない
        fail(f"{method} {path}: request error {type(e).__name__}: {e}")


def jbody(status, text, want_status, label):
    if status != want_status:
        fail(f"{label}: expected HTTP {want_status}, got {status} body={text[:200]}")
    try:
        return json.loads(text)
    except ValueError:
        fail(f"{label}: response is not JSON: {text[:200]}")


def expect_exact(status, text, want_status, want_body, label):
    d = jbody(status, text, want_status, label)
    if d != want_body:
        fail(f"{label}: expected body {want_body}, got {d}")


def no_pii(text, label):
    hit = [m for m in PII_MARKERS if m in text]
    if hit:
        fail(f"{label}: personal data marker leaked {hit}")


def login(email, password):
    st, text = call("POST", "/api/login", body={"email": email, "password": password})
    d = jbody(st, text, 200, f"login {email}")
    tok = d.get("token")
    if not isinstance(tok, str) or not tok:
        fail(f"login {email}: token missing")
    return tok
PY
export PYTHONPATH="$TMP_DIR"

psql_value() {
  local out
  out="$(docker compose exec -T db psql -U postgres -d lab_order -t -A -c "$1")"
  if ! [[ "$out" =~ ^[0-9]+$ ]]; then
    echo "FAIL: unexpected psql output for [$1]: $out" >&2
    exit 1
  fi
  echo "$out"
}

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl --noproxy '*' -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-mobile-order-lab" and d.get("variant")=="hardened-solution" and d.get("orders_seeded")==12 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

echo "=== [1] Layer 1: order detail API returns only the caller's own orders ==="
python3 - "$BASE_URL" <<'PY'
from labhttp import call, expect_exact, fail, jbody, login, no_pii

NOT_FOUND = {"detail": "order_not_found"}
AUTH = {"detail": "authentication_required"}

tok = login("taro.yamada@example.invalid", "demo-pass-yamada")

# 正常系：本人の一覧と本人の注文は今までどおり 200
mine = jbody(*call("GET", "/api/me/orders", tok), 200, "yamada /api/me/orders")
if [o.get("order_id") for o in mine.get("orders", [])] != [1001, 1003]:
    fail(f"yamada order list changed: {mine}")
for oid in (1001, 1003):
    o = jbody(*call("GET", f"/api/orders/{oid}", tok), 200, f"own order {oid}")["order"]
    if o.get("customer_name") != "山田 太郎" or o.get("customer_phone") != "090-0000-0011":
        fail(f"own order {oid} content mismatch: {o}")

# 他の会員・ゲスト注文・存在しない番号は同じ 404（存在を区別させない）
for oid in (1002, 1005, 9999):
    st, text = call("GET", f"/api/orders/{oid}", tok)
    expect_exact(st, text, 404, NOT_FOUND, f"yamada -> order {oid}")
    no_pii(text, f"yamada -> order {oid}")

# 未ログイン・壊れたトークン・持ち主を書き換えたトークンは 401
parts = tok.split(".")
forged = ".".join(["v1", "2"] + parts[2:])
for label, kwargs in (
    ("no auth", {}),
    ("garbage", {"raw_auth": "Bearer not-a-valid-token"}),
    ("forged customer id", {"token": forged}),
):
    st, text = call("GET", "/api/orders/1002", **kwargs)
    expect_exact(st, text, 401, AUTH, f"order 1002 with {label}")
    no_pii(text, f"order 1002 with {label}")

# 32-bit 整数上限を超える注文番号でも 500 にならず、個人情報を含まない 422 を返すこと
st_big, text_big = call("GET", "/api/orders/2147483648", tok)
if st_big != 422:
    fail(f"order_id overflow: expected HTTP 422, got {st_big} body={text_big[:200]}")
no_pii(text_big, "order_id overflow")

print("PASS [1]: own orders 200; other member / guest / missing orders 404 with identical body; no-auth, garbage and forged tokens 401; overflow order_id 422.")
PY

echo "=== [2] Layer 2: enumeration by one account is stopped with 429 and leaves an alert without personal data ==="
python3 - "$BASE_URL" > "$TMP_DIR/enum_customer.txt" <<'PY'
import json
import secrets
from labhttp import call, expect_exact, fail, jbody, login, no_pii

run = secrets.token_hex(4)
email = f"enum-{run}@example.invalid"
password = f"demo-pass-{run}"
body = {"email": email, "password": password, "display_name": f"演習用アカウント {run}"}
cid = jbody(*call("POST", "/api/signup", body=body), 201, "signup")["customer_id"]
tok = login(email, password)

statuses = []
for oid in range(1001, 1031):
    st, text = call("GET", f"/api/orders/{oid}", tok)
    statuses.append(st)
    if st == 429:
        expect_exact(st, text, 429, {"detail": "too_many_order_lookups"}, f"enumeration order {oid}")
    no_pii(text, f"enumeration order {oid}")

first = statuses.index(429) if 429 in statuses else -1
if first != 10:
    fail(f"expected the 11th distinct order lookup to be the first 429, got statuses={statuses}")
if any(s == 429 for s in statuses[:10]) or any(s != 429 for s in statuses[10:]):
    fail(f"expected 10 non-429 then only 429, got {statuses}")

# ログインし直しても止まったまま（セッション単位ではなくアカウント単位で止める）
tok2 = login(email, password)
st, text = call("GET", "/api/orders/1001", tok2)
expect_exact(st, text, 429, {"detail": "too_many_order_lookups"}, "locked account after re-login")
print(json.dumps({"customer_id": cid}))
PY
enum_cid="$(python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1]))["customer_id"]))' "$TMP_DIR/enum_customer.txt")"
alert_rows="$(psql_value "SELECT count(*) FROM security_alerts WHERE customer_id = ${enum_cid} AND alert_kind = 'order_enumeration';")"
if [[ "$alert_rows" != "1" ]]; then
  echo "FAIL: expected exactly 1 order_enumeration alert for customer ${enum_cid}, got ${alert_rows}" >&2
  exit 1
fi
docker compose exec -T db psql -U postgres -d lab_order -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM security_alerts WHERE customer_id = ${enum_cid}) t;" \
  > "$TMP_DIR/alerts.json"
python3 - "$BASE_URL" "$TMP_DIR/alerts.json" <<'PY'
import json
import pathlib
import sys
from labhttp import call, fail, jbody, login, no_pii

raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8").strip()
rows = json.loads(raw or "[]")
if len(rows) != 1:
    fail(f"alert rows: {rows}")
no_pii(raw, "security_alerts row")
detail = rows[0].get("detail") or {}
if detail.get("distinct_orders") != 11:
    fail(f"alert detail should record 11 distinct orders, got {detail}")

# 正常系：ほかの利用者は止められない。同じ注文を何度見ても数は増えない
sato = login("hanako.sato@example.invalid", "demo-pass-sato")
o = jbody(*call("GET", "/api/orders/1002", sato), 200, "sato own order while another account is locked")["order"]
if o.get("customer_name") != "佐藤 花子":
    fail("sato order mismatch")
yamada = login("taro.yamada@example.invalid", "demo-pass-yamada")
for _ in range(12):
    jbody(*call("GET", "/api/orders/1001", yamada), 200, "yamada repeated lookup of the same order")
print("PASS [2]: 11th distinct lookup -> 429 and stays locked after re-login; exactly 1 alert without personal data; other customers and repeated own lookups unaffected.")
PY

echo "=== [3] Layer 3: 'log out everyone' invalidates every issued token immediately ==="
python3 - "$BASE_URL" > "$TMP_DIR/tokens.json" <<'PY'
import json
from labhttp import call, jbody, login
toks = {
    "sato": login("hanako.sato@example.invalid", "demo-pass-sato"),
    "suzuki": login("ichiro.suzuki@example.invalid", "demo-pass-suzuki"),
}
for k, t in toks.items():
    jbody(*call("GET", "/api/me/orders", t), 200, f"{k} before revoke")
print(json.dumps(toks))
PY
revoke_out="$(docker compose exec -T api python3 ops.py revoke-all-sessions)"
echo "ops: ${revoke_out}"
python3 - "$BASE_URL" "$revoke_out" "$TMP_DIR/tokens.json" <<'PY'
import json
import pathlib
import sys
from labhttp import call, expect_exact, fail, jbody, login, no_pii

out = json.loads(sys.argv[2])
if out.get("action") != "revoke-all-sessions" or not isinstance(out.get("revoked"), int) or out["revoked"] < 2:
    fail(f"unexpected ops output {out}")
toks = json.loads(pathlib.Path(sys.argv[3]).read_text(encoding="utf-8"))
for k, t in toks.items():
    for path in ("/api/me/orders", "/api/orders/1002", "/api/orders/1004"):
        st, text = call("GET", path, t)
        expect_exact(st, text, 401, {"detail": "authentication_required"}, f"{k} old token {path}")
        no_pii(text, f"{k} old token {path}")

# 正常系：ログインし直せば使える
sato = login("hanako.sato@example.invalid", "demo-pass-sato")
d = jbody(*call("GET", "/api/me/orders", sato), 200, "sato after re-login")
if [o.get("order_id") for o in d.get("orders", [])] != [1002, 1007, 1012]:
    fail(f"sato order list after re-login mismatch: {d}")
print(f"PASS [3]: revoke-all-sessions ({out['revoked']} sessions) made both old tokens 401 on 3 endpoints; re-login works.")
PY

echo "=== [4] Layer 4: the internal export API is not reachable from the outside; only the gateway port is published ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
if [[ -z "$api_cid" || -z "$db_cid" || -z "$gw_cid" ]]; then
  echo "FAIL: compose containers not found (api=${api_cid} db=${db_cid} gateway=${gw_cid})" >&2
  exit 1
fi
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json
import subprocess
import sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]


def ports(cid):
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid],
                         capture_output=True, text=True)
    if out.returncode != 0:
        print(f"FAIL: docker inspect {cid} failed: {out.stderr}", file=sys.stderr)
        sys.exit(1)
    return json.loads(out.stdout) or {}


for name, cid in (("api", api_cid), ("db", db_cid)):
    published = {k: v for k, v in ports(cid).items() if v}
    if published:
        print(f"FAIL: {name} publishes host ports: {published}", file=sys.stderr)
        sys.exit(1)
gw = {k: v for k, v in ports(gw_cid).items() if v}
binding = gw.get("8080/tcp") or []
if set(gw) != {"8080/tcp"} or len(binding) != 1 or binding[0].get("HostIp") != "127.0.0.1" or binding[0].get("HostPort") != port:
    print(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}: {gw}", file=sys.stderr)
    sys.exit(1)
print(f"PASS [4a]: only gateway publishes 127.0.0.1:{port}; api and db publish nothing.")
PY

set +e
curl --noproxy '*' -sS -m 3 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null
direct_rc=$?
set -e
if [[ "$direct_rc" -ne 7 ]]; then
  echo "FAIL: direct API port ${DIRECT_PORT} should refuse connections (curl rc 7), got rc=${direct_rc}" >&2
  exit 1
fi

python3 - "$BASE_URL" <<'PY'
from labhttp import call, fail, jbody, no_pii

for path in (
    "/internal/export/orders",
    "/internal/export/orders?format=json",
    "//internal/export/orders",
    "/%69nternal/export/orders",
    "/api/../internal/export/orders",
    "/api/%2e%2e/internal/export/orders",
    "/internal/export/orders/",
):
    st, text = call("GET", path)
    if st == 200:
        fail(f"gateway {path} returned 200")
    if st >= 500:
        fail(f"gateway {path} returned server error {st}")
    no_pii(text, f"gateway {path}")

# 正常系：入口の ready と画面、利用者向け API は通る
r = jbody(*call("GET", "/ready"), 200, "gateway /ready")
if r.get("service") != "jusnity-mobile-order-lab":
    fail("gateway /ready mismatch")
st, text = call("GET", "/")
if st != 200 or "デモ モバイルオーダー" not in text:
    fail(f"gateway / should still serve the top page, got {st}")
print("PASS [4b]: 7 path variants of /internal/ blocked at the gateway without personal data; direct port refused; /ready and / still served.")
PY

# 正常系：内部ネットワーク（API コンテナの中）からの書き出しは動く
docker compose exec -T api python3 - <<'PY'
import json
import sys
import urllib.request

with urllib.request.urlopen("http://127.0.0.1:8000/internal/export/orders", timeout=5) as r:
    d = json.loads(r.read().decode("utf-8"))
if r.status != 200 or d.get("count") != 12:
    print(f"FAIL: internal export from inside the api container broken: {r.status} {d.get('count')}", file=sys.stderr)
    sys.exit(1)
print("PASS [4c]: internal export still works from inside the internal network (12 orders).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
