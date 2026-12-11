"""運用担当が使うコマンド（教材用）。

  python3 ops.py revoke-all-sessions   すべての利用者をログアウトさせる（portal_sessions の全行を消す）

API コンテナの中で実行する：docker compose exec -T api python3 ops.py revoke-all-sessions
"""
import json
import os
import sys

import psycopg


def revoke_all_sessions() -> int:
    with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
        cur = conn.execute("DELETE FROM portal_sessions")
        return cur.rowcount


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] != "revoke-all-sessions":
        print("usage: python3 ops.py revoke-all-sessions", file=sys.stderr)
        return 2
    n = revoke_all_sessions()
    print(json.dumps({"action": "revoke-all-sessions", "revoked": n}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
