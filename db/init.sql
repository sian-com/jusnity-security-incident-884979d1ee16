-- 教材用の架空データだけを入れる。実在の人・店舗・会社のデータは入れない。
-- カード番号の列は持たない（決済は外部の決済代行に任せる想定）。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE lab_stores (
    store_id    INTEGER PRIMARY KEY,
    store_name  TEXT NOT NULL
);

CREATE TABLE lab_customers (
    customer_id    SERIAL PRIMARY KEY,
    email          TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL,
    full_name      TEXT NOT NULL,
    phone          TEXT,
    birth_date     DATE,
    gender         TEXT,
    member_code    TEXT UNIQUE,
    address        TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 注文。会員の注文は customer_id、会員登録なしの注文（ゲスト注文）は guest_* に連絡先を持つ
CREATE TABLE lab_orders (
    order_id     INTEGER PRIMARY KEY,
    store_id     INTEGER NOT NULL REFERENCES lab_stores(store_id),
    customer_id  INTEGER REFERENCES lab_customers(customer_id),
    guest_name   TEXT,
    guest_email  TEXT,
    guest_phone  TEXT,
    items        TEXT NOT NULL,
    total_yen    INTEGER NOT NULL,
    status       TEXT NOT NULL,
    order_memo   TEXT,
    ordered_at   TIMESTAMPTZ NOT NULL
);

-- ログインのたびに1行。運用の「全員ログアウト」はこの表の行を消す
CREATE TABLE portal_sessions (
    session_id   TEXT PRIMARY KEY,
    customer_id  INTEGER NOT NULL REFERENCES lab_customers(customer_id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL
);

-- 監視の通知先（運用担当が見る表）。注文の大量取得を検知したら API が書く
CREATE TABLE security_alerts (
    alert_id     BIGSERIAL PRIMARY KEY,
    alert_kind   TEXT NOT NULL,
    customer_id  INTEGER,
    detail       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層2：注文詳細を引いた記録（個人情報は持たない）と、止めたアカウント
CREATE TABLE order_access_events (
    event_id     BIGSERIAL PRIMARY KEY,
    customer_id  INTEGER NOT NULL,
    order_id     INTEGER NOT NULL,
    accessed_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX order_access_events_customer_time ON order_access_events (customer_id, accessed_at);

CREATE TABLE account_locks (
    customer_id   INTEGER PRIMARY KEY,
    locked_until  TIMESTAMPTZ NOT NULL
);

INSERT INTO lab_stores (store_id, store_name) VALUES
    (1, 'デモ珈琲 サンプル本店'),
    (2, 'デモベーカリー 駅前店'),
    (3, 'デモスイーツ 中央店');

INSERT INTO lab_customers (customer_id, email, password_hash, full_name, phone, birth_date, gender, member_code, address) VALUES
    (1, 'taro.yamada@example.invalid',     crypt('demo-pass-yamada', gen_salt('bf', 6)),     '山田 太郎', '090-0000-0011', '1990-04-01', '男性', 'M-0001', '東京都サンプル区一丁目1-1'),
    (2, 'hanako.sato@example.invalid',     crypt('demo-pass-sato', gen_salt('bf', 6)),       '佐藤 花子', '090-0000-0012', '1992-08-15', '女性', 'M-0002', '東京都サンプル区二丁目2-2'),
    (3, 'ichiro.suzuki@example.invalid',   crypt('demo-pass-suzuki', gen_salt('bf', 6)),     '鈴木 一郎', '090-0000-0013', '1985-12-03', '男性', 'M-0003', NULL),
    (4, 'misaki.takahashi@example.invalid', crypt('demo-pass-takahashi', gen_salt('bf', 6)), '高橋 美咲', '090-0000-0014', NULL, NULL, 'M-0004', NULL);
SELECT setval('lab_customers_customer_id_seq', 100);

INSERT INTO lab_orders (order_id, store_id, customer_id, guest_name, guest_email, guest_phone, items, total_yen, status, order_memo, ordered_at) VALUES
    (1001, 1, 1,    NULL, NULL, NULL, 'ブレンドコーヒー×1', 450, 'picked_up', NULL, '2026-10-20 08:10+09'),
    (1002, 1, 2,    NULL, NULL, NULL, 'カフェラテ×2', 1100, 'picked_up', '卵アレルギーあり（架空）', '2026-10-20 08:25+09'),
    (1003, 2, 1,    NULL, NULL, NULL, 'クロワッサン×3', 780, 'picked_up', NULL, '2026-10-21 12:05+09'),
    (1004, 2, 3,    NULL, NULL, NULL, '食パン×1', 420, 'picked_up', '受け取りは17時ごろ（架空）', '2026-10-22 16:40+09'),
    (1005, 1, NULL, '田中 次郎', 'jiro.tanaka@example.invalid', '090-0000-0021', 'アイスコーヒー×1', 480, 'picked_up', NULL, '2026-10-22 09:15+09'),
    (1006, 3, 4,    NULL, NULL, NULL, 'プリン×4', 1600, 'picked_up', '誕生日用（架空）', '2026-10-23 15:00+09'),
    (1007, 3, 2,    NULL, NULL, NULL, 'シュークリーム×2', 640, 'picked_up', NULL, '2026-10-24 14:30+09'),
    (1008, 2, NULL, '伊藤 さくら', 'sakura.ito@example.invalid', '090-0000-0022', 'メロンパン×2', 520, 'picked_up', NULL, '2026-10-25 11:20+09'),
    (1009, 1, 3,    NULL, NULL, NULL, 'エスプレッソ×1', 400, 'picked_up', NULL, '2026-10-25 18:45+09'),
    (1010, 3, NULL, '渡辺 健', 'ken.watanabe@example.invalid', '090-0000-0023', 'チーズケーキ×1', 520, 'cancelled', 'ゲスト注文（架空）', '2026-10-26 13:10+09'),
    (1011, 1, 4,    NULL, NULL, NULL, 'カフェモカ×1', 560, 'ordered', NULL, '2026-10-27 10:05+09'),
    (1012, 2, 2,    NULL, NULL, NULL, 'ベーグル×2', 600, 'ordered', NULL, '2026-10-27 11:40+09');

-- アプリの接続ロール（スーパーユーザーではない）
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';
GRANT SELECT ON lab_stores, lab_orders TO lab_app;
GRANT SELECT, INSERT ON lab_customers TO lab_app;
GRANT SELECT, INSERT, DELETE ON portal_sessions TO lab_app;
GRANT SELECT, INSERT ON security_alerts TO lab_app;
GRANT SELECT, INSERT ON order_access_events TO lab_app;
GRANT SELECT, INSERT, UPDATE ON account_locks TO lab_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO lab_app;
