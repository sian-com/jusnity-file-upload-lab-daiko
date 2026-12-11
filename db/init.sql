-- 教材用の架空データだけを入れる（実在の人・会社・カード番号は使わない）
CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE accounts (
    account_id   SERIAL PRIMARY KEY,
    login_id     TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('customer', 'admin', 'owner')),
    api_token    TEXT NOT NULL UNIQUE,
    is_active    BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 管理者アカウントの作成記録（台帳）。main ではアプリがこの表を読まず、書きもしない
CREATE TABLE admin_account_events (
    event_id       SERIAL PRIMARY KEY,
    login_id       TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    actor_login_id TEXT NOT NULL,
    recorded_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE orders (
    order_id       SERIAL PRIMARY KEY,
    order_code     TEXT NOT NULL UNIQUE,
    customer_name  TEXT NOT NULL,
    postal_address TEXT NOT NULL,
    phone          TEXT NOT NULL,
    email          TEXT NOT NULL,
    item_title     TEXT NOT NULL,
    card_last4     TEXT NOT NULL,
    status         TEXT NOT NULL
);

INSERT INTO accounts (login_id, display_name, role, api_token) VALUES
    ('yamada_taro', '山田 太郎',              'customer', 'tok_customer_yamada'),
    ('sato_hanako', '佐藤 花子',              'customer', 'tok_customer_hanako'),
    ('lab_owner',   '鈴木 一郎（運営責任者）', 'owner',    'tok_owner_alpha'),
    ('lab_staff',   '伊藤 美咲（運営スタッフ）', 'admin',  'tok_admin_bravo'),
    -- 作成記録の無い管理者アカウント（教材の仮定：いつ・どう作られたか分からない）
    ('lab_ops_temp', 'ops_temp',              'admin',    'tok_ops_temp');

INSERT INTO admin_account_events (login_id, event_type, actor_login_id) VALUES
    ('lab_owner', 'created', 'initial_setup'),
    ('lab_staff', 'created', 'lab_owner');

INSERT INTO orders (order_code, customer_name, postal_address, phone, email, item_title, card_last4, status) VALUES
    ('OD-2001', '山田 太郎', '東京都サンプル区サンプル町1-1-1', '090-0000-0011', 'taro.yamada@example.invalid',  'オリジナルカード 10枚セット', '1111', 'paid'),
    ('OD-2002', '佐藤 花子', '東京都サンプル区サンプル町2-2-2', '090-0000-0022', 'hanako.sato@example.invalid', 'オリジナルカード 30枚セット', '2222', 'paid'),
    ('OD-2003', '渡辺 健太', '東京都サンプル区サンプル町3-3-3', '090-0000-0033', 'kenta.watanabe@example.invalid', 'アクリルスタンド 1個',     '3333', 'shipped');

-- アップロードの記録（保存名はアプリが作る。利用者の指定したファイル名は保存しない）
CREATE TABLE uploads (
    upload_id        TEXT PRIMARY KEY,
    owner_account_id INTEGER NOT NULL REFERENCES accounts (account_id),
    stored_name      TEXT NOT NULL UNIQUE,
    content_type     TEXT NOT NULL,
    byte_size        INTEGER NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON accounts TO lab_app;
-- 作成記録は追記だけ（アプリから書き換え・削除できない）
GRANT SELECT, INSERT ON admin_account_events, uploads TO lab_app;
GRANT SELECT ON orders TO lab_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_app;
