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

-- 管理者の作成は、この関数を通したときだけ（アカウントの行と作成記録を必ず同じ取引で書く）。
-- 作る人（p_actor）が作成記録のある owner でなければ拒否する。関数は所有者（postgres）の権限で動く
CREATE FUNCTION lab_create_admin(p_login TEXT, p_display TEXT, p_token TEXT, p_actor TEXT) RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM accounts a
        JOIN admin_account_events e ON e.login_id = a.login_id AND e.event_type = 'created'
        WHERE a.login_id = p_actor AND a.role = 'owner' AND a.is_active
    ) THEN
        RAISE EXCEPTION 'actor_not_registered_owner' USING ERRCODE = '42501';
    END IF;
    INSERT INTO accounts (login_id, display_name, role, api_token) VALUES (p_login, p_display, 'admin', p_token);
    INSERT INTO admin_account_events (login_id, event_type, actor_login_id) VALUES (p_login, 'created', p_actor);
END;
$$;
REVOKE ALL ON FUNCTION lab_create_admin(TEXT, TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lab_create_admin(TEXT, TEXT, TEXT, TEXT) TO lab_app;

-- アプリのロール lab_app は読み取りが中心。accounts・作成記録・注文へ直接は書けない（作成は上の関数だけ）
GRANT SELECT ON accounts, admin_account_events, orders TO lab_app;
-- アップロードの記録だけは追記する（書き換え・削除はできない）
GRANT SELECT, INSERT ON uploads TO lab_app;
