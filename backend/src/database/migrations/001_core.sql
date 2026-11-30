
BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ==========================================
-- 1. SHOWROOMS
-- ==========================================

CREATE TABLE IF NOT EXISTS showrooms (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_code VARCHAR(50) NOT NULL UNIQUE,
    name VARCHAR(200) NOT NULL,

    logo_url TEXT,
    banner_url TEXT,

    phone VARCHAR(20) NOT NULL,
    email VARCHAR(255),
    address TEXT,
    district VARCHAR(100),
    city VARCHAR(100),

    business_type VARCHAR(100),

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'suspended', 'rejected', 'closed')),

    subscription_status VARCHAR(20) NOT NULL DEFAULT 'inactive'
        CHECK (subscription_status IN ('inactive', 'active', 'expired', 'suspended')),

    timezone VARCHAR(60) NOT NULL DEFAULT 'Asia/Dhaka',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ==========================================
-- 2. USERS
-- Super Admin, Owner, Staff, Customer
-- ==========================================

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_code VARCHAR(60) NOT NULL UNIQUE,

    showroom_id UUID REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    account_type VARCHAR(20) NOT NULL
        CHECK (
            account_type IN (
                'super_admin',
                'owner',
                'staff',
                'customer'
            )
        ),

    full_name VARCHAR(150) NOT NULL,

    phone VARCHAR(20),
    email VARCHAR(255),

    password_hash TEXT,

    must_change_password BOOLEAN NOT NULL DEFAULT TRUE,

    profile_image_url TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'active',
                'inactive',
                'blocked',
                'suspended'
            )
        ),

    last_login_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT users_account_showroom_check CHECK (
        (account_type = 'super_admin' AND showroom_id IS NULL)
        OR
        (account_type <> 'super_admin' AND showroom_id IS NOT NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS
users_showroom_phone_unique
ON users(showroom_id, phone)
WHERE showroom_id IS NOT NULL AND phone IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS
users_one_owner_per_showroom
ON users(showroom_id)
WHERE account_type = 'owner';

CREATE INDEX IF NOT EXISTS
users_showroom_account_type_idx
ON users(showroom_id, account_type);

CREATE INDEX IF NOT EXISTS
users_showroom_status_idx
ON users(showroom_id, status);

-- ==========================================
-- 3. SHOWROOM OWNER APPLICATIONS
-- ==========================================

CREATE TABLE IF NOT EXISTS showroom_applications (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    application_code VARCHAR(60) NOT NULL UNIQUE,

    owner_name VARCHAR(150) NOT NULL,
    phone VARCHAR(20) NOT NULL,
    email VARCHAR(255),

    showroom_name VARCHAR(200) NOT NULL,
    business_type VARCHAR(100),

    address TEXT NOT NULL,
    district VARCHAR(100),
    city VARCHAR(100),

    business_document_url TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'approved',
                'rejected'
            )
        ),

    reviewed_by UUID REFERENCES users(id)
        ON DELETE RESTRICT,

    reviewed_at TIMESTAMPTZ,
    rejection_reason TEXT,

    approved_showroom_id UUID REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS
showroom_applications_status_idx
ON showroom_applications(status);

CREATE INDEX IF NOT EXISTS
showroom_applications_phone_idx
ON showroom_applications(phone);

-- ==========================================
-- 4. SHOWROOM MEMBERSHIPS
-- ==========================================

CREATE TABLE IF NOT EXISTS showroom_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    user_id UUID NOT NULL REFERENCES users(id)
        ON DELETE RESTRICT,

    role VARCHAR(20) NOT NULL
        CHECK (role IN ('owner', 'staff', 'customer')),

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (
            status IN (
                'active',
                'inactive',
                'suspended',
                'removed'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(showroom_id, user_id),
    UNIQUE(id, showroom_id, user_id)
);

CREATE INDEX IF NOT EXISTS
memberships_user_idx
ON showroom_memberships(user_id);

CREATE INDEX IF NOT EXISTS
memberships_showroom_role_idx
ON showroom_memberships(showroom_id, role);

-- ==========================================
-- 5. STAFF PERMISSIONS
-- ==========================================

CREATE TABLE IF NOT EXISTS staff_permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    staff_user_id UUID NOT NULL REFERENCES users(id)
        ON DELETE RESTRICT,

    can_view_stock BOOLEAN NOT NULL DEFAULT FALSE,
    can_sell_products BOOLEAN NOT NULL DEFAULT FALSE,
    can_collect_installments BOOLEAN NOT NULL DEFAULT FALSE,
    can_view_customers BOOLEAN NOT NULL DEFAULT FALSE,
    can_view_reports BOOLEAN NOT NULL DEFAULT FALSE,

    updated_by UUID REFERENCES users(id)
        ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE(showroom_id, staff_user_id)
);

-- ==========================================
-- 6. AUDIT LOGS
-- ==========================================

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,

    showroom_id UUID REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    actor_user_id UUID REFERENCES users(id)
        ON DELETE RESTRICT,

    action VARCHAR(100) NOT NULL,
    entity_type VARCHAR(100),
    entity_id VARCHAR(100),

    old_data JSONB,
    new_data JSONB,

    ip_address INET,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS
audit_logs_showroom_date_idx
ON audit_logs(showroom_id, created_at DESC);

CREATE INDEX IF NOT EXISTS
audit_logs_actor_idx
ON audit_logs(actor_user_id, created_at DESC);

-- ==========================================
-- 7. UPDATED AT TRIGGER
-- ==========================================

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DO $$
DECLARE
    table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'showrooms',
        'users',
        'showroom_applications',
        'staff_permissions'
    ]
    LOOP
        EXECUTE format(
            'DROP TRIGGER IF EXISTS set_updated_at ON %I',
            table_name
        );

        EXECUTE format(
            'CREATE TRIGGER set_updated_at
             BEFORE UPDATE ON %I
             FOR EACH ROW
             EXECUTE FUNCTION update_updated_at_column()',
            table_name
        );
    END LOOP;
END;
$$;

COMMIT;
