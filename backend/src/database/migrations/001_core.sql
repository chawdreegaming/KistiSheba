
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
        CHECK (
            status IN (
                'pending',
                'active',
                'suspended',
                'rejected',
                'closed'
            )
        ),

    subscription_status VARCHAR(20) NOT NULL DEFAULT 'inactive'
        CHECK (
            subscription_status IN (
                'inactive',
                'active',
                'expired',
                'suspended'
            )
        ),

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

    showroom_id UUID
        REFERENCES showrooms(id)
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
        (
            account_type = 'super_admin'
            AND showroom_id IS NULL
        )
        OR
        (
            account_type <> 'super_admin'
            AND showroom_id IS NOT NULL
        )
    ),

    -- Required for composite tenant foreign keys.
    CONSTRAINT users_tenant_identity_unique
        UNIQUE (id, showroom_id, account_type),

    CONSTRAINT users_id_showroom_unique
        UNIQUE (id, showroom_id)
);

-- One phone number per showroom.
CREATE UNIQUE INDEX IF NOT EXISTS
users_showroom_phone_unique
ON users(showroom_id, phone)
WHERE showroom_id IS NOT NULL
  AND phone IS NOT NULL;

-- One owner per showroom.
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

CREATE INDEX IF NOT EXISTS
users_user_code_idx
ON users(user_code);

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

    reviewed_by UUID
        REFERENCES users(id)
        ON DELETE RESTRICT,

    reviewed_at TIMESTAMPTZ,
    rejection_reason TEXT,

    approved_showroom_id UUID
        REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT application_approval_consistency CHECK (
        (
            status = 'approved'
            AND approved_showroom_id IS NOT NULL
        )
        OR
        (
            status <> 'approved'
            AND approved_showroom_id IS NULL
        )
    )
);

CREATE INDEX IF NOT EXISTS
showroom_applications_status_idx
ON showroom_applications(status);

CREATE INDEX IF NOT EXISTS
showroom_applications_phone_idx
ON showroom_applications(phone);

CREATE INDEX IF NOT EXISTS
showroom_applications_created_idx
ON showroom_applications(created_at DESC);

-- ==========================================
-- 4. SHOWROOM MEMBERSHIPS
-- User must belong to the same showroom
-- and role must match account_type.
-- ==========================================

CREATE TABLE IF NOT EXISTS showroom_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    user_id UUID NOT NULL,

    role VARCHAR(20) NOT NULL
        CHECK (
            role IN (
                'owner',
                'staff',
                'customer'
            )
        ),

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

    -- Same user cannot have duplicate membership in a showroom.
    CONSTRAINT membership_showroom_user_unique
        UNIQUE (showroom_id, user_id),

    CONSTRAINT membership_identity_unique
        UNIQUE (id, showroom_id, user_id),

    -- Prevent cross-showroom and role mismatch.
    CONSTRAINT membership_user_tenant_role_fk
        FOREIGN KEY (user_id, showroom_id, role)
        REFERENCES users(id, showroom_id, account_type)
        ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS
memberships_user_idx
ON showroom_memberships(user_id);

CREATE INDEX IF NOT EXISTS
memberships_showroom_role_idx
ON showroom_memberships(showroom_id, role);

-- ==========================================
-- 5. STAFF PERMISSIONS
-- Only actual staff of the same showroom
-- can receive staff permissions.
-- ==========================================

CREATE TABLE IF NOT EXISTS staff_permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    staff_user_id UUID NOT NULL,

    -- Fixed internal role used for composite FK.
    staff_account_type VARCHAR(20) NOT NULL DEFAULT 'staff'
        CHECK (staff_account_type = 'staff'),

    can_view_stock BOOLEAN NOT NULL DEFAULT FALSE,
    can_sell_products BOOLEAN NOT NULL DEFAULT FALSE,
    can_collect_installments BOOLEAN NOT NULL DEFAULT FALSE,
    can_view_customers BOOLEAN NOT NULL DEFAULT FALSE,
    can_view_reports BOOLEAN NOT NULL DEFAULT FALSE,

    updated_by UUID
        REFERENCES users(id)
        ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT staff_permission_user_unique
        UNIQUE (showroom_id, staff_user_id),

    -- Prevent permissions being assigned to another showroom's user
    -- or to an Owner/Customer account.
    CONSTRAINT staff_permission_tenant_user_fk
        FOREIGN KEY (
            staff_user_id,
            showroom_id,
            staff_account_type
        )
        REFERENCES users(
            id,
            showroom_id,
            account_type
        )
        ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS
staff_permissions_showroom_idx
ON staff_permissions(showroom_id);

CREATE INDEX IF NOT EXISTS
staff_permissions_user_idx
ON staff_permissions(staff_user_id);

-- ==========================================
-- 6. AUDIT LOGS
-- ==========================================

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,

    -- NULL showroom_id is reserved for platform-wide actions.
    showroom_id UUID
        REFERENCES showrooms(id)
        ON DELETE RESTRICT,

    actor_user_id UUID
        REFERENCES users(id)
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

CREATE INDEX IF NOT EXISTS
audit_logs_entity_idx
ON audit_logs(entity_type, entity_id);

-- ==========================================
-- 7. AUDIT ACTOR VALIDATION
-- A showroom actor must belong to that showroom.
-- Super Admin may perform platform-wide actions.
-- ==========================================

CREATE OR REPLACE FUNCTION validate_audit_actor()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    actor_role VARCHAR(20);
    actor_showroom UUID;
BEGIN
    IF NEW.actor_user_id IS NULL THEN
        RAISE EXCEPTION 'Audit actor is required.';
    END IF;

    SELECT account_type, showroom_id
    INTO actor_role, actor_showroom
    FROM users
    WHERE id = NEW.actor_user_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Audit actor does not exist.';
    END IF;

    IF actor_role = 'super_admin' THEN
        RETURN NEW;
    END IF;

    IF NEW.showroom_id IS NULL THEN
        RAISE EXCEPTION
            'Only Super Admin can create platform-wide audit logs.';
    END IF;

    IF actor_showroom IS DISTINCT FROM NEW.showroom_id THEN
        RAISE EXCEPTION
            'Audit actor does not belong to this showroom.';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_audit_actor
ON audit_logs;

CREATE TRIGGER trg_validate_audit_actor
BEFORE INSERT OR UPDATE ON audit_logs
FOR EACH ROW
EXECUTE FUNCTION validate_audit_actor();

-- ==========================================
-- 8. STAFF PERMISSION ACTOR VALIDATION
-- Only the same showroom Owner or Super Admin
-- can be recorded as permission updater.
-- ==========================================

CREATE OR REPLACE FUNCTION validate_staff_permission_actor()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    actor_role VARCHAR(20);
    actor_showroom UUID;
BEGIN
    IF NEW.updated_by IS NULL THEN
        RAISE EXCEPTION 'Permission updater is required.';
    END IF;

    SELECT account_type, showroom_id
    INTO actor_role, actor_showroom
    FROM users
    WHERE id = NEW.updated_by;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Permission updater does not exist.';
    END IF;

    IF actor_role = 'super_admin' THEN
        RETURN NEW;
    END IF;

    IF actor_role <> 'owner'
       OR actor_showroom IS DISTINCT FROM NEW.showroom_id THEN

        RAISE EXCEPTION
            'Only the same showroom Owner or Super Admin can update staff permissions.';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_staff_permission_actor
ON staff_permissions;

CREATE TRIGGER trg_validate_staff_permission_actor
BEFORE INSERT OR UPDATE ON staff_permissions
FOR EACH ROW
EXECUTE FUNCTION validate_staff_permission_actor();

-- ==========================================
-- 9. UPDATED AT FUNCTION
-- ==========================================

CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$;

-- ==========================================
-- 10. UPDATED AT TRIGGERS
-- ==========================================

DO $$
DECLARE
    target_table TEXT;
BEGIN
    FOREACH target_table IN ARRAY ARRAY[
        'showrooms',
        'users',
        'showroom_applications',
        'staff_permissions'
    ]
    LOOP
        EXECUTE format(
            'DROP TRIGGER IF EXISTS set_updated_at ON %I',
            target_table
        );

        EXECUTE format(
            'CREATE TRIGGER set_updated_at
             BEFORE UPDATE ON %I
             FOR EACH ROW
             EXECUTE FUNCTION update_updated_at_column()',
            target_table
        );
    END LOOP;
END;
$$;

COMMIT;
