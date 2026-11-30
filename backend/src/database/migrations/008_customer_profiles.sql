
BEGIN;

-- ==========================================
-- 1. CUSTOMER PROFILES
-- Additional customer information.
-- The actual customer account remains in users.
-- ==========================================

CREATE TABLE IF NOT EXISTS customer_profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL,
    customer_user_id UUID NOT NULL,

    address TEXT,
    district VARCHAR(100),
    city VARCHAR(100),

    -- Encrypted NID only.
    -- Never store the original NID in plaintext.
    nid_ciphertext TEXT,
    nid_last_four VARCHAR(4),

    guarantor_name VARCHAR(150),
    guarantor_phone VARCHAR(20),
    guarantor_relationship VARCHAR(100),
    guarantor_address TEXT,

    notes TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT customer_profile_one_per_user
        UNIQUE (showroom_id, customer_user_id),

    CONSTRAINT customer_profile_tenant_user_fk
        FOREIGN KEY (
            customer_user_id,
            showroom_id
        )
        REFERENCES users (
            id,
            showroom_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT customer_profile_nid_last_four_check
        CHECK (
            nid_last_four IS NULL
            OR nid_last_four ~ '^[0-9]{4}$'
        )
);

-- ==========================================
-- 2. INDEXES
-- ==========================================

CREATE INDEX IF NOT EXISTS
customer_profiles_showroom_idx
ON customer_profiles(showroom_id);

CREATE INDEX IF NOT EXISTS
customer_profiles_user_idx
ON customer_profiles(customer_user_id);

CREATE INDEX IF NOT EXISTS
customer_profiles_phone_lookup_idx
ON users(showroom_id, phone)
WHERE account_type = 'customer';

-- ==========================================
-- 3. UPDATED AT TRIGGER
-- ==========================================

DROP TRIGGER IF EXISTS
set_updated_at ON customer_profiles;

CREATE TRIGGER set_updated_at
BEFORE UPDATE ON customer_profiles
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

-- ==========================================
-- 4. ROW LEVEL SECURITY
-- ==========================================

ALTER TABLE customer_profiles
ENABLE ROW LEVEL SECURITY;

ALTER TABLE customer_profiles
FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS
customer_profiles_tenant_select
ON customer_profiles;

CREATE POLICY customer_profiles_tenant_select
ON customer_profiles
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id::TEXT =
        public.app_current_showroom_id()
);

DROP POLICY IF EXISTS
customer_profiles_tenant_insert
ON customer_profiles;

CREATE POLICY customer_profiles_tenant_insert
ON customer_profiles
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id::TEXT =
        public.app_current_showroom_id()
);

DROP POLICY IF EXISTS
customer_profiles_tenant_update
ON customer_profiles;

CREATE POLICY customer_profiles_tenant_update
ON customer_profiles
FOR UPDATE
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id::TEXT =
        public.app_current_showroom_id()
)
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id::TEXT =
        public.app_current_showroom_id()
);

COMMIT;
