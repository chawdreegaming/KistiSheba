
BEGIN;

-- ==========================================
-- 1. ACCOUNT ACTIVATION GRANTS
-- ==========================================

CREATE TABLE IF NOT EXISTS account_activation_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,

    showroom_id UUID NOT NULL,

    grant_hash VARCHAR(64) NOT NULL UNIQUE,

    purpose VARCHAR(30) NOT NULL
        CHECK (
            purpose IN (
                'initial_activation',
                'password_reset'
            )
        ),

    expires_at TIMESTAMPTZ NOT NULL,

    consumed_at TIMESTAMPTZ,

    revoked_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT activation_grant_expiry_check
        CHECK (expires_at > created_at),

    CONSTRAINT activation_grant_consumption_check
        CHECK (
            NOT (
                consumed_at IS NOT NULL
                AND revoked_at IS NOT NULL
            )
        ),

    -- Grant user and showroom must belong together.
    CONSTRAINT activation_grant_user_tenant_fk
        FOREIGN KEY (user_id, showroom_id)
        REFERENCES users(id, showroom_id)
        ON DELETE RESTRICT
);

-- ==========================================
-- 2. AUTO-ASSIGN AND VALIDATE SHOWROOM
-- Reuse the trigger function from Migration 006.
-- ==========================================

DROP TRIGGER IF EXISTS
activation_grant_set_tenant
ON account_activation_grants;

CREATE TRIGGER activation_grant_set_tenant
BEFORE INSERT ON account_activation_grants
FOR EACH ROW
EXECUTE FUNCTION public.set_activation_token_tenant();

-- ==========================================
-- 3. INDEXES
-- ==========================================

CREATE INDEX IF NOT EXISTS
activation_grants_user_idx
ON account_activation_grants(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS
activation_grants_showroom_idx
ON account_activation_grants(showroom_id, created_at DESC);

CREATE INDEX IF NOT EXISTS
activation_grants_expiry_idx
ON account_activation_grants(expires_at);

CREATE UNIQUE INDEX IF NOT EXISTS
activation_one_active_grant_per_purpose
ON account_activation_grants(user_id, purpose)
WHERE consumed_at IS NULL
  AND revoked_at IS NULL;

-- ==========================================
-- 4. GRANT TABLE PRIVILEGES
-- ==========================================

REVOKE ALL ON TABLE account_activation_grants
FROM PUBLIC, kistisheba_admin;

GRANT SELECT, INSERT, UPDATE, DELETE
ON TABLE account_activation_grants
TO kistisheba_app;

GRANT ALL PRIVILEGES
ON TABLE account_activation_grants
TO kistisheba_migrator;

COMMIT;
