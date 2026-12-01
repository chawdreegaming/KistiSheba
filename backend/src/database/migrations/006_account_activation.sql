
BEGIN;

-- ==========================================
-- 1. ACTIVATION TENANT VALIDATION FUNCTION
-- ==========================================

CREATE OR REPLACE FUNCTION public.set_activation_token_tenant()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_showroom_id UUID;
    v_account_type TEXT;
BEGIN
    SELECT showroom_id, account_type
      INTO v_showroom_id, v_account_type
      FROM public.users
     WHERE id = NEW.user_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Activation user does not exist.';
    END IF;

    IF v_showroom_id IS NULL
       OR v_account_type NOT IN ('owner', 'staff', 'customer') THEN
        RAISE EXCEPTION
            'Only showroom accounts can use account activation.';
    END IF;

    IF NEW.showroom_id IS NOT NULL
       AND NEW.showroom_id <> v_showroom_id THEN
        RAISE EXCEPTION
            'Activation token showroom does not match user showroom.';
    END IF;

    NEW.showroom_id := v_showroom_id;

    RETURN NEW;
END;
$$;

-- ==========================================
-- 2. ACCOUNT ACTIVATION TOKENS
-- ==========================================

CREATE TABLE IF NOT EXISTS account_activation_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,

    showroom_id UUID NOT NULL,

    token_hash VARCHAR(64) NOT NULL UNIQUE,

    purpose VARCHAR(30) NOT NULL DEFAULT 'initial_activation'
        CHECK (
            purpose IN (
                'initial_activation',
                'password_reset'
            )
        ),

    delivery_channel VARCHAR(20) NOT NULL DEFAULT 'sms'
        CHECK (
            delivery_channel IN (
                'sms',
                'email'
            )
        ),

    expires_at TIMESTAMPTZ NOT NULL,

    attempt_count SMALLINT NOT NULL DEFAULT 0
        CHECK (attempt_count >= 0),

    max_attempts SMALLINT NOT NULL DEFAULT 5
        CHECK (max_attempts BETWEEN 1 AND 10),

    used_at TIMESTAMPTZ,

    revoked_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    ip_address INET,

    delivery_status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            delivery_status IN (
                'pending',
                'sent',
                'failed'
            )
        ),

    CONSTRAINT activation_expiry_check
        CHECK (expires_at > created_at),

    CONSTRAINT activation_used_revoked_check
        CHECK (
            NOT (
                used_at IS NOT NULL
                AND revoked_at IS NOT NULL
            )
        ),

    -- User and showroom must always belong together.
    CONSTRAINT activation_token_user_tenant_fk
        FOREIGN KEY (user_id, showroom_id)
        REFERENCES users(id, showroom_id)
        ON DELETE RESTRICT
);

-- ==========================================
-- 3. AUTO-ASSIGN AND VALIDATE SHOWROOM
-- ==========================================

DROP TRIGGER IF EXISTS
activation_token_set_tenant
ON account_activation_tokens;

CREATE TRIGGER activation_token_set_tenant
BEFORE INSERT ON account_activation_tokens
FOR EACH ROW
EXECUTE FUNCTION public.set_activation_token_tenant();

-- ==========================================
-- 4. INDEXES
-- ==========================================

CREATE INDEX IF NOT EXISTS
activation_user_created_idx
ON account_activation_tokens(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS
activation_showroom_created_idx
ON account_activation_tokens(showroom_id, created_at DESC);

CREATE INDEX IF NOT EXISTS
activation_expiry_idx
ON account_activation_tokens(expires_at);

CREATE INDEX IF NOT EXISTS
activation_active_user_idx
ON account_activation_tokens(user_id, purpose)
WHERE used_at IS NULL
  AND revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS
activation_one_active_token_per_purpose
ON account_activation_tokens(user_id, purpose)
WHERE used_at IS NULL
  AND revoked_at IS NULL;

-- ==========================================
-- 5. TOKEN TABLE PRIVILEGES
-- Activation secrets must not be available
-- to the Super Admin application connection.
-- ==========================================

REVOKE ALL ON TABLE account_activation_tokens
FROM PUBLIC, kistisheba_admin;

GRANT SELECT, INSERT, UPDATE, DELETE
ON TABLE account_activation_tokens
TO kistisheba_app;

GRANT ALL PRIVILEGES
ON TABLE account_activation_tokens
TO kistisheba_migrator;

REVOKE ALL ON FUNCTION public.set_activation_token_tenant()
FROM PUBLIC;

COMMIT;
