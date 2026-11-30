
BEGIN;

-- ==========================================
-- 1. ACCOUNT ACTIVATION TOKENS
-- ==========================================

CREATE TABLE IF NOT EXISTS account_activation_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES users(id)
        ON DELETE RESTRICT,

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

    CONSTRAINT activation_expiry_check
        CHECK (expires_at > created_at),

    CONSTRAINT activation_used_revoked_check
        CHECK (
            NOT (
                used_at IS NOT NULL
                AND revoked_at IS NOT NULL
            )
        )
);

-- ==========================================
-- 2. INDEXES
-- ==========================================

CREATE INDEX IF NOT EXISTS
activation_user_created_idx
ON account_activation_tokens(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS
activation_expiry_idx
ON account_activation_tokens(expires_at);

CREATE INDEX IF NOT EXISTS
activation_active_user_idx
ON account_activation_tokens(user_id, purpose)
WHERE used_at IS NULL
  AND revoked_at IS NULL;

-- ==========================================
-- 3. PREVENT MULTIPLE ACTIVE TOKENS
-- ==========================================

CREATE UNIQUE INDEX IF NOT EXISTS
activation_one_active_token_per_purpose
ON account_activation_tokens(user_id, purpose)
WHERE used_at IS NULL
  AND revoked_at IS NULL;

-- ==========================================
-- 4. AUTOMATIC UPDATED SECURITY RULES
-- ==========================================

ALTER TABLE account_activation_tokens
ADD COLUMN IF NOT EXISTS ip_address INET;

ALTER TABLE account_activation_tokens
ADD COLUMN IF NOT EXISTS delivery_status VARCHAR(20)
NOT NULL DEFAULT 'pending'
CHECK (
    delivery_status IN (
        'pending',
        'sent',
        'failed'
    )
);

COMMIT;
