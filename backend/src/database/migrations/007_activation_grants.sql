
BEGIN;

-- A verified activation grant is created only after
-- successful OTP verification. It is short-lived and
-- can be consumed only once.

CREATE TABLE IF NOT EXISTS account_activation_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL
        REFERENCES users(id)
        ON DELETE RESTRICT,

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
        )
);

CREATE INDEX IF NOT EXISTS
activation_grants_user_idx
ON account_activation_grants(user_id, created_at DESC);

CREATE INDEX IF NOT EXISTS
activation_grants_expiry_idx
ON account_activation_grants(expires_at);

CREATE UNIQUE INDEX IF NOT EXISTS
activation_one_active_grant_per_purpose
ON account_activation_grants(user_id, purpose)
WHERE consumed_at IS NULL
  AND revoked_at IS NULL;

COMMIT;
