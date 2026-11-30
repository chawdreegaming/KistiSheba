
BEGIN;

-- =========================================
-- KISTISHEBA SUBSCRIPTION PLANS
-- =========================================

CREATE TABLE IF NOT EXISTS subscription_plans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    plan_code VARCHAR(40) NOT NULL UNIQUE,
    name VARCHAR(100) NOT NULL,
    duration_months INTEGER NOT NULL,

    price NUMERIC(12,2) NOT NULL DEFAULT 0
        CHECK (price >= 0),

    description TEXT,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT subscription_plans_duration_check
        CHECK (duration_months > 0)
);

-- =========================================
-- INSERT FIVE DEFAULT PLANS
-- =========================================

INSERT INTO subscription_plans
    (plan_code, name, duration_months, price, description)
VALUES
    (
        'MONTHLY',
        'Monthly',
        1,
        0,
        '১ মাসের সাবস্ক্রিপশন'
    ),
    (
        'HALF_YEARLY',
        'Half-Yearly',
        6,
        0,
        '৬ মাসের সাবস্ক্রিপশন'
    ),
    (
        'YEARLY',
        'Yearly',
        12,
        0,
        '১ বছরের সাবস্ক্রিপশন'
    ),
    (
        'TWO_YEARS',
        'Two Years',
        24,
        0,
        '২ বছরের সাবস্ক্রিপশন'
    ),
    (
        'LIFETIME_10Y',
        'Lifetime',
        120,
        0,
        '১০ বছরের সাবস্ক্রিপশন'
    )
ON CONFLICT (plan_code)
DO UPDATE SET
    name = EXCLUDED.name,
    duration_months = EXCLUDED.duration_months,
    description = EXCLUDED.description,
    updated_at = NOW();

-- =========================================
-- SHOWROOM SUBSCRIPTIONS
-- =========================================

CREATE TABLE IF NOT EXISTS showroom_subscriptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    plan_id UUID NOT NULL
        REFERENCES subscription_plans(id) ON DELETE RESTRICT,

    -- Purchase-time price snapshot
    amount NUMERIC(12,2) NOT NULL
        CHECK (amount >= 0),

    currency VARCHAR(10) NOT NULL DEFAULT 'BDT',

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'active',
                'expired',
                'cancelled',
                'rejected'
            )
        ),

    starts_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,

    activated_by UUID
        REFERENCES users(id) ON DELETE SET NULL,

    notes TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT showroom_subscription_dates_check
        CHECK (
            expires_at IS NULL
            OR starts_at IS NULL
            OR expires_at > starts_at
        )
);

CREATE INDEX IF NOT EXISTS idx_showroom_subscriptions_showroom
    ON showroom_subscriptions(showroom_id);

CREATE INDEX IF NOT EXISTS idx_showroom_subscriptions_status
    ON showroom_subscriptions(status);

CREATE INDEX IF NOT EXISTS idx_showroom_subscriptions_expiry
    ON showroom_subscriptions(expires_at);

-- =========================================
-- SUBSCRIPTION PAYMENTS
-- =========================================

CREATE TABLE IF NOT EXISTS subscription_payments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    subscription_id UUID NOT NULL
        REFERENCES showroom_subscriptions(id) ON DELETE RESTRICT,

    amount NUMERIC(12,2) NOT NULL
        CHECK (amount > 0),

    payment_method VARCHAR(50) NOT NULL,

    transaction_reference VARCHAR(150),

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'verified',
                'rejected',
                'refunded'
            )
        ),

    verified_by UUID
        REFERENCES users(id) ON DELETE SET NULL,

    verified_at TIMESTAMPTZ,

    rejection_reason TEXT,

    payment_details JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_subscription_payments_showroom
    ON subscription_payments(showroom_id);

CREATE INDEX IF NOT EXISTS idx_subscription_payments_subscription
    ON subscription_payments(subscription_id);

CREATE INDEX IF NOT EXISTS idx_subscription_payments_status
    ON subscription_payments(status);

-- =========================================
-- SUBSCRIPTION HISTORY
-- =========================================

CREATE TABLE IF NOT EXISTS subscription_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    subscription_id UUID
        REFERENCES showroom_subscriptions(id) ON DELETE SET NULL,

    action VARCHAR(50) NOT NULL,

    old_status VARCHAR(20),
    new_status VARCHAR(20),

    performed_by UUID
        REFERENCES users(id) ON DELETE SET NULL,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_subscription_history_showroom
    ON subscription_history(showroom_id);

CREATE INDEX IF NOT EXISTS idx_subscription_history_created
    ON subscription_history(created_at DESC);

-- =========================================
-- UPDATED_AT TRIGGERS
-- Uses function from 001_core.sql
-- =========================================

DROP TRIGGER IF EXISTS trg_subscription_plans_updated
    ON subscription_plans;

CREATE TRIGGER trg_subscription_plans_updated
BEFORE UPDATE ON subscription_plans
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trg_showroom_subscriptions_updated
    ON showroom_subscriptions;

CREATE TRIGGER trg_showroom_subscriptions_updated
BEFORE UPDATE ON showroom_subscriptions
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS trg_subscription_payments_updated
    ON subscription_payments;

CREATE TRIGGER trg_subscription_payments_updated
BEFORE UPDATE ON subscription_payments
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

COMMIT;
