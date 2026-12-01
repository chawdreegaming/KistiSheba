
BEGIN;

-- =========================================
-- KISTISHEBA SUBSCRIPTION MANAGEMENT
-- Migration: 002
-- =========================================


-- =========================================
-- 1. SUBSCRIPTION PLANS
-- =========================================

CREATE TABLE IF NOT EXISTS public.subscription_plans (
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
-- 2. DEFAULT SUBSCRIPTION PLANS
-- =========================================

INSERT INTO public.subscription_plans (
    plan_code,
    name,
    duration_months,
    price,
    description
)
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
-- 3. SHOWROOM SUBSCRIPTIONS
-- =========================================

CREATE TABLE IF NOT EXISTS public.showroom_subscriptions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES public.showrooms(id)
        ON DELETE RESTRICT,

    plan_id UUID NOT NULL
        REFERENCES public.subscription_plans(id)
        ON DELETE RESTRICT,

    -- Purchase-time price snapshot.
    -- Future plan price changes must not
    -- modify an existing subscription amount.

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
        REFERENCES public.users(id)
        ON DELETE SET NULL,

    notes TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT showroom_subscription_dates_check
        CHECK (
            expires_at IS NULL
            OR starts_at IS NULL
            OR expires_at > starts_at
        ),

    CONSTRAINT showroom_subscription_id_tenant_unique
        UNIQUE (id, showroom_id)
);


CREATE INDEX IF NOT EXISTS
    idx_showroom_subscriptions_showroom
ON public.showroom_subscriptions(showroom_id);


CREATE INDEX IF NOT EXISTS
    idx_showroom_subscriptions_status
ON public.showroom_subscriptions(status);


CREATE INDEX IF NOT EXISTS
    idx_showroom_subscriptions_expiry
ON public.showroom_subscriptions(expires_at);


-- =========================================
-- 4. SUBSCRIPTION PAYMENTS
-- =========================================

CREATE TABLE IF NOT EXISTS public.subscription_payments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES public.showrooms(id)
        ON DELETE RESTRICT,

    subscription_id UUID NOT NULL,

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
        REFERENCES public.users(id)
        ON DELETE SET NULL,

    verified_at TIMESTAMPTZ,

    rejection_reason TEXT,

    payment_details JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT subscription_payment_tenant_fk
        FOREIGN KEY (subscription_id, showroom_id)
        REFERENCES public.showroom_subscriptions(
            id,
            showroom_id
        )
        ON DELETE RESTRICT,

    CONSTRAINT subscription_payment_verification_check
        CHECK (
            (
                status = 'verified'
                AND verified_at IS NOT NULL
            )
            OR status <> 'verified'
        )
);


CREATE INDEX IF NOT EXISTS
    idx_subscription_payments_showroom
ON public.subscription_payments(showroom_id);


CREATE INDEX IF NOT EXISTS
    idx_subscription_payments_subscription
ON public.subscription_payments(subscription_id);


CREATE INDEX IF NOT EXISTS
    idx_subscription_payments_status
ON public.subscription_payments(status);


-- =========================================
-- 5. SUBSCRIPTION HISTORY
-- =========================================

CREATE TABLE IF NOT EXISTS public.subscription_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES public.showrooms(id)
        ON DELETE RESTRICT,

    subscription_id UUID,

    action VARCHAR(50) NOT NULL,

    old_status VARCHAR(20),

    new_status VARCHAR(20),

    performed_by UUID
        REFERENCES public.users(id)
        ON DELETE SET NULL,

    details JSONB NOT NULL DEFAULT '{}'::JSONB,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT subscription_history_tenant_fk
        FOREIGN KEY (subscription_id, showroom_id)
        REFERENCES public.showroom_subscriptions(
            id,
            showroom_id
        )
        ON DELETE RESTRICT
);


CREATE INDEX IF NOT EXISTS
    idx_subscription_history_showroom
ON public.subscription_history(showroom_id);


CREATE INDEX IF NOT EXISTS
    idx_subscription_history_created
ON public.subscription_history(created_at DESC);


-- =========================================
-- 6. UPDATED_AT TRIGGERS
-- =========================================

DROP TRIGGER IF EXISTS
    trg_subscription_plans_updated
ON public.subscription_plans;

CREATE TRIGGER trg_subscription_plans_updated
BEFORE UPDATE ON public.subscription_plans
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();


DROP TRIGGER IF EXISTS
    trg_showroom_subscriptions_updated
ON public.showroom_subscriptions;

CREATE TRIGGER trg_showroom_subscriptions_updated
BEFORE UPDATE ON public.showroom_subscriptions
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();


DROP TRIGGER IF EXISTS
    trg_subscription_payments_updated
ON public.subscription_payments;

CREATE TRIGGER trg_subscription_payments_updated
BEFORE UPDATE ON public.subscription_payments
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();


COMMIT;
