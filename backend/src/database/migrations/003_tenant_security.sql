
BEGIN;

-- ==========================================
-- KISTISHEBA TENANT SECURITY
-- PostgreSQL Row Level Security
-- ==========================================

-- ==========================================
-- 1. SECURITY CONTEXT FUNCTIONS
-- ==========================================

CREATE OR REPLACE FUNCTION app_current_showroom_id()
RETURNS UUID
LANGUAGE SQL
STABLE
AS $$
    SELECT NULLIF(
        current_setting('app.current_showroom_id', true),
        ''
    )::UUID;
$$;

CREATE OR REPLACE FUNCTION app_current_user_id()
RETURNS UUID
LANGUAGE SQL
STABLE
AS $$
    SELECT NULLIF(
        current_setting('app.current_user_id', true),
        ''
    )::UUID;
$$;

CREATE OR REPLACE FUNCTION app_current_role()
RETURNS TEXT
LANGUAGE SQL
STABLE
AS $$
    SELECT COALESCE(
        NULLIF(
            current_setting('app.current_role', true),
            ''
        ),
        ''
    );
$$;

-- ==========================================
-- 2. SHOWROOMS
-- Normal users can only read their own showroom.
-- Only Super Admin can modify showroom records.
-- ==========================================

ALTER TABLE showrooms ENABLE ROW LEVEL SECURITY;
ALTER TABLE showrooms FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS showroom_tenant_access
ON showrooms;

DROP POLICY IF EXISTS showroom_read_policy
ON showrooms;

DROP POLICY IF EXISTS showroom_admin_insert_policy
ON showrooms;

DROP POLICY IF EXISTS showroom_admin_update_policy
ON showrooms;

DROP POLICY IF EXISTS showroom_admin_delete_policy
ON showrooms;

CREATE POLICY showroom_read_policy
ON showrooms
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR id = app_current_showroom_id()
);

CREATE POLICY showroom_admin_insert_policy
ON showrooms
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
);

CREATE POLICY showroom_admin_update_policy
ON showrooms
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
)
WITH CHECK (
    app_current_role() = 'super_admin'
);

CREATE POLICY showroom_admin_delete_policy
ON showrooms
FOR DELETE
USING (
    app_current_role() = 'super_admin'
);

-- ==========================================
-- 3. SHOWROOM MEMBERSHIPS
-- All tenant members can read their showroom's
-- memberships. Only Owner/Super Admin can write.
-- ==========================================

ALTER TABLE showroom_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE showroom_memberships FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS memberships_tenant_access
ON showroom_memberships;

DROP POLICY IF EXISTS memberships_read_policy
ON showroom_memberships;

DROP POLICY IF EXISTS memberships_insert_policy
ON showroom_memberships;

DROP POLICY IF EXISTS memberships_update_policy
ON showroom_memberships;

DROP POLICY IF EXISTS memberships_delete_policy
ON showroom_memberships;

CREATE POLICY memberships_read_policy
ON showroom_memberships
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

CREATE POLICY memberships_insert_policy
ON showroom_memberships
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

CREATE POLICY memberships_update_policy
ON showroom_memberships
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
)
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

CREATE POLICY memberships_delete_policy
ON showroom_memberships
FOR DELETE
USING (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

-- ==========================================
-- 4. STAFF PERMISSIONS
-- Only same-showroom Owner or Super Admin
-- can create or modify staff permissions.
-- ==========================================

ALTER TABLE staff_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE staff_permissions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS staff_permissions_read
ON staff_permissions;

DROP POLICY IF EXISTS staff_permissions_owner_write
ON staff_permissions;

DROP POLICY IF EXISTS staff_permissions_owner_update
ON staff_permissions;

DROP POLICY IF EXISTS staff_permissions_owner_delete
ON staff_permissions;

DROP POLICY IF EXISTS staff_permissions_read_policy
ON staff_permissions;

DROP POLICY IF EXISTS staff_permissions_insert_policy
ON staff_permissions;

DROP POLICY IF EXISTS staff_permissions_update_policy
ON staff_permissions;

DROP POLICY IF EXISTS staff_permissions_delete_policy
ON staff_permissions;

CREATE POLICY staff_permissions_read_policy
ON staff_permissions
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

CREATE POLICY staff_permissions_insert_policy
ON staff_permissions
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

CREATE POLICY staff_permissions_update_policy
ON staff_permissions
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
)
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

CREATE POLICY staff_permissions_delete_policy
ON staff_permissions
FOR DELETE
USING (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

-- ==========================================
-- 5. AUDIT LOGS
-- Read only within own showroom.
-- Insert only by the authenticated actor.
-- No normal UPDATE or DELETE policy.
-- ==========================================

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS audit_logs_tenant_read
ON audit_logs;

DROP POLICY IF EXISTS audit_logs_tenant_insert
ON audit_logs;

DROP POLICY IF EXISTS audit_logs_read_policy
ON audit_logs;

DROP POLICY IF EXISTS audit_logs_insert_policy
ON audit_logs;

CREATE POLICY audit_logs_read_policy
ON audit_logs
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

CREATE POLICY audit_logs_insert_policy
ON audit_logs
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        showroom_id = app_current_showroom_id()
        AND actor_user_id = app_current_user_id()
    )
);

-- ==========================================
-- 6. SHOWROOM SUBSCRIPTIONS
-- Owner can read their subscription.
-- Only Super Admin can manage subscriptions.
-- ==========================================

ALTER TABLE showroom_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE showroom_subscriptions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscriptions_tenant_access
ON showroom_subscriptions;

DROP POLICY IF EXISTS subscriptions_read_policy
ON showroom_subscriptions;

DROP POLICY IF EXISTS subscriptions_admin_insert_policy
ON showroom_subscriptions;

DROP POLICY IF EXISTS subscriptions_admin_update_policy
ON showroom_subscriptions;

DROP POLICY IF EXISTS subscriptions_admin_delete_policy
ON showroom_subscriptions;

CREATE POLICY subscriptions_read_policy
ON showroom_subscriptions
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

CREATE POLICY subscriptions_admin_insert_policy
ON showroom_subscriptions
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
);

CREATE POLICY subscriptions_admin_update_policy
ON showroom_subscriptions
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
)
WITH CHECK (
    app_current_role() = 'super_admin'
);

CREATE POLICY subscriptions_admin_delete_policy
ON showroom_subscriptions
FOR DELETE
USING (
    app_current_role() = 'super_admin'
);

-- ==========================================
-- 7. SUBSCRIPTION PAYMENTS
-- Owner can submit payment and read own records.
-- Only Super Admin can verify or update payments.
-- ==========================================

ALTER TABLE subscription_payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_payments FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscription_payments_read
ON subscription_payments;

DROP POLICY IF EXISTS subscription_payments_owner_insert
ON subscription_payments;

DROP POLICY IF EXISTS subscription_payments_admin_update
ON subscription_payments;

DROP POLICY IF EXISTS subscription_payments_read_policy
ON subscription_payments;

DROP POLICY IF EXISTS subscription_payments_insert_policy
ON subscription_payments;

DROP POLICY IF EXISTS subscription_payments_update_policy
ON subscription_payments;

CREATE POLICY subscription_payments_read_policy
ON subscription_payments
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

CREATE POLICY subscription_payments_insert_policy
ON subscription_payments
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

CREATE POLICY subscription_payments_update_policy
ON subscription_payments
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
)
WITH CHECK (
    app_current_role() = 'super_admin'
);

-- No DELETE policy for subscription payments.

-- ==========================================
-- 8. SUBSCRIPTION HISTORY
-- Read own showroom history.
-- Insert by authenticated actor only.
-- ==========================================

ALTER TABLE subscription_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_history FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscription_history_read
ON subscription_history;

DROP POLICY IF EXISTS subscription_history_insert
ON subscription_history;

DROP POLICY IF EXISTS subscription_history_read_policy
ON subscription_history;

DROP POLICY IF EXISTS subscription_history_insert_policy
ON subscription_history;

CREATE POLICY subscription_history_read_policy
ON subscription_history
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

CREATE POLICY subscription_history_insert_policy
ON subscription_history
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        showroom_id = app_current_showroom_id()
        AND performed_by = app_current_user_id()
    )
);

-- No UPDATE or DELETE policy.

-- ==========================================
-- 9. SUBSCRIPTION PLANS
-- All users can read active plans.
-- Only Super Admin can manage plans.
-- ==========================================

ALTER TABLE subscription_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_plans FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscription_plans_read
ON subscription_plans;

DROP POLICY IF EXISTS subscription_plans_admin_insert
ON subscription_plans;

DROP POLICY IF EXISTS subscription_plans_admin_update
ON subscription_plans;

DROP POLICY IF EXISTS subscription_plans_admin_delete
ON subscription_plans;

CREATE POLICY subscription_plans_read_policy
ON subscription_plans
FOR SELECT
USING (
    is_active = TRUE
    OR app_current_role() = 'super_admin'
);

CREATE POLICY subscription_plans_insert_policy
ON subscription_plans
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
);

CREATE POLICY subscription_plans_update_policy
ON subscription_plans
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
)
WITH CHECK (
    app_current_role() = 'super_admin'
);

CREATE POLICY subscription_plans_delete_policy
ON subscription_plans
FOR DELETE
USING (
    app_current_role() = 'super_admin'
);

COMMIT;
