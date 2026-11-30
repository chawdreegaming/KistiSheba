
BEGIN;

-- =========================================
-- KISTISHEBA TENANT SECURITY
-- PostgreSQL Row Level Security
-- =========================================

-- Read transaction-local security context.
-- Values are set by tenant-transaction.js.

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
        NULLIF(current_setting('app.current_role', true), ''),
        ''
    );
$$;

-- =========================================
-- SHOWROOMS
-- =========================================

ALTER TABLE showrooms ENABLE ROW LEVEL SECURITY;
ALTER TABLE showrooms FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS showroom_tenant_access ON showrooms;

CREATE POLICY showroom_tenant_access
ON showrooms
FOR ALL
USING (
    app_current_role() = 'super_admin'
    OR id = app_current_showroom_id()
)
WITH CHECK (
    app_current_role() = 'super_admin'
    OR id = app_current_showroom_id()
);

-- =========================================
-- SHOWROOM MEMBERSHIPS
-- =========================================

ALTER TABLE showroom_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE showroom_memberships FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS memberships_tenant_access
ON showroom_memberships;

CREATE POLICY memberships_tenant_access
ON showroom_memberships
FOR ALL
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
)
WITH CHECK (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

-- =========================================
-- STAFF PERMISSIONS
-- =========================================

ALTER TABLE staff_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE staff_permissions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS staff_permissions_read
ON staff_permissions;

CREATE POLICY staff_permissions_read
ON staff_permissions
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

DROP POLICY IF EXISTS staff_permissions_owner_write
ON staff_permissions;

CREATE POLICY staff_permissions_owner_write
ON staff_permissions
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

DROP POLICY IF EXISTS staff_permissions_owner_update
ON staff_permissions;

CREATE POLICY staff_permissions_owner_update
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

DROP POLICY IF EXISTS staff_permissions_owner_delete
ON staff_permissions;

CREATE POLICY staff_permissions_owner_delete
ON staff_permissions
FOR DELETE
USING (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

-- =========================================
-- AUDIT LOGS
-- =========================================

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS audit_logs_tenant_read
ON audit_logs;

CREATE POLICY audit_logs_tenant_read
ON audit_logs
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

DROP POLICY IF EXISTS audit_logs_tenant_insert
ON audit_logs;

CREATE POLICY audit_logs_tenant_insert
ON audit_logs
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        showroom_id = app_current_showroom_id()
        AND actor_user_id = app_current_user_id()
    )
);

-- No UPDATE or DELETE policy:
-- Audit records cannot be changed or deleted through normal access.

-- =========================================
-- SHOWROOM SUBSCRIPTIONS
-- =========================================

ALTER TABLE showroom_subscriptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE showroom_subscriptions FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscriptions_tenant_access
ON showroom_subscriptions;

CREATE POLICY subscriptions_tenant_access
ON showroom_subscriptions
FOR ALL
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
)
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

-- =========================================
-- SUBSCRIPTION PAYMENTS
-- =========================================

ALTER TABLE subscription_payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_payments FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscription_payments_read
ON subscription_payments;

CREATE POLICY subscription_payments_read
ON subscription_payments
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

DROP POLICY IF EXISTS subscription_payments_owner_insert
ON subscription_payments;

CREATE POLICY subscription_payments_owner_insert
ON subscription_payments
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        app_current_role() = 'owner'
        AND showroom_id = app_current_showroom_id()
    )
);

DROP POLICY IF EXISTS subscription_payments_admin_update
ON subscription_payments;

CREATE POLICY subscription_payments_admin_update
ON subscription_payments
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
)
WITH CHECK (
    app_current_role() = 'super_admin'
);

-- =========================================
-- SUBSCRIPTION HISTORY
-- =========================================

ALTER TABLE subscription_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_history FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscription_history_read
ON subscription_history;

CREATE POLICY subscription_history_read
ON subscription_history
FOR SELECT
USING (
    app_current_role() = 'super_admin'
    OR showroom_id = app_current_showroom_id()
);

DROP POLICY IF EXISTS subscription_history_insert
ON subscription_history;

CREATE POLICY subscription_history_insert
ON subscription_history
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
    OR (
        showroom_id = app_current_showroom_id()
        AND performed_by = app_current_user_id()
    )
);

-- =========================================
-- SUBSCRIPTION PLANS
-- =========================================

ALTER TABLE subscription_plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE subscription_plans FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS subscription_plans_read
ON subscription_plans;

CREATE POLICY subscription_plans_read
ON subscription_plans
FOR SELECT
USING (
    is_active = TRUE
    OR app_current_role() = 'super_admin'
);

DROP POLICY IF EXISTS subscription_plans_admin_insert
ON subscription_plans;

CREATE POLICY subscription_plans_admin_insert
ON subscription_plans
FOR INSERT
WITH CHECK (
    app_current_role() = 'super_admin'
);

DROP POLICY IF EXISTS subscription_plans_admin_update
ON subscription_plans;

CREATE POLICY subscription_plans_admin_update
ON subscription_plans
FOR UPDATE
USING (
    app_current_role() = 'super_admin'
)
WITH CHECK (
    app_current_role() = 'super_admin'
);

DROP POLICY IF EXISTS subscription_plans_admin_delete
ON subscription_plans;

CREATE POLICY subscription_plans_admin_delete
ON subscription_plans
FOR DELETE
USING (
    app_current_role() = 'super_admin'
);

COMMIT;
