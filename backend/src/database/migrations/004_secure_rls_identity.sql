
BEGIN;

-- ==========================================
-- KISTISHEBA SECURE DATABASE IDENTITY
-- ==========================================

-- ==========================================
-- 1. TRUSTED DATABASE ROLE DETECTION
-- ==========================================

CREATE OR REPLACE FUNCTION app_current_role()
RETURNS TEXT
LANGUAGE SQL
STABLE
AS $$
    SELECT
        CASE
            WHEN SESSION_USER = 'kistisheba_admin_login'
                THEN 'super_admin'

            WHEN SESSION_USER = 'kistisheba_migrator_login'
                THEN 'migration'

            WHEN SESSION_USER = 'kistisheba_app_login'
                THEN
                    CASE
                        WHEN current_setting(
                            'app.current_role',
                            true
                        ) IN ('owner', 'staff', 'customer')
                        THEN current_setting(
                            'app.current_role',
                            true
                        )
                        ELSE ''
                    END

            ELSE ''
        END;
$$;

-- ==========================================
-- 2. VERIFY DATABASE LOGIN IDENTITIES
-- ==========================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_app_login'
    ) THEN
        RAISE EXCEPTION
            'Application database login does not exist.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_admin_login'
    ) THEN
        RAISE EXCEPTION
            'Admin database login does not exist.';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_migrator_login'
    ) THEN
        RAISE EXCEPTION
            'Migration database login does not exist.';
    END IF;
END;
$$;

-- ==========================================
-- 3. SHOWROOMS MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS showroom_migration_access
ON showrooms;

CREATE POLICY showroom_migration_access
ON showrooms
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 4. MEMBERSHIPS MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS memberships_migration_access
ON showroom_memberships;

CREATE POLICY memberships_migration_access
ON showroom_memberships
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 5. STAFF PERMISSIONS MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS staff_permissions_migration_access
ON staff_permissions;

CREATE POLICY staff_permissions_migration_access
ON staff_permissions
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 6. AUDIT LOGS MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS audit_logs_migration_access
ON audit_logs;

CREATE POLICY audit_logs_migration_access
ON audit_logs
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 7. SUBSCRIPTIONS MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS subscriptions_migration_access
ON showroom_subscriptions;

CREATE POLICY subscriptions_migration_access
ON showroom_subscriptions
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 8. SUBSCRIPTION PAYMENTS MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS subscription_payments_migration_access
ON subscription_payments;

CREATE POLICY subscription_payments_migration_access
ON subscription_payments
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 9. SUBSCRIPTION HISTORY MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS subscription_history_migration_access
ON subscription_history;

CREATE POLICY subscription_history_migration_access
ON subscription_history
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 10. SUBSCRIPTION PLANS MIGRATION ACCESS
-- ==========================================

DROP POLICY IF EXISTS subscription_plans_migration_access
ON subscription_plans;

CREATE POLICY subscription_plans_migration_access
ON subscription_plans
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- ==========================================
-- 11. SHOWROOM APPLICATION SECURITY
-- ==========================================

ALTER TABLE showroom_applications
ENABLE ROW LEVEL SECURITY;

ALTER TABLE showroom_applications
FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS applications_admin_read
ON showroom_applications;

DROP POLICY IF EXISTS applications_admin_update
ON showroom_applications;

DROP POLICY IF EXISTS applications_public_insert
ON showroom_applications;

DROP POLICY IF EXISTS applications_migration_access
ON showroom_applications;

-- Super Admin can read all applications.
CREATE POLICY applications_admin_read
ON showroom_applications
FOR SELECT
USING (
    SESSION_USER = 'kistisheba_admin_login'
    OR SESSION_USER = 'kistisheba_migrator_login'
);

-- Only Super Admin can approve or reject applications.
CREATE POLICY applications_admin_update
ON showroom_applications
FOR UPDATE
USING (
    SESSION_USER = 'kistisheba_admin_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_admin_login'
);

-- Public showroom applications are allowed through
-- the normal application backend.
-- Only pending applications can be submitted.
CREATE POLICY applications_public_insert
ON showroom_applications
FOR INSERT
WITH CHECK (
    SESSION_USER = 'kistisheba_app_login'
    AND status = 'pending'
    AND reviewed_by IS NULL
    AND reviewed_at IS NULL
    AND approved_showroom_id IS NULL
);

-- Migration access.
CREATE POLICY applications_migration_access
ON showroom_applications
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

COMMIT;
