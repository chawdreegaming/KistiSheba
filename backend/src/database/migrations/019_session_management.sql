
BEGIN;

-- =====================================================
-- KISTISHEBA SESSION MANAGEMENT
-- Migration: 019
-- =====================================================

-- 1. VERIFY MIGRATION DATABASE IDENTITY

DO $$
BEGIN
    IF SESSION_USER <> 'kistisheba_migrator_login'
       OR CURRENT_USER <> 'kistisheba_migrator_login' THEN
        RAISE EXCEPTION
            'This migration must run using kistisheba_migrator_login.';
    END IF;
END;
$$;


-- 2. CREATE SESSION TABLE

CREATE TABLE IF NOT EXISTS public.user_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    session_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,

    showroom_id UUID,

    account_type VARCHAR(20) NOT NULL
        CHECK (
            account_type IN (
                'super_admin',
                'owner',
                'staff',
                'customer'
            )
        ),

    device_name VARCHAR(200),

    device_type VARCHAR(30)
        CHECK (
            device_type IS NULL
            OR device_type IN (
                'desktop',
                'mobile',
                'tablet',
                'unknown'
            )
        ),

    browser VARCHAR(150),

    operating_system VARCHAR(150),

    ip_address INET,

    user_agent TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (
            status IN (
                'active',
                'revoked',
                'expired'
            )
        ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    expires_at TIMESTAMPTZ NOT NULL,

    revoked_at TIMESTAMPTZ,

    revoked_reason VARCHAR(50),

    CONSTRAINT user_sessions_user_fk
        FOREIGN KEY (user_id)
        REFERENCES public.users(id)
        ON DELETE RESTRICT,

    CONSTRAINT user_sessions_showroom_fk
        FOREIGN KEY (showroom_id)
        REFERENCES public.showrooms(id)
        ON DELETE RESTRICT,

    CONSTRAINT user_sessions_identity_check
        CHECK (
            (
                account_type = 'super_admin'
                AND showroom_id IS NULL
            )
            OR
            (
                account_type <> 'super_admin'
                AND showroom_id IS NOT NULL
            )
        ),

    CONSTRAINT user_sessions_expiry_check
        CHECK (
            expires_at > created_at
        ),

    CONSTRAINT user_sessions_revocation_check
        CHECK (
            (
                status = 'revoked'
                AND revoked_at IS NOT NULL
            )
            OR
            (
                status <> 'revoked'
                AND revoked_at IS NULL
            )
        )
);


-- 3. VALIDATE USER IDENTITY ON INSERT

CREATE OR REPLACE FUNCTION
public.validate_user_session_identity()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_account_type VARCHAR(20);
    v_showroom_id UUID;
BEGIN
    SELECT
        account_type,
        showroom_id
    INTO
        v_account_type,
        v_showroom_id
    FROM public.users
    WHERE id = NEW.user_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Session user does not exist.';
    END IF;

    IF v_account_type IS DISTINCT FROM NEW.account_type
       OR v_showroom_id IS DISTINCT FROM NEW.showroom_id THEN
        RAISE EXCEPTION
            'Session identity does not match the user account.';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.session_id IS DISTINCT FROM OLD.session_id
           OR NEW.user_id IS DISTINCT FROM OLD.user_id
           OR NEW.showroom_id IS DISTINCT FROM OLD.showroom_id
           OR NEW.account_type IS DISTINCT FROM OLD.account_type
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION
                'Session identity fields cannot be changed.';
        END IF;

        IF OLD.status <> 'active'
           AND NEW.status IS DISTINCT FROM OLD.status THEN
            RAISE EXCEPTION
                'A closed session cannot be reactivated.';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION public.validate_user_session_identity()
OWNER TO kistisheba_migrator_login;

DROP TRIGGER IF EXISTS
trg_validate_user_session_identity
ON public.user_sessions;

CREATE TRIGGER
trg_validate_user_session_identity
BEFORE INSERT OR UPDATE
ON public.user_sessions
FOR EACH ROW
EXECUTE FUNCTION public.validate_user_session_identity();

REVOKE ALL ON FUNCTION
public.validate_user_session_identity()
FROM PUBLIC;


-- 4. INDEXES

CREATE INDEX IF NOT EXISTS
user_sessions_user_status_idx
ON public.user_sessions (
    user_id,
    status,
    created_at DESC
);

CREATE INDEX IF NOT EXISTS
user_sessions_showroom_user_idx
ON public.user_sessions (
    showroom_id,
    user_id,
    status
);

CREATE INDEX IF NOT EXISTS
user_sessions_expiry_idx
ON public.user_sessions (
    expires_at
)
WHERE status = 'active';

CREATE INDEX IF NOT EXISTS
user_sessions_activity_idx
ON public.user_sessions (
    user_id,
    last_activity_at DESC
);


-- 5. ENABLE ROW LEVEL SECURITY

ALTER TABLE public.user_sessions
ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.user_sessions
FORCE ROW LEVEL SECURITY;


-- 6. REMOVE OLD POLICIES IF PRESENT

DROP POLICY IF EXISTS
user_sessions_migration_access
ON public.user_sessions;

DROP POLICY IF EXISTS
user_sessions_admin_access
ON public.user_sessions;


-- 7. MIGRATION ACCESS

CREATE POLICY user_sessions_migration_access
ON public.user_sessions
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);


-- 8. TRUSTED ADMIN BACKEND ACCESS

CREATE POLICY user_sessions_admin_access
ON public.user_sessions
FOR ALL
USING (
    SESSION_USER = 'kistisheba_admin_login'
    AND public.app_current_role() = 'super_admin'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_admin_login'
    AND public.app_current_role() = 'super_admin'
);


-- 9. TABLE PRIVILEGES

REVOKE ALL ON TABLE public.user_sessions
FROM PUBLIC;

REVOKE ALL ON TABLE public.user_sessions
FROM kistisheba_app;

REVOKE ALL ON TABLE public.user_sessions
FROM kistisheba_admin;

GRANT SELECT, INSERT, UPDATE
ON TABLE public.user_sessions
TO kistisheba_admin;

GRANT ALL
ON TABLE public.user_sessions
TO kistisheba_migrator;


-- 10. COMPLETE

COMMIT;
