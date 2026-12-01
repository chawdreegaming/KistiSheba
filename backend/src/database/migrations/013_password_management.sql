
BEGIN;

-- =====================================================
-- KISTISHEBA
-- MIGRATION 013: SECURE PASSWORD MANAGEMENT
-- =====================================================

-- =====================================================
-- 1. AUTHENTICATION VERSION
-- =====================================================

ALTER TABLE public.users
ADD COLUMN IF NOT EXISTS auth_version INTEGER
NOT NULL DEFAULT 1;

ALTER TABLE public.users
ALTER COLUMN auth_version SET DEFAULT 1;

ALTER TABLE public.users
ALTER COLUMN auth_version SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'public.users'::regclass
          AND conname = 'users_auth_version_positive_check'
    ) THEN
        ALTER TABLE public.users
        ADD CONSTRAINT users_auth_version_positive_check
        CHECK (auth_version >= 1);
    END IF;
END;
$$;


-- =====================================================
-- 2. TEMPORARY PASSWORD TABLE
-- =====================================================

CREATE TABLE IF NOT EXISTS public.temporary_password_resets (

    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,

    showroom_id UUID NOT NULL,

    created_by UUID NOT NULL,

    created_by_showroom_id UUID,

    temporary_password_hash TEXT NOT NULL,

    purpose VARCHAR(30) NOT NULL
        CHECK (
            purpose IN (
                'initial_password',
                'password_reset'
            )
        ),

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (
            status IN (
                'active',
                'used',
                'expired',
                'revoked'
            )
        ),

    expires_at TIMESTAMPTZ NOT NULL,

    used_at TIMESTAMPTZ,

    revoked_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT temporary_password_hash_not_empty
        CHECK (
            length(temporary_password_hash) >= 20
        ),

    CONSTRAINT temporary_password_expiry_check
        CHECK (
            expires_at > created_at
        ),

    CONSTRAINT temporary_password_target_tenant_fk
        FOREIGN KEY (user_id, showroom_id)
        REFERENCES public.users(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT temporary_password_creator_fk
        FOREIGN KEY (created_by)
        REFERENCES public.users(id)
        ON DELETE RESTRICT,

    CONSTRAINT temporary_password_creator_tenant_fk
        FOREIGN KEY (created_by, created_by_showroom_id)
        REFERENCES public.users(id, showroom_id)
        ON DELETE RESTRICT
);


-- =====================================================
-- 3. INDEXES
-- =====================================================

CREATE INDEX IF NOT EXISTS
temporary_password_user_created_idx
ON public.temporary_password_resets (
    user_id,
    created_at DESC
);

CREATE INDEX IF NOT EXISTS
temporary_password_expiry_idx
ON public.temporary_password_resets (
    expires_at
);

CREATE INDEX IF NOT EXISTS
temporary_password_status_expiry_idx
ON public.temporary_password_resets (
    status,
    expires_at
);

CREATE INDEX IF NOT EXISTS
temporary_password_showroom_idx
ON public.temporary_password_resets (
    showroom_id,
    created_at DESC
);

-- Only one active temporary password per account.
CREATE UNIQUE INDEX IF NOT EXISTS
temporary_password_one_active_per_user_idx
ON public.temporary_password_resets (
    user_id,
    showroom_id
)
WHERE status = 'active';


-- =====================================================
-- 4. VALIDATION TRIGGER FUNCTION
-- =====================================================

CREATE OR REPLACE FUNCTION
public.validate_temporary_password_reset()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_target_role VARCHAR(30);
    v_target_showroom UUID;

    v_creator_role VARCHAR(30);
    v_creator_showroom UUID;
BEGIN

    -- -----------------------------------------------
    -- Validate target account.
    -- -----------------------------------------------

    SELECT
        account_type,
        showroom_id
    INTO
        v_target_role,
        v_target_showroom
    FROM public.users
    WHERE id = NEW.user_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Target user does not exist.';
    END IF;

    IF v_target_showroom IS DISTINCT FROM NEW.showroom_id THEN
        RAISE EXCEPTION
            'Target user showroom mismatch.';
    END IF;

    IF v_target_role NOT IN ('owner', 'staff', 'customer') THEN
        RAISE EXCEPTION
            'Invalid target account type.';
    END IF;


    -- -----------------------------------------------
    -- Validate creator account.
    -- -----------------------------------------------

    SELECT
        account_type,
        showroom_id
    INTO
        v_creator_role,
        v_creator_showroom
    FROM public.users
    WHERE id = NEW.created_by;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Password creator does not exist.';
    END IF;

    IF v_creator_showroom
       IS DISTINCT FROM NEW.created_by_showroom_id THEN

        RAISE EXCEPTION
            'Creator showroom mismatch.';
    END IF;


    -- -----------------------------------------------
    -- Super Admin can manage Owner passwords only.
    -- -----------------------------------------------

    IF v_creator_role = 'super_admin' THEN

        IF v_creator_showroom IS NOT NULL THEN
            RAISE EXCEPTION
                'Invalid Super Admin showroom identity.';
        END IF;

        IF v_target_role <> 'owner' THEN
            RAISE EXCEPTION
                'Super Admin can only manage Owner passwords.';
        END IF;


    -- -----------------------------------------------
    -- Owner can manage Staff and Customer passwords
    -- in the same showroom only.
    -- -----------------------------------------------

    ELSIF v_creator_role = 'owner' THEN

        IF v_creator_showroom IS NULL
           OR v_creator_showroom IS DISTINCT FROM NEW.showroom_id THEN

            RAISE EXCEPTION
                'Owner cannot manage another showroom account.';
        END IF;

        IF v_target_role NOT IN ('staff', 'customer') THEN
            RAISE EXCEPTION
                'Owner can only manage Staff and Customer passwords.';
        END IF;

    ELSE

        RAISE EXCEPTION
            'This account cannot create temporary passwords.';

    END IF;


    -- -----------------------------------------------
    -- Prevent identity and hash changes after insert.
    -- -----------------------------------------------

    IF TG_OP = 'UPDATE' THEN

        IF NEW.user_id IS DISTINCT FROM OLD.user_id
           OR NEW.showroom_id IS DISTINCT FROM OLD.showroom_id
           OR NEW.created_by IS DISTINCT FROM OLD.created_by
           OR NEW.created_by_showroom_id
                IS DISTINCT FROM OLD.created_by_showroom_id
           OR NEW.temporary_password_hash
                IS DISTINCT FROM OLD.temporary_password_hash
           OR NEW.purpose IS DISTINCT FROM OLD.purpose
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN

            RAISE EXCEPTION
                'Temporary password identity fields cannot be changed.';

        END IF;

        -- A used, expired or revoked password cannot
        -- become active again.
        IF OLD.status <> 'active'
           AND NEW.status IS DISTINCT FROM OLD.status THEN

            RAISE EXCEPTION
                'A completed temporary password cannot be reactivated.';

        END IF;

        -- A temporary password cannot be used after expiry.
        IF NEW.status = 'used'
           AND OLD.expires_at <= NOW() THEN

            RAISE EXCEPTION
                'Expired temporary password cannot be used.';

        END IF;

        IF NEW.status = 'used'
           AND NEW.used_at IS NULL THEN

            RAISE EXCEPTION
                'Used timestamp is required.';

        END IF;

        IF NEW.status = 'revoked'
           AND NEW.revoked_at IS NULL THEN

            RAISE EXCEPTION
                'Revoked timestamp is required.';

        END IF;

    END IF;

    RETURN NEW;

END;
$$;


-- =====================================================
-- 5. TRIGGER
-- =====================================================

DROP TRIGGER IF EXISTS
trg_validate_temporary_password_reset
ON public.temporary_password_resets;

CREATE TRIGGER
trg_validate_temporary_password_reset

BEFORE INSERT OR UPDATE
ON public.temporary_password_resets

FOR EACH ROW

EXECUTE FUNCTION
public.validate_temporary_password_reset();

REVOKE ALL ON FUNCTION
public.validate_temporary_password_reset()
FROM PUBLIC;


-- =====================================================
-- 6. ENABLE ROW LEVEL SECURITY
-- =====================================================

ALTER TABLE public.temporary_password_resets
ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.temporary_password_resets
FORCE ROW LEVEL SECURITY;


-- =====================================================
-- 7. REMOVE OLD POLICIES
-- =====================================================

DROP POLICY IF EXISTS
temporary_password_migration_access
ON public.temporary_password_resets;

DROP POLICY IF EXISTS
temporary_password_admin_access
ON public.temporary_password_resets;

DROP POLICY IF EXISTS
temporary_password_owner_access
ON public.temporary_password_resets;

DROP POLICY IF EXISTS
temporary_password_app_select
ON public.temporary_password_resets;

DROP POLICY IF EXISTS
temporary_password_app_insert
ON public.temporary_password_resets;

DROP POLICY IF EXISTS
temporary_password_app_update
ON public.temporary_password_resets;


-- =====================================================
-- 8. MIGRATION ROLE POLICY
-- =====================================================

CREATE POLICY temporary_password_migration_access

ON public.temporary_password_resets

FOR ALL

USING (
    SESSION_USER = 'kistisheba_migrator_login'
)

WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);


-- =====================================================
-- 9. SUPER ADMIN POLICY
-- =====================================================

CREATE POLICY temporary_password_admin_access

ON public.temporary_password_resets

FOR ALL

USING (
    SESSION_USER = 'kistisheba_admin_login'
    AND public.app_current_role() = 'super_admin'
)

WITH CHECK (
    SESSION_USER = 'kistisheba_admin_login'
    AND public.app_current_role() = 'super_admin'
);


-- =====================================================
-- 10. APPLICATION SELECT POLICY
-- =====================================================
-- Staff and Customers can read their own reset record.
-- Owner can read reset records in their showroom.
-- Cross-showroom access is not allowed.

CREATE POLICY temporary_password_app_select

ON public.temporary_password_resets

FOR SELECT

USING (
    SESSION_USER = 'kistisheba_app_login'

    AND showroom_id = public.app_current_showroom_id()

    AND (
        user_id = public.app_current_user_id()

        OR public.app_current_role() = 'owner'
    )
);


-- =====================================================
-- 11. APPLICATION INSERT POLICY
-- =====================================================
-- Only Owner can create reset records through
-- the application connection.
-- Super Admin uses the separate admin connection.

CREATE POLICY temporary_password_app_insert

ON public.temporary_password_resets

FOR INSERT

WITH CHECK (
    SESSION_USER = 'kistisheba_app_login'

    AND public.app_current_role() = 'owner'

    AND showroom_id = public.app_current_showroom_id()

    AND created_by = public.app_current_user_id()

    AND created_by_showroom_id =
        public.app_current_showroom_id()
);


-- =====================================================
-- 12. APPLICATION UPDATE POLICY
-- =====================================================
-- A user may consume their own temporary password.
-- Owner may revoke/reset records in the same showroom.

CREATE POLICY temporary_password_app_update

ON public.temporary_password_resets

FOR UPDATE

USING (
    SESSION_USER = 'kistisheba_app_login'

    AND showroom_id = public.app_current_showroom_id()

    AND (
        user_id = public.app_current_user_id()

        OR public.app_current_role() = 'owner'
    )
)

WITH CHECK (
    SESSION_USER = 'kistisheba_app_login'

    AND showroom_id = public.app_current_showroom_id()

    AND (
        user_id = public.app_current_user_id()

        OR (
            public.app_current_role() = 'owner'

            AND created_by = public.app_current_user_id()

            AND created_by_showroom_id =
                public.app_current_showroom_id()
        )
    )
);


-- =====================================================
-- 13. TABLE PRIVILEGES
-- =====================================================

REVOKE ALL ON TABLE
public.temporary_password_resets
FROM PUBLIC;

REVOKE ALL ON TABLE
public.temporary_password_resets
FROM kistisheba_app;

REVOKE ALL ON TABLE
public.temporary_password_resets
FROM kistisheba_admin;

GRANT SELECT, INSERT, UPDATE
ON TABLE public.temporary_password_resets
TO kistisheba_app;

GRANT SELECT, INSERT, UPDATE
ON TABLE public.temporary_password_resets
TO kistisheba_admin;

GRANT ALL
ON TABLE public.temporary_password_resets
TO kistisheba_migrator;


-- =====================================================
-- 14. COMPLETE
-- =====================================================

COMMIT;
