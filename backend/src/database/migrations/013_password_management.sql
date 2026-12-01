
BEGIN;

-- =====================================================
-- KISTISHEBA: PASSWORD MANAGEMENT
-- Temporary password records and authentication version
-- =====================================================

-- 1. AUTH VERSION
-- Used later to invalidate older login tokens.

ALTER TABLE public.users
ADD COLUMN IF NOT EXISTS auth_version INTEGER
NOT NULL DEFAULT 1;

-- =====================================================
-- 2. TEMPORARY PASSWORD RESET RECORDS
-- =====================================================

CREATE TABLE IF NOT EXISTS public.temporary_password_resets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- Account receiving the temporary password.
    user_id UUID NOT NULL,

    -- Must always match the target user's showroom.
    showroom_id UUID NOT NULL,

    -- User who created the temporary password.
    created_by UUID NOT NULL,

    -- NULL for Super Admin; same showroom for Owner.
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
        CHECK (length(temporary_password_hash) >= 20),

    CONSTRAINT temporary_password_expiry_check
        CHECK (expires_at > created_at),

    -- Target user must belong to the specified showroom.
    CONSTRAINT temporary_password_target_tenant_fk
        FOREIGN KEY (user_id, showroom_id)
        REFERENCES public.users(id, showroom_id)
        ON DELETE RESTRICT,

    -- Creator must be an existing user.
    CONSTRAINT temporary_password_creator_fk
        FOREIGN KEY (created_by)
        REFERENCES public.users(id)
        ON DELETE RESTRICT,

    -- If creator belongs to a showroom, it must match.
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
ON public.temporary_password_resets(
    user_id,
    created_at DESC
);

CREATE INDEX IF NOT EXISTS
temporary_password_expiry_idx
ON public.temporary_password_resets(expires_at);

CREATE INDEX IF NOT EXISTS
temporary_password_status_expiry_idx
ON public.temporary_password_resets(
    status,
    expires_at
);

CREATE INDEX IF NOT EXISTS
temporary_password_showroom_idx
ON public.temporary_password_resets(
    showroom_id,
    created_at DESC
);

-- =====================================================
-- 4. CREATOR AND TARGET VALIDATION
-- =====================================================

CREATE OR REPLACE FUNCTION
public.validate_temporary_password_reset()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_target_role VARCHAR(20);
    v_target_showroom UUID;

    v_creator_role VARCHAR(20);
    v_creator_showroom UUID;
BEGIN

    -- Validate target account.
    SELECT account_type, showroom_id
    INTO v_target_role, v_target_showroom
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

    -- Validate creator account.
    SELECT account_type, showroom_id
    INTO v_creator_role, v_creator_showroom
    FROM public.users
    WHERE id = NEW.created_by;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Password creator does not exist.';
    END IF;

    IF v_creator_showroom IS DISTINCT FROM NEW.created_by_showroom_id THEN
        RAISE EXCEPTION
            'Creator showroom mismatch.';
    END IF;

    -- Super Admin can create temporary passwords
    -- only for Showroom Owners.
    IF v_creator_role = 'super_admin' THEN

        IF v_creator_showroom IS NOT NULL THEN
            RAISE EXCEPTION
                'Invalid Super Admin showroom identity.';
        END IF;

        IF v_target_role <> 'owner' THEN
            RAISE EXCEPTION
                'Super Admin can only reset Showroom Owner passwords.';
        END IF;

    -- Owner can create temporary passwords
    -- only for Staff and Customers in own showroom.
    ELSIF v_creator_role = 'owner' THEN

        IF v_creator_showroom IS NULL
           OR v_creator_showroom IS DISTINCT FROM NEW.showroom_id THEN

            RAISE EXCEPTION
                'Owner cannot manage another showroom account.';
        END IF;

        IF v_target_role NOT IN ('staff', 'customer') THEN
            RAISE EXCEPTION
                'Owner can only reset Staff or Customer passwords.';
        END IF;

    ELSE
        RAISE EXCEPTION
            'This account type cannot create temporary passwords.';
    END IF;

    -- Prevent changing ownership information after creation.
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

    END IF;

    RETURN NEW;
END;
$$;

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
-- 5. ROW LEVEL SECURITY
-- =====================================================

ALTER TABLE public.temporary_password_resets
ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.temporary_password_resets
FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS
temporary_password_migration_access
ON public.temporary_password_resets;

DROP POLICY IF EXISTS
temporary_password_admin_access
ON public.temporary_password_resets;

DROP POLICY IF EXISTS
temporary_password_owner_access
ON public.temporary_password_resets;

-- Migration role can manage schema/data during migrations.
CREATE POLICY temporary_password_migration_access
ON public.temporary_password_resets
FOR ALL
USING (
    SESSION_USER = 'kistisheba_migrator_login'
)
WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);

-- Super Admin uses the separate admin database login.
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

-- Owner can access records only inside the authenticated showroom.
CREATE POLICY temporary_password_owner_access
ON public.temporary_password_resets
FOR ALL
USING (
    SESSION_USER = 'kistisheba_app_login'
    AND public.app_current_role() = 'owner'
    AND showroom_id = public.app_current_showroom_id()
)
WITH CHECK (
    SESSION_USER = 'kistisheba_app_login'
    AND public.app_current_role() = 'owner'
    AND showroom_id = public.app_current_showroom_id()
    AND created_by = public.app_current_user_id()
    AND created_by_showroom_id = public.app_current_showroom_id()
);

-- =====================================================
-- 6. TABLE PRIVILEGES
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
-- 7. AUTH VERSION PRIVILEGES
-- Existing users table grants are not changed here.
-- =====================================================

COMMIT;
