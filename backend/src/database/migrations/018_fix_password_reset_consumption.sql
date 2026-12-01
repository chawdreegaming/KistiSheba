
BEGIN;

-- =====================================================
-- KISTISHEBA
-- MIGRATION 018
-- SECURE TEMPORARY PASSWORD INSERT AND CONSUMPTION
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

    v_request_user_id UUID;
    v_request_showroom_id UUID;
    v_request_status VARCHAR(20);
    v_request_reviewed_by UUID;
    v_request_reviewed_at TIMESTAMPTZ;
    v_request_reset_id UUID;
BEGIN

    -- =================================================
    -- 1. INSERT VALIDATION
    -- =================================================

    IF TG_OP = 'INSERT' THEN

        -- Validate target account.
        SELECT account_type, showroom_id
        INTO v_target_role, v_target_showroom
        FROM public.users
        WHERE id = NEW.user_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'Target user does not exist.';
        END IF;

        IF v_target_showroom IS DISTINCT FROM NEW.showroom_id THEN
            RAISE EXCEPTION 'Target user showroom mismatch.';
        END IF;

        IF v_target_role NOT IN ('owner', 'staff', 'customer') THEN
            RAISE EXCEPTION 'Invalid target account type.';
        END IF;


        -- Validate creator account.
        SELECT account_type, showroom_id
        INTO v_creator_role, v_creator_showroom
        FROM public.users
        WHERE id = NEW.created_by;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'Password creator does not exist.';
        END IF;

        IF v_creator_showroom
           IS DISTINCT FROM NEW.created_by_showroom_id THEN
            RAISE EXCEPTION 'Creator showroom mismatch.';
        END IF;


        -- =============================================
        -- SUPER ADMIN
        -- =============================================

        IF v_creator_role = 'super_admin' THEN

            IF v_creator_showroom IS NOT NULL
               OR NEW.created_by_showroom_id IS NOT NULL THEN
                RAISE EXCEPTION 'Invalid Super Admin showroom identity.';
            END IF;

            IF NEW.purpose = 'initial_password' THEN

                IF v_target_role <> 'owner' THEN
                    RAISE EXCEPTION
                        'Super Admin can create initial passwords only for Owners.';
                END IF;

                IF NEW.password_reset_request_id IS NOT NULL THEN
                    RAISE EXCEPTION
                        'Initial password cannot use a reset request.';
                END IF;

            ELSIF NEW.purpose = 'password_reset' THEN

                IF NEW.password_reset_request_id IS NULL THEN
                    RAISE EXCEPTION
                        'Approved password reset request is required.';
                END IF;

                SELECT
                    user_id,
                    showroom_id,
                    status,
                    reviewed_by,
                    reviewed_at,
                    temporary_password_reset_id
                INTO
                    v_request_user_id,
                    v_request_showroom_id,
                    v_request_status,
                    v_request_reviewed_by,
                    v_request_reviewed_at,
                    v_request_reset_id
                FROM public.password_reset_requests
                WHERE id = NEW.password_reset_request_id
                FOR UPDATE;

                IF NOT FOUND THEN
                    RAISE EXCEPTION
                        'Password reset request does not exist.';
                END IF;

                IF v_request_status <> 'approved' THEN
                    RAISE EXCEPTION
                        'Password reset request is not approved.';
                END IF;

                IF v_request_user_id IS DISTINCT FROM NEW.user_id
                   OR v_request_showroom_id IS DISTINCT FROM NEW.showroom_id THEN
                    RAISE EXCEPTION
                        'Password reset request does not match target account.';
                END IF;

                IF v_request_reviewed_by IS NULL
                   OR v_request_reviewed_at IS NULL THEN
                    RAISE EXCEPTION
                        'Password reset approval record is incomplete.';
                END IF;

                -- The approving account must be a Super Admin.
                -- It does NOT have to be the same Super Admin
                -- who creates the temporary password.
                IF NOT EXISTS (
                    SELECT 1
                    FROM public.users
                    WHERE id = v_request_reviewed_by
                      AND account_type = 'super_admin'
                      AND showroom_id IS NULL
                ) THEN
                    RAISE EXCEPTION
                        'Request was not approved by a valid Super Admin.';
                END IF;

                IF v_request_reset_id IS NOT NULL THEN
                    RAISE EXCEPTION
                        'Password reset request has already been used.';
                END IF;

            ELSE
                RAISE EXCEPTION
                    'Invalid temporary password purpose.';
            END IF;


        -- =============================================
        -- SHOWROOM OWNER
        -- =============================================

        ELSIF v_creator_role = 'owner' THEN

            IF v_creator_showroom IS NULL
               OR v_creator_showroom IS DISTINCT FROM NEW.showroom_id THEN
                RAISE EXCEPTION
                    'Owner cannot manage another showroom account.';
            END IF;

            IF NEW.purpose <> 'initial_password' THEN
                RAISE EXCEPTION
                    'Owner cannot reset forgotten passwords.';
            END IF;

            IF NEW.password_reset_request_id IS NOT NULL THEN
                RAISE EXCEPTION
                    'Owner initial password cannot use a reset request.';
            END IF;

            IF v_target_role NOT IN ('staff', 'customer') THEN
                RAISE EXCEPTION
                    'Owner can create initial passwords only for Staff and Customers.';
            END IF;

        ELSE
            RAISE EXCEPTION
                'This account cannot create temporary passwords.';
        END IF;


    -- =================================================
    -- 2. UPDATE VALIDATION
    -- =================================================

    ELSIF TG_OP = 'UPDATE' THEN

        -- Identity and password hash cannot be changed.
        IF NEW.user_id IS DISTINCT FROM OLD.user_id
           OR NEW.showroom_id IS DISTINCT FROM OLD.showroom_id
           OR NEW.created_by IS DISTINCT FROM OLD.created_by
           OR NEW.created_by_showroom_id
                IS DISTINCT FROM OLD.created_by_showroom_id
           OR NEW.temporary_password_hash
                IS DISTINCT FROM OLD.temporary_password_hash
           OR NEW.purpose IS DISTINCT FROM OLD.purpose
           OR NEW.password_reset_request_id
                IS DISTINCT FROM OLD.password_reset_request_id
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN

            RAISE EXCEPTION
                'Temporary password identity fields cannot be changed.';
        END IF;


        -- A used or revoked password cannot be reactivated.
        IF OLD.status <> 'active'
           AND NEW.status IS DISTINCT FROM OLD.status THEN

            RAISE EXCEPTION
                'A completed temporary password cannot be reactivated.';
        END IF;


        -- Only active -> active, used or revoked is allowed.
        IF OLD.status = 'active'
           AND NEW.status NOT IN ('active', 'used', 'revoked') THEN

            RAISE EXCEPTION
                'Invalid temporary password status transition.';
        END IF;


        -- Used timestamp is mandatory.
        IF NEW.status = 'used'
           AND NEW.used_at IS NULL THEN

            RAISE EXCEPTION
                'Used timestamp is required.';
        END IF;


        -- Revoked timestamp is mandatory.
        IF NEW.status = 'revoked'
           AND NEW.revoked_at IS NULL THEN

            RAISE EXCEPTION
                'Revoked timestamp is required.';
        END IF;


        -- Expiry is optional.
        -- If an expiry exists, enforce it.
        IF NEW.status = 'used'
           AND OLD.expires_at IS NOT NULL
           AND OLD.expires_at <= NOW() THEN

            RAISE EXCEPTION
                'Expired temporary password cannot be used.';
        END IF;

        -- IMPORTANT:
        -- Do not check the linked request status during UPDATE.
        -- The request becomes completed after password creation.
        -- The user must still be able to consume that password.
    END IF;

    RETURN NEW;
END;
$$;


-- =====================================================
-- 3. RECREATE TRIGGER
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


-- =====================================================
-- 4. FUNCTION SECURITY
-- =====================================================

REVOKE ALL ON FUNCTION
public.validate_temporary_password_reset()
FROM PUBLIC;


-- =====================================================
-- COMPLETE
-- =====================================================

COMMIT;
