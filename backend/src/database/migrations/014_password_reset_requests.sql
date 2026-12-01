
BEGIN;

-- =====================================================
-- KISTISHEBA
-- MIGRATION 014: PASSWORD RESET REQUESTS
-- =====================================================


-- =====================================================
-- 1. PASSWORD RESET REQUEST TABLE
-- =====================================================

CREATE TABLE IF NOT EXISTS public.password_reset_requests (

    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,

    showroom_id UUID NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'approved',
                'rejected',
                'completed',
                'cancelled'
            )
        ),

    reviewed_by UUID,

    reviewed_at TIMESTAMPTZ,

    rejection_reason TEXT,

    ip_address INET,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT password_reset_request_user_tenant_fk
        FOREIGN KEY (user_id, showroom_id)
        REFERENCES public.users(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT password_reset_request_reviewer_fk
        FOREIGN KEY (reviewed_by)
        REFERENCES public.users(id)
        ON DELETE RESTRICT,

    CONSTRAINT password_reset_request_review_check
        CHECK (
            (
                status = 'pending'
                AND reviewed_by IS NULL
                AND reviewed_at IS NULL
            )
            OR
            (
                status IN (
                    'approved',
                    'rejected',
                    'completed',
                    'cancelled'
                )
                AND reviewed_by IS NOT NULL
                AND reviewed_at IS NOT NULL
            )
        )
);


-- =====================================================
-- 2. INDEXES
-- =====================================================

CREATE INDEX IF NOT EXISTS
password_reset_requests_status_created_idx
ON public.password_reset_requests (
    status,
    created_at DESC
);

CREATE INDEX IF NOT EXISTS
password_reset_requests_user_created_idx
ON public.password_reset_requests (
    user_id,
    created_at DESC
);

CREATE INDEX IF NOT EXISTS
password_reset_requests_showroom_created_idx
ON public.password_reset_requests (
    showroom_id,
    created_at DESC
);


-- One pending request per account.
CREATE UNIQUE INDEX IF NOT EXISTS
password_reset_requests_one_pending_idx
ON public.password_reset_requests (
    user_id,
    showroom_id
)
WHERE status = 'pending';


-- =====================================================
-- 3. UPDATED AT TRIGGER
-- =====================================================

DROP TRIGGER IF EXISTS
set_updated_at
ON public.password_reset_requests;

CREATE TRIGGER set_updated_at
BEFORE UPDATE ON public.password_reset_requests
FOR EACH ROW
EXECUTE FUNCTION public.update_updated_at_column();


-- =====================================================
-- 4. REQUEST CREATION FUNCTION
-- =====================================================
-- This function:
-- 1. Finds the account by User ID.
-- 2. Checks the registered phone number.
-- 3. Checks account status.
-- 4. Creates a request only if both details match.
--
-- The submitted phone number is NOT stored in this table.
-- The function returns only TRUE or FALSE.
--
-- This prevents the API from exposing account details.
-- =====================================================

CREATE OR REPLACE FUNCTION
public.create_password_reset_request(
    p_user_code TEXT,
    p_phone TEXT,
    p_ip_address INET DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID;
    v_showroom_id UUID;
    v_account_type VARCHAR(20);
    v_user_status VARCHAR(20);

    v_stored_phone TEXT;
    v_submitted_phone TEXT;
BEGIN

    IF p_user_code IS NULL
       OR p_phone IS NULL
       OR length(trim(p_user_code)) = 0
       OR length(trim(p_phone)) = 0 THEN

        RETURN FALSE;

    END IF;


    -- Normalize phone numbers to digits.
    v_submitted_phone :=
        regexp_replace(p_phone, '[^0-9]', '', 'g');


    -- Convert Bangladesh +8801XXXXXXXXX to 01XXXXXXXXX.
    IF v_submitted_phone LIKE '8801%' THEN
        v_submitted_phone :=
            '0' || substring(v_submitted_phone FROM 4);
    END IF;


    IF length(v_submitted_phone) < 10
       OR length(v_submitted_phone) > 15 THEN

        RETURN FALSE;

    END IF;


    -- Find account by exact User ID.
    SELECT
        id,
        showroom_id,
        account_type,
        status,
        regexp_replace(phone, '[^0-9]', '', 'g')

    INTO
        v_user_id,
        v_showroom_id,
        v_account_type,
        v_user_status,
        v_stored_phone

    FROM public.users

    WHERE user_code = trim(p_user_code)

    LIMIT 1;


    IF NOT FOUND THEN
        RETURN FALSE;
    END IF;


    -- Normalize stored Bangladesh phone number.
    IF v_stored_phone LIKE '8801%' THEN
        v_stored_phone :=
            '0' || substring(v_stored_phone FROM 4);
    END IF;


    -- Only showroom accounts can request a reset.
    IF v_account_type NOT IN (
        'owner',
        'staff',
        'customer'
    ) THEN

        RETURN FALSE;

    END IF;


    -- Account must be active.
    IF v_user_status <> 'active' THEN
        RETURN FALSE;
    END IF;


    -- User ID and registered phone must match.
    IF v_stored_phone IS NULL
       OR v_stored_phone <> v_submitted_phone THEN

        RETURN FALSE;

    END IF;


    -- Existing pending request?
    IF EXISTS (
        SELECT 1

        FROM public.password_reset_requests

        WHERE user_id = v_user_id
          AND showroom_id = v_showroom_id
          AND status = 'pending'
    ) THEN

        RETURN TRUE;

    END IF;


    -- Create request.
    INSERT INTO public.password_reset_requests (
        user_id,
        showroom_id,
        status,
        ip_address
    )
    VALUES (
        v_user_id,
        v_showroom_id,
        'pending',
        p_ip_address
    )
    ON CONFLICT (user_id, showroom_id)
    WHERE status = 'pending'
    DO NOTHING;


    RETURN TRUE;

END;
$$;


-- =====================================================
-- 5. FUNCTION SECURITY
-- =====================================================

REVOKE ALL ON FUNCTION
public.create_password_reset_request(TEXT, TEXT, INET)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
public.create_password_reset_request(TEXT, TEXT, INET)
TO kistisheba_app;


-- =====================================================
-- 6. ENABLE ROW LEVEL SECURITY
-- =====================================================

ALTER TABLE public.password_reset_requests
ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.password_reset_requests
FORCE ROW LEVEL SECURITY;


-- =====================================================
-- 7. REMOVE OLD POLICIES
-- =====================================================

DROP POLICY IF EXISTS
password_reset_requests_admin_access
ON public.password_reset_requests;

DROP POLICY IF EXISTS
password_reset_requests_migration_access
ON public.password_reset_requests;


-- =====================================================
-- 8. SUPER ADMIN ACCESS
-- =====================================================

CREATE POLICY password_reset_requests_admin_access

ON public.password_reset_requests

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
-- 9. MIGRATION ACCESS
-- =====================================================

CREATE POLICY password_reset_requests_migration_access

ON public.password_reset_requests

FOR ALL

USING (
    SESSION_USER = 'kistisheba_migrator_login'
)

WITH CHECK (
    SESSION_USER = 'kistisheba_migrator_login'
);


-- =====================================================
-- 10. TABLE PRIVILEGES
-- =====================================================

REVOKE ALL ON TABLE
public.password_reset_requests
FROM PUBLIC;

REVOKE ALL ON TABLE
public.password_reset_requests
FROM kistisheba_app;

REVOKE ALL ON TABLE
public.password_reset_requests
FROM kistisheba_admin;

GRANT SELECT, UPDATE
ON TABLE public.password_reset_requests
TO kistisheba_admin;

GRANT ALL
ON TABLE public.password_reset_requests
TO kistisheba_migrator;


-- =====================================================
-- 11. COMPLETE
-- =====================================================

COMMIT;
