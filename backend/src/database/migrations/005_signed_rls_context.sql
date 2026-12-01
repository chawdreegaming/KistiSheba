
BEGIN;

-- =====================================================
-- KISTISHEBA SIGNED TENANT CONTEXT SECURITY
-- Migration: 005
-- =====================================================


-- =====================================================
-- 1. VERIFY MIGRATION DATABASE IDENTITY
-- =====================================================

DO $$
BEGIN
    IF SESSION_USER <> 'kistisheba_migrator_login'
       OR CURRENT_USER <> 'kistisheba_migrator_login' THEN

        RAISE EXCEPTION
            'This migration must run using kistisheba_migrator_login.';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'kistisheba_app_login'
    ) THEN
        RAISE EXCEPTION
            'Application database login does not exist.';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'kistisheba_admin_login'
    ) THEN
        RAISE EXCEPTION
            'Admin database login does not exist.';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_roles
        WHERE rolname = 'kistisheba_migrator_login'
    ) THEN
        RAISE EXCEPTION
            'Migration database login does not exist.';
    END IF;
END;
$$;


-- =====================================================
-- 2. SECURE PUBLIC SCHEMA
-- =====================================================

REVOKE CREATE ON SCHEMA public
FROM PUBLIC;

REVOKE CREATE ON SCHEMA public
FROM kistisheba_app;

REVOKE CREATE ON SCHEMA public
FROM kistisheba_admin;

GRANT USAGE ON SCHEMA public
TO kistisheba_app,
   kistisheba_admin;

GRANT USAGE, CREATE ON SCHEMA public
TO kistisheba_migrator;


-- =====================================================
-- 3. PRIVATE SECURITY SCHEMA
-- =====================================================

CREATE SCHEMA IF NOT EXISTS app_private;

ALTER SCHEMA app_private
OWNER TO kistisheba_migrator_login;

REVOKE ALL ON SCHEMA app_private
FROM PUBLIC;

REVOKE ALL ON SCHEMA app_private
FROM kistisheba_app;

REVOKE ALL ON SCHEMA app_private
FROM kistisheba_admin;


-- =====================================================
-- 4. PRIVATE HMAC SECRET STORAGE
-- =====================================================

CREATE TABLE IF NOT EXISTS app_private.context_secrets (
    id SMALLINT PRIMARY KEY
        CHECK (id = 1),

    secret TEXT NOT NULL,

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT context_secret_min_length
        CHECK (length(secret) >= 32)
);

ALTER TABLE app_private.context_secrets
OWNER TO kistisheba_migrator_login;

REVOKE ALL ON TABLE app_private.context_secrets
FROM PUBLIC;

REVOKE ALL ON TABLE app_private.context_secrets
FROM kistisheba_app;

REVOKE ALL ON TABLE app_private.context_secrets
FROM kistisheba_admin;


-- =====================================================
-- 5. VERIFY SIGNED APPLICATION CONTEXT
-- =====================================================

CREATE OR REPLACE FUNCTION public.app_context_is_valid()
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
VOLATILE
SET search_path = pg_catalog, public, app_private
AS $$
DECLARE
    v_user_id TEXT;
    v_showroom_id TEXT;
    v_role TEXT;
    v_expires_at TEXT;
    v_signature TEXT;

    v_secret TEXT;
    v_payload TEXT;

    v_expected BYTEA;
    v_received BYTEA;

    v_exp BIGINT;
BEGIN

    -- Only the dedicated application login
    -- may validate a signed tenant context.

    IF SESSION_USER <> 'kistisheba_app_login' THEN
        RETURN FALSE;
    END IF;


    -- Read transaction-local context.

    v_user_id :=
        current_setting(
            'app.current_user_id',
            TRUE
        );

    v_showroom_id :=
        current_setting(
            'app.current_showroom_id',
            TRUE
        );

    v_role :=
        current_setting(
            'app.current_role',
            TRUE
        );

    v_expires_at :=
        current_setting(
            'app.context_expires_at',
            TRUE
        );

    v_signature :=
        current_setting(
            'app.context_signature',
            TRUE
        );


    -- Required context validation.

    IF v_user_id IS NULL
       OR v_showroom_id IS NULL
       OR v_role IS NULL
       OR v_expires_at IS NULL
       OR v_signature IS NULL THEN

        RETURN FALSE;
    END IF;


    IF v_user_id = ''
       OR v_showroom_id = ''
       OR v_role NOT IN (
            'owner',
            'staff',
            'customer'
       ) THEN

        RETURN FALSE;
    END IF;


    -- Validate UUID formats.

    IF v_user_id !~*
       '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'

       OR v_showroom_id !~*
       '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN

        RETURN FALSE;
    END IF;


    -- Validate expiration and signature formats.

    IF v_expires_at !~ '^[0-9]{1,12}$'
       OR v_signature !~ '^[0-9a-fA-F]{64}$' THEN

        RETURN FALSE;
    END IF;


    v_exp := v_expires_at::BIGINT;


    -- Context must not be expired.
    -- Maximum allowed lifetime: 2 minutes.

    IF pg_catalog.to_timestamp(v_exp)
        <= pg_catalog.clock_timestamp() THEN

        RETURN FALSE;
    END IF;


    IF pg_catalog.to_timestamp(v_exp)
        > pg_catalog.clock_timestamp()
          + INTERVAL '2 minutes' THEN

        RETURN FALSE;
    END IF;


    -- Read secret.
    -- This function runs as its owner, not as App Login.

    SELECT secret
    INTO v_secret
    FROM app_private.context_secrets
    WHERE id = 1;


    IF v_secret IS NULL
       OR length(v_secret) < 32 THEN

        RETURN FALSE;
    END IF;


    -- Payload must match Node.js exactly.

    v_payload :=
        v_user_id || '|' ||
        v_showroom_id || '|' ||
        v_role || '|' ||
        v_expires_at;


    -- Verify HMAC SHA-256.

    v_expected := public.hmac(
        pg_catalog.convert_to(
            v_payload,
            'UTF8'
        ),
        pg_catalog.convert_to(
            v_secret,
            'UTF8'
        ),
        'sha256'
    );


    v_received := pg_catalog.decode(
        v_signature,
        'hex'
    );


    RETURN v_expected = v_received;


EXCEPTION
    WHEN OTHERS THEN
        RETURN FALSE;

END;
$$;


-- Explicitly assign the security function owner.

ALTER FUNCTION public.app_context_is_valid()
OWNER TO kistisheba_migrator_login;


-- =====================================================
-- 6. SECURE ROLE CONTEXT
-- =====================================================

CREATE OR REPLACE FUNCTION public.app_current_role()
RETURNS TEXT
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, public
AS $$
BEGIN

    -- Super Admin identity comes from database login.

    IF SESSION_USER = 'kistisheba_admin_login' THEN
        RETURN 'super_admin';
    END IF;


    -- Migration identity comes from database login.

    IF SESSION_USER = 'kistisheba_migrator_login' THEN
        RETURN 'migration';
    END IF;


    -- App role is accepted only after HMAC validation.

    IF SESSION_USER = 'kistisheba_app_login'
       AND public.app_context_is_valid() THEN

        RETURN current_setting(
            'app.current_role',
            TRUE
        );
    END IF;


    RETURN NULL;

END;
$$;


-- =====================================================
-- 7. SECURE SHOWROOM CONTEXT
-- =====================================================

CREATE OR REPLACE FUNCTION public.app_current_showroom_id()
RETURNS UUID
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, public
AS $$
BEGIN

    IF SESSION_USER = 'kistisheba_app_login'
       AND public.app_context_is_valid() THEN

        RETURN NULLIF(
            current_setting(
                'app.current_showroom_id',
                TRUE
            ),
            ''
        )::UUID;

    END IF;


    RETURN NULL;


EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;

END;
$$;


-- =====================================================
-- 8. SECURE USER CONTEXT
-- =====================================================

CREATE OR REPLACE FUNCTION public.app_current_user_id()
RETURNS UUID
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, public
AS $$
BEGIN

    IF SESSION_USER = 'kistisheba_app_login'
       AND public.app_context_is_valid() THEN

        RETURN NULLIF(
            current_setting(
                'app.current_user_id',
                TRUE
            ),
            ''
        )::UUID;

    END IF;


    RETURN NULL;


EXCEPTION
    WHEN OTHERS THEN
        RETURN NULL;

END;
$$;


-- =====================================================
-- 9. FUNCTION OWNERSHIP
-- =====================================================

ALTER FUNCTION public.app_current_role()
OWNER TO kistisheba_migrator_login;

ALTER FUNCTION public.app_current_showroom_id()
OWNER TO kistisheba_migrator_login;

ALTER FUNCTION public.app_current_user_id()
OWNER TO kistisheba_migrator_login;


-- =====================================================
-- 10. FUNCTION PERMISSIONS
-- =====================================================

REVOKE ALL ON FUNCTION public.app_context_is_valid()
FROM PUBLIC;

REVOKE ALL ON FUNCTION public.app_current_role()
FROM PUBLIC;

REVOKE ALL ON FUNCTION public.app_current_showroom_id()
FROM PUBLIC;

REVOKE ALL ON FUNCTION public.app_current_user_id()
FROM PUBLIC;


-- App Login can verify its signed context.

GRANT EXECUTE ON FUNCTION public.app_context_is_valid()
TO kistisheba_app;


-- RLS policies require these context functions.

GRANT EXECUTE ON FUNCTION public.app_current_role()
TO kistisheba_app,
   kistisheba_admin,
   kistisheba_migrator;

GRANT EXECUTE ON FUNCTION public.app_current_showroom_id()
TO kistisheba_app,
   kistisheba_admin,
   kistisheba_migrator;

GRANT EXECUTE ON FUNCTION public.app_current_user_id()
TO kistisheba_app,
   kistisheba_admin,
   kistisheba_migrator;


-- =====================================================
-- 11. FINAL SECURITY OWNERSHIP CHECK
-- =====================================================

DO $$
DECLARE
    v_owner TEXT;
BEGIN

    SELECT r.rolname
    INTO v_owner

    FROM pg_proc p

    INNER JOIN pg_roles r
        ON r.oid = p.proowner

    WHERE p.oid =
        'public.app_context_is_valid()'::regprocedure;


    IF v_owner <> 'kistisheba_migrator_login' THEN

        RAISE EXCEPTION
            'Invalid security function owner.';

    END IF;


    IF NOT EXISTS (
        SELECT 1
        FROM pg_class c

        INNER JOIN pg_namespace n
            ON n.oid = c.relnamespace

        INNER JOIN pg_roles r
            ON r.oid = c.relowner

        WHERE n.nspname = 'app_private'
          AND c.relname = 'context_secrets'
          AND r.rolname = 'kistisheba_migrator_login'
    ) THEN

        RAISE EXCEPTION
            'Invalid context secret table owner.';

    END IF;

END;
$$;


COMMIT;
