
BEGIN;

-- =====================================================
-- 1. PRIVATE SECURITY SCHEMA
-- =====================================================

CREATE SCHEMA IF NOT EXISTS app_private;

REVOKE ALL ON SCHEMA app_private FROM PUBLIC;
REVOKE ALL ON SCHEMA app_private FROM kistisheba_app;
REVOKE ALL ON SCHEMA app_private FROM kistisheba_admin;

-- =====================================================
-- 2. PRIVATE HMAC SECRET STORAGE
-- =====================================================

CREATE TABLE IF NOT EXISTS app_private.context_secrets (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    secret TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT context_secret_min_length
        CHECK (length(secret) >= 32)
);

REVOKE ALL ON TABLE app_private.context_secrets FROM PUBLIC;
REVOKE ALL ON TABLE app_private.context_secrets FROM kistisheba_app;
REVOKE ALL ON TABLE app_private.context_secrets FROM kistisheba_admin;

-- =====================================================
-- 3. VERIFY SIGNED APPLICATION CONTEXT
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
    IF SESSION_USER <> 'kistisheba_app_login' THEN
        RETURN FALSE;
    END IF;

    v_user_id :=
        current_setting('app.current_user_id', TRUE);

    v_showroom_id :=
        current_setting('app.current_showroom_id', TRUE);

    v_role :=
        current_setting('app.current_role', TRUE);

    v_expires_at :=
        current_setting('app.context_expires_at', TRUE);

    v_signature :=
        current_setting('app.context_signature', TRUE);

    IF v_user_id IS NULL
       OR v_showroom_id IS NULL
       OR v_role IS NULL
       OR v_expires_at IS NULL
       OR v_signature IS NULL THEN
        RETURN FALSE;
    END IF;

    IF v_user_id = ''
       OR v_showroom_id = ''
       OR v_role NOT IN ('owner', 'staff', 'customer') THEN
        RETURN FALSE;
    END IF;

    -- Validate UUID formats before using the values.
    IF v_user_id !~*
       '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
       OR v_showroom_id !~*
       '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
        RETURN FALSE;
    END IF;

    IF v_expires_at !~ '^[0-9]{1,12}$'
       OR v_signature !~ '^[0-9a-fA-F]{64}$' THEN
        RETURN FALSE;
    END IF;

    v_exp := v_expires_at::BIGINT;

    -- Context must be valid now and expire within 2 minutes.
    IF to_timestamp(v_exp) <= clock_timestamp()
       OR to_timestamp(v_exp) > clock_timestamp() + INTERVAL '2 minutes' THEN
        RETURN FALSE;
    END IF;

    SELECT secret
      INTO v_secret
      FROM app_private.context_secrets
     WHERE id = 1;

    IF v_secret IS NULL THEN
        RETURN FALSE;
    END IF;

    -- Must match Node.js HMAC payload exactly.
    v_payload :=
        v_user_id || '|' ||
        v_showroom_id || '|' ||
        v_role || '|' ||
        v_expires_at;

    v_expected := public.hmac(
        convert_to(v_payload, 'UTF8'),
        convert_to(v_secret, 'UTF8'),
        'sha256'
    );

    v_received := decode(v_signature, 'hex');

    RETURN v_expected = v_received;

EXCEPTION
    WHEN OTHERS THEN
        RETURN FALSE;
END;
$$;

-- =====================================================
-- 4. SECURE ROLE CONTEXT
-- =====================================================

CREATE OR REPLACE FUNCTION public.app_current_role()
RETURNS TEXT
LANGUAGE plpgsql
VOLATILE
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF SESSION_USER = 'kistisheba_admin_login' THEN
        RETURN 'super_admin';
    END IF;

    IF SESSION_USER = 'kistisheba_migrator_login' THEN
        RETURN 'migration';
    END IF;

    IF SESSION_USER = 'kistisheba_app_login'
       AND public.app_context_is_valid() THEN
        RETURN current_setting('app.current_role', TRUE);
    END IF;

    RETURN NULL;
END;
$$;

-- =====================================================
-- 5. SECURE SHOWROOM CONTEXT
-- Keep UUID return type to match Migration 003.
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
            current_setting('app.current_showroom_id', TRUE),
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
-- 6. SECURE USER CONTEXT
-- Replaces the unverified GUC reader from Migration 003.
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
            current_setting('app.current_user_id', TRUE),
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
-- 7. FUNCTION PERMISSIONS
-- =====================================================

REVOKE ALL ON FUNCTION public.app_context_is_valid()
FROM PUBLIC;

REVOKE ALL ON FUNCTION public.app_current_role()
FROM PUBLIC;

REVOKE ALL ON FUNCTION public.app_current_showroom_id()
FROM PUBLIC;

REVOKE ALL ON FUNCTION public.app_current_user_id()
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.app_context_is_valid()
TO kistisheba_app;

GRANT EXECUTE ON FUNCTION public.app_current_role()
TO kistisheba_app, kistisheba_admin, kistisheba_migrator;

GRANT EXECUTE ON FUNCTION public.app_current_showroom_id()
TO kistisheba_app, kistisheba_admin, kistisheba_migrator;

GRANT EXECUTE ON FUNCTION public.app_current_user_id()
TO kistisheba_app, kistisheba_admin, kistisheba_migrator;

COMMIT;
