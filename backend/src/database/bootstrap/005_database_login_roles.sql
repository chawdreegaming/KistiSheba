
-- ==========================================
-- KISTISHEBA DATABASE LOGIN ROLES
-- Run as PostgreSQL administrator.
-- Do NOT run through migration runner.
-- ==========================================

BEGIN;

-- ==========================================
-- 1. APPLICATION LOGIN
-- ==========================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_app_login'
    ) THEN
        CREATE ROLE kistisheba_app_login
            LOGIN
            INHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS
            CONNECTION LIMIT 20;
    END IF;
END;
$$;

-- ==========================================
-- 2. SUPER ADMIN LOGIN
-- ==========================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_admin_login'
    ) THEN
        CREATE ROLE kistisheba_admin_login
            LOGIN
            INHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS
            CONNECTION LIMIT 5;
    END IF;
END;
$$;

-- ==========================================
-- 3. MIGRATION LOGIN
-- ==========================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_migrator_login'
    ) THEN
        CREATE ROLE kistisheba_migrator_login
            LOGIN
            INHERIT
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS
            CONNECTION LIMIT 2;
    END IF;
END;
$$;

-- ==========================================
-- 4. CONNECT LOGIN ROLES TO GROUP ROLES
-- ==========================================

GRANT kistisheba_app
TO kistisheba_app_login;

GRANT kistisheba_admin
TO kistisheba_admin_login;

GRANT kistisheba_migrator
TO kistisheba_migrator_login;

-- ==========================================
-- 5. VERIFY ROLE MEMBERSHIPS
-- ==========================================

DO $$
BEGIN
    IF NOT pg_has_role(
        'kistisheba_app_login',
        'kistisheba_app',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION 'Application role membership failed.';
    END IF;

    IF NOT pg_has_role(
        'kistisheba_admin_login',
        'kistisheba_admin',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION 'Admin role membership failed.';
    END IF;

    IF NOT pg_has_role(
        'kistisheba_migrator_login',
        'kistisheba_migrator',
        'MEMBER'
    ) THEN
        RAISE EXCEPTION 'Migration role membership failed.';
    END IF;
END;
$$;

COMMIT;
