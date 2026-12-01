
-- ==========================================
-- KISTISHEBA DATABASE ROLE BOOTSTRAP
-- Run manually as PostgreSQL administrator.
-- Do NOT run through the normal migration runner.
-- ==========================================

BEGIN;

-- ==========================================
-- 1. CREATE THREE NON-LOGIN SECURITY ROLES
-- ==========================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_migrator'
    ) THEN
        CREATE ROLE kistisheba_migrator
            NOLOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_app'
    ) THEN
        CREATE ROLE kistisheba_app
            NOLOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_roles
        WHERE rolname = 'kistisheba_admin'
    ) THEN
        CREATE ROLE kistisheba_admin
            NOLOGIN
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END;
$$;

-- ==========================================
-- 2. DATABASE AND SCHEMA ACCESS
-- ==========================================

GRANT CONNECT ON DATABASE kistisheba
TO kistisheba_migrator,
   kistisheba_app,
   kistisheba_admin;

GRANT USAGE ON SCHEMA public
TO kistisheba_app,
   kistisheba_admin;

GRANT USAGE, CREATE ON SCHEMA public
TO kistisheba_migrator;

-- ==========================================
-- 3. EXISTING TABLE PRIVILEGES
-- ==========================================

-- App role: table access is still restricted by RLS.
GRANT SELECT, INSERT, UPDATE, DELETE
ON ALL TABLES IN SCHEMA public
TO kistisheba_app;

-- Admin role: RLS still applies.
-- This role does not have BYPASSRLS.
GRANT SELECT, INSERT, UPDATE, DELETE
ON ALL TABLES IN SCHEMA public
TO kistisheba_admin;

-- Migration role manages migration-created objects.
GRANT ALL PRIVILEGES
ON ALL TABLES IN SCHEMA public
TO kistisheba_migrator;

-- ==========================================
-- 4. EXISTING SEQUENCE PRIVILEGES
-- ==========================================

GRANT USAGE, SELECT
ON ALL SEQUENCES IN SCHEMA public
TO kistisheba_app,
   kistisheba_admin;

GRANT ALL PRIVILEGES
ON ALL SEQUENCES IN SCHEMA public
TO kistisheba_migrator;

-- ==========================================
-- 5. SECURITY CHECK
-- ==========================================

DO $$
DECLARE
    role_record RECORD;
BEGIN
    FOR role_record IN
        SELECT
            rolname,
            rolsuper,
            rolcreatedb,
            rolcreaterole,
            rolbypassrls
        FROM pg_roles
        WHERE rolname IN (
            'kistisheba_migrator',
            'kistisheba_app',
            'kistisheba_admin'
        )
    LOOP
        IF role_record.rolsuper
           OR role_record.rolcreatedb
           OR role_record.rolcreaterole
           OR role_record.rolbypassrls THEN

            RAISE EXCEPTION
                'Unsafe database privileges detected for role %',
                role_record.rolname;
        END IF;
    END LOOP;
END;
$$;

COMMIT;
