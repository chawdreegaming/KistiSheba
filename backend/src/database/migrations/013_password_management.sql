
BEGIN;

-- =====================================================
-- KISTISHEBA PASSWORD MANAGEMENT
-- Migration 013
-- =====================================================

-- 1. Add authentication version.
-- Incrementing this value invalidates old login tokens.

ALTER TABLE public.users
ADD COLUMN IF NOT EXISTS auth_version INTEGER
NOT NULL DEFAULT 1;

-- 2. Temporary password records.
-- Only password hashes are stored, never plain passwords.

CREATE TABLE IF NOT EXISTS public.temporary_password_resets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID NOT NULL,

    showroom_id UUID,

    created_by UUID NOT NULL,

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

    CONSTRAINT temporary_password_expiry_check
        CHECK (expires_at > created_at),

    CONSTRAINT temporary_password_user_fk
        FOREIGN KEY (user_id)
        REFERENCES public.users(id)
        ON DELETE RESTRICT,

    CONSTRAINT temporary_password_creator_fk
        FOREIGN KEY (created_by)
        REFERENCES public.users(id)
        ON DELETE RESTRICT
);

-- 3. Indexes.

CREATE INDEX IF NOT EXISTS
temporary_password_user_idx
ON public.temporary_password_resets(
    user_id,
    created_at DESC
);

CREATE INDEX IF NOT EXISTS
temporary_password_expiry_idx
ON public.temporary_password_resets(
    expires_at
);

CREATE INDEX IF NOT EXISTS
temporary_password_status_idx
ON public.temporary_password_resets(
    status,
    expires_at
);

-- 4. Enable Row Level Security.

ALTER TABLE public.temporary_password_resets
ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.temporary_password_resets
FORCE ROW LEVEL SECURITY;

-- 5. Application role receives no direct access.
-- Password reset operations will be implemented
-- through controlled database functions.

REVOKE ALL ON TABLE public.temporary_password_resets
FROM PUBLIC;

REVOKE ALL ON TABLE public.temporary_password_resets
FROM kistisheba_app;

REVOKE ALL ON TABLE public.temporary_password_resets
FROM kistisheba_admin;

-- Migration role retains management access.

GRANT ALL PRIVILEGES
ON TABLE public.temporary_password_resets
TO kistisheba_migrator;

-- 6. Restrict direct auth_version changes.
-- Application code will update it only through
-- controlled password-management operations.

COMMIT;
