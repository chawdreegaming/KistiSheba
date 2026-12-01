
BEGIN;

-- =====================================================
-- KISTISHEBA
-- MIGRATION 017
-- PASSWORD RESET REQUEST LINK SECURITY
-- =====================================================

-- Migration 016 must be applied first.


-- =====================================================
-- 1. LINK TEMPORARY PASSWORD TO RESET REQUEST
-- =====================================================

ALTER TABLE public.temporary_password_resets
ADD COLUMN IF NOT EXISTS password_reset_request_id UUID;


-- One reset request can create only one temporary password.
CREATE UNIQUE INDEX IF NOT EXISTS
temporary_password_reset_request_unique_idx
ON public.temporary_password_resets (
    password_reset_request_id
)
WHERE password_reset_request_id IS NOT NULL;


-- =====================================================
-- 2. ADD FOREIGN KEY
-- =====================================================

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname =
            'temporary_password_reset_request_fk'
          AND conrelid =
            'public.temporary_password_resets'::regclass
    ) THEN

        ALTER TABLE public.temporary_password_resets
        ADD CONSTRAINT
        temporary_password_reset_request_fk
        FOREIGN KEY (password_reset_request_id)
        REFERENCES public.password_reset_requests(id)
        ON DELETE RESTRICT;

    END IF;
END;
$$;


-- =====================================================
-- 3. PURPOSE / REQUEST CONSISTENCY
-- =====================================================

-- Historical password_reset records may not have a
-- request ID because they were created before the
-- approval workflow existed.
--
-- Preserve those historical records.
--
-- New password_reset records must have a request ID.
-- Migration 018 enforces that rule in the INSERT trigger.
--
-- Initial passwords must never have a reset request ID.

ALTER TABLE public.temporary_password_resets
DROP CONSTRAINT IF EXISTS
temporary_password_purpose_request_check;

ALTER TABLE public.temporary_password_resets
ADD CONSTRAINT
temporary_password_purpose_request_check
CHECK (
    purpose <> 'initial_password'
    OR password_reset_request_id IS NULL
)
NOT VALID;


-- =====================================================
-- 4. LOOKUP INDEX
-- =====================================================

CREATE INDEX IF NOT EXISTS
temporary_password_request_lookup_idx
ON public.temporary_password_resets (
    password_reset_request_id
);


-- =====================================================
-- COMPLETE
-- =====================================================

COMMIT;
