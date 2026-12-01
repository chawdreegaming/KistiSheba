BEGIN;

-- =====================================================
-- KISTISHEBA
-- MIGRATION 015: TEMPORARY PASSWORD WITHOUT EXPIRY
-- =====================================================

-- Temporary passwords must remain valid until
-- the user's first successful login.
--
-- Therefore expires_at must allow NULL.

ALTER TABLE public.temporary_password_resets
ALTER COLUMN expires_at DROP NOT NULL;


-- =====================================================
-- EXPLICIT EXPIRY VALIDATION
-- =====================================================

-- NULL means no time-based expiry.
-- A non-NULL expiry must be later than creation time.

ALTER TABLE public.temporary_password_resets
DROP CONSTRAINT IF EXISTS temporary_password_expiry_check;

ALTER TABLE public.temporary_password_resets
ADD CONSTRAINT temporary_password_expiry_check
CHECK (
    expires_at IS NULL
    OR expires_at > created_at
);


-- =====================================================
-- INDEX
-- =====================================================

-- Keep the existing expiry index.
-- PostgreSQL supports NULL values in this index.


-- =====================================================
-- COMPLETE
-- =====================================================

COMMIT;
