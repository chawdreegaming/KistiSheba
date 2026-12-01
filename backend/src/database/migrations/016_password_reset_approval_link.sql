BEGIN;

-- =====================================================
-- KISTISHEBA
-- MIGRATION 016:
-- LINK PASSWORD RESET APPROVAL WITH TEMPORARY PASSWORD
-- =====================================================

-- A reset request must be linked to the temporary
-- password created after Super Admin approval.

ALTER TABLE public.password_reset_requests
ADD COLUMN IF NOT EXISTS temporary_password_reset_id UUID;


-- A temporary password record can be linked to
-- only one password reset request.

CREATE UNIQUE INDEX IF NOT EXISTS
password_reset_request_temporary_password_unique_idx
ON public.password_reset_requests (
    temporary_password_reset_id
)
WHERE temporary_password_reset_id IS NOT NULL;


-- Add foreign key safely.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname =
            'password_reset_request_temporary_password_fk'
          AND conrelid =
            'public.password_reset_requests'::regclass
    ) THEN

        ALTER TABLE public.password_reset_requests
        ADD CONSTRAINT
        password_reset_request_temporary_password_fk

        FOREIGN KEY (temporary_password_reset_id)
        REFERENCES public.temporary_password_resets(id)
        ON DELETE RESTRICT;

    END IF;
END;
$$;


-- A completed request must have a linked
-- temporary password record.

ALTER TABLE public.password_reset_requests
DROP CONSTRAINT IF EXISTS
password_reset_request_completed_password_check;

ALTER TABLE public.password_reset_requests
ADD CONSTRAINT
password_reset_request_completed_password_check

CHECK (
    status <> 'completed'
    OR temporary_password_reset_id IS NOT NULL
);


-- =====================================================
-- COMPLETE
-- =====================================================

COMMIT;
