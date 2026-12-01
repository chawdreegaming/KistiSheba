
BEGIN;

-- ==========================================
-- 1. VALIDATE CUSTOMER ACCOUNT TYPE
-- ==========================================

CREATE OR REPLACE FUNCTION public.validate_installment_sale_customer()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    v_account_type TEXT;
BEGIN
    SELECT account_type
    INTO v_account_type
    FROM public.users
    WHERE id = NEW.customer_user_id
      AND showroom_id = NEW.showroom_id;

    IF v_account_type IS DISTINCT FROM 'customer' THEN
        RAISE EXCEPTION 'A valid customer account is required.';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS installment_sale_customer_validation
ON public.installment_sales;

CREATE TRIGGER installment_sale_customer_validation
BEFORE INSERT OR UPDATE OF customer_user_id, showroom_id
ON public.installment_sales
FOR EACH ROW
EXECUTE FUNCTION public.validate_installment_sale_customer();


-- ==========================================
-- 2. COMPOSITE UNIQUE CONSTRAINTS
-- ==========================================

ALTER TABLE public.installment_schedule
ADD CONSTRAINT installment_schedule_id_showroom_unique
UNIQUE (id, showroom_id);

ALTER TABLE public.installment_payments
ADD CONSTRAINT installment_payments_id_showroom_unique
UNIQUE (id, showroom_id);


-- ==========================================
-- 3. PAYMENT SCHEDULE TENANT FOREIGN KEY
-- ==========================================

ALTER TABLE public.installment_payments
DROP CONSTRAINT IF EXISTS installment_payments_schedule_fk;

ALTER TABLE public.installment_payments
ADD CONSTRAINT installment_payments_schedule_tenant_fk
FOREIGN KEY (schedule_id, showroom_id)
REFERENCES public.installment_schedule(id, showroom_id)
ON DELETE RESTRICT;


-- ==========================================
-- 4. PAYMENT IDEMPOTENCY TENANT FOREIGN KEY
-- ==========================================

ALTER TABLE public.payment_idempotency
DROP CONSTRAINT IF EXISTS payment_idempotency_payment_fk;

ALTER TABLE public.payment_idempotency
ADD CONSTRAINT payment_idempotency_payment_tenant_fk
FOREIGN KEY (payment_id, showroom_id)
REFERENCES public.installment_payments(id, showroom_id)
ON DELETE RESTRICT;


-- ==========================================
-- 5. SALE INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_sales_insert_policy
ON public.installment_sales;

CREATE POLICY installment_sales_insert_policy
ON public.installment_sales
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM public.staff_permissions sp
                WHERE sp.showroom_id = installment_sales.showroom_id
                  AND sp.staff_user_id = NULLIF(
                      current_setting('app.current_user_id', TRUE),
                      ''
                  )::uuid
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 6. SALE ITEMS INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_sale_items_insert_policy
ON public.installment_sale_items;

CREATE POLICY installment_sale_items_insert_policy
ON public.installment_sale_items
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND EXISTS (
        SELECT 1
        FROM public.installment_sales s
        WHERE s.id = installment_sale_items.sale_id
          AND s.showroom_id = installment_sale_items.showroom_id
    )
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM public.staff_permissions sp
                WHERE sp.showroom_id = installment_sale_items.showroom_id
                  AND sp.staff_user_id = NULLIF(
                      current_setting('app.current_user_id', TRUE),
                      ''
                  )::uuid
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 7. INSTALLMENT SCHEDULE INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_schedule_insert_policy
ON public.installment_schedule;

CREATE POLICY installment_schedule_insert_policy
ON public.installment_schedule
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND EXISTS (
        SELECT 1
        FROM public.installment_sales s
        WHERE s.id = installment_schedule.sale_id
          AND s.showroom_id = installment_schedule.showroom_id
    )
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM public.staff_permissions sp
                WHERE sp.showroom_id = installment_schedule.showroom_id
                  AND sp.staff_user_id = NULLIF(
                      current_setting('app.current_user_id', TRUE),
                      ''
                  )::uuid
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 8. PAYMENT INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_payments_insert_policy
ON public.installment_payments;

CREATE POLICY installment_payments_insert_policy
ON public.installment_payments
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM public.staff_permissions sp
                WHERE sp.showroom_id = installment_payments.showroom_id
                  AND sp.staff_user_id = NULLIF(
                      current_setting('app.current_user_id', TRUE),
                      ''
                  )::uuid
                  AND sp.can_collect_installments = TRUE
            )
        )
    )
);


-- ==========================================
-- 9. SALE HISTORY INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_sale_history_insert_policy
ON public.installment_sale_history;

CREATE POLICY installment_sale_history_insert_policy
ON public.installment_sale_history
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND actor_user_id = NULLIF(
        current_setting('app.current_user_id', TRUE),
        ''
    )::uuid
);


-- ==========================================
-- 10. IDEMPOTENCY TENANT POLICY
-- ==========================================

DROP POLICY IF EXISTS payment_idempotency_tenant_policy
ON public.payment_idempotency;

CREATE POLICY payment_idempotency_tenant_policy
ON public.payment_idempotency
FOR ALL
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
)
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
);


COMMIT;
