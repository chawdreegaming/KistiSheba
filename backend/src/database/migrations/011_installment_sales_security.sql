
BEGIN;

-- ==========================================
-- 1. CUSTOMER ACCOUNT VALIDATION
-- ==========================================

CREATE OR REPLACE FUNCTION public.validate_installment_sale_customer()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    customer_type TEXT;
BEGIN
    SELECT account_type
    INTO customer_type
    FROM users
    WHERE id = NEW.customer_user_id
      AND showroom_id = NEW.showroom_id;

    IF customer_type IS DISTINCT FROM 'customer' THEN
        RAISE EXCEPTION 'Installment sale requires a valid customer account.';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS installment_sale_customer_validation
ON installment_sales;

CREATE TRIGGER installment_sale_customer_validation
BEFORE INSERT OR UPDATE OF customer_user_id, showroom_id
ON installment_sales
FOR EACH ROW
EXECUTE FUNCTION public.validate_installment_sale_customer();


-- ==========================================
-- 2. PAYMENT SCHEDULE TENANT VALIDATION
-- ==========================================

ALTER TABLE installment_payments
DROP CONSTRAINT IF EXISTS installment_payments_schedule_fk;

ALTER TABLE installment_payments
ADD CONSTRAINT installment_payments_schedule_tenant_fk
FOREIGN KEY (schedule_id, showroom_id)
REFERENCES installment_schedule(id, showroom_id)
ON DELETE RESTRICT;

ALTER TABLE installment_schedule
ADD CONSTRAINT installment_schedule_id_showroom_unique
UNIQUE (id, showroom_id);


-- ==========================================
-- 3. PAYMENT IDEMPOTENCY TENANT VALIDATION
-- ==========================================

ALTER TABLE payment_idempotency
DROP CONSTRAINT IF EXISTS payment_idempotency_payment_fk;

ALTER TABLE payment_idempotency
ADD CONSTRAINT payment_idempotency_payment_tenant_fk
FOREIGN KEY (payment_id, showroom_id)
REFERENCES installment_payments(id, showroom_id)
ON DELETE RESTRICT;

ALTER TABLE installment_payments
ADD CONSTRAINT installment_payments_id_showroom_unique
UNIQUE (id, showroom_id);


-- ==========================================
-- 4. SALES INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_sales_insert_policy
ON installment_sales;

CREATE POLICY installment_sales_insert_policy
ON installment_sales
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
                FROM staff_permissions sp
                WHERE sp.showroom_id = installment_sales.showroom_id
                  AND sp.staff_user_id = (
                      SELECT NULLIF(
                          current_setting('app.current_user_id', TRUE),
                          ''
                      )::uuid
                  )
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 5. SALE ITEM INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_sale_items_insert_policy
ON installment_sale_items;

CREATE POLICY installment_sale_items_insert_policy
ON installment_sale_items
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND EXISTS (
        SELECT 1
        FROM installment_sales s
        WHERE s.id = installment_sale_items.sale_id
          AND s.showroom_id = installment_sale_items.showroom_id
    )
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM staff_permissions sp
                WHERE sp.showroom_id = installment_sale_items.showroom_id
                  AND sp.staff_user_id = (
                      SELECT NULLIF(
                          current_setting('app.current_user_id', TRUE),
                          ''
                      )::uuid
                  )
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 6. INSTALLMENT SCHEDULE INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_schedule_insert_policy
ON installment_schedule;

CREATE POLICY installment_schedule_insert_policy
ON installment_schedule
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND EXISTS (
        SELECT 1
        FROM installment_sales s
        WHERE s.id = installment_schedule.sale_id
          AND s.showroom_id = installment_schedule.showroom_id
    )
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM staff_permissions sp
                WHERE sp.showroom_id = installment_schedule.showroom_id
                  AND sp.staff_user_id = (
                      SELECT NULLIF(
                          current_setting('app.current_user_id', TRUE),
                          ''
                      )::uuid
                  )
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 7. PAYMENT INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_payments_insert_policy
ON installment_payments;

CREATE POLICY installment_payments_insert_policy
ON installment_payments
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND (
        (
            public.app_current_role() = 'owner'
        )
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM staff_permissions sp
                WHERE sp.showroom_id = installment_payments.showroom_id
                  AND sp.staff_user_id = (
                      SELECT NULLIF(
                          current_setting('app.current_user_id', TRUE),
                          ''
                      )::uuid
                  )
                  AND sp.can_collect_installments = TRUE
            )
        )
    )
);


-- ==========================================
-- 8. SALE HISTORY INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS installment_sale_history_insert_policy
ON installment_sale_history;

CREATE POLICY installment_sale_history_insert_policy
ON installment_sale_history
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND actor_user_id = (
        SELECT NULLIF(
            current_setting('app.current_user_id', TRUE),
            ''
        )::uuid
    )
);


-- ==========================================
-- 9. PAYMENT IDEMPOTENCY ACCESS
-- ==========================================

DROP POLICY IF EXISTS payment_idempotency_tenant_policy
ON payment_idempotency;

CREATE POLICY payment_idempotency_tenant_policy
ON payment_idempotency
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


-- ==========================================
-- 10. CUSTOMER ACCOUNT COMPOSITE VALIDATION
-- ==========================================

ALTER TABLE installment_sales
ADD CONSTRAINT installment_sales_customer_tenant_fk
FOREIGN KEY (customer_user_id, showroom_id)
REFERENCES users(id, showroom_id)
ON DELETE RESTRICT;


COMMIT;
