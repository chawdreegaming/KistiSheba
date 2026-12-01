
BEGIN;

-- ==========================================
-- 1. REMOVE GENERAL APP UPDATE PRIVILEGE
-- ==========================================

-- Remove table-level UPDATE permission.
-- We will grant only the columns needed by the app.
REVOKE UPDATE
ON public.inventory_products
FROM kistisheba_app;

-- Allow the app to update only stock-related columns.
GRANT UPDATE (
    stock_quantity,
    updated_by,
    updated_at
)
ON public.inventory_products
TO kistisheba_app;


-- ==========================================
-- 2. STOCK UPDATE POLICY
-- ==========================================

DROP POLICY IF EXISTS inventory_products_stock_update_policy
ON public.inventory_products;

CREATE POLICY inventory_products_stock_update_policy
ON public.inventory_products
FOR UPDATE
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM public.staff_permissions sp
                WHERE sp.showroom_id = inventory_products.showroom_id
                  AND sp.staff_user_id = NULLIF(
                      current_setting('app.current_user_id', TRUE), ''
                  )::uuid
                  AND sp.can_sell_products = TRUE
            )
        )
    )
)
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
                WHERE sp.showroom_id = inventory_products.showroom_id
                  AND sp.staff_user_id = NULLIF(
                      current_setting('app.current_user_id', TRUE), ''
                  )::uuid
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 3. STOCK MOVEMENT INSERT POLICY
-- ==========================================

DROP POLICY IF EXISTS stock_movements_sales_insert_policy
ON public.stock_movements;

CREATE POLICY stock_movements_sales_insert_policy
ON public.stock_movements
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND movement_type = 'sale'
    AND quantity_change < 0
    AND reference_type = 'installment_sale'
    AND EXISTS (
        SELECT 1
        FROM public.installment_sales s
        WHERE s.id = stock_movements.reference_id
          AND s.showroom_id = stock_movements.showroom_id
    )
    AND (
        public.app_current_role() = 'owner'
        OR (
            public.app_current_role() = 'staff'
            AND EXISTS (
                SELECT 1
                FROM public.staff_permissions sp
                WHERE sp.showroom_id = stock_movements.showroom_id
                  AND sp.staff_user_id = NULLIF(
                      current_setting('app.current_user_id', TRUE), ''
                  )::uuid
                  AND sp.can_sell_products = TRUE
            )
        )
    )
);


-- ==========================================
-- 4. COLUMN PRIVILEGES FOR STOCK HISTORY
-- ==========================================

GRANT INSERT (
    showroom_id,
    product_id,
    movement_type,
    quantity_change,
    quantity_before,
    quantity_after,
    reason,
    reference_type,
    reference_id,
    performed_by
)
ON public.stock_movements
TO kistisheba_app;


COMMIT;
