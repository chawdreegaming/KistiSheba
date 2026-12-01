
BEGIN;

-- ==========================================
-- 1. PREVENT DUPLICATE STOCK DEDUCTION
-- ==========================================

-- One installment sale can deduct stock for a
-- particular product only once.

CREATE UNIQUE INDEX IF NOT EXISTS
stock_movements_installment_sale_once_idx
ON public.stock_movements (
    showroom_id,
    reference_id,
    product_id
)
WHERE movement_type = 'sale'
  AND reference_type = 'installment_sale'
  AND reference_id IS NOT NULL;


-- ==========================================
-- 2. CONTROLLED STOCK DEDUCTION FUNCTION
-- ==========================================

CREATE OR REPLACE FUNCTION public.deduct_stock_for_sale(
    p_product_id UUID,
    p_showroom_id UUID,
    p_quantity INTEGER,
    p_sale_id UUID
)
RETURNS TABLE (
    product_id UUID,
    quantity_before INTEGER,
    quantity_after INTEGER
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID;
    v_role TEXT;
    v_stock INTEGER;
    v_product_name TEXT;
    v_existing_movement UUID;
BEGIN

    -- --------------------------------------
    -- A. Validate signed authentication context
    -- --------------------------------------

    IF NOT public.app_context_is_valid() THEN
        RAISE EXCEPTION 'Invalid authentication context.';
    END IF;

    v_user_id := NULLIF(
        current_setting('app.current_user_id', TRUE),
        ''
    )::UUID;

    v_role := public.app_current_role();


    -- --------------------------------------
    -- B. Validate showroom
    -- --------------------------------------

    IF p_showroom_id IS DISTINCT FROM
       public.app_current_showroom_id() THEN

        RAISE EXCEPTION 'Showroom access denied.';
    END IF;


    -- --------------------------------------
    -- C. Validate quantity and IDs
    -- --------------------------------------

    IF p_product_id IS NULL
       OR p_sale_id IS NULL
       OR p_showroom_id IS NULL THEN

        RAISE EXCEPTION 'Required stock deduction information is missing.';
    END IF;

    IF p_quantity IS NULL OR p_quantity <= 0 THEN
        RAISE EXCEPTION 'Invalid stock quantity.';
    END IF;


    -- --------------------------------------
    -- D. Verify user role and permission
    -- --------------------------------------

    IF v_role = 'staff' THEN

        IF NOT EXISTS (
            SELECT 1
            FROM public.staff_permissions sp
            WHERE sp.showroom_id = p_showroom_id
              AND sp.staff_user_id = v_user_id
              AND sp.can_sell_products = TRUE
        ) THEN

            RAISE EXCEPTION
                'You do not have permission to sell products.';

        END IF;

    ELSIF v_role <> 'owner' THEN

        RAISE EXCEPTION
            'Only showroom owners or authorized staff can sell.';

    END IF;


    -- --------------------------------------
    -- E. Verify sale belongs to showroom
    -- --------------------------------------

    IF NOT EXISTS (
        SELECT 1
        FROM public.installment_sales s
        WHERE s.id = p_sale_id
          AND s.showroom_id = p_showroom_id
          AND s.created_by = v_user_id
    ) THEN

        RAISE EXCEPTION
            'Sale not found or sale access denied.';

    END IF;


    -- --------------------------------------
    -- F. Lock product row
    -- --------------------------------------

    SELECT
        ip.stock_quantity,
        ip.product_name

    INTO
        v_stock,
        v_product_name

    FROM public.inventory_products ip

    WHERE ip.id = p_product_id
      AND ip.showroom_id = p_showroom_id
      AND ip.product_status = 'active'

    FOR UPDATE;


    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Product not found or inactive.';
    END IF;


    -- --------------------------------------
    -- G. Prevent repeated deduction
    -- --------------------------------------

    SELECT sm.id

    INTO v_existing_movement

    FROM public.stock_movements sm

    WHERE sm.showroom_id = p_showroom_id
      AND sm.product_id = p_product_id
      AND sm.reference_type = 'installment_sale'
      AND sm.reference_id = p_sale_id
      AND sm.movement_type = 'sale'

    LIMIT 1;


    IF v_existing_movement IS NOT NULL THEN

        RAISE EXCEPTION
            'Stock has already been deducted for this sale and product.';

    END IF;


    -- --------------------------------------
    -- H. Verify available stock
    -- --------------------------------------

    IF v_stock < p_quantity THEN

        RAISE EXCEPTION
            'Insufficient stock. Available: %',
            v_stock;

    END IF;


    -- --------------------------------------
    -- I. Deduct stock
    -- --------------------------------------

    UPDATE public.inventory_products

    SET
        stock_quantity = stock_quantity - p_quantity,
        updated_by = v_user_id

    WHERE id = p_product_id
      AND showroom_id = p_showroom_id

    RETURNING stock_quantity
    INTO quantity_after;


    quantity_before := v_stock;
    product_id := p_product_id;


    -- --------------------------------------
    -- J. Record stock movement
    -- --------------------------------------

    INSERT INTO public.stock_movements (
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
    VALUES (
        p_showroom_id,
        p_product_id,
        'sale',
        -p_quantity,
        quantity_before,
        quantity_after,
        'Stock deducted for installment sale',
        'installment_sale',
        p_sale_id,
        v_user_id
    );


    RETURN NEXT;

END;
$$;


-- ==========================================
-- 3. FUNCTION EXECUTION PERMISSIONS
-- ==========================================

REVOKE ALL ON FUNCTION public.deduct_stock_for_sale(
    UUID,
    UUID,
    INTEGER,
    UUID
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.deduct_stock_for_sale(
    UUID,
    UUID,
    INTEGER,
    UUID
) TO kistisheba_app;


-- ==========================================
-- 4. SECURE FUNCTION OWNERSHIP ASSUMPTION
-- ==========================================

-- This migration must be executed by the dedicated
-- migration login that owns the affected tables.
-- The function uses SECURITY DEFINER so the app role
-- cannot directly modify owner-managed stock fields.
--
-- FORCE RLS is removed only for these two tables so
-- the table-owning function can perform its controlled
-- operation. The application login remains subject to
-- the existing RLS policies.

ALTER TABLE public.inventory_products
NO FORCE ROW LEVEL SECURITY;

ALTER TABLE public.stock_movements
NO FORCE ROW LEVEL SECURITY;


COMMIT;
