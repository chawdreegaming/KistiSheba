BEGIN;

-- ==========================================
-- 1. CONTROLLED STOCK DEDUCTION FUNCTION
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
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_user_id UUID;
    v_role TEXT;
    v_stock INTEGER;
    v_product_name TEXT;
BEGIN
    -- Validate signed tenant context.
    IF NOT public.app_context_is_valid() THEN
        RAISE EXCEPTION 'Invalid authentication context.';
    END IF;

    v_user_id := NULLIF(
        current_setting('app.current_user_id', TRUE), ''
    )::UUID;

    v_role := public.app_current_role();

    IF p_showroom_id IS DISTINCT FROM
       public.app_current_showroom_id() THEN
        RAISE EXCEPTION 'Showroom access denied.';
    END IF;

    IF p_quantity IS NULL OR p_quantity <= 0 THEN
        RAISE EXCEPTION 'Invalid stock quantity.';
    END IF;

    -- Check sale belongs to the same showroom.
    IF NOT EXISTS (
        SELECT 1
        FROM public.installment_sales s
        WHERE s.id = p_sale_id
          AND s.showroom_id = p_showroom_id
    ) THEN
        RAISE EXCEPTION 'Sale not found in this showroom.';
    END IF;

    -- Verify owner or authorized staff.
    IF v_role = 'staff' THEN
        IF NOT EXISTS (
            SELECT 1
            FROM public.staff_permissions sp
            WHERE sp.showroom_id = p_showroom_id
              AND sp.staff_user_id = v_user_id
              AND sp.can_sell_products = TRUE
        ) THEN
            RAISE EXCEPTION 'You do not have permission to sell products.';
        END IF;
    ELSIF v_role <> 'owner' THEN
        RAISE EXCEPTION 'Only showroom owners or authorized staff can sell.';
    END IF;

    -- Lock the product row to prevent concurrent overselling.
    SELECT stock_quantity, product_name
    INTO v_stock, v_product_name
    FROM public.inventory_products
    WHERE id = p_product_id
      AND showroom_id = p_showroom_id
      AND product_status = 'active'
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Product not found or inactive.';
    END IF;

    IF v_stock < p_quantity THEN
        RAISE EXCEPTION 'Insufficient stock. Available: %', v_stock;
    END IF;

    -- Deduct stock.
    UPDATE public.inventory_products
    SET stock_quantity = stock_quantity - p_quantity,
        updated_by = v_user_id
    WHERE id = p_product_id
      AND showroom_id = p_showroom_id
    RETURNING stock_quantity INTO quantity_after;

    quantity_before := v_stock;
    product_id := p_product_id;

    -- Record stock movement.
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
-- 2. FUNCTION EXECUTION PERMISSION
-- ==========================================

REVOKE ALL ON FUNCTION public.deduct_stock_for_sale(
    UUID, UUID, INTEGER, UUID
) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.deduct_stock_for_sale(
    UUID, UUID, INTEGER, UUID
) TO kistisheba_app;


COMMIT;
