
BEGIN;

CREATE TABLE IF NOT EXISTS product_categories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    name VARCHAR(120) NOT NULL,
    description TEXT,

    is_active BOOLEAN NOT NULL DEFAULT TRUE,

    created_by UUID NOT NULL
        REFERENCES users(id) ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT product_categories_name_unique
        UNIQUE (showroom_id, name),

    CONSTRAINT product_categories_id_showroom_unique
        UNIQUE (id, showroom_id)
);

CREATE TABLE IF NOT EXISTS inventory_products (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    category_id UUID,

    product_name VARCHAR(180) NOT NULL,
    brand VARCHAR(120),
    model VARCHAR(150),

    serial_number VARCHAR(150),

    photo_url TEXT,

    purchase_price NUMERIC(14,2) NOT NULL DEFAULT 0,
    selling_price NUMERIC(14,2) NOT NULL,

    stock_quantity INTEGER NOT NULL DEFAULT 0,

    warranty_months INTEGER NOT NULL DEFAULT 0,

    product_status VARCHAR(20) NOT NULL DEFAULT 'active',

    description TEXT,

    created_by UUID NOT NULL
        REFERENCES users(id) ON DELETE RESTRICT,

    updated_by UUID
        REFERENCES users(id) ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT inventory_products_category_fk
        FOREIGN KEY (category_id, showroom_id)
        REFERENCES product_categories(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT inventory_products_id_showroom_unique
        UNIQUE (id, showroom_id),

    CONSTRAINT inventory_products_purchase_price_check
        CHECK (purchase_price >= 0),

    CONSTRAINT inventory_products_selling_price_check
        CHECK (selling_price >= 0),

    CONSTRAINT inventory_products_quantity_check
        CHECK (stock_quantity >= 0),

    CONSTRAINT inventory_products_warranty_check
        CHECK (warranty_months >= 0),

    CONSTRAINT inventory_products_status_check
        CHECK (
            product_status IN (
                'active',
                'inactive',
                'discontinued'
            )
        )
);

CREATE UNIQUE INDEX IF NOT EXISTS inventory_products_serial_unique
ON inventory_products(showroom_id, serial_number)
WHERE serial_number IS NOT NULL
  AND serial_number <> '';

CREATE INDEX IF NOT EXISTS inventory_products_showroom_idx
ON inventory_products(showroom_id);

CREATE INDEX IF NOT EXISTS inventory_products_category_idx
ON inventory_products(showroom_id, category_id);

CREATE INDEX IF NOT EXISTS inventory_products_name_idx
ON inventory_products(showroom_id, product_name);

CREATE TABLE IF NOT EXISTS stock_movements (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    product_id UUID NOT NULL,

    movement_type VARCHAR(30) NOT NULL,

    quantity_change INTEGER NOT NULL,

    quantity_before INTEGER NOT NULL,
    quantity_after INTEGER NOT NULL,

    reason TEXT,

    reference_type VARCHAR(40),
    reference_id UUID,

    performed_by UUID NOT NULL
        REFERENCES users(id) ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT stock_movements_product_fk
        FOREIGN KEY (product_id, showroom_id)
        REFERENCES inventory_products(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT stock_movements_type_check
        CHECK (
            movement_type IN (
                'opening_stock',
                'stock_in',
                'stock_adjustment',
                'sale',
                'sale_return',
                'damage',
                'correction'
            )
        ),

    CONSTRAINT stock_movements_quantity_check
        CHECK (
            quantity_before >= 0
            AND quantity_after >= 0
        ),

    CONSTRAINT stock_movements_change_check
        CHECK (
            quantity_after =
            quantity_before + quantity_change
        )
);

CREATE INDEX IF NOT EXISTS stock_movements_product_history_idx
ON stock_movements(showroom_id, product_id, created_at DESC);

CREATE INDEX IF NOT EXISTS stock_movements_showroom_history_idx
ON stock_movements(showroom_id, created_at DESC);

-- Updated timestamp triggers
DROP TRIGGER IF EXISTS product_categories_updated_at
ON product_categories;

CREATE TRIGGER product_categories_updated_at
BEFORE UPDATE ON product_categories
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

DROP TRIGGER IF EXISTS inventory_products_updated_at
ON inventory_products;

CREATE TRIGGER inventory_products_updated_at
BEFORE UPDATE ON inventory_products
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();

-- Row Level Security
ALTER TABLE product_categories ENABLE ROW LEVEL SECURITY;
ALTER TABLE product_categories FORCE ROW LEVEL SECURITY;

ALTER TABLE inventory_products ENABLE ROW LEVEL SECURITY;
ALTER TABLE inventory_products FORCE ROW LEVEL SECURITY;

ALTER TABLE stock_movements ENABLE ROW LEVEL SECURITY;
ALTER TABLE stock_movements FORCE ROW LEVEL SECURITY;

-- Categories: showroom owner and authorized staff can read.
DROP POLICY IF EXISTS product_categories_select_policy
ON product_categories;

CREATE POLICY product_categories_select_policy
ON product_categories
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);

-- Only owner can manage categories.
DROP POLICY IF EXISTS product_categories_owner_manage_policy
ON product_categories;

CREATE POLICY product_categories_owner_manage_policy
ON product_categories
FOR ALL
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() = 'owner'
)
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() = 'owner'
);

-- Products: owner and staff can read their showroom stock.
DROP POLICY IF EXISTS inventory_products_select_policy
ON inventory_products;

CREATE POLICY inventory_products_select_policy
ON inventory_products
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);

-- Only owner can directly insert, update or delete products.
-- Sale stock deduction will be handled by a controlled service.
DROP POLICY IF EXISTS inventory_products_owner_manage_policy
ON inventory_products;

CREATE POLICY inventory_products_owner_manage_policy
ON inventory_products
FOR ALL
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() = 'owner'
)
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() = 'owner'
);

-- Stock movement history: owner and staff can read.
DROP POLICY IF EXISTS stock_movements_select_policy
ON stock_movements;

CREATE POLICY stock_movements_select_policy
ON stock_movements
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);

-- Only owner can directly create stock movements.
-- Sales and returns need separately controlled database operations.
DROP POLICY IF EXISTS stock_movements_owner_insert_policy
ON stock_movements;

CREATE POLICY stock_movements_owner_insert_policy
ON stock_movements
FOR INSERT
TO kistisheba_app
WITH CHECK (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() = 'owner'
);

COMMIT;
