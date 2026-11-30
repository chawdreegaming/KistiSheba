
-- =====================================================
-- KISTISHEBA
-- MIGRATION 002: PRODUCT CATALOG AND INVENTORY
-- PostgreSQL
-- =====================================================

BEGIN;

-- =====================================================
-- 1. PRODUCT CATEGORIES
-- =====================================================

CREATE TABLE IF NOT EXISTS product_categories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL
        REFERENCES tenants(id)
        ON DELETE RESTRICT,

    name VARCHAR(150) NOT NULL,

    description TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'inactive')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS
    product_categories_tenant_idx
ON product_categories(tenant_id, status);


-- =====================================================
-- 2. PRODUCT BRANDS
-- =====================================================

CREATE TABLE IF NOT EXISTS product_brands (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL
        REFERENCES tenants(id)
        ON DELETE RESTRICT,

    name VARCHAR(150) NOT NULL,

    logo_url TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'inactive')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS
    product_brands_tenant_idx
ON product_brands(tenant_id, status);


-- =====================================================
-- 3. PRODUCTS
-- =====================================================

CREATE TABLE IF NOT EXISTS products (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL
        REFERENCES tenants(id)
        ON DELETE RESTRICT,

    category_id UUID,

    brand_id UUID,

    product_code VARCHAR(100) NOT NULL,

    name VARCHAR(200) NOT NULL,

    description TEXT,

    model_number VARCHAR(100),

    purchase_price NUMERIC(14,2) NOT NULL DEFAULT 0
        CHECK (purchase_price >= 0),

    selling_price NUMERIC(14,2) NOT NULL
        CHECK (selling_price >= 0),

    warranty_months INTEGER NOT NULL DEFAULT 0
        CHECK (warranty_months >= 0),

    track_inventory BOOLEAN NOT NULL DEFAULT TRUE,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN (
            'active',
            'inactive',
            'archived'
        )),

    created_by UUID
        REFERENCES users(id)
        ON DELETE SET NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, product_code),

    CONSTRAINT products_category_tenant_fk
        FOREIGN KEY (tenant_id, category_id)
        REFERENCES product_categories(tenant_id, id),

    CONSTRAINT products_brand_tenant_fk
        FOREIGN KEY (tenant_id, brand_id)
        REFERENCES product_brands(tenant_id, id)
);

CREATE INDEX IF NOT EXISTS
    products_tenant_status_idx
ON products(tenant_id, status);

CREATE INDEX IF NOT EXISTS
    products_tenant_category_idx
ON products(tenant_id, category_id);

CREATE INDEX IF NOT EXISTS
    products_tenant_name_idx
ON products(tenant_id, name);


-- =====================================================
-- 4. PRODUCT IMAGES
-- =====================================================

CREATE TABLE IF NOT EXISTS product_images (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    product_id UUID NOT NULL,

    image_url TEXT NOT NULL,

    alt_text VARCHAR(200),

    display_order INTEGER NOT NULL DEFAULT 0,

    is_primary BOOLEAN NOT NULL DEFAULT FALSE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT product_images_product_fk
        FOREIGN KEY (tenant_id, product_id)
        REFERENCES products(tenant_id, id)
        ON DELETE CASCADE,

    UNIQUE (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS
    product_images_product_idx
ON product_images(tenant_id, product_id);

CREATE UNIQUE INDEX IF NOT EXISTS
    product_images_one_primary_idx
ON product_images(tenant_id, product_id)
WHERE is_primary = TRUE;


-- =====================================================
-- 5. BRANCH INVENTORY
-- =====================================================

ALTER TABLE branches
ADD CONSTRAINT branches_id_tenant_unique
UNIQUE (id, tenant_id);

CREATE TABLE IF NOT EXISTS branch_inventory (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL,

    branch_id UUID NOT NULL,

    product_id UUID NOT NULL,

    quantity INTEGER NOT NULL DEFAULT 0
        CHECK (quantity >= 0),

    reserved_quantity INTEGER NOT NULL DEFAULT 0
        CHECK (
            reserved_quantity >= 0
            AND reserved_quantity <= quantity
        ),

    low_stock_threshold INTEGER NOT NULL DEFAULT 0
        CHECK (low_stock_threshold >= 0),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT inventory_branch_fk
        FOREIGN KEY (branch_id, tenant_id)
        REFERENCES branches(id, tenant_id),

    CONSTRAINT inventory_product_fk
        FOREIGN KEY (tenant_id, product_id)
        REFERENCES products(tenant_id, id),

    UNIQUE (tenant_id, branch_id, product_id)
);

CREATE INDEX IF NOT EXISTS
    branch_inventory_product_idx
ON branch_inventory(tenant_id, product_id);

CREATE INDEX IF NOT EXISTS
    branch_inventory_branch_idx
ON branch_inventory(tenant_id, branch_id);

COMMIT;
