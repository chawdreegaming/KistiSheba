BEGIN;

-- ==========================================
-- 1. INSTALLMENT SALES
-- ==========================================

CREATE TABLE IF NOT EXISTS installment_sales (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    sale_code VARCHAR(40) NOT NULL,

    customer_user_id UUID NOT NULL,

    sale_date DATE NOT NULL DEFAULT CURRENT_DATE,

    subtotal NUMERIC(14,2) NOT NULL DEFAULT 0,
    discount_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
    total_amount NUMERIC(14,2) NOT NULL,

    down_payment NUMERIC(14,2) NOT NULL DEFAULT 0,

    outstanding_amount NUMERIC(14,2) NOT NULL,

    installment_count INTEGER NOT NULL,

    installment_amount NUMERIC(14,2) NOT NULL,

    first_due_date DATE NOT NULL,

    status VARCHAR(20) NOT NULL DEFAULT 'active',

    notes TEXT,

    created_by UUID NOT NULL
        REFERENCES users(id) ON DELETE RESTRICT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT installment_sales_customer_fk
        FOREIGN KEY (customer_user_id, showroom_id)
        REFERENCES users(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT installment_sales_id_showroom_unique
        UNIQUE (id, showroom_id),

    CONSTRAINT installment_sales_code_unique
        UNIQUE (showroom_id, sale_code),

    CONSTRAINT installment_sales_amount_check
        CHECK (
            subtotal >= 0
            AND discount_amount >= 0
            AND total_amount >= 0
            AND down_payment >= 0
            AND outstanding_amount >= 0
            AND discount_amount <= subtotal
            AND total_amount = subtotal - discount_amount
            AND down_payment <= total_amount
        ),

    CONSTRAINT installment_sales_count_check
        CHECK (installment_count >= 1),

    CONSTRAINT installment_sales_installment_check
        CHECK (installment_amount > 0),

    CONSTRAINT installment_sales_status_check
        CHECK (
            status IN (
                'active',
                'completed',
                'cancelled',
                'defaulted'
            )
        )
);

CREATE INDEX IF NOT EXISTS installment_sales_customer_idx
ON installment_sales(showroom_id, customer_user_id, sale_date DESC);

CREATE INDEX IF NOT EXISTS installment_sales_status_idx
ON installment_sales(showroom_id, status, sale_date DESC);


-- ==========================================
-- 2. SALE ITEMS
-- ==========================================

CREATE TABLE IF NOT EXISTS installment_sale_items (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL,

    sale_id UUID NOT NULL,

    product_id UUID NOT NULL,

    product_name VARCHAR(180) NOT NULL,
    brand VARCHAR(120),
    model VARCHAR(150),
    serial_number VARCHAR(150),

    quantity INTEGER NOT NULL DEFAULT 1,

    unit_price NUMERIC(14,2) NOT NULL,

    line_total NUMERIC(14,2) NOT NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT sale_items_sale_fk
        FOREIGN KEY (sale_id, showroom_id)
        REFERENCES installment_sales(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT sale_items_product_fk
        FOREIGN KEY (product_id, showroom_id)
        REFERENCES inventory_products(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT sale_items_quantity_check
        CHECK (quantity > 0),

    CONSTRAINT sale_items_price_check
        CHECK (
            unit_price >= 0
            AND line_total >= 0
            AND line_total = quantity * unit_price
        )
);

CREATE INDEX IF NOT EXISTS sale_items_sale_idx
ON installment_sale_items(showroom_id, sale_id);


-- ==========================================
-- 3. INSTALLMENT SCHEDULE
-- ==========================================

CREATE TABLE IF NOT EXISTS installment_schedule (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL,

    sale_id UUID NOT NULL,

    installment_number INTEGER NOT NULL,

    due_date DATE NOT NULL,

    due_amount NUMERIC(14,2) NOT NULL,

    paid_amount NUMERIC(14,2) NOT NULL DEFAULT 0,

    status VARCHAR(20) NOT NULL DEFAULT 'pending',

    paid_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT installment_schedule_sale_fk
        FOREIGN KEY (sale_id, showroom_id)
        REFERENCES installment_sales(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT installment_schedule_number_unique
        UNIQUE (sale_id, installment_number),

    CONSTRAINT installment_schedule_amount_check
        CHECK (
            due_amount > 0
            AND paid_amount >= 0
            AND paid_amount <= due_amount
        ),

    CONSTRAINT installment_schedule_status_check
        CHECK (
            status IN (
                'pending',
                'partial',
                'paid',
                'overdue',
                'cancelled'
            )
        ),

    CONSTRAINT installment_schedule_number_check
        CHECK (installment_number >= 1)
);

CREATE INDEX IF NOT EXISTS installment_schedule_due_idx
ON installment_schedule(showroom_id, due_date, status);

CREATE INDEX IF NOT EXISTS installment_schedule_sale_idx
ON installment_schedule(showroom_id, sale_id, installment_number);


-- ==========================================
-- 4. PAYMENT RECORDS
-- ==========================================

CREATE TABLE IF NOT EXISTS installment_payments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL,

    sale_id UUID NOT NULL,

    schedule_id UUID,

    receipt_number VARCHAR(50) NOT NULL,

    payment_type VARCHAR(25) NOT NULL,

    amount NUMERIC(14,2) NOT NULL,

    payment_method VARCHAR(30) NOT NULL,

    transaction_reference VARCHAR(150),

    payment_status VARCHAR(20) NOT NULL DEFAULT 'confirmed',

    received_by UUID
        REFERENCES users(id) ON DELETE RESTRICT,

    verified_at TIMESTAMPTZ,

    verified_by UUID
        REFERENCES users(id) ON DELETE RESTRICT,

    notes TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT installment_payments_sale_fk
        FOREIGN KEY (sale_id, showroom_id)
        REFERENCES installment_sales(id, showroom_id)
        ON DELETE RESTRICT,

    CONSTRAINT installment_payments_schedule_fk
        FOREIGN KEY (schedule_id)
        REFERENCES installment_schedule(id)
        ON DELETE RESTRICT,

    CONSTRAINT installment_payments_receipt_unique
        UNIQUE (showroom_id, receipt_number),

    CONSTRAINT installment_payments_amount_check
        CHECK (amount > 0),

    CONSTRAINT installment_payments_type_check
        CHECK (
            payment_type IN (
                'down_payment',
                'installment',
                'extra_payment',
                'adjustment'
            )
        ),

    CONSTRAINT installment_payments_method_check
        CHECK (
            payment_method IN (
                'cash',
                'bank',
                'mobile_wallet',
                'online_gateway',
                'other'
            )
        ),

    CONSTRAINT installment_payments_status_check
        CHECK (
            payment_status IN (
                'pending',
                'confirmed',
                'rejected',
                'refunded'
            )
        )
);

CREATE INDEX IF NOT EXISTS installment_payments_sale_idx
ON installment_payments(showroom_id, sale_id, created_at DESC);

CREATE INDEX IF NOT EXISTS installment_payments_status_idx
ON installment_payments(showroom_id, payment_status, created_at DESC);


-- ==========================================
-- 5. PAYMENT IDEMPOTENCY
-- ==========================================

CREATE TABLE IF NOT EXISTS payment_idempotency (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL
        REFERENCES showrooms(id) ON DELETE RESTRICT,

    idempotency_key VARCHAR(150) NOT NULL,

    payment_id UUID,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT payment_idempotency_unique
        UNIQUE (showroom_id, idempotency_key),

    CONSTRAINT payment_idempotency_payment_fk
        FOREIGN KEY (payment_id)
        REFERENCES installment_payments(id)
        ON DELETE RESTRICT
);


-- ==========================================
-- 6. SALE HISTORY
-- ==========================================

CREATE TABLE IF NOT EXISTS installment_sale_history (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    showroom_id UUID NOT NULL,

    sale_id UUID NOT NULL,

    actor_user_id UUID NOT NULL
        REFERENCES users(id) ON DELETE RESTRICT,

    action VARCHAR(60) NOT NULL,

    old_data JSONB,
    new_data JSONB,

    reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT installment_sale_history_sale_fk
        FOREIGN KEY (sale_id, showroom_id)
        REFERENCES installment_sales(id, showroom_id)
        ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS installment_sale_history_idx
ON installment_sale_history(showroom_id, sale_id, created_at DESC);


-- ==========================================
-- 7. UPDATED AT TRIGGERS
-- ==========================================

DROP TRIGGER IF EXISTS installment_sales_updated_at
ON installment_sales;

CREATE TRIGGER installment_sales_updated_at
BEFORE UPDATE ON installment_sales
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();


DROP TRIGGER IF EXISTS installment_schedule_updated_at
ON installment_schedule;

CREATE TRIGGER installment_schedule_updated_at
BEFORE UPDATE ON installment_schedule
FOR EACH ROW
EXECUTE FUNCTION update_updated_at_column();


-- ==========================================
-- 8. ROW LEVEL SECURITY
-- ==========================================

ALTER TABLE installment_sales ENABLE ROW LEVEL SECURITY;
ALTER TABLE installment_sales FORCE ROW LEVEL SECURITY;

ALTER TABLE installment_sale_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE installment_sale_items FORCE ROW LEVEL SECURITY;

ALTER TABLE installment_schedule ENABLE ROW LEVEL SECURITY;
ALTER TABLE installment_schedule FORCE ROW LEVEL SECURITY;

ALTER TABLE installment_payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE installment_payments FORCE ROW LEVEL SECURITY;

ALTER TABLE payment_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE payment_idempotency FORCE ROW LEVEL SECURITY;

ALTER TABLE installment_sale_history ENABLE ROW LEVEL SECURITY;
ALTER TABLE installment_sale_history FORCE ROW LEVEL SECURITY;


-- Sales: tenant owner and staff can read.
CREATE POLICY installment_sales_select_policy
ON installment_sales
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);


-- Sale items: tenant owner and staff can read.
CREATE POLICY installment_sale_items_select_policy
ON installment_sale_items
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);


-- Installment schedules: tenant owner and staff can read.
CREATE POLICY installment_schedule_select_policy
ON installment_schedule
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);


-- Payments: tenant owner and staff can read.
CREATE POLICY installment_payments_select_policy
ON installment_payments
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);


-- Idempotency records: tenant-scoped access.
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


-- Sale history: tenant owner and staff can read.
CREATE POLICY installment_sale_history_select_policy
ON installment_sale_history
FOR SELECT
TO kistisheba_app
USING (
    public.app_context_is_valid()
    AND showroom_id = public.app_current_showroom_id()
    AND public.app_current_role() IN ('owner', 'staff')
);


COMMIT;
