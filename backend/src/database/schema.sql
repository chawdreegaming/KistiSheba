
-- =====================================================
-- KISTISHEBA DATABASE SCHEMA
-- Phase 1: Tenants, Users, Memberships and Branches
-- PostgreSQL
-- =====================================================

BEGIN;

-- =====================================================
-- 1. TENANTS
-- Each showroom/business is a separate tenant.
-- =====================================================

CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    name VARCHAR(180) NOT NULL,

    slug VARCHAR(100) NOT NULL UNIQUE,

    logo_url TEXT,

    phone VARCHAR(25),

    email VARCHAR(255),

    address TEXT,

    business_type VARCHAR(100),

    status VARCHAR(20) NOT NULL DEFAULT 'pending'
        CHECK (status IN (
            'pending',
            'active',
            'suspended',
            'closed'
        )),

    timezone VARCHAR(60) NOT NULL DEFAULT 'Asia/Dhaka',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT tenants_slug_format
        CHECK (slug ~ '^[a-z0-9-]{3,100}$')
);

-- =====================================================
-- 2. USERS
-- One global account can belong to multiple tenants.
-- =====================================================

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    full_name VARCHAR(180) NOT NULL,

    email VARCHAR(255),

    phone VARCHAR(25) NOT NULL UNIQUE,

    password_hash TEXT NOT NULL,

    profile_image_url TEXT,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN (
            'active',
            'inactive',
            'blocked'
        )),

    email_verified_at TIMESTAMPTZ,

    phone_verified_at TIMESTAMPTZ,

    last_login_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS
    users_email_unique_lower_idx
ON users (LOWER(email))
WHERE email IS NOT NULL;

-- =====================================================
-- 3. TENANT MEMBERSHIPS
-- Defines a user's role inside a showroom.
-- =====================================================

CREATE TABLE IF NOT EXISTS tenant_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL
        REFERENCES tenants(id)
        ON DELETE RESTRICT,

    user_id UUID NOT NULL
        REFERENCES users(id)
        ON DELETE RESTRICT,

    role VARCHAR(30) NOT NULL
        CHECK (role IN (
            'owner',
            'manager',
            'accountant',
            'sales_staff',
            'collector',
            'viewer'
        )),

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN (
            'invited',
            'active',
            'suspended',
            'removed'
        )),

    joined_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (tenant_id, user_id)
);

CREATE INDEX IF NOT EXISTS
    tenant_memberships_user_idx
ON tenant_memberships(user_id);

CREATE INDEX IF NOT EXISTS
    tenant_memberships_tenant_role_idx
ON tenant_memberships(tenant_id, role);

-- =====================================================
-- 4. BRANCHES
-- A tenant may operate multiple showroom branches.
-- =====================================================

CREATE TABLE IF NOT EXISTS branches (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    tenant_id UUID NOT NULL
        REFERENCES tenants(id)
        ON DELETE RESTRICT,

    name VARCHAR(180) NOT NULL,

    branch_code VARCHAR(50) NOT NULL,

    phone VARCHAR(25),

    address TEXT,

    city VARCHAR(100),

    district VARCHAR(100),

    is_main BOOLEAN NOT NULL DEFAULT FALSE,

    status VARCHAR(20) NOT NULL DEFAULT 'active'
        CHECK (status IN (
            'active',
            'inactive'
        )),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (tenant_id, branch_code)
);

CREATE INDEX IF NOT EXISTS
    branches_tenant_idx
ON branches(tenant_id);

CREATE UNIQUE INDEX IF NOT EXISTS
    branches_one_main_per_tenant_idx
ON branches(tenant_id)
WHERE is_main = TRUE;

COMMIT;
