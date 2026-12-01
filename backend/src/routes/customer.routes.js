
"use strict";

const express = require("express");

const { authenticateToken } = require("../middleware/auth");
const { requireStaffPermission } = require("../middleware/staff-permissions");
const { withTenantTransaction } = require("../database/tenant-transaction");

const router = express.Router();

router.use(authenticateToken);

// Owner can access directly.
// Staff must have View Customers permission.
router.use(requireStaffPermission("canViewCustomers"));

function normalizeSearch(value) {
  if (typeof value !== "string") {
    return "";
  }

  return value.trim().replace(/\s+/g, " ");
}

function escapeLike(value) {
  return value.replace(/[\\%_]/g, "\\$&");
}

function parseLimit(value) {
  const parsed = Number.parseInt(value, 10);

  if (!Number.isInteger(parsed) || parsed < 1) {
    return 20;
  }

  return Math.min(parsed, 50);
}

function parseOffset(value) {
  const parsed = Number.parseInt(value, 10);

  if (!Number.isInteger(parsed) || parsed < 0) {
    return 0;
  }

  return Math.min(parsed, 10000);
}

/**
 * GET /api/customers/search?q=search-term
 *
 * Search customers by:
 * - Customer name
 * - Phone number
 * - Customer User ID
 *
 * Only searches inside the authenticated showroom.
 */
router.get("/search", async (req, res, next) => {
  try {
    const search = normalizeSearch(req.query.q);

    if (search.length < 2) {
      return res.status(400).json({
        success: false,
        message: "Enter at least 2 characters to search customers."
      });
    }

    if (search.length > 100) {
      return res.status(400).json({
        success: false,
        message: "Search text is too long."
      });
    }

    const limit = parseLimit(req.query.limit);
    const offset = parseOffset(req.query.offset);
    const pattern = `%${escapeLike(search)}%`;

    const result = await withTenantTransaction(
      req,
      async (client, context) => {
        const customers = await client.query(
          `SELECT
             u.id,
             u.user_code,
             u.full_name,
             u.phone,
             u.email,
             u.status,
             cp.address,
             cp.district,
             cp.city,
             cp.nid_last_four,
             cp.created_at AS profile_created_at
           FROM users u
           LEFT JOIN customer_profiles cp
             ON cp.customer_user_id = u.id
            AND cp.showroom_id = u.showroom_id
           WHERE u.showroom_id = $1
             AND u.account_type = 'customer'
             AND (
               u.full_name ILIKE $2 ESCAPE '\\'
               OR u.phone ILIKE $2 ESCAPE '\\'
               OR u.user_code ILIKE $2 ESCAPE '\\'
             )
           ORDER BY u.created_at DESC
           LIMIT $3
           OFFSET $4`,
          [
            context.tenantId,
            pattern,
            limit,
            offset
          ]
        );

        const countResult = await client.query(
          `SELECT COUNT(*)::integer AS total
           FROM users u
           WHERE u.showroom_id = $1
             AND u.account_type = 'customer'
             AND (
               u.full_name ILIKE $2 ESCAPE '\\'
               OR u.phone ILIKE $2 ESCAPE '\\'
               OR u.user_code ILIKE $2 ESCAPE '\\'
             )`,
          [
            context.tenantId,
            pattern
          ]
        );

        return {
          customers: customers.rows,
          total: countResult.rows[0].total
        };
      }
    );

    return res.status(200).json({
      success: true,
      message: "Customers retrieved successfully.",
      data: {
        customers: result.customers.map((customer) => ({
          id: customer.id,
          userId: customer.id,
          userCode: customer.user_code,
          fullName: customer.full_name,
          phone: customer.phone,
          email: customer.email,
          status: customer.status,
          address: customer.address,
          district: customer.district,
          city: customer.city,
          nidLastFour: customer.nid_last_four
        })),
        pagination: {
          total: result.total,
          limit,
          offset,
          hasMore: offset + result.customers.length < result.total
        }
      }
    });
  } catch (error) {
    next(error);
  }
});

/**
 * GET /api/customers/:customerId
 *
 * Retrieve one customer's profile.
 * Full NID is never returned by this route.
 */
router.get("/:customerId", async (req, res, next) => {
  try {
    const customerId = req.params.customerId;

    if (
      typeof customerId !== "string" ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(customerId)
    ) {
      return res.status(400).json({
        success: false,
        message: "Invalid customer ID."
      });
    }

    const customer = await withTenantTransaction(
      req,
      async (client, context) => {
        const result = await client.query(
          `SELECT
             u.id,
             u.user_code,
             u.full_name,
             u.phone,
             u.email,
             u.status,
             u.created_at,
             u.last_login_at,

             cp.address,
             cp.district,
             cp.city,
             cp.nid_last_four,
             cp.guarantor_name,
             cp.guarantor_phone,
             cp.guarantor_relationship,
             cp.guarantor_address,
             cp.notes,
             cp.created_at AS profile_created_at,
             cp.updated_at AS profile_updated_at

           FROM users u

           LEFT JOIN customer_profiles cp
             ON cp.customer_user_id = u.id
            AND cp.showroom_id = u.showroom_id

           WHERE u.id = $1
             AND u.showroom_id = $2
             AND u.account_type = 'customer'

           LIMIT 1`,
          [
            customerId,
            context.tenantId
          ]
        );

        if (result.rows.length === 0) {
          return null;
        }

        // Record access to customer details.
        await client.query(
          `INSERT INTO audit_logs (
             showroom_id,
             actor_user_id,
             action,
             entity_type,
             entity_id,
             new_data
           )
           VALUES ($1, $2, $3, $4, $5, $6::jsonb)`,
          [
            context.tenantId,
            context.userId,
            "CUSTOMER_PROFILE_VIEWED",
            "customer",
            customerId,
            JSON.stringify({
              accessedBy: context.role
            })
          ]
        );

        return result.rows[0];
      }
    );

    if (!customer) {
      return res.status(404).json({
        success: false,
        message: "Customer not found."
      });
    }

    return res.status(200).json({
      success: true,
      message: "Customer profile retrieved successfully.",
      data: {
        customer: {
          id: customer.id,
          userId: customer.id,
          userCode: customer.user_code,
          fullName: customer.full_name,
          phone: customer.phone,
          email: customer.email,
          status: customer.status,
          createdAt: customer.created_at,
          lastLoginAt: customer.last_login_at,

          profile: {
            address: customer.address,
            district: customer.district,
            city: customer.city,
            nidLastFour: customer.nid_last_four,

            guarantor: {
              name: customer.guarantor_name,
              phone: customer.guarantor_phone,
              relationship: customer.guarantor_relationship,
              address: customer.guarantor_address
            },

            notes: customer.notes,
            createdAt: customer.profile_created_at,
            updatedAt: customer.profile_updated_at
          }
        }
      }
    });
  } catch (error) {
    next(error);
  }
});

module.exports = router;
