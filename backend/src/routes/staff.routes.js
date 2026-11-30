
"use strict";

const express = require("express");
const crypto = require("crypto");

const {
  withTenantTransaction
} = require("../database/tenant-transaction");

const {
  authenticateToken
} = require("../middleware/auth");

const router = express.Router();

const PERMISSION_FIELDS = [
  "canViewStock",
  "canSellProducts",
  "canCollectInstallments",
  "canViewCustomers",
  "canViewReports"
];

function sendError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    message
  });
}

function cleanString(value, maxLength = 150) {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLength);
}

function generateStaffUserCode() {
  return (
    "KS-ST-" +
    crypto.randomBytes(8).toString("hex").toUpperCase()
  );
}

function parsePermissions(input) {
  if (
    !input ||
    typeof input !== "object" ||
    Array.isArray(input)
  ) {
    return null;
  }

  const permissions = {};

  for (const field of PERMISSION_FIELDS) {
    const value = input[field];

    if (value === undefined) {
      permissions[field] = false;
    } else if (typeof value === "boolean") {
      permissions[field] = value;
    } else {
      return null;
    }
  }

  return permissions;
}

function permissionValues(permissions) {
  return [
    permissions.canViewStock,
    permissions.canSellProducts,
    permissions.canCollectInstallments,
    permissions.canViewCustomers,
    permissions.canViewReports
  ];
}

/*
=====================================================
POST /api/staff

Create a Staff account.
Only the Owner of the showroom can create staff.

Body:
{
  "fullName": "Staff Name",
  "phone": "01XXXXXXXXX",
  "email": "staff@example.com",
  "permissions": {
    "canViewStock": true,
    "canSellProducts": true,
    "canCollectInstallments": false,
    "canViewCustomers": true,
    "canViewReports": false
  }
}
=====================================================
*/

router.post("/", authenticateToken, async (req, res) => {
  if (req.user.role !== "owner") {
    return sendError(
      res,
      403,
      "Only the Showroom Owner can create staff accounts."
    );
  }

  const fullName = cleanString(req.body.fullName, 150);
  const phone = cleanString(req.body.phone, 20);
  const email = cleanString(req.body.email, 255);

  if (!fullName || !phone) {
    return sendError(
      res,
      400,
      "Staff name and phone number are required."
    );
  }

  if (!/^\+?[0-9]{8,15}$/.test(phone)) {
    return sendError(
      res,
      400,
      "Please provide a valid phone number."
    );
  }

  if (
    email &&
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
  ) {
    return sendError(
      res,
      400,
      "Please provide a valid email address."
    );
  }

  const permissions = parsePermissions(
    req.body.permissions || {}
  );

  if (!permissions) {
    return sendError(
      res,
      400,
      "Invalid staff permissions. Each permission must be true or false."
    );
  }

  try {
    const result = await withTenantTransaction(
      req,
      async (client, identity) => {
        if (identity.role !== "owner") {
          const error = new Error(
            "Only the showroom owner can create staff."
          );
          error.statusCode = 403;
          throw error;
        }

        const userCode = generateStaffUserCode();

        /*
         * Staff belongs to the authenticated showroom.
         * The client cannot choose another showroom ID.
         */
        const staffResult = await client.query(
          `
          INSERT INTO users (
            user_code,
            showroom_id,
            account_type,
            full_name,
            phone,
            email,
            password_hash,
            must_change_password,
            status
          )
          VALUES (
            $1,
            $2,
            'staff',
            $3,
            $4,
            $5,
            NULL,
            TRUE,
            'active'
          )
          RETURNING
            id,
            user_code,
            full_name,
            phone,
            email,
            account_type,
            showroom_id,
            status,
            created_at
          `,
          [
            userCode,
            identity.tenantId,
            fullName,
            phone,
            email || null
          ]
        );

        const staff = staffResult.rows[0];

        /*
         * Create the showroom membership.
         */
        await client.query(
          `
          INSERT INTO showroom_memberships (
            showroom_id,
            user_id,
            role,
            status
          )
          VALUES ($1, $2, 'staff', 'active')
          `,
          [
            identity.tenantId,
            staff.id
          ]
        );

        /*
         * Save granular staff permissions.
         */
        await client.query(
          `
          INSERT INTO staff_permissions (
            showroom_id,
            staff_user_id,
            staff_account_type,
            can_view_stock,
            can_sell_products,
            can_collect_installments,
            can_view_customers,
            can_view_reports,
            updated_by
          )
          VALUES (
            $1,
            $2,
            'staff',
            $3,
            $4,
            $5,
            $6,
            $7,
            $8
          )
          `,
          [
            identity.tenantId,
            staff.id,
            ...permissionValues(permissions),
            identity.userId
          ]
        );

        /*
         * Record the owner action.
         */
        await client.query(
          `
          INSERT INTO audit_logs (
            showroom_id,
            actor_user_id,
            action,
            entity_type,
            entity_id,
            new_data
          )
          VALUES (
            $1,
            $2,
            'STAFF_CREATED',
            'user',
            $3,
            $4::jsonb
          )
          `,
          [
            identity.tenantId,
            identity.userId,
            staff.id,
            JSON.stringify({
              userCode: staff.user_code,
              fullName: staff.full_name,
              permissions
            })
          ]
        );

        return {
          staff,
          permissions
        };
      }
    );

    return res.status(201).json({
      success: true,
      message: "Staff account created successfully.",
      staff: {
        id: result.staff.id,
        userId: result.staff.user_code,
        fullName: result.staff.full_name,
        phone: result.staff.phone,
        email: result.staff.email,
        role: result.staff.account_type,
        status: result.staff.status,
        permissions: result.permissions,
        activationRequired: true
      }
    });

  } catch (error) {
    if (error.statusCode) {
      return sendError(
        res,
        error.statusCode,
        error.message
      );
    }

    if (error.code === "23505") {
      return sendError(
        res,
        409,
        "A staff account with this phone number or generated ID already exists in this showroom."
      );
    }

    console.error("Create staff error:", error);

    return sendError(
      res,
      500,
      "Unable to create staff account."
    );
  }
});


/*
=====================================================
GET /api/staff

Owner can see all staff in their showroom.
=====================================================
*/

router.get("/", authenticateToken, async (req, res) => {
  if (req.user.role !== "owner") {
    return sendError(
      res,
      403,
      "Only the Showroom Owner can view all staff."
    );
  }

  try {
    const staff = await withTenantTransaction(
      req,
      async (client, identity) => {
        const result = await client.query(
          `
          SELECT
            u.id,
            u.user_code,
            u.full_name,
            u.phone,
            u.email,
            u.status,
            u.created_at,
            u.last_login_at,

            p.can_view_stock,
            p.can_sell_products,
            p.can_collect_installments,
            p.can_view_customers,
            p.can_view_reports

          FROM users u

          INNER JOIN showroom_memberships m
            ON m.user_id = u.id
           AND m.showroom_id = u.showroom_id
           AND m.role = 'staff'

          LEFT JOIN staff_permissions p
            ON p.staff_user_id = u.id
           AND p.showroom_id = u.showroom_id

          WHERE u.showroom_id = $1
            AND u.account_type = 'staff'
            AND m.status = 'active'

          ORDER BY u.created_at DESC
          `,
          [identity.tenantId]
        );

        return result.rows;
      }
    );

    return res.status(200).json({
      success: true,
      total: staff.length,
      staff
    });

  } catch (error) {
    console.error("Staff list error:", error);

    return sendError(
      res,
      500,
      "Unable to load staff accounts."
    );
  }
});


/*
=====================================================
PATCH /api/staff/:id/permissions

Owner updates granular permissions.
=====================================================
*/

router.patch(
  "/:id/permissions",
  authenticateToken,
  async (req, res) => {
    if (req.user.role !== "owner") {
      return sendError(
        res,
        403,
        "Only the Showroom Owner can change staff permissions."
      );
    }

    const staffId = req.params.id;

    if (
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(staffId)
    ) {
      return sendError(
        res,
        400,
        "Invalid staff ID."
      );
    }

    const permissions = parsePermissions(
      req.body.permissions
    );

    if (!permissions) {
      return sendError(
        res,
        400,
        "Please provide valid permission values."
      );
    }

    try {
      const updated = await withTenantTransaction(
        req,
        async (client, identity) => {
          const staffResult = await client.query(
            `
            SELECT id

            FROM users

            WHERE id = $1
              AND showroom_id = $2
              AND account_type = 'staff'

            FOR UPDATE
            `,
            [
              staffId,
              identity.tenantId
            ]
          );

          if (staffResult.rowCount !== 1) {
            const error = new Error(
              "Staff account not found in your showroom."
            );
            error.statusCode = 404;
            throw error;
          }

          const permissionResult = await client.query(
            `
            INSERT INTO staff_permissions (
              showroom_id,
              staff_user_id,
              staff_account_type,
              can_view_stock,
              can_sell_products,
              can_collect_installments,
              can_view_customers,
              can_view_reports,
              updated_by
            )
            VALUES (
              $1,
              $2,
              'staff',
              $3,
              $4,
              $5,
              $6,
              $7,
              $8
            )

            ON CONFLICT (showroom_id, staff_user_id)

            DO UPDATE SET
              can_view_stock = EXCLUDED.can_view_stock,
              can_sell_products = EXCLUDED.can_sell_products,
              can_collect_installments = EXCLUDED.can_collect_installments,
              can_view_customers = EXCLUDED.can_view_customers,
              can_view_reports = EXCLUDED.can_view_reports,
              updated_by = EXCLUDED.updated_by,
              updated_at = NOW()

            RETURNING
              can_view_stock,
              can_sell_products,
              can_collect_installments,
              can_view_customers,
              can_view_reports
            `,
            [
              identity.tenantId,
              staffId,
              ...permissionValues(permissions),
              identity.userId
            ]
          );

          await client.query(
            `
            INSERT INTO audit_logs (
              showroom_id,
              actor_user_id,
              action,
              entity_type,
              entity_id,
              new_data
            )
            VALUES (
              $1,
              $2,
              'STAFF_PERMISSIONS_UPDATED',
              'user',
              $3,
              $4::jsonb
            )
            `,
            [
              identity.tenantId,
              identity.userId,
              staffId,
              JSON.stringify(permissions)
            ]
          );

          return permissionResult.rows[0];
        }
      );

      return res.status(200).json({
        success: true,
        message: "Staff permissions updated successfully.",
        permissions: {
          canViewStock: updated.can_view_stock,
          canSellProducts: updated.can_sell_products,
          canCollectInstallments: updated.can_collect_installments,
          canViewCustomers: updated.can_view_customers,
          canViewReports: updated.can_view_reports
        }
      });

    } catch (error) {
      if (error.statusCode) {
        return sendError(
          res,
          error.statusCode,
          error.message
        );
      }

      console.error("Update staff permissions error:", error);

      return sendError(
        res,
        500,
        "Unable to update staff permissions."
      );
    }
  }
);

module.exports = router;
