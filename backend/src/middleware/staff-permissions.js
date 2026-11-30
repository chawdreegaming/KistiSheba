
"use strict";

const {
  withTenantTransaction
} = require("../database/tenant-transaction");

const PERMISSION_COLUMNS = Object.freeze({
  canViewStock: "can_view_stock",
  canSellProducts: "can_sell_products",
  canCollectInstallments: "can_collect_installments",
  canViewCustomers: "can_view_customers",
  canViewReports: "can_view_reports"
});

function sendError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    message
  });
}

/**
 * Middleware factory.
 *
 * Owner:
 *   Allowed automatically.
 *
 * Staff:
 *   Must have the requested permission enabled.
 *
 * Customer and other roles:
 *   Denied.
 */
function requireStaffPermission(permission) {
  const column = PERMISSION_COLUMNS[permission];

  if (!column) {
    throw new Error(
      `Unknown staff permission: ${permission}`
    );
  }

  return async function staffPermissionMiddleware(
    req,
    res,
    next
  ) {
    try {
      if (!req.user) {
        return sendError(
          res,
          401,
          "Authentication is required."
        );
      }

      // Showroom Owner has full showroom permissions.
      if (req.user.role === "owner") {
        return next();
      }

      if (req.user.role !== "staff") {
        return sendError(
          res,
          403,
          "This permission is available only to showroom staff."
        );
      }

      const allowed = await withTenantTransaction(
        req,
        async (client, identity) => {
          const result = await client.query(
            `
            SELECT ${column} AS permitted

            FROM staff_permissions

            WHERE showroom_id = $1
              AND staff_user_id = $2

            LIMIT 1
            `,
            [
              identity.tenantId,
              identity.userId
            ]
          );

          // Missing permission records mean no access.
          if (result.rowCount !== 1) {
            return false;
          }

          return result.rows[0].permitted === true;
        }
      );

      if (!allowed) {
        return sendError(
          res,
          403,
          "You do not have permission to perform this action."
        );
      }

      req.requiredStaffPermission = permission;

      return next();

    } catch (error) {
      console.error(
        "Staff permission verification error:",
        error
      );

      return sendError(
        res,
        error.statusCode || 500,
        error.statusCode
          ? error.message
          : "Unable to verify staff permissions."
      );
    }
  };
}

module.exports = {
  requireStaffPermission,
  PERMISSION_COLUMNS
};
