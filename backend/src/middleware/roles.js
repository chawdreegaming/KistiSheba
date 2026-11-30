
"use strict";

const pool = require("../config/database");

/**
 * Supported account roles
 */
const ROLES = Object.freeze({
  SUPER_ADMIN: "super_admin",
  OWNER: "owner",
  STAFF: "staff",
  CUSTOMER: "customer"
});

/**
 * Check whether the user is authenticated.
 */
function requireAuthentication(req, res, next) {
  if (!req.user || !req.user.userId || !req.user.role) {
    return res.status(401).json({
      success: false,
      message: "Authentication required."
    });
  }

  next();
}

/**
 * Allow only selected roles.
 *
 * Example:
 * allowRoles(ROLES.OWNER, ROLES.STAFF)
 */
function allowRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user || !req.user.userId || !req.user.role) {
      return res.status(401).json({
        success: false,
        message: "Authentication required."
      });
    }

    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({
        success: false,
        message: "You do not have permission to access this resource."
      });
    }

    next();
  };
}

/**
 * Super Admin only.
 */
function requireSuperAdmin(req, res, next) {
  if (!req.user || !req.user.userId) {
    return res.status(401).json({
      success: false,
      message: "Authentication required."
    });
  }

  if (req.user.role !== ROLES.SUPER_ADMIN) {
    return res.status(403).json({
      success: false,
      message: "Super Admin access required."
    });
  }

  next();
}

/**
 * Showroom Owner only.
 */
function requireOwner(req, res, next) {
  return allowRoles(ROLES.OWNER)(req, res, next);
}

/**
 * Customer only.
 */
function requireCustomer(req, res, next) {
  return allowRoles(ROLES.CUSTOMER)(req, res, next);
}

/**
 * Require an active showroom tenant.
 *
 * Tenant ID must come from the verified authentication token,
 * never from request body, query parameters or frontend input.
 */
function requireTenant(req, res, next) {
  if (!req.user || !req.user.userId || !req.user.role) {
    return res.status(401).json({
      success: false,
      message: "Authentication required."
    });
  }

  if (req.user.role === ROLES.SUPER_ADMIN) {
    return res.status(403).json({
      success: false,
      message: "This resource requires a showroom account."
    });
  }

  if (!req.user.tenantId) {
    return res.status(403).json({
      success: false,
      message: "Showroom access is not assigned to this account."
    });
  }

  next();
}

/**
 * Check a staff member's individual permission.
 *
 * Supported permissions:
 * viewStock
 * sellProducts
 * collectInstallments
 * viewCustomers
 * viewReports
 */
function requireStaffPermission(permission) {
  const permissionColumns = {
    viewStock: "can_view_stock",
    sellProducts: "can_sell_products",
    collectInstallments: "can_collect_installments",
    viewCustomers: "can_view_customers",
    viewReports: "can_view_reports"
  };

  const column = permissionColumns[permission];

  if (!column) {
    throw new Error(`Unknown staff permission: ${permission}`);
  }

  return async (req, res, next) => {
    try {
      if (!req.user || !req.user.userId || !req.user.role) {
        return res.status(401).json({
          success: false,
          message: "Authentication required."
        });
      }

      if (req.user.role !== ROLES.STAFF) {
        return res.status(403).json({
          success: false,
          message: "This permission is only for staff accounts."
        });
      }

      if (!req.user.tenantId) {
        return res.status(403).json({
          success: false,
          message: "Showroom access is not assigned."
        });
      }

      const result = await pool.query(
        `
          SELECT ${column} AS allowed
          FROM staff_permissions
          WHERE showroom_id = $1
            AND staff_user_id = $2
          LIMIT 1
        `,
        [req.user.tenantId, req.user.userId]
      );

      if (
        result.rows.length === 0 ||
        result.rows[0].allowed !== true
      ) {
        return res.status(403).json({
          success: false,
          message: "Your showroom owner has not granted this permission."
        });
      }

      next();
    } catch (error) {
      next(error);
    }
  };
}

module.exports = {
  ROLES,
  requireAuthentication,
  allowRoles,
  requireSuperAdmin,
  requireOwner,
  requireCustomer,
  requireTenant,
  requireStaffPermission
};
