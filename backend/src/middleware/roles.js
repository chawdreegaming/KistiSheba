
"use strict";

const {
  withTenantTransaction,
  TenantSecurityError
} = require("../database/tenant-transaction");

// ==================================================
// 1. SUPPORTED ACCOUNT ROLES
// ==================================================

const ROLES = Object.freeze({
  SUPER_ADMIN: "super_admin",
  OWNER: "owner",
  STAFF: "staff",
  CUSTOMER: "customer"
});

// ==================================================
// 2. STANDARD AUTHENTICATION CHECK
// ==================================================

function requireAuthentication(req, res, next) {
  if (
    !req.user ||
    !req.user.userId ||
    !req.user.role
  ) {
    return res.status(401).json({
      success: false,
      message: "Authentication required."
    });
  }

  return next();
}

// ==================================================
// 3. ROLE-BASED ACCESS
// ==================================================

function allowRoles(...allowedRoles) {
  if (
    !Array.isArray(allowedRoles) ||
    allowedRoles.length === 0
  ) {
    throw new Error(
      "At least one allowed role is required."
    );
  }

  return (req, res, next) => {
    if (
      !req.user ||
      !req.user.userId ||
      !req.user.role
    ) {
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

    return next();
  };
}

// ==================================================
// 4. SUPER ADMIN ONLY
// ==================================================

function requireSuperAdmin(req, res, next) {
  if (
    !req.user ||
    !req.user.userId
  ) {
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

  if (req.user.tenantId) {
    return res.status(403).json({
      success: false,
      message: "Invalid Super Admin account context."
    });
  }

  return next();
}

// ==================================================
// 5. SHOWROOM OWNER ONLY
// ==================================================

function requireOwner(req, res, next) {
  return allowRoles(ROLES.OWNER)(req, res, next);
}

// ==================================================
// 6. CUSTOMER ONLY
// ==================================================

function requireCustomer(req, res, next) {
  return allowRoles(ROLES.CUSTOMER)(req, res, next);
}

// ==================================================
// 7. ACTIVE SHOWROOM TENANT REQUIRED
// ==================================================

function requireTenant(req, res, next) {
  if (
    !req.user ||
    !req.user.userId ||
    !req.user.role
  ) {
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

  return next();
}

// ==================================================
// 8. STAFF PERMISSION DEFINITIONS
// ==================================================

const PERMISSION_COLUMNS = Object.freeze({
  viewStock: "can_view_stock",
  sellProducts: "can_sell_products",
  collectInstallments: "can_collect_installments",
  viewCustomers: "can_view_customers",
  viewReports: "can_view_reports"
});

// ==================================================
// 9. STAFF PERMISSION CHECK
// ==================================================

function requireStaffPermission(permission) {
  const column = PERMISSION_COLUMNS[permission];

  if (!column) {
    throw new Error(
      `Unknown staff permission: ${permission}`
    );
  }

  return async (req, res, next) => {
    if (
      !req.user ||
      !req.user.userId ||
      !req.user.role
    ) {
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

    try {
      const allowed = await withTenantTransaction(
        req,
        async (client, identity) => {
          const result = await client.query(
            `
            SELECT ${column} AS allowed

            FROM public.staff_permissions

            WHERE showroom_id = $1
              AND staff_user_id = $2

            LIMIT 1
            `,
            [
              identity.tenantId,
              identity.userId
            ]
          );

          return (
            result.rowCount === 1 &&
            result.rows[0].allowed === true
          );
        }
      );

      if (!allowed) {
        return res.status(403).json({
          success: false,
          message: "Your showroom owner has not granted this permission."
        });
      }

      return next();

    } catch (error) {
      if (error instanceof TenantSecurityError) {
        return res.status(error.statusCode).json({
          success: false,
          message: error.message
        });
      }

      console.error(
        "[STAFF PERMISSION ERROR]",
        error.message
      );

      return res.status(500).json({
        success: false,
        message: "Unable to verify staff permissions."
      });
    }
  };
}

// ==================================================
// 10. EXPORTS
// ==================================================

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
