
"use strict";

const { verifyToken } = require("../utils/token");
const { pool } = require("../config/database");

async function authenticateToken(req, res, next) {
  const authorization = req.headers.authorization;

  if (
    !authorization ||
    !authorization.startsWith("Bearer ")
  ) {
    return res.status(401).json({
      success: false,
      message: "Authentication required. Please login."
    });
  }

  const token = authorization.slice(7).trim();

  if (!token) {
    return res.status(401).json({
      success: false,
      message: "Authentication token is missing."
    });
  }

  try {
    const decoded = verifyToken(token);

    if (
      !decoded ||
      !decoded.userId ||
      !decoded.tenantId
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid authentication token."
      });
    }

    // Verify current account and showroom membership.
    const result = await pool.query(
      `SELECT
        u.id AS user_id,
        u.status AS user_status,
        tm.role,
        tm.status AS membership_status,
        t.id AS tenant_id,
        t.status AS tenant_status
      FROM users u
      INNER JOIN tenant_memberships tm
        ON tm.user_id = u.id
      INNER JOIN tenants t
        ON t.id = tm.tenant_id
      WHERE u.id = $1
        AND t.id = $2
      LIMIT 1`,
      [
        decoded.userId,
        decoded.tenantId
      ]
    );

    if (result.rowCount === 0) {
      return res.status(401).json({
        success: false,
        message: "Account or showroom access not found."
      });
    }

    const account = result.rows[0];

    if (
      account.user_status !== "active" ||
      account.membership_status !== "active" ||
      account.tenant_status !== "active"
    ) {
      return res.status(403).json({
        success: false,
        message: "Your account or showroom access is inactive."
      });
    }

    // Use the database role, not the token role.
    req.user = {
      userId: account.user_id,
      tenantId: account.tenant_id,
      role: account.role
    };

    return next();

  } catch (error) {
    if (
      error.name === "JsonWebTokenError" ||
      error.name === "TokenExpiredError" ||
      error.name === "NotBeforeError"
    ) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired authentication token."
      });
    }

    console.error(
      "Authentication middleware error:",
      error.message
    );

    return res.status(500).json({
      success: false,
      message: "Unable to verify authentication."
    });
  }
}

// Role-based authorization
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) {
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

module.exports = {
  authenticateToken,
  authorizeRoles
};
