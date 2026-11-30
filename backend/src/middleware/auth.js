
"use strict";

const pool = require("../config/database");
const { verifyToken } = require("../utils/token");

const VALID_ROLES = [
  "super_admin",
  "owner",
  "staff",
  "customer"
];

/**
 * Extract Bearer token from Authorization header.
 */
function getBearerToken(req) {
  const authorization = req.headers.authorization;

  if (!authorization || typeof authorization !== "string") {
    return null;
  }

  const parts = authorization.trim().split(/\s+/);

  if (parts.length !== 2 || parts[0].toLowerCase() !== "bearer") {
    return null;
  }

  return parts[1];
}

/**
 * Authenticate user using JWT and current database account.
 */
async function authenticateToken(req, res, next) {
  try {
    const token = getBearerToken(req);

    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Authentication token is required."
      });
    }

    // Verify JWT signature and expiry.
    let decoded;

    try {
      decoded = verifyToken(token);
    } catch (error) {
      return res.status(401).json({
        success: false,
        message: "Invalid or expired authentication token."
      });
    }

    if (!decoded || !decoded.userId) {
      return res.status(401).json({
        success: false,
        message: "Invalid authentication token."
      });
    }

    // Always fetch the current account from PostgreSQL.
    const result = await pool.query(
      `
        SELECT
          id,
          user_code,
          account_type,
          showroom_id,
          status,
          must_change_password
        FROM users
        WHERE id = $1
        LIMIT 1
      `,
      [decoded.userId]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        success: false,
        message: "User account was not found."
      });
    }

    const user = result.rows[0];

    // Check account status.
    if (user.status !== "active") {
      return res.status(403).json({
        success: false,
        message: "Your account is not active."
      });
    }

    // Validate database role.
    if (!VALID_ROLES.includes(user.account_type)) {
      return res.status(403).json({
        success: false,
        message: "Invalid account role."
      });
    }

    // Super Admin must not belong to a showroom.
    if (
      user.account_type === "super_admin" &&
      user.showroom_id !== null
    ) {
      return res.status(403).json({
        success: false,
        message: "Invalid Super Admin account configuration."
      });
    }

    // All tenant accounts must have a showroom.
    if (
      user.account_type !== "super_admin" &&
      !user.showroom_id
    ) {
      return res.status(403).json({
        success: false,
        message: "Showroom assignment is missing."
      });
    }

    // Reject tokens containing outdated role or tenant information.
    if (decoded.role !== user.account_type) {
      return res.status(401).json({
        success: false,
        message: "Account permissions have changed. Please log in again."
      });
    }

    const databaseTenantId = user.showroom_id
      ? String(user.showroom_id)
      : null;

    const tokenTenantId = decoded.tenantId
      ? String(decoded.tenantId)
      : null;

    if (databaseTenantId !== tokenTenantId) {
      return res.status(401).json({
        success: false,
        message: "Showroom access has changed. Please log in again."
      });
    }

    // Attach verified database identity to request.
    req.user = {
      userId: user.id,
      userCode: user.user_code,
      role: user.account_type,
      tenantId: databaseTenantId,
      mustChangePassword: user.must_change_password === true
    };

    next();

  } catch (error) {
    next(error);
  }
}

module.exports = {
  authenticateToken
};
