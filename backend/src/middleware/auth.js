
"use strict";

const { query } = require("../config/database");
const { verifyToken } = require("../utils/token");
const {
  withTenantTransaction,
  TenantSecurityError
} = require("../database/tenant-transaction");

const ALLOWED_ROLES = new Set([
  "super_admin",
  "owner",
  "staff",
  "customer"
]);

function sendAuthError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    message
  });
}

async function authenticateToken(req, res, next) {
  try {
    const authorization = req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
      return sendAuthError(
        res,
        401,
        "Authentication token is required."
      );
    }

    const token = authorization.slice(7).trim();

    if (!token) {
      return sendAuthError(
        res,
        401,
        "Authentication token is missing."
      );
    }

    let decoded;

    try {
      decoded = verifyToken(token);
    } catch (error) {
      return sendAuthError(
        res,
        401,
        "Invalid or expired authentication token."
      );
    }

    const userId = String(decoded.userId || "").trim();
    const tokenRole = String(decoded.role || "")
      .trim()
      .toLowerCase();

    const tokenTenantId =
      decoded.tenantId == null
        ? null
        : String(decoded.tenantId).trim();

    if (!userId || !ALLOWED_ROLES.has(tokenRole)) {
      return sendAuthError(
        res,
        401,
        "Invalid authentication information."
      );
    }

    /*
     * Read the current account from PostgreSQL.
     * Never trust role, status or tenant information
     * from the JWT alone.
     */
    const userResult = await query(
      `
      SELECT
        id,
        account_type,
        showroom_id,
        status

      FROM users

      WHERE id = $1

      LIMIT 1
      `,
      [userId]
    );

    if (userResult.rowCount !== 1) {
      return sendAuthError(
        res,
        401,
        "Account not found."
      );
    }

    const user = userResult.rows[0];

    if (user.status !== "active") {
      return sendAuthError(
        res,
        403,
        "This account is inactive or suspended."
      );
    }

    const databaseRole = String(user.account_type || "")
      .trim()
      .toLowerCase();

    const databaseTenantId =
      user.showroom_id == null
        ? null
        : String(user.showroom_id).trim();

    /*
     * Reject tokens whose identity, role or tenant
     * no longer matches the database.
     */
    if (
      databaseRole !== tokenRole ||
      databaseTenantId !== tokenTenantId
    ) {
      return sendAuthError(
        res,
        401,
        "Your account information has changed. Please log in again."
      );
    }

    /*
     * Super Admin is handled through separate admin
     * database connections in admin operations.
     */
    if (tokenRole === "super_admin") {
      if (databaseTenantId !== null) {
        return sendAuthError(
          res,
          403,
          "Invalid Super Admin account configuration."
        );
      }

      req.user = {
        userId: String(user.id),
        role: "super_admin",
        tenantId: null,
        membershipId: null
      };

      return next();
    }

    /*
     * Every showroom account must have a showroom.
     */
    if (!databaseTenantId) {
      return sendAuthError(
        res,
        403,
        "This account is not linked to a showroom."
      );
    }

    req.user = {
      userId: String(user.id),
      role: databaseRole,
      tenantId: databaseTenantId,
      membershipId: decoded.membershipId || null
    };

    /*
     * Verify active membership inside a signed
     * tenant transaction before allowing the request.
     */
    await withTenantTransaction(req, async () => {
      return true;
    });

    return next();

  } catch (error) {
    if (error instanceof TenantSecurityError) {
      return sendAuthError(
        res,
        error.statusCode,
        error.message
      );
    }

    console.error("Authentication middleware error:", error);

    return sendAuthError(
      res,
      500,
      "Authentication could not be completed."
    );
  }
}

module.exports = {
  authenticateToken
};
