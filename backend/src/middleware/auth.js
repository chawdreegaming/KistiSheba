
"use strict";

const {
  adminQuery
} = require("../config/database");

const {
  verifyToken
} = require("../utils/token");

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

const PASSWORD_CHANGE_ALLOWED_ROUTES = new Set([
  "GET /me",
  "POST /change-password"
]);

function sendAuthError(res, statusCode, message, extra = {}) {
  return res.status(statusCode).json({
    success: false,
    message,
    ...extra
  });
}

function isPasswordChangeAllowed(req) {
  const routeKey = `${req.method.toUpperCase()} ${req.path}`;

  return PASSWORD_CHANGE_ALLOWED_ROUTES.has(routeKey);
}

async function loadCurrentAccount(userId) {
  /*
   * The dedicated admin connection is used only by
   * this trusted backend middleware to verify identity.
   *
   * It must never be exposed to frontend clients.
   */
  const result = await adminQuery(
    `
    SELECT
      id,
      user_code,
      account_type,
      showroom_id,
      status,
      must_change_password,
      auth_version

    FROM public.users

    WHERE id = $1

    LIMIT 1
    `,
    [userId]
  );

  if (result.rowCount !== 1) {
    return null;
  }

  return result.rows[0];
}

async function authenticateToken(req, res, next) {
  try {
    const authorization =
      req.headers.authorization || "";

    if (!authorization.startsWith("Bearer ")) {
      return sendAuthError(
        res,
        401,
        "Authentication token is required."
      );
    }

    const token = authorization
      .slice(7)
      .trim();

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

    const userId = String(
      decoded.userId || ""
    ).trim();

    const tokenRole = String(
      decoded.role || ""
    ).trim().toLowerCase();

    const tokenTenantId =
      decoded.tenantId == null
        ? null
        : String(decoded.tenantId).trim();

    const tokenMembershipId =
      decoded.membershipId == null
        ? null
        : String(decoded.membershipId).trim();

    const tokenAuthVersion =
      Number(decoded.authVersion);

    if (
      !userId ||
      !ALLOWED_ROLES.has(tokenRole) ||
      !Number.isInteger(tokenAuthVersion) ||
      tokenAuthVersion < 1
    ) {
      return sendAuthError(
        res,
        401,
        "Invalid authentication information."
      );
    }

    /*
     * Read the latest account state from PostgreSQL.
     * JWT role and tenant values are never trusted alone.
     */
    const user = await loadCurrentAccount(userId);

    if (!user) {
      return sendAuthError(
        res,
        401,
        "Account not found."
      );
    }

    if (user.status !== "active") {
      return sendAuthError(
        res,
        403,
        "This account is inactive or suspended."
      );
    }

    const databaseRole = String(
      user.account_type || ""
    ).trim().toLowerCase();

    const databaseTenantId =
      user.showroom_id == null
        ? null
        : String(user.showroom_id).trim();

    const databaseAuthVersion =
      Number(user.auth_version || 1);

    /*
     * Invalidate old tokens whenever the account role,
     * showroom, or authentication version changes.
     */
    if (
      databaseRole !== tokenRole ||
      databaseTenantId !== tokenTenantId ||
      databaseAuthVersion !== tokenAuthVersion
    ) {
      return sendAuthError(
        res,
        401,
        "Your login session is no longer valid. Please log in again."
      );
    }

    /*
     * Super Admin does not belong to a showroom.
     */
    if (tokenRole === "super_admin") {
      if (
        databaseTenantId !== null ||
        tokenMembershipId !== null
      ) {
        return sendAuthError(
          res,
          403,
          "Invalid Super Admin account configuration."
        );
      }
    } else {
      /*
       * Every showroom account must have a valid
       * active membership in its own showroom.
       */
      if (!databaseTenantId || !tokenMembershipId) {
        return sendAuthError(
          res,
          403,
          "This account is not linked to a valid showroom membership."
        );
      }

      const tenantUser = {
        userId,
        role: databaseRole,
        tenantId: databaseTenantId
      };

      const membership = await withTenantTransaction(
        {
          user: tenantUser
        },
        async (client, verifiedIdentity) => {
          return {
            userId: verifiedIdentity.userId,
            tenantId: verifiedIdentity.tenantId,
            role: verifiedIdentity.role,
            membershipId: verifiedIdentity.membershipId
          };
        }
      );

      if (
        membership.membershipId !== tokenMembershipId
      ) {
        return sendAuthError(
          res,
          401,
          "Your showroom membership has changed. Please log in again."
        );
      }
    }

    /*
     * Attach trusted database identity to the request.
     */
    req.user = {
      userId,
      role: databaseRole,
      tenantId: databaseTenantId,
      membershipId: tokenMembershipId,
      authVersion: databaseAuthVersion,
      mustChangePassword:
        user.must_change_password === true
    };

    /*
     * Force users with temporary or initial passwords
     * to change their password before accessing other APIs.
     */
    if (
      req.user.mustChangePassword &&
      !isPasswordChangeAllowed(req)
    ) {
      return sendAuthError(
        res,
        403,
        "You must change your password before continuing.",
        {
          code: "PASSWORD_CHANGE_REQUIRED",
          mustChangePassword: true
        }
      );
    }

    return next();

  } catch (error) {
    if (error instanceof TenantSecurityError) {
      return sendAuthError(
        res,
        error.statusCode,
        error.message
      );
    }

    console.error(
      "Authentication middleware error:",
      error.message
    );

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
