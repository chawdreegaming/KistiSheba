
"use strict";

const { getClient } = require("../config/database");

const ALLOWED_TENANT_ROLES = new Set([
  "owner",
  "staff",
  "customer"
]);

class TenantSecurityError extends Error {
  constructor(message, statusCode = 403) {
    super(message);
    this.name = "TenantSecurityError";
    this.statusCode = statusCode;
  }
}

/**
 * Runs a callback inside a showroom-scoped PostgreSQL transaction.
 *
 * Required req.user properties:
 * - userId
 * - role
 * - tenantId
 *
 * Super Admin must use a separate admin transaction.
 */
async function withTenantTransaction(req, callback) {
  if (!req || !req.user) {
    throw new TenantSecurityError(
      "Authentication is required.",
      401
    );
  }

  if (typeof callback !== "function") {
    throw new TypeError(
      "A transaction callback function is required."
    );
  }

  const userId = String(req.user.userId || "").trim();
  const tenantId = String(req.user.tenantId || "").trim();
  const role = String(req.user.role || "").trim().toLowerCase();

  if (!userId || !tenantId || !role) {
    throw new TenantSecurityError(
      "Incomplete authenticated user information."
    );
  }

  if (!ALLOWED_TENANT_ROLES.has(role)) {
    throw new TenantSecurityError(
      "This account cannot access a showroom transaction."
    );
  }

  const client = await getClient();

  let transactionStarted = false;
  let transactionFinished = false;

  try {
    await client.query("BEGIN");
    transactionStarted = true;

    /*
     * Ensure this transaction uses the application login.
     * Admin and migration connections must not use this helper.
     */
    const connectionResult = await client.query(`
      SELECT SESSION_USER AS session_user
    `);

    const sessionUser = connectionResult.rows[0]?.session_user;

    if (sessionUser !== "kistisheba_app_login") {
      throw new TenantSecurityError(
        "Invalid database connection role."
      );
    }

    /*
     * Transaction-local settings.
     * These settings automatically reset after COMMIT/ROLLBACK.
     */
    await client.query(
      `
      SELECT
        set_config('app.current_user_id', $1, true),
        set_config('app.current_showroom_id', $2, true),
        set_config('app.current_role', $3, true)
      `,
      [userId, tenantId, role]
    );

    /*
     * Verify the user and their showroom membership.
     * The authenticated user ID and tenant ID come from
     * the server-verified authentication middleware.
     */
    const membershipResult = await client.query(
      `
      SELECT
        u.id AS user_id,
        u.account_type,
        u.showroom_id,
        u.status AS user_status,
        m.id AS membership_id,
        m.role AS membership_role,
        m.status AS membership_status

      FROM users u

      INNER JOIN showroom_memberships m
        ON m.user_id = u.id
       AND m.showroom_id = u.showroom_id
       AND m.role = u.account_type

      WHERE u.id = $1
        AND u.showroom_id = $2
        AND u.account_type = $3

      LIMIT 1
      `,
      [userId, tenantId, role]
    );

    if (membershipResult.rowCount !== 1) {
      throw new TenantSecurityError(
        "Showroom membership could not be verified."
      );
    }

    const membership = membershipResult.rows[0];

    if (
      membership.user_status !== "active" ||
      membership.membership_status !== "active"
    ) {
      throw new TenantSecurityError(
        "This account or showroom membership is inactive."
      );
    }

    /*
     * Give the route access to the verified transaction.
     *
     * Example:
     * return withTenantTransaction(req, async (client) => {
     *   const result = await client.query(...);
     *   return result.rows;
     * });
     */
    const result = await callback(client, {
      userId: membership.user_id,
      tenantId: membership.showroom_id,
      role: membership.membership_role,
      membershipId: membership.membership_id
    });

    await client.query("COMMIT");
    transactionFinished = true;

    return result;

  } catch (error) {
    if (transactionStarted && !transactionFinished) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error(
          "Tenant transaction rollback failed:",
          rollbackError.message
        );
      }
    }

    throw error;

  } finally {
    client.release();
  }
}

module.exports = {
  withTenantTransaction,
  TenantSecurityError
};
