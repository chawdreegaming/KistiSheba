
"use strict";

const pool = require("./config/database");

/**
 * Execute database queries inside a secure tenant transaction.
 *
 * req.user must be populated by authenticateToken middleware.
 *
 * The tenant ID and role come from the verified database identity,
 * never from request body, query parameters or frontend headers.
 *
 * Usage:
 * await withTenantTransaction(req, async (client) => {
 *   return client.query(
 *     "SELECT * FROM staff_permissions WHERE showroom_id = $1",
 *     [req.user.tenantId]
 *   );
 * });
 */
async function withTenantTransaction(req, callback) {
  if (!req || !req.user || !req.user.userId || !req.user.role) {
    const error = new Error("Authenticated user context is required.");
    error.statusCode = 401;
    error.isOperational = true;
    throw error;
  }

  const user = req.user;

  const allowedRoles = [
    "super_admin",
    "owner",
    "staff",
    "customer"
  ];

  if (!allowedRoles.includes(user.role)) {
    const error = new Error("Invalid account role.");
    error.statusCode = 403;
    error.isOperational = true;
    throw error;
  }

  const isSuperAdmin = user.role === "super_admin";

  if (!isSuperAdmin && !user.tenantId) {
    const error = new Error("Showroom context is required.");
    error.statusCode = 403;
    error.isOperational = true;
    throw error;
  }

  const client = await pool.getClient();

  try {
    await client.query("BEGIN");

    // Transaction-local settings automatically reset after COMMIT/ROLLBACK.
    await client.query(
      `
        SELECT
          set_config('app.current_user_id', $1, true),
          set_config('app.current_showroom_id', $2, true),
          set_config('app.current_role', $3, true)
      `,
      [
        String(user.userId),
        isSuperAdmin ? "" : String(user.tenantId),
        String(user.role)
      ]
    );

    const result = await callback(client);

    await client.query("COMMIT");

    return result;

  } catch (error) {
    try {
      await client.query("ROLLBACK");
    } catch (rollbackError) {
      console.error(
        "[KISTISHEBA ROLLBACK ERROR]",
        rollbackError.message
      );
    }

    throw error;

  } finally {
    client.release();
  }
}

module.exports = {
  withTenantTransaction
};
