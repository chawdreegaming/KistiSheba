
"use strict";

// Correct path: database.js is inside src/config/
const pool = require("../config/database");

/**
 * Secure tenant database transaction.
 *
 * Authentication middleware must run before this helper.
 * Tenant information comes only from req.user.
 */
async function withTenantTransaction(req, callback) {
  if (
    !req ||
    !req.user ||
    !req.user.userId ||
    !req.user.role
  ) {
    const error = new Error("Authenticated user context is required.");
    error.statusCode = 401;
    error.isOperational = true;
    throw error;
  }

  if (typeof callback !== "function") {
    throw new TypeError("Transaction callback must be a function.");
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

  let transactionStarted = false;

  try {
    await client.query("BEGIN");
    transactionStarted = true;

    // Set transaction-local security context.
    // These values reset automatically after COMMIT or ROLLBACK.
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
    transactionStarted = false;

    return result;

  } catch (error) {
    if (transactionStarted) {
      try {
        await client.query("ROLLBACK");
      } catch (rollbackError) {
        console.error(
          "[KISTISHEBA ROLLBACK ERROR]",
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
  withTenantTransaction
};
