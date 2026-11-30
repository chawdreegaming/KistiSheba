
"use strict";

const crypto = require("crypto");
const { getClient } = require("../config/database");

const ALLOWED_ROLES = new Set([
  "owner",
  "staff",
  "customer"
]);

const CONTEXT_SECRET = process.env.DB_CONTEXT_SECRET;

class TenantSecurityError extends Error {
  constructor(message, statusCode = 403) {
    super(message);
    this.name = "TenantSecurityError";
    this.statusCode = statusCode;
  }
}

function createSignedContext(userId, tenantId, role) {
  if (!CONTEXT_SECRET || CONTEXT_SECRET.length < 32) {
    throw new TenantSecurityError(
      "Database context security is not configured.",
      500
    );
  }

  // Context expires after 60 seconds.
  const expiresAt = Math.floor(Date.now() / 1000) + 60;

  const payload = [
    userId,
    tenantId,
    role,
    String(expiresAt)
  ].join("|");

  const signature = crypto
    .createHmac("sha256", CONTEXT_SECRET)
    .update(payload, "utf8")
    .digest("hex");

  return {
    expiresAt: String(expiresAt),
    signature
  };
}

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
  const role = String(req.user.role || "")
    .trim()
    .toLowerCase();

  if (!userId || !tenantId || !role) {
    throw new TenantSecurityError(
      "Incomplete authenticated user information."
    );
  }

  if (!ALLOWED_ROLES.has(role)) {
    throw new TenantSecurityError(
      "This account cannot access a showroom transaction."
    );
  }

  const signedContext = createSignedContext(
    userId,
    tenantId,
    role
  );

  const client = await getClient();

  let transactionStarted = false;
  let transactionFinished = false;

  try {
    await client.query("BEGIN");
    transactionStarted = true;

    // Only the dedicated application database login is allowed.
    const connectionResult = await client.query(`
      SELECT SESSION_USER AS session_user
    `);

    if (
      connectionResult.rows[0]?.session_user !==
      "kistisheba_app_login"
    ) {
      throw new TenantSecurityError(
        "Invalid database connection role."
      );
    }

    // Set transaction-local identity and signed context.
    await client.query(
      `
      SELECT
        set_config('app.current_user_id', $1, true),
        set_config('app.current_showroom_id', $2, true),
        set_config('app.current_role', $3, true),
        set_config('app.context_expires_at', $4, true),
        set_config('app.context_signature', $5, true)
      `,
      [
        userId,
        tenantId,
        role,
        signedContext.expiresAt,
        signedContext.signature
      ]
    );

    // Verify the HMAC using the PostgreSQL security function.
    const securityResult = await client.query(`
      SELECT public.app_context_is_valid() AS context_valid
    `);

    if (securityResult.rows[0]?.context_valid !== true) {
      throw new TenantSecurityError(
        "Database context signature verification failed."
      );
    }

    // Verify the authenticated user and active showroom membership.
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

    // Pass only the verified transaction to the route.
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
