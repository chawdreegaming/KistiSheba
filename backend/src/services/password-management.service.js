
"use strict";

const crypto = require("crypto");

const {
  hashPassword
} = require("../utils/password");

const TEMPORARY_PASSWORD_EXPIRY_MINUTES = 15;

/**
 * Generate a cryptographically secure temporary password.
 * The plain password is returned only once to the caller.
 */
function generateTemporaryPassword() {
  return crypto
    .randomBytes(18)
    .toString("base64url");
}

/**
 * Create a temporary password for a target user.
 *
 * IMPORTANT:
 * - Pass a trusted database client.
 * - The caller must already be inside a transaction.
 * - For Owner actions, use withTenantTransaction().
 * - For Super Admin actions, use the verified admin DB client.
 *
 * @param {object} options
 * @param {object} options.client PostgreSQL transaction client
 * @param {string} options.targetUserId Target user UUID
 * @param {string} options.showroomId Target showroom UUID
 * @param {string} options.createdBy Creator user UUID
 * @param {string|null} options.createdByShowroomId Creator showroom UUID
 * @param {"initial_password"|"password_reset"} options.purpose
 *
 * @returns {Promise<object>}
 */
async function createTemporaryPassword({
  client,
  targetUserId,
  showroomId,
  createdBy,
  createdByShowroomId = null,
  purpose = "password_reset"
}) {
  if (
    !client ||
    typeof client.query !== "function"
  ) {
    throw new Error(
      "A valid database transaction client is required."
    );
  }

  if (
    !targetUserId ||
    !showroomId ||
    !createdBy
  ) {
    throw new Error(
      "Target user, showroom and creator are required."
    );
  }

  if (
    !["initial_password", "password_reset"].includes(
      purpose
    )
  ) {
    throw new Error(
      "Invalid temporary password purpose."
    );
  }

  // Lock the target account while creating its password.
  const targetResult = await client.query(
    `
    SELECT
      id,
      showroom_id,
      account_type,
      status
    FROM public.users
    WHERE id = $1
      AND showroom_id = $2
    FOR UPDATE
    `,
    [
      targetUserId,
      showroomId
    ]
  );

  if (targetResult.rowCount !== 1) {
    throw new Error(
      "Target account was not found in this showroom."
    );
  }

  const targetUser = targetResult.rows[0];

  if (
    !["owner", "staff", "customer"].includes(
      targetUser.account_type
    )
  ) {
    throw new Error(
      "This account type cannot receive a temporary password."
    );
  }

  if (
    ["blocked", "suspended"].includes(
      targetUser.status
    )
  ) {
    throw new Error(
      "A blocked or suspended account cannot receive a temporary password."
    );
  }

  // Verify creator identity from the database.
  const creatorResult = await client.query(
    `
    SELECT
      id,
      showroom_id,
      account_type,
      status
    FROM public.users
    WHERE id = $1
    FOR SHARE
    `,
    [createdBy]
  );

  if (creatorResult.rowCount !== 1) {
    throw new Error(
      "Password creator account was not found."
    );
  }

  const creator = creatorResult.rows[0];

  if (creator.showroom_id !== createdByShowroomId) {
    throw new Error(
      "Creator showroom identity mismatch."
    );
  }

  if (creator.status !== "active") {
    throw new Error(
      "Inactive creator accounts cannot reset passwords."
    );
  }

  // Enforce the application-level role rules.
  if (creator.account_type === "super_admin") {
    if (
      creator.showroom_id !== null ||
      targetUser.account_type !== "owner"
    ) {
      throw new Error(
        "Super Admin can only manage Showroom Owner passwords."
      );
    }
  } else if (creator.account_type === "owner") {
    if (
      creator.showroom_id !== showroomId ||
      !["staff", "customer"].includes(
        targetUser.account_type
      )
    ) {
      throw new Error(
        "Owner can only manage Staff or Customer passwords in the same showroom."
      );
    }
  } else {
    throw new Error(
      "This account does not have password management permission."
    );
  }

  // Generate a new temporary password.
  const temporaryPassword =
    generateTemporaryPassword();

  // Store only the bcrypt hash.
  const temporaryPasswordHash =
    await hashPassword(temporaryPassword);

  // Revoke previous active temporary passwords.
  await client.query(
    `
    UPDATE public.temporary_password_resets
    SET
      status = CASE
        WHEN expires_at <= NOW() THEN 'expired'
        ELSE 'revoked'
      END,
      revoked_at = NOW()
    WHERE user_id = $1
      AND showroom_id = $2
      AND status = 'active'
    `,
    [
      targetUserId,
      showroomId
    ]
  );

  // Create the new temporary password record.
  const resetResult = await client.query(
    `
    INSERT INTO public.temporary_password_resets (
      user_id,
      showroom_id,
      created_by,
      created_by_showroom_id,
      temporary_password_hash,
      purpose,
      status,
      expires_at
    )
    VALUES (
      $1,
      $2,
      $3,
      $4,
      $5,
      $6,
      'active',
      NOW() + ($7 * INTERVAL '1 minute')
    )
    RETURNING
      id,
      user_id,
      showroom_id,
      purpose,
      status,
      expires_at,
      created_at
    `,
    [
      targetUserId,
      showroomId,
      createdBy,
      createdByShowroomId,
      temporaryPasswordHash,
      purpose,
      TEMPORARY_PASSWORD_EXPIRY_MINUTES
    ]
  );

  // Force the user to change the temporary password
  // after the first successful login.
  await client.query(
    `
    UPDATE public.users
    SET
      must_change_password = TRUE,
      auth_version = COALESCE(auth_version, 1) + 1,
      updated_at = NOW()
    WHERE id = $1
      AND showroom_id = $2
    `,
    [
      targetUserId,
      showroomId
    ]
  );

  const resetRecord = resetResult.rows[0];

  // Return the plain password only once.
  // Never log this object or store the plain password.
  return {
    resetId: resetRecord.id,
    userId: resetRecord.user_id,
    showroomId: resetRecord.showroom_id,
    purpose: resetRecord.purpose,
    expiresAt: resetRecord.expires_at,
    temporaryPassword,
    expiresInMinutes:
      TEMPORARY_PASSWORD_EXPIRY_MINUTES
  };
}

module.exports = {
  createTemporaryPassword,
  generateTemporaryPassword,
  TEMPORARY_PASSWORD_EXPIRY_MINUTES
};
